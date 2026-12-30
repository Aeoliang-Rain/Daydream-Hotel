//! Bind a local Git transfer to the observed Windows process chain.
//! No client-supplied label, command line, User-Agent or executable path is trusted.
use super::*;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Read;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use windows::Win32::{
    Foundation::HANDLE,
    Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, GetDriveTypeW},
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        },
        Threading::{
            OpenProcess, PROCESS_NAME_FORMAT, PROCESS_QUERY_LIMITED_INFORMATION,
            QueryFullProcessImageNameW,
        },
    },
};
use windows::core::{PCWSTR, PWSTR};

const DRIVE_FIXED: u32 = 3;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Identity {
    pub(super) executables: Vec<String>,
    pub(super) digest: String,
}

pub(super) struct Peer {
    pub(super) identity: Identity,
    pub(super) session: (u32, u64),
}

fn parents() -> Option<HashMap<u32, u32>> {
    // SAFETY: Each successful snapshot is owned for the entire enumeration.
    unsafe {
        let h = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0).ok()?;
        let _snapshot = OwnedHandle::from_raw_handle(h.0);
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut map = HashMap::new();
        Process32FirstW(h, &mut entry).ok()?;
        loop {
            map.insert(entry.th32ProcessID, entry.th32ParentProcessID);
            if Process32NextW(h, &mut entry).is_err() {
                break;
            }
        }
        Some(map)
    }
}

fn executable(pid: u32) -> Option<(String, u64)> {
    let mut path = [0u16; 1024];
    let mut len = path.len() as u32;
    // SAFETY: The handle is closed by OwnedHandle on all returns. The output
    // length is in UTF-16 units and the buffer remains valid until the call ends.
    let created = unsafe {
        let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let process = OwnedHandle::from_raw_handle(h.0);
        QueryFullProcessImageNameW(
            h,
            PROCESS_NAME_FORMAT(0),
            PWSTR(path.as_mut_ptr()),
            &mut len,
        )
        .ok()?;
        SpawnedBrowser::creation_time(HANDLE(process.as_raw_handle()))
    };
    let path = path.get(..len as usize)?;
    if created == 0 || path.len() < 4 || path[1] != b':' as u16 || path[2] != b'\\' as u16 {
        return None;
    }
    let root = [path[0], path[1], path[2], 0];
    // SAFETY: root is a NUL-terminated drive root. Never open remote shares.
    if unsafe { GetDriveTypeW(PCWSTR(root.as_ptr())) } != DRIVE_FIXED {
        return None;
    }
    let name = String::from_utf16(path).ok()?;
    if name.chars().any(char::is_control) {
        return None;
    }
    Some((name, created))
}

fn file_digest(path: &str) -> Option<ring::digest::Digest> {
    // Bound work even when an arbitrary local application makes a probe.
    use std::os::windows::fs::MetadataExt;
    for part in std::path::Path::new(path)
        .ancestors()
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
    {
        if std::fs::symlink_metadata(part).ok()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0
            != 0
        {
            return None;
        }
    }
    let mut file = std::fs::File::open(path).ok()?;
    let metadata = file.metadata().ok()?;
    let mut left = metadata.len();
    if !metadata.is_file() || !(1..=512 * 1024 * 1024).contains(&left) {
        return None;
    }
    let mut digest = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = [0u8; 65536];
    loop {
        let count = file.read(&mut buf).ok()?;
        if count == 0 {
            return (left == 0).then(|| digest.finish());
        }
        left = left.checked_sub(count as u64)?;
        digest.update(&buf[..count]);
    }
}

fn git_helper(path: &str) -> bool {
    matches!(
        path.rsplit('\\')
            .next()
            .unwrap_or("")
            .to_ascii_lowercase()
            .as_str(),
        "git.exe" | "git-remote-http.exe" | "git-remote-https.exe" | "git-remote.exe"
    )
}

fn observe(address: SocketAddr, port: u16) -> Option<Peer> {
    if !address.ip().is_loopback() {
        return None;
    }
    let owner = tcp_peer_pid(address, port)?;
    let tree = parents()?;
    let mut pid = owner;
    let mut bound = u64::MAX;
    let mut stamp = None;
    let mut executables = Vec::new();
    let mut chain = Vec::new();
    for _ in 0..8 {
        let (path, created) = executable(pid)?;
        if created > bound {
            return None;
        }
        stamp.get_or_insert(created);
        bound = created;
        chain.extend_from_slice(&(path.len() as u64).to_le_bytes());
        chain.extend_from_slice(path.as_bytes());
        chain.extend_from_slice(file_digest(&path)?.as_ref());
        let follow = git_helper(&path);
        executables.push(path);
        if !follow {
            // Git wrappers are shared by multiple launchers. Include the launcher
            // and require the same socket owner after hashing the entire chain.
            if tcp_peer_pid(address, port)? != owner || executable(owner)?.1 != stamp? {
                return None;
            }
            return Some(Peer {
                identity: Identity {
                    executables,
                    digest: verifier(&chain),
                },
                session: (owner, stamp?),
            });
        }
        pid = *tree.get(&pid)?;
    }
    None
}

pub(super) async fn identify(address: SocketAddr, port: u16) -> Outcome<Peer> {
    tokio::task::spawn_blocking(move || observe(address, port))
        .await
        .ok()
        .flatten()
        .ok_or_else(denied)
}

#[cfg(test)]
mod tests {
    #[test]
    fn real_loopback_identity_comes_from_the_socket_owner() {
        use std::net::{TcpListener, TcpStream};
        let receiver = TcpListener::bind("127.0.0.1:0").unwrap();
        let target = receiver.local_addr().unwrap();
        let sender = TcpStream::connect(target).unwrap();
        let (_connection, peer) = receiver.accept().unwrap();
        assert_eq!(peer, sender.local_addr().unwrap());
        let ticket = super::observe(peer, target.port()).expect("local test process");
        assert_eq!(ticket.session.0, std::process::id());
        assert!(ticket.session.1 > 0);
        assert_eq!(ticket.identity.digest.len(), 64);
        assert_eq!(ticket.identity.executables.len(), 1);
        assert_eq!(
            std::fs::canonicalize(&ticket.identity.executables[0]).unwrap(),
            std::fs::canonicalize(std::env::current_exe().unwrap()).unwrap()
        );
    }
    #[test]
    fn git_helpers_do_not_hide_the_launcher() {
        assert!(super::git_helper(r"C:\Tools\git-remote-http.exe"));
        assert!(super::git_helper(r"C:\Tools\GIT.EXE"));
        assert!(!super::git_helper(r"C:\Tools\editor.exe"));
    }
}
