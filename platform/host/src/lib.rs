#![deny(unsafe_op_in_unsafe_fn)]
mod approval;
#[cfg(any(windows, target_os = "android"))]
#[path = "../../native_services.rs"]
mod native_services;
#[cfg(any(windows, target_os = "android"))]
use native_services::Service;
mod choices;
pub mod login_policy;
pub mod sync_cache;
#[cfg(any(windows, target_os = "android"))]
mod locker;
#[cfg(any(windows, target_os = "android"))]
mod system_verification;
#[cfg(any(windows, target_os = "android"))]
mod automation;
mod network;
#[cfg(any(windows, target_os = "android"))]
mod push;
#[cfg(any(windows, target_os = "android"))]
mod editions;
#[cfg(any(windows,target_os="android"))]
mod reminders;
#[cfg(windows)]
pub use reminders::notification_target;
#[cfg(any(windows, target_os = "android"))]
mod custody;
#[path = "../../device_runtime.rs"]
mod device_runtime;
#[path = "../../device_worker.rs"]
mod device_worker;
#[cfg(any(windows, target_os = "android"))]
mod preferences;
#[cfg(any(windows, target_os = "android"))]
mod profiles;
#[cfg(windows)]
pub mod shortcut;
#[cfg(windows)]
pub mod desktop;
#[path = "../../tls_channel.rs"]
mod tls_channel;
#[cfg(windows)]
mod transfer;
#[cfg(windows)]
mod git;
#[cfg(windows)]
mod community;
#[cfg(windows)]
mod studio_build;
use axum::{
    Json, Router,
    extract::{RawQuery, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{
        Arc, LazyLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use subtle::ConstantTimeEq;
use tokio::{net::TcpListener, sync::Mutex};
use tower_http::set_header::SetResponseHeaderLayer;
use url::Url;

static NEXT_SESSION_GEN: AtomicU64 = AtomicU64::new(1);
fn next_session_gen() -> u64 {
    NEXT_SESSION_GEN.fetch_add(1, Ordering::Relaxed)
}

static LOCAL_PORTS: LazyLock<std::sync::Mutex<BTreeMap<u16, usize>>> =
    LazyLock::new(|| std::sync::Mutex::new(BTreeMap::new()));

pub(crate) struct LocalPortGuard(u16);

impl Drop for LocalPortGuard {
    fn drop(&mut self) {
        if let Ok(mut map) = LOCAL_PORTS.lock()
            && let Some(count) = map.get_mut(&self.0)
        {
            if *count <= 1 {
                map.remove(&self.0);
            } else {
                *count -= 1;
            }
        }
    }
}

pub(crate) fn register_local_port(port: u16) -> LocalPortGuard {
    if port != 0
        && let Ok(mut map) = LOCAL_PORTS.lock()
    {
        *map.entry(port).or_insert(0) += 1;
    }
    LocalPortGuard(port)
}

pub(crate) fn is_active_local_port(port: u16) -> bool {
    port != 0
        && LOCAL_PORTS
            .lock()
            .ok()
            .is_some_and(|map| map.contains_key(&port))
}

#[cfg(windows)]
pub fn create_private_temp_dir(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows::{
        Win32::{
            Foundation::{CloseHandle, HANDLE, HLOCAL, LocalFree},
            Security::{
                Authorization::{
                    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
                    SDDL_REVISION_1,
                },
                GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY,
                TOKEN_USER, TokenUser,
            },
            Storage::FileSystem::CreateDirectoryW,
            System::Threading::{GetCurrentProcess, OpenProcessToken},
        },
        core::{PCWSTR, PWSTR},
    };
    let wide = |s: &std::ffi::OsStr| -> Vec<u16> { s.encode_wide().chain(Some(0)).collect() };
    let user_sid = unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token)?;
        let mut data = [0usize; 128];
        let mut required = 0u32;
        let info_res = GetTokenInformation(
            token,
            TokenUser,
            Some(data.as_mut_ptr().cast()),
            std::mem::size_of_val(&data) as u32,
            &mut required,
        );
        let _ = CloseHandle(token);
        info_res?;
        let mut text = PWSTR::null();
        ConvertSidToStringSidW((*(data.as_ptr().cast::<TOKEN_USER>())).User.Sid, &mut text)?;
        let sid_str = String::from_utf16_lossy(text.as_wide());
        let _ = LocalFree(Some(HLOCAL(text.0.cast())));
        sid_str
    };
    let descriptor = wide(format!("D:P(A;OICI;FA;;;{user_sid})").as_ref());
    let dir = wide(path.as_os_str());
    unsafe {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            PCWSTR(descriptor.as_ptr()),
            SDDL_REVISION_1,
            &mut sd,
            None,
        )?;
        let attr = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            ..Default::default()
        };
        let res = CreateDirectoryW(PCWSTR(dir.as_ptr()), Some(&attr));
        let _ = LocalFree(Some(HLOCAL(sd.0)));
        res?;
    }
    Ok(())
}

#[cfg(unix)]
pub fn create_private_temp_dir(path: &std::path::Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().mode(0o700).create(path)
}

#[cfg(not(any(windows, unix)))]
pub fn create_private_temp_dir(path: &std::path::Path) -> std::io::Result<()> {
    std::fs::create_dir(path)
}

#[cfg(windows)]
pub(crate) const EDGE_UI_ARGS: &[&str] = &[
    "--disable-features=Translate,msEdgeSidebarV2,EdgeCollections",
    "--disable-translate",
    "--lang=zh-CN",
];

#[cfg(windows)]
fn post_wm_close_for_pid(pid: u32) {
    use windows::{
        Win32::{
            Foundation::{HWND, LPARAM, WPARAM},
            UI::WindowsAndMessaging::{
                EnumWindows, GetWindowThreadProcessId, IsWindowVisible, PostMessageW, WM_CLOSE,
            },
        },
        core::BOOL,
    };
    unsafe extern "system" fn visit(h: HWND, param: LPARAM) -> BOOL {
        let mut owner = 0u32;
        // SAFETY: synchronous EnumWindows callback checking top-level window owner PID.
        unsafe {
            if GetWindowThreadProcessId(h, Some(&mut owner)) != 0
                && owner == param.0 as u32
                && IsWindowVisible(h).as_bool()
            {
                let _ = PostMessageW(Some(h), WM_CLOSE, WPARAM(0), LPARAM(0));
            }
        }
        BOOL(1)
    }
    // SAFETY: callback is synchronous and treats param as an integer PID.
    let _ = unsafe { EnumWindows(Some(visit), LPARAM(pid as isize)) };
}

#[cfg(any(windows, test))]
pub(crate) fn write_bootstrap_redirect(
    profile: &std::path::Path,
    target_url: &str,
) -> std::io::Result<(PathBuf, String)> {
    let escaped_target = target_url
        .replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;");
    let bootstrap_path = profile.join("bootstrap.html");
    let bootstrap_html = format!(
        "<!doctype html><meta charset=\"utf-8\"><meta http-equiv=\"refresh\" content=\"0;url={escaped_target}\">"
    );
    std::fs::write(&bootstrap_path, bootstrap_html)?;
    let file_url = Url::from_file_path(&bootstrap_path)
        .map_err(|_| std::io::Error::other("Invalid bootstrap path"))?;
    Ok((bootstrap_path, file_url.to_string()))
}

#[cfg(any(windows, test))]
fn verify_ancestor_chain_creation_times<F>(
    root_pid: u32,
    root_created_at: u64,
    candidate_pid: u32,
    parents: &std::collections::HashMap<u32, u32>,
    mut creation_time: F,
) -> bool
where
    F: FnMut(u32) -> Option<u64>,
{
    if candidate_pid == 0 || root_pid == 0 || root_created_at == 0 {
        return false;
    }
    if candidate_pid == root_pid {
        return true;
    }
    let mut chain = Vec::with_capacity(8);
    let mut cur = candidate_pid;
    let mut reached_root = false;
    for _ in 0..16 {
        if chain.contains(&cur) {
            return false;
        }
        chain.push(cur);
        let Some(&parent) = parents.get(&cur) else {
            break;
        };
        if parent == 0 || parent == cur {
            break;
        }
        if parent == root_pid {
            reached_root = true;
            break;
        }
        cur = parent;
    }
    if !reached_root {
        return false;
    }
    let mut prev_created = root_created_at;
    for &pid in chain.iter().rev() {
        let Some(created) = creation_time(pid) else {
            return false;
        };
        if created == 0 || created < prev_created {
            return false;
        }
        prev_created = created;
    }
    true
}

#[cfg(windows)]
pub(crate) struct JobHandle(std::os::windows::io::OwnedHandle);

#[cfg(windows)]
impl JobHandle {
    fn create_for_process(proc_handle: windows::Win32::Foundation::HANDLE) -> Option<Self> {
        use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
        use windows::{
            Win32::{
                Foundation::HANDLE,
                System::JobObjects::{
                    AssignProcessToJobObject, CreateJobObjectW,
                    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
                    JobObjectExtendedLimitInformation, SetInformationJobObject,
                },
            },
            core::PCWSTR,
        };
        // SAFETY: CreateJobObjectW returns a newly created kernel handle that we immediately
        // wrap in OwnedHandle so it is always closed on drop.
        let job = unsafe {
            let raw = CreateJobObjectW(None, PCWSTR::null()).ok()?;
            OwnedHandle::from_raw_handle(raw.0)
        };
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        // SAFETY: `info` is properly initialized and sized for JobObjectExtendedLimitInformation.
        unsafe {
            SetInformationJobObject(
                HANDLE(job.as_raw_handle()),
                JobObjectExtendedLimitInformation,
                (&info as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
                std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
            .ok()?;
            AssignProcessToJobObject(HANDLE(job.as_raw_handle()), proc_handle).ok()?;
        }
        Some(Self(job))
    }

    fn as_raw(&self) -> windows::Win32::Foundation::HANDLE {
        use std::os::windows::io::AsRawHandle;
        windows::Win32::Foundation::HANDLE(self.0.as_raw_handle())
    }

    fn terminate(&self) {
        use windows::Win32::System::JobObjects::TerminateJobObject;
        // SAFETY: valid Job Object handle owned by self.
        let _ = unsafe { TerminateJobObject(self.as_raw(), 0) };
    }
}

#[cfg(windows)]
pub(crate) struct SpawnedBrowser {
    // Own the primary thread of a brand-new suspended child until its private
    // route and owner have been registered. Never suspend a running browser.
    startup: std::sync::Mutex<Option<std::os::windows::io::OwnedHandle>>,
    pid: u32,
    process: std::os::windows::io::OwnedHandle,
    job: Option<Arc<JobHandle>>,
    created_at: u64,
    close_tx: std::sync::Mutex<Option<std::sync::mpsc::SyncSender<()>>>,
}

#[cfg(windows)]
impl Drop for SpawnedBrowser {
    fn drop(&mut self) {
        // A dropped future may never reach the registration/start step.
        if self.startup.get_mut().is_ok_and(|v| v.is_some()) {
            self.terminate_job();
        }
    }
}

#[cfg(windows)]
impl SpawnedBrowser {
    fn creation_time(handle: windows::Win32::Foundation::HANDLE) -> u64 {
        use windows::Win32::{Foundation::FILETIME, System::Threading::GetProcessTimes};
        let (mut c, mut e, mut k, mut u) = (
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
            FILETIME::default(),
        );
        // SAFETY: valid process handle and initialized FILETIME out-params.
        if unsafe { GetProcessTimes(handle, &mut c, &mut e, &mut k, &mut u) }.is_ok() {
            ((c.dwHighDateTime as u64) << 32) | (c.dwLowDateTime as u64)
        } else {
            0
        }
    }

    #[cfg(test)]
    pub(crate) fn from_child(child: &std::process::Child) -> Option<Self> {
        Self::from_child_inner(child, None)
    }

    #[cfg(test)]
    fn from_child_with_close(
        child: &std::process::Child,
        close_tx: std::sync::mpsc::SyncSender<()>,
    ) -> Option<Self> {
        Self::from_child_inner(child, Some(close_tx))
    }

    fn from_child_inner(
        child: &std::process::Child,
        close_tx: Option<std::sync::mpsc::SyncSender<()>>,
    ) -> Option<Self> {
        use std::os::windows::io::{AsHandle, AsRawHandle};
        use windows::Win32::Foundation::HANDLE;
        let process = child.as_handle().try_clone_to_owned().ok()?;
        let proc_raw = HANDLE(process.as_raw_handle());
        let created_at = Self::creation_time(proc_raw);
        let job = JobHandle::create_for_process(proc_raw).map(Arc::new);
        Some(Self {
            startup: std::sync::Mutex::new(None),
            pid: child.id(),
            process,
            job,
            created_at,
            close_tx: std::sync::Mutex::new(close_tx),
        })
    }

    fn prepare(
        cmd: &mut std::process::Command,
        close_tx: Option<std::sync::mpsc::SyncSender<()>>,
    ) -> std::io::Result<(std::process::Child, Arc<Self>)> {
        use std::os::windows::process::{ChildExt, CommandExt};
        use windows::Win32::System::Threading::CREATE_SUSPENDED;
        let mut child = cmd.creation_flags(CREATE_SUSPENDED.0).spawn()?;
        let owned = Self::from_child_inner(&child, close_tx)
            .filter(|b| b.job.is_some() && b.created_at != 0)
            .and_then(|mut browser| {
                let thread = child.main_thread_handle().try_clone_to_owned().ok()?;
                browser.startup = std::sync::Mutex::new(Some(thread));
                Some(Arc::new(browser))
            });
        match owned {
            Some(browser) => Ok((child, browser)),
            None => {
                let _ = child.kill();
                let _ = child.wait();
                Err(std::io::Error::other("Unable to register isolated browser"))
            }
        }
    }

    fn start(&self) -> std::io::Result<()> {
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::{Foundation::HANDLE, System::Threading::ResumeThread};
        let thread = self
            .startup
            .lock()
            .map_err(|_| std::io::Error::other("Closed browser"))?
            .take()
            .ok_or_else(|| std::io::Error::other("Browser already handled"))?;
        // SAFETY: this handle was cloned from our own suspended child and has
        // a single consumer. The job is already bound and the route installed.
        if unsafe { ResumeThread(HANDLE(thread.as_raw_handle())) } != 1 {
            self.terminate_job();
            return Err(std::io::Error::other("Unable to start isolated browser"));
        }
        Ok(())
    }

    fn job_handle(&self) -> Option<Arc<JobHandle>> {
        self.job.clone()
    }

    pub(crate) fn terminate_job(&self) {
        if let Some(job) = &self.job {
            job.terminate();
        }
    }

    pub(crate) fn close(&self) {
        if self
            .startup
            .lock()
            .is_ok_and(|mut thread| thread.take().is_some())
        {
            self.terminate_job();
            return;
        }
        if let Ok(mut guard) = self.close_tx.lock()
            && let Some(tx) = guard.take()
        {
            let _ = tx.try_send(());
            return;
        }
        if self.is_alive() {
            post_wm_close_for_pid(self.pid);
        }
    }

    fn is_alive(&self) -> bool {
        use std::os::windows::io::AsRawHandle;
        use windows::Win32::{
            Foundation::{HANDLE, WAIT_TIMEOUT},
            System::Threading::WaitForSingleObject,
        };
        // SAFETY: retained OwnedHandle guarantees the handle stays valid and PID unrecycled.
        unsafe { WaitForSingleObject(HANDLE(self.process.as_raw_handle()), 0) == WAIT_TIMEOUT }
    }

    fn owns_pid(&self, candidate_pid: u32) -> bool {
        use std::collections::HashMap;
        use windows::{
            Win32::{
                Foundation::CloseHandle,
                System::{
                    Diagnostics::ToolHelp::{
                        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
                        TH32CS_SNAPPROCESS,
                    },
                    JobObjects::IsProcessInJob,
                    Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
                },
            },
            core::BOOL,
        };
        if candidate_pid == 0 || !self.is_alive() {
            return false;
        }
        // Primary path: kernel-enforced Windows Job Object membership (immune to PID reuse).
        if let Some(job) = &self.job {
            // SAFETY: valid process and job handles with initialized out-param.
            let in_job = unsafe {
                match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, candidate_pid) {
                    Ok(h) => {
                        let mut result = BOOL(0);
                        let ok = IsProcessInJob(h, Some(job.as_raw()), &mut result).is_ok();
                        let _ = CloseHandle(h);
                        ok && result.as_bool()
                    }
                    Err(_) => false,
                }
            };
            return in_job;
        }
        if candidate_pid == self.pid {
            return true;
        }
        // Fallback path when job assignment was unavailable: verify EVERY hop in the
        // ancestor chain has monotonically non-decreasing creation time >= self.created_at.
        let parents = unsafe {
            let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
                return false;
            };
            let mut map = HashMap::new();
            let mut entry = PROCESSENTRY32W {
                dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
                ..Default::default()
            };
            if Process32FirstW(snap, &mut entry).is_ok() {
                loop {
                    map.insert(entry.th32ProcessID, entry.th32ParentProcessID);
                    if Process32NextW(snap, &mut entry).is_err() {
                        break;
                    }
                }
            }
            let _ = CloseHandle(snap);
            map
        };
        verify_ancestor_chain_creation_times(
            self.pid,
            self.created_at,
            candidate_pid,
            &parents,
            |pid| unsafe {
                match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
                    Ok(h) => {
                        let t = Self::creation_time(h);
                        let _ = CloseHandle(h);
                        (t > 0).then_some(t)
                    }
                    Err(_) => None,
                }
            },
        )
    }

    pub(crate) fn owns_tcp_peer(&self, peer_addr: SocketAddr, local_port: u16) -> bool {
        let Some(pid) = tcp_peer_pid(peer_addr, local_port) else {
            return false;
        };
        self.owns_pid(pid)
    }
}

#[cfg(windows)]
fn tcp_peer_pid(peer_addr: SocketAddr, local_port: u16) -> Option<u32> {
    use windows::Win32::{
        Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
        NetworkManagement::IpHelper::{
            GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID,
            TCP_TABLE_OWNER_PID_ALL,
        },
        Networking::WinSock::AF_INET,
    };
    let mut size = 0u32;
    // The Windows table header and rows are aligned to DWORDs.
    let mut buf: Vec<u32> = Vec::new();
    for _ in 0..4 {
        let ret = unsafe {
            GetExtendedTcpTable(
                if buf.is_empty() {
                    None
                } else {
                    Some(buf.as_mut_ptr().cast())
                },
                &mut size,
                false,
                AF_INET.0 as u32,
                TCP_TABLE_OWNER_PID_ALL,
                0,
            )
        };
        if ret == NO_ERROR.0 {
            let count = *buf.first()? as usize;
            let offset = std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table);
            let needed =
                offset.checked_add(count.checked_mul(size_of::<MIB_TCPROW_OWNER_PID>())?)?;
            if needed > std::mem::size_of_val(buf.as_slice()) {
                return None;
            }
            // SAFETY: The successful call populated the aligned table, including
            // the checked number of fixed-size rows. Buffer stays alive throughout.
            let rows = unsafe {
                let ptr = buf.as_ptr().byte_add(offset).cast::<MIB_TCPROW_OWNER_PID>();
                std::slice::from_raw_parts(ptr, count)
            };
            return established_tcp_peer(rows, peer_addr, local_port);
        }
        if ret != ERROR_INSUFFICIENT_BUFFER.0 || size == 0 || size > 32 * 1024 * 1024 {
            return None;
        }
        buf.resize((size as usize + 4096).div_ceil(size_of::<u32>()), 0);
        size = std::mem::size_of_val(buf.as_slice()) as u32;
    }
    None
}

#[cfg(windows)]
fn established_tcp_peer(
    rows: &[windows::Win32::NetworkManagement::IpHelper::MIB_TCPROW_OWNER_PID],
    peer_addr: SocketAddr,
    local_port: u16,
) -> Option<u32> {
    use windows::Win32::NetworkManagement::IpHelper::MIB_TCP_STATE_ESTAB;
    let std::net::IpAddr::V4(peer_v4) = peer_addr.ip() else {
        return None;
    };
    let peer_ip_net = u32::from_ne_bytes(peer_v4.octets());
    let local_ip_net = u32::from_ne_bytes([127, 0, 0, 1]);
    let peer_port = peer_addr.port();
    rows.iter()
        .find(|row| {
            row.dwState == MIB_TCP_STATE_ESTAB.0 as u32
                && row.dwOwningPid != 0
                && row.dwLocalAddr == peer_ip_net
                && u16::from_be(row.dwLocalPort as u16) == peer_port
                && row.dwRemoteAddr == local_ip_net
                && u16::from_be(row.dwRemotePort as u16) == local_port
        })
        .map(|row| row.dwOwningPid)
}

struct StagedLogin {
    operation_id: uuid::Uuid,
    session: String,
    visit: Option<reqwest::header::HeaderValue>,
    privacy: Option<approval::Session>,
    #[cfg(any(windows, target_os = "android"))]
    tool: Option<automation::login::Candidate>,
    #[cfg(windows)]
    auth_browser: Option<Arc<SpawnedBrowser>>,
}
struct Connection {
    disconnected: bool,
    choices: choices::Choices,
    privacy: Option<approval::Session>,
    visit: Option<reqwest::header::HeaderValue>,
    runs: device_runtime::Sessions,
    network: network::Sessions,
    sync_keys: sync_cache::SyncKeyCache,
    #[cfg(any(windows, target_os = "android"))]
    automation: automation::Hub,
    #[cfg(any(windows, target_os = "android"))]
    binding: profiles::Binding,
    #[cfg(windows)]
    surfaces: Option<shortcut::Surfaces>,
    entry: String,
    routing: String,
    instance: String,
    http: reqwest::Client,
    pending: Option<Pending>,
    staged: Option<StagedLogin>,
    tunnel: bool,
    session: Option<String>,
    modes: Vec<String>,
    legal: Value,
    session_gen: u64,
    #[cfg(any(windows, target_os = "android"))]
    verified_custody: Option<custody::VerifiedCustody>,
    #[cfg(any(windows, target_os = "android"))]
    custody_cache: Arc<Mutex<custody::VaultSessionCache>>,
}
struct Local {
    access: std::sync::Mutex<Access>,
    port: u16,
    product: String,
    connection: Mutex<Option<Connection>>,
}
type Shared = Arc<Local>;
type Outcome<T> = Result<T, (StatusCode, Json<Value>)>;
fn fail(status: StatusCode, code: &str) -> (StatusCode, Json<Value>) {
    (status, Json(json!({"error":code})))
}
fn bad() -> (StatusCode, Json<Value>) {
    fail(StatusCode::BAD_REQUEST, "INVALID_ENTRY")
}
fn upstream() -> (StatusCode, Json<Value>) {
    fail(StatusCode::BAD_GATEWAY, "CONNECTION_FAILED")
}
fn signed_out() -> (StatusCode, Json<Value>) {
    fail(StatusCode::UNAUTHORIZED, "SIGNED_OUT")
}
fn connection_owner(c: &Connection) -> Option<&str> {
    #[cfg(any(windows, target_os = "android"))]
    {
        c.binding.owner.as_deref()
    }
    #[cfg(not(any(windows, target_os = "android")))]
    {
        let _ = c;
        None
    }
}
fn product_route(k: &str, value: &Value, expected: &str) -> bool {
    k == "x-hotel-product"
        && matches!(expected, "traveler" | "studio" | "admin")
        && value.as_str() == Some(expected)
}
fn address(v: &str) -> Outcome<String> {
    let u = Url::parse(v).map_err(|_| bad())?;
    if u.scheme() != "https"
        || u.host_str().is_none()
        || u.query().is_some()
        || u.fragment().is_some()
        || !u.username().is_empty()
        || u.password().is_some()
        || u.path() != "/"
    {
        return Err(bad());
    }
    Ok(u.origin().ascii_serialization())
}
struct Access {
    ticket: String,
    boot: Option<String>,
    born: std::time::Instant,
    initial: String,
    #[cfg(windows)]
    renderer: Option<Arc<SpawnedBrowser>>,
    #[cfg(windows)]
    require_renderer: bool,
    #[cfg(windows)]
    bootstrap_file: Option<PathBuf>,
}
impl Access {
    fn new(initial: &str) -> Self {
        let secret = || {
            let mut bytes = [0u8; 32];
            SystemRandom::new().fill(&mut bytes).expect("entropy");
            URL_SAFE_NO_PAD.encode(bytes)
        };
        Self {
            ticket: secret(),
            boot: Some(secret()),
            born: std::time::Instant::now(),
            initial: initial.into(),
            #[cfg(windows)]
            renderer: None,
            #[cfg(windows)]
            require_renderer: false,
            #[cfg(windows)]
            bootstrap_file: None,
        }
    }
}
#[cfg(any(windows, target_os = "android"))]
fn rotate(s: &Local, next: &str) -> String {
    let mut key = s.access.lock().unwrap();
    let fresh = Access::new(next);
    #[cfg(windows)]
    let fresh = {
        let mut fresh = fresh;
        fresh.renderer = key.renderer.clone();
        fresh.require_renderer = key.require_renderer;
        fresh.bootstrap_file = key.bootstrap_file.take();
        fresh
    };
    let boot = fresh.boot.clone().unwrap();
    *key = fresh;
    boot
}
#[cfg(windows)]
pub(crate) fn arm_desktop_window(
    s: &Local,
    mut next: Access,
    browser: Arc<SpawnedBrowser>,
    bootstrap_file: PathBuf,
) {
    next.renderer = Some(browser);
    next.require_renderer = true;
    next.bootstrap_file = Some(bootstrap_file);
    let old_bootstrap = {
        let mut key = s.access.lock().unwrap();
        let old = key.bootstrap_file.take();
        *key = next;
        old
    };
    if let Some(path) = old_bootstrap {
        let _ = std::fs::remove_file(path);
    }
}
#[cfg(windows)]
pub(crate) fn disarm_desktop_window(s: &Local) {
    let old_bootstrap = {
        let mut key = s.access.lock().unwrap();
        let old = key.bootstrap_file.take();
        let mut fresh = Access::new("new");
        fresh.boot = None;
        fresh.renderer = None;
        fresh.require_renderer = true;
        *key = fresh;
        old
    };
    if let Some(path) = old_bootstrap {
        let _ = std::fs::remove_file(path);
    }
}
#[cfg(windows)]
fn verify_current_renderer(key: &Access, checked: Option<&Arc<SpawnedBrowser>>) -> Outcome<()> {
    match (&key.renderer, checked) {
        (Some(active), Some(owner)) if Arc::ptr_eq(active, owner) && owner.is_alive() => Ok(()),
        (None, None) if !key.require_renderer => Ok(()),
        _ => Err(fail(StatusCode::FORBIDDEN, "AUTH_PEER_DENIED")),
    }
}

#[cfg(windows)]
async fn checked_renderer(
    s: &Local,
    extensions: &axum::http::Extensions,
) -> Outcome<Option<Arc<SpawnedBrowser>>> {
    let renderer = s.access.lock().unwrap().renderer.clone();
    if let Some(browser) = renderer.clone() {
        let peer = extensions
            .get::<axum::extract::ConnectInfo<SocketAddr>>()
            .ok_or_else(|| fail(StatusCode::FORBIDDEN, "AUTH_PEER_DENIED"))?
            .0;
        let port = s.port;
        if !tokio::task::spawn_blocking(move || browser.owns_tcp_peer(peer, port))
            .await
            .unwrap_or(false)
        {
            return Err(fail(StatusCode::FORBIDDEN, "AUTH_PEER_DENIED"));
        }
    }
    // Visibility can change during the ownership query. A hidden desktop
    // listener has no renderer, unlike a standalone non-desktop listener.
    verify_current_renderer(&s.access.lock().unwrap(), renderer.as_ref())?;
    Ok(renderer)
}

async fn activate(
    State(s): State<Shared>,
    extensions: axum::http::Extensions,
    h: HeaderMap,
) -> Outcome<Json<Value>> {
    #[cfg(windows)]
    let renderer = checked_renderer(&s, &extensions).await?;
    #[cfg(not(windows))]
    let _ = extensions;
    #[cfg(windows)]
    let context = s
        .connection
        .lock()
        .await
        .as_ref()
        .filter(|c| c.binding.owner.is_some())
        .map(|c| c.binding.generation.clone());
    #[cfg(not(windows))]
    let context: Option<String> = None;
    let (ticket, initial, bootstrap_to_remove) = {
        let mut key = s.access.lock().unwrap();
        #[cfg(windows)]
        verify_current_renderer(&key, renderer.as_ref())?;
        let boot = key
            .boot
            .as_ref()
            .filter(|_| key.born.elapsed() < Duration::from_secs(90))
            .ok_or_else(signed_out)?;
        verify(&s, &h, boot)?;
        key.boot.take();
        #[cfg(windows)]
        let bootstrap = key.bootstrap_file.take();
        #[cfg(not(windows))]
        let bootstrap: Option<PathBuf> = None;
        (key.ticket.clone(), key.initial.clone(), bootstrap)
    };
    if let Some(path) = bootstrap_to_remove {
        tokio::task::spawn_blocking(move || {
            let _ = std::fs::remove_file(path);
        });
    }
    Ok(Json(json!({
        "session": ticket,
        "initial": initial,
        "context": context,
        "platform": std::env::consts::OS
    })))
}
fn check(s: &Local, h: &HeaderMap) -> Outcome<()> {
    verify(s, h, &s.access.lock().unwrap().ticket)
}
fn verify(s: &Local, h: &HeaderMap, key: &str) -> Outcome<()> {
    let origin = format!("http://127.0.0.1:{}", s.port);
    let ticket = h
        .get("x-native-session")
        .is_some_and(|v| bool::from(v.as_bytes().ct_eq(key.as_bytes())));
    if !ticket || h.get("origin").and_then(|s| s.to_str().ok()) != Some(origin.as_str()) {
        return Err(fail(StatusCode::FORBIDDEN, "UNTRUSTED_CALLER"));
    }
    Ok(())
}
fn credential(r: &reqwest::Response, name: &str) -> Outcome<String> {
    r.headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .filter_map(|v| v.split(';').next())
        .find(|c| {
            c.split_once('=').is_some_and(|(k, v)| {
                k == name
                    && v.len() == 43
                    && v.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            })
        })
        .map(str::to_owned)
        .ok_or_else(upstream)
}
enum ReadReplyError {
    Interrupted,
    Invalid,
}
async fn read_reply(mut res: reqwest::Response) -> Result<Value, ReadReplyError> {
    let mut b = vec![];
    while let Some(chunk) = res.chunk().await.map_err(|_| ReadReplyError::Interrupted)? {
        if b.len() + chunk.len() > 4 * 1024 * 1024 {
            return Err(ReadReplyError::Invalid);
        }
        b.extend_from_slice(&chunk)
    }
    serde_json::from_slice(&b).map_err(|_| ReadReplyError::Invalid)
}
async fn parse(res: reqwest::Response) -> Outcome<Value> {
    read_reply(res).await.map_err(|_| upstream())
}
fn routing_cookie(headers: &HeaderMap) -> Outcome<String> {
    let Some(value) = headers.get(header::COOKIE) else {
        return Ok(String::new());
    };
    let text = value.to_str().map_err(|_| bad())?;
    for pair in text.split(';') {
        let (name, _) = pair.trim().split_once('=').ok_or_else(bad)?;
        if name.trim().is_empty() || name.trim().to_ascii_lowercase().starts_with("__host-ddh-") {
            return Err(bad());
        }
    }
    Ok(format!("{text}; "))
}
fn combine(routing: &str, credential: &str) -> Outcome<HeaderValue> {
    let mut header = HeaderValue::from_str(&format!("{routing}{credential}")).map_err(|_| bad())?;
    header.set_sensitive(true);
    Ok(header)
}
pub(crate) async fn revoke_cloud_session(
    http: &reqwest::Client,
    entry: &str,
    routing: &str,
    cookie: &str,
) -> Outcome<()> {
    let reply = http
        .post(format!("{entry}/client/logout"))
        .header(header::COOKIE, combine(routing, cookie)?)
        .header("origin", entry)
        .header("x-daydream", "4")
        .send()
        .await
        .map_err(|_| upstream())?;
    if !reply.status().is_success() && reply.status() != StatusCode::UNAUTHORIZED {
        return Err(upstream());
    }
    Ok(())
}
fn staged_request(
    http: &reqwest::Client,
    entry: &str,
    routing: &str,
    session: &str,
    visit: Option<&HeaderValue>,
    privacy: Option<&approval::Session>,
    path: &str,
) -> Outcome<reqwest::RequestBuilder> {
    let mut req = http
        .post(format!("{entry}/client/{path}"))
        .timeout(Duration::from_secs(6))
        .header(header::COOKIE, combine(routing, session)?)
        .header("origin", entry)
        .header("x-daydream", "4");
    if let Some(p) = privacy {
        req = req.header("x-hotel-privacy", p.guard.clone());
    }
    if let Some(v) = visit {
        req = req.header("x-hotel-visit", v.clone());
    }
    Ok(req)
}

async fn confirm_staged(
    request: Outcome<reqwest::RequestBuilder>,
    product: &str,
) -> Outcome<String> {
    let reply = request?.send().await.map_err(|_| upstream())?;
    if reply.status() != StatusCode::NO_CONTENT {
        return Err(signed_out());
    }
    credential(&reply, &format!("__Host-ddh-{product}-session"))
}

async fn connect(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    {
        let lock = s.connection.lock().await;
        check(&s, &h)?;
        if lock
            .as_ref()
            .is_some_and(|v| v.session.is_some() || v.pending.is_some() || v.staged.is_some())
        {
            return Err(fail(StatusCode::CONFLICT, "LOGOUT_REQUIRED"));
        }
    }
    let c = resolve(&s, v).await?;
    let out = json!({"instance":c.instance,"product":s.product,"modes":c.modes,"legal":c.legal});
    let mut lock = s.connection.lock().await;
    check(&s, &h)?;
    if lock
        .as_ref()
        .is_some_and(|v| v.session.is_some() || v.pending.is_some() || v.staged.is_some())
    {
        return Err(fail(StatusCode::CONFLICT, "LOGOUT_REQUIRED"));
    }
    *lock = Some(c);
    Ok(Json(out))
}
async fn resolve(s: &Local, v: Value) -> Outcome<Connection> {
    resolve_with_cache(s, v, None, false).await
}
#[cfg(not(all(
    any(windows, target_os = "android"),
    any(test, debug_assertions, feature = "loopback-test-ca")
)))]
fn loopback_test_ca(_entry: &str) -> Option<reqwest::Certificate> {
    None
}

#[cfg(all(
    any(windows, target_os = "android"),
    any(test, debug_assertions, feature = "loopback-test-ca")
))]
fn loopback_test_ca(entry: &str) -> Option<reqwest::Certificate> {
    let parsed = Url::parse(entry).ok()?;
    if parsed.scheme() != "https" || !matches!(parsed.host_str(), Some("127.0.0.1" | "localhost")) {
        return None;
    }
    #[cfg(windows)]
    let path = std::env::var_os("DAYDREAM_LOOPBACK_CA_PEM").map(PathBuf::from)?;
    #[cfg(target_os = "android")]
    let path = {
        let root = crate::android::storage_root().ok()?;
        let root_str = root.to_string_lossy();
        if !root_str.contains("top.aeoliang.hotel.admin.preview.emulator")
            && !root_str.contains("top.aeoliang.hotel.preview.emulator")
        {
            return None;
        }
        // `storage_root()` resolves to Android's app-private `getNoBackupFilesDir()` (`SEC-27`).
        root.join("emulator-test-ca.pem")
    };
    let pem = std::fs::read(path).ok()?;
    reqwest::Certificate::from_pem(&pem).ok()
}

#[cfg(any(
    test,
    all(windows, any(debug_assertions, feature = "loopback-test-ca"))
))]
struct DerTlv<'a> {
    tag: u8,
    full: &'a [u8],
    value: &'a [u8],
    rest: &'a [u8],
}

#[cfg(any(
    test,
    all(windows, any(debug_assertions, feature = "loopback-test-ca"))
))]
fn read_der_tlv(input: &[u8]) -> Option<DerTlv<'_>> {
    let &tag = input.first()?;
    if tag & 0x1f == 0x1f {
        return None;
    }
    let &len_byte = input.get(1)?;
    let (header_len, value_len) = if len_byte < 0x80 {
        (2usize, len_byte as usize)
    } else {
        let num_octets = (len_byte & 0x7f) as usize;
        if num_octets == 0 || num_octets > 4 || input.len() < 2 + num_octets {
            return None;
        }
        // DER mandates minimal-length encoding (no leading zero byte, length >= 128).
        if input[2] == 0 {
            return None;
        }
        let mut len = 0usize;
        for &b in &input[2..2 + num_octets] {
            len = (len << 8) | (b as usize);
        }
        if len < 0x80 {
            return None;
        }
        (2 + num_octets, len)
    };
    let end = header_len.checked_add(value_len)?;
    if end > input.len() {
        return None;
    }
    Some(DerTlv {
        tag,
        full: &input[..end],
        value: &input[header_len..end],
        rest: &input[end..],
    })
}

#[cfg(any(
    test,
    all(windows, any(debug_assertions, feature = "loopback-test-ca"))
))]
fn extract_cert_spki_der(cert_der: &[u8]) -> Option<&[u8]> {
    let cert = read_der_tlv(cert_der)?;
    if cert.tag != 0x30 || !cert.rest.is_empty() {
        return None;
    }
    let tbs = read_der_tlv(cert.value)?;
    if tbs.tag != 0x30 {
        return None;
    }
    let mut cur = tbs.value;
    // Optional explicit [0] version tag (0xA0)
    if cur.first() == Some(&0xA0) {
        cur = read_der_tlv(cur)?.rest;
    }
    // serialNumber (INTEGER 0x02)
    let serial = read_der_tlv(cur)?;
    if serial.tag != 0x02 {
        return None;
    }
    cur = serial.rest;
    // signature, issuer, validity, subject (4 SEQUENCEs)
    for _ in 0..4 {
        let field = read_der_tlv(cur)?;
        if field.tag != 0x30 {
            return None;
        }
        cur = field.rest;
    }
    // subjectPublicKeyInfo (SEQUENCE 0x30)
    let spki = read_der_tlv(cur)?;
    if spki.tag != 0x30 {
        return None;
    }
    let alg = read_der_tlv(spki.value)?;
    let key = read_der_tlv(alg.rest)?;
    if alg.tag != 0x30 || key.tag != 0x03 || !key.rest.is_empty() {
        return None;
    }
    Some(spki.full)
}

#[cfg(any(
    test,
    all(windows, any(debug_assertions, feature = "loopback-test-ca"))
))]
fn extract_pem_spki_pins(pem: &[u8]) -> Option<String> {
    use base64::engine::general_purpose::STANDARD;
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let text = std::str::from_utf8(pem).ok()?;
    let mut pins = Vec::new();
    let mut rest = text;
    while let Some(start_idx) = rest.find(BEGIN) {
        let after_begin = &rest[start_idx + BEGIN.len()..];
        let end_idx = after_begin.find(END)?;
        let body: String = after_begin[..end_idx]
            .chars()
            .filter(|c| !c.is_ascii_whitespace())
            .collect();
        let der = STANDARD.decode(body.as_bytes()).ok()?;
        let spki = extract_cert_spki_der(&der)?;
        let hash = ring::digest::digest(&ring::digest::SHA256, spki);
        let pin = STANDARD.encode(hash.as_ref());
        if !pins.contains(&pin) {
            pins.push(pin);
        }
        if pins.len() >= 8 {
            break;
        }
        rest = &after_begin[end_idx + END.len()..];
    }
    (!pins.is_empty()).then(|| pins.join(","))
}

#[cfg(any(
    test,
    all(windows, any(debug_assertions, feature = "loopback-test-ca"))
))]
fn loopback_test_ca_spki_for_path(url: &Url, path: &std::path::Path) -> Option<String> {
    if url.scheme() != "https" || !matches!(url.host_str(), Some("localhost" | "127.0.0.1")) {
        return None;
    }
    let pem = std::fs::read(path).ok()?;
    extract_pem_spki_pins(&pem)
}

#[cfg(all(windows, any(test, debug_assertions, feature = "loopback-test-ca")))]
fn loopback_test_ca_spki(url: &Url) -> Option<String> {
    if url.scheme() != "https" || !matches!(url.host_str(), Some("localhost" | "127.0.0.1")) {
        return None;
    }
    let path = std::env::var_os("DAYDREAM_LOOPBACK_CA_PEM").map(PathBuf::from)?;
    loopback_test_ca_spki_for_path(url, &path)
}

#[cfg(all(windows, not(any(test, debug_assertions, feature = "loopback-test-ca"))))]
fn loopback_test_ca_spki(_url: &Url) -> Option<String> {
    None
}

async fn resolve_with_cache(
    s: &Local, v: Value, cached: Option<&str>, restoring: bool,
) -> Outcome<Connection> {
    let entry = address(v["entry"].as_str().ok_or_else(bad)?)?;
    let mut headers = HeaderMap::new();
    if v.get("headers").is_some_and(|h| !h.is_object())
        || v.get("proxy").is_some_and(|p| !p.is_string())
    {
        return Err(bad());
    }
    if let Some(map) = v["headers"].as_object() {
        if map.len() > 16 {
            return Err(bad());
        }
        for (k, value) in map {
            let k = k.to_ascii_lowercase();
            if !(k.starts_with("x-") || k == "cookie")
                || k.starts_with("x-forwarded")
                || k.starts_with("x-identity-")
                || (k.starts_with("x-hotel-") && !product_route(&k, value, &s.product))
                || k.starts_with("x-daydream-")
                || headers.contains_key(&k)
                || matches!(
                    k.as_str(),
                    "x-daydream"
                        | "x-hotel-key"
                        | "x-hotel-visit"
                        | "x-hotel-cloud-receipt"
                        | "x-native-session"
                        | "x-loopback-port"
                )
            {
                return Err(bad());
            }
            let mut value =
                HeaderValue::from_str(value.as_str().filter(|s| s.len() <= 2048).ok_or_else(bad)?)
                    .map_err(|_| bad())?;
            value.set_sensitive(true);
            headers.insert(
                header::HeaderName::from_bytes(k.as_bytes()).map_err(|_| bad())?,
                value,
            );
        }
    }
    let routing = routing_cookie(&headers)?;
    let mut builder = reqwest::Client::builder()
        .http1_only()
        .timeout(Duration::from_secs(12))
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .default_headers(headers);
    if let Some(proxy) = v["proxy"].as_str().filter(|s| !s.is_empty()) {
        let u = Url::parse(proxy).map_err(|_| bad())?;
        if (u.scheme() != "https" && !(u.scheme() == "http" && u.host_str() == Some("127.0.0.1")))
            || u.path() != "/" || u.query().is_some() || u.fragment().is_some()
            || u.host_str().is_none() || proxy.len() > 2048
        {
            return Err(bad());
        }
        builder = builder.proxy(reqwest::Proxy::all(u).map_err(|_| bad())?)
    }
    if let Some(ca) = loopback_test_ca(&entry) {
        builder = builder.add_root_certificate(ca);
    }
    let http = builder.build().map_err(|_| bad())?;
    let (info, disconnected) = match http.get(format!("{entry}/client/info")).send().await {
        Ok(response) if response.status().is_success() => (parse(response).await?, false),
        other if cached.is_some() && match &other {
            Ok(response) => response.status().is_server_error() || response.status() == StatusCode::TOO_MANY_REQUESTS,
            Err(e) => e.is_connect() || e.is_timeout(),
        } => (
            json!({"instance":cached,"product":s.product,"native":true,"modes":[],"nativeModes":[],"nativeIdentityTransport":"direct"}),
            true,
        ),
        _ => return Err(upstream()),
    };
    if info["product"] != s.product || info["native"] != true {
        return Err(fail(StatusCode::CONFLICT, "UNSUPPORTED_PRODUCT"));
    }
    let instance = info["instance"]
        .as_str()
        .and_then(|v| v.parse::<uuid::Uuid>().ok())
        .ok_or_else(upstream)?
        .to_string();
    let tunnel = match &info["nativeIdentityTransport"] {
        v if v == "direct" => false,
        v if v == "tunnel" => true,
        _ => return Err(fail(StatusCode::CONFLICT, "UNKNOWN_IDENTITY_TRANSPORT")),
    };
    #[cfg(any(windows, target_os = "android"))]
    let modes = profiles::trust::advertised_modes(&info)?;
    #[cfg(not(any(windows, target_os = "android")))]
    let modes = info["nativeModes"]
        .as_array()
        .ok_or_else(upstream)?
        .iter()
        .filter_map(Value::as_str)
        .filter(|m| {
            *m == "external"
                || (*m == "internal" && tunnel && cfg!(any(windows, target_os = "android")))
        })
        .map(str::to_owned)
        .collect::<Vec<_>>();
    if !restoring && modes.is_empty() && info["modes"].as_array().is_some_and(|v| v.iter().any(|m| m == "internal")) {
        return Err(fail(StatusCode::CONFLICT, "IDENTITY_TRANSPORT_UNAVAILABLE"));
    }
    if modes.is_empty() && !disconnected && !restoring {
        return Err(fail(StatusCode::CONFLICT, "NO_LOGIN_METHOD"));
    }
    #[cfg(any(windows, target_os = "android"))]
    let binding = profiles::Binding::new(
        profiles::Route {
            entry: entry.clone(),
            headers: match v.get("headers") {
                Some(x) => serde_json::from_value(x.clone()).map_err(|_| bad())?,
                None => Default::default(),
            },
            proxy: v["proxy"].as_str().unwrap_or_default().into(),
        },
        &v,
    )?;
    #[cfg(any(windows, target_os = "android"))]
    if !disconnected {
        let current = profiles::trust::Snapshot::read(&info, &entry)?;
        if !restoring { current.require(Service::Identity)?; }
        binding.services.install(current);
    }
    Ok(Connection {
        legal:info["legal"].clone(),
        disconnected,
        runs: Default::default(),
        network: Default::default(),
        sync_keys: Default::default(),
        #[cfg(any(windows, target_os = "android"))]
        automation: Default::default(),
        #[cfg(any(windows, target_os = "android"))]
        binding,
        #[cfg(windows)]
        surfaces: None,
        tunnel,
        entry,
        routing,
        instance: instance.clone(),
        http,
        pending: None,
        staged: None,
        choices: Default::default(),
        visit: None,
        privacy: None,
        session: None,
        modes,
        session_gen: next_session_gen(),
        #[cfg(any(windows, target_os = "android"))]
        verified_custody: None,
        #[cfg(any(windows, target_os = "android"))]
        custody_cache: Arc::new(Mutex::new(custody::VaultSessionCache::default())),
    })
}
const PRIVACY_TUNNEL_MAX_STREAMS: usize = 6;

struct Pending {
    #[cfg(any(windows,target_os="android"))]
    tool: Option<automation::login::Candidate>,
    login: approval::Login,
    state: String,
    credential: String,
    expires: tokio::time::Instant,
    channel: Option<Arc<BrowserChannel>>,
    #[cfg(windows)]
    auth_browser: Option<Arc<SpawnedBrowser>>,
}

struct BrowserChannel {
    authority: String,
    streams: tls_channel::Window,
    #[cfg(windows)]
    browser: Option<Arc<SpawnedBrowser>>,
}
impl BrowserChannel {
    fn new(url: &Url) -> Option<Self> {
        Self::new_bounded(url, 8)
    }
    fn new_privacy(url: &Url) -> Option<Self> {
        Self::new_bounded(url, PRIVACY_TUNNEL_MAX_STREAMS)
    }
    fn new_bounded(url: &Url, limit: usize) -> Option<Self> {
        let authority = format!("{}:{}", url.host()?, url.port_or_known_default()?);
        Some(Self {
            authority,
            streams: tls_channel::Window::with_limit(limit),
            #[cfg(windows)]
            browser: None,
        })
    }
    #[cfg(windows)]
    fn attach_browser(&mut self, browser: Arc<SpawnedBrowser>) {
        self.browser = Some(browser);
    }
    fn accepts(&self, r: &axum::extract::Request) -> bool {
        r.method() == axum::http::Method::CONNECT
            && r.version() == axum::http::Version::HTTP_11
            && r.uri().scheme().is_none()
            && r.uri().path_and_query().is_none()
            && r.uri()
                .authority()
                .is_some_and(|target| target.as_str().eq_ignore_ascii_case(&self.authority))
            && r.headers().get_all(header::HOST).iter().count() == 1
            && r.headers()
                .get(header::HOST)
                .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(self.authority.as_bytes()))
            && ![
                header::ORIGIN,
                header::CONTENT_LENGTH,
                header::TRANSFER_ENCODING,
                header::UPGRADE,
            ]
            .iter()
            .any(|k| r.headers().contains_key(k))
    }
    #[cfg(windows)]
    fn owns_peer(&self, peer: SocketAddr, local_port: u16) -> bool {
        self.browser
            .as_ref()
            .is_some_and(|browser| browser.owns_tcp_peer(peer, local_port))
    }
    fn acquire_lease(&self, remain: Duration) -> Option<tls_channel::Lease> {
        self.streams.acquire(remain)
    }
}
fn valid_loopback_host(headers: &HeaderMap, port: u16) -> bool {
    if headers.get_all(header::HOST).iter().count() != 1 {
        return false;
    }
    let expected = format!("127.0.0.1:{port}");
    headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|host| host == expected)
}
// CONNECT is accepted only on the existing application listener. Never use
// the request URI as an outbound URL. The browser terminates TLS with the
// remote identity gateway, even if the account itself needs a forward proxy.
async fn browser_channel(
    State(s): State<Shared>,
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Outcome<Response> {
    if req.method() != axum::http::Method::CONNECT {
        if req.uri().authority().is_some() {
            return Err(bad());
        }
        // SEC-P2-1: Exact loopback Host guard prevents DNS-rebinding reads against /client/info and routes.
        if !valid_loopback_host(req.headers(), s.port) {
            return Err(fail(StatusCode::FORBIDDEN, "UNTRUSTED_HOST"));
        }
        #[cfg(windows)]
        {
            let path = req.uri().path();
            if path.starts_with("/client/")
                && !matches!(
                    path,
                    "/client/callback" | "/client/callback/done" | "/client/activate"
                )
            {
                let renderer = checked_renderer(&s, req.extensions()).await?;
                if path == "/client/info" {
                    let response = next.run(req).await;
                    verify_current_renderer(&s.access.lock().unwrap(), renderer.as_ref())?;
                    return Ok(response);
                }
            }
        }
        return Ok(next.run(req).await);
    }
    let (request, channel, remain, peer_err, limit_status, limit_err) = {
        let lock = s.connection.lock().await;
        let c = lock.as_ref().ok_or_else(signed_out)?;
        // Route CONNECT strictly by matching target authority so active privacy/manage
        // tunnels and Studio community windows coexist cleanly without shadowing each other.
        if let Some(privacy) = c.privacy.as_ref().filter(|p| p.accepts_target(&req)) {
            #[cfg(any(windows, target_os = "android"))]
            c.binding.services.require(Service::Identity)?;
            let (r, ch, dur) = privacy.prepare_tunnel(c, &req)?;
            (
                r,
                ch,
                dur,
                "PRIVACY_LOGIN_REQUIRED",
                StatusCode::FORBIDDEN,
                "PRIVACY_LOGIN_REQUIRED",
            )
        } else {
            #[cfg(windows)]
            let community_match = c
                .binding
                .community
                .as_ref()
                .filter(|w| w.accepts_target(&req))
                .map(|w| w.prepare_proxy(c, &req));
            #[cfg(not(windows))]
            let community_match: Option<
                Outcome<(reqwest::RequestBuilder, Arc<BrowserChannel>, Duration)>,
            > = None;

            if let Some(res) = community_match {
                let (r, ch, dur) = res?;
                (
                    r,
                    ch,
                    dur,
                    "COMMUNITY_DENIED",
                    StatusCode::FORBIDDEN,
                    "COMMUNITY_DENIED",
                )
            } else if let Some(p) = c.pending.as_ref() {
                #[cfg(any(windows, target_os = "android"))]
                if c.binding.services.authority()? != p.login.origin {
                    return Err(fail(StatusCode::CONFLICT, "CONNECTION_REVIEW_REQUIRED"));
                }
                let remain = p
                    .expires
                    .checked_duration_since(tokio::time::Instant::now())
                    .ok_or_else(signed_out)?;
                let tunnel = p
                    .channel
                    .as_ref()
                    .filter(|ch| ch.accepts(&req))
                    .ok_or_else(|| fail(StatusCode::FORBIDDEN, "AUTH_TARGET_DENIED"))?;
                let r = c
                    .http
                    .get(format!("{}/client/identity-tunnel", c.entry))
                    .header(header::ORIGIN, &c.entry)
                    .header("x-daydream", "4")
                    .header(header::COOKIE, combine(&c.routing, &p.credential)?);
                (
                    r,
                    tunnel.clone(),
                    remain,
                    "AUTH_PEER_DENIED",
                    StatusCode::TOO_MANY_REQUESTS,
                    "AUTH_STREAM_LIMIT",
                )
            } else {
                #[cfg(windows)]
                if c.binding.community.is_some() {
                    return Err(fail(StatusCode::FORBIDDEN, "COMMUNITY_DENIED"));
                }
                if c.privacy.is_some() {
                    return Err(fail(StatusCode::FORBIDDEN, "PRIVACY_LOGIN_REQUIRED"));
                }
                return Err(signed_out());
            }
        }
    };
    // Verify Windows TCP peer ownership off-thread with ZERO locks held (`PERF-P1-4`).
    #[cfg(windows)]
    {
        let peer = req
            .extensions()
            .get::<axum::extract::ConnectInfo<SocketAddr>>()
            .ok_or_else(|| fail(StatusCode::FORBIDDEN, peer_err))?
            .0;
        let port = s.port;
        let ch_for_peer = channel.clone();
        let owns = tokio::task::spawn_blocking(move || ch_for_peer.owns_peer(peer, port))
            .await
            .unwrap_or(false);
        if !owns {
            return Err(fail(StatusCode::FORBIDDEN, peer_err));
        }
    }
    #[cfg(not(windows))]
    let _ = peer_err;
    let lease = channel
        .acquire_lease(remain)
        .ok_or_else(|| fail(limit_status, limit_err))?;
    let out = tls_channel::open(request).await.ok_or_else(upstream)?;
    tls_channel::relay(lease, hyper::upgrade::on(&mut req), out);
    Ok(StatusCode::OK.into_response())
}

#[cfg(windows)]
#[derive(Clone, Copy)]
pub(crate) enum ProfileMode {
    Auth { tunnel: bool },
    Community,
}

#[cfg(windows)]
fn open_isolated(url: &Url, tunnel: bool, port: u16) -> Outcome<Arc<SpawnedBrowser>> {
    open_profile(url, ProfileMode::Auth { tunnel }, port, None)
}
#[cfg(windows)]
fn open_profile(
    url: &Url,
    mode: ProfileMode,
    port: u16,
    done: Option<tokio::sync::oneshot::Sender<()>>,
) -> Outcome<Arc<SpawnedBrowser>> {
    let profile = std::env::temp_dir().join(format!("ddh-auth-{}", uuid::Uuid::new_v4()));
    let edge = ["ProgramFiles(x86)", "ProgramFiles"]
        .into_iter()
        .filter_map(std::env::var_os)
        .map(|v| PathBuf::from(v).join("Microsoft/Edge/Application/msedge.exe"))
        .find(|v| v.is_file())
        .ok_or_else(|| fail(StatusCode::SERVICE_UNAVAILABLE, "BROWSER_REQUIRED"))?;
    create_private_temp_dir(&profile)
        .map_err(|_| fail(StatusCode::SERVICE_UNAVAILABLE, "BROWSER_REQUIRED"))?;
    // Write a user-only (0700-ACL) bootstrap redirect so secret prompt/start IDs never appear
    // in msedge.exe argv (`SEC-01`).
    let launch_target = match write_bootstrap_redirect(&profile, url.as_str()) {
        Ok((_, file_url)) => file_url,
        Err(_) => {
            let _ = std::fs::remove_dir_all(&profile);
            return Err(fail(StatusCode::SERVICE_UNAVAILABLE, "BROWSER_REQUIRED"));
        }
    };
    let mut cmd = std::process::Command::new(edge);
    cmd.args([
        "--inprivate",
        "--new-window",
        "--no-first-run",
        "--no-default-browser-check",
        "--disable-extensions",
        "--disable-background-networking",
        "--disable-sync",
        "--window-size=960,820",
    ])
    .args(EDGE_UI_ARGS)
    .arg(format!("--user-data-dir={}", profile.display()));
    if let Some(spki) = loopback_test_ca_spki(url) {
        cmd.arg(format!("--ignore-certificate-errors-spki-list={spki}"));
    }
    match mode {
        ProfileMode::Community => {
            cmd.arg(format!("--proxy-server=http://127.0.0.1:{port}"))
                .arg("--proxy-bypass-list=<-loopback>")
                .arg("--disable-background-mode")
                .arg("--disable-quic")
                .arg("--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE 127.0.0.1")
                .arg("--force-webrtc-ip-handling-policy=disable_non_proxied_udp");
        }
        ProfileMode::Auth { tunnel: true } => {
            cmd.arg(format!("--proxy-server=http://127.0.0.1:{port}"))
                .arg(format!(
                    "--proxy-bypass-list=<-loopback>;http://127.0.0.1:{port}"
                ))
                .arg("--disable-quic");
        }
        ProfileMode::Auth { tunnel: false } => {}
    }
    let (close_tx, close_rx) = std::sync::mpsc::sync_channel::<()>(1);
    let (mut agent, browser) = SpawnedBrowser::prepare(cmd.arg(launch_target), Some(close_tx))
        .map_err(|_| {
            let _ = std::fs::remove_dir_all(&profile);
            fail(StatusCode::SERVICE_UNAVAILABLE, "BROWSER_REQUIRED")
        })?;
    let job = browser.job_handle();
    let kill_on_done_drop = matches!(mode, ProfileMode::Community);
    std::thread::spawn(move || {
        // End the dedicated temporary profile on close signal, community disconnect, or user exit.
        loop {
            match agent.try_wait() {
                Ok(None)
                    if kill_on_done_drop && done.as_ref().is_some_and(|s| s.is_closed()) =>
                {
                    let _ = agent.kill();
                    break;
                }
                Ok(None) if close_rx.try_recv().is_ok() => {
                    post_wm_close_for_pid(agent.id());
                    let mut exited = false;
                    for _ in 0..24 {
                        std::thread::sleep(Duration::from_millis(50));
                        if !matches!(agent.try_wait(), Ok(None)) {
                            exited = true;
                            break;
                        }
                    }
                    if !exited {
                        let _ = agent.kill();
                    }
                    break;
                }
                Ok(None) => std::thread::sleep(Duration::from_millis(100)),
                _ => break,
            }
        }
        let _ = agent.wait();
        // Terminate any lingering Edge child processes (Crashpad/NetworkService/GPU) in this
        // Job Object so temp-dir + bootstrap.html cleanup succeeds cleanly (`SEC-P1-3`).
        if let Some(job) = job {
            job.terminate();
        }
        if let Some(callback) = done {
            let _ = callback.send(());
        }
        for _ in 0..8 {
            if profile.parent() == Some(std::env::temp_dir().as_path())
                && profile
                    .file_name()
                    .is_some_and(|s| s.to_string_lossy().starts_with("ddh-auth-"))
                && profile
                    .symlink_metadata()
                    .is_ok_and(|m| m.is_dir() && !m.is_symlink())
            {
                if std::fs::remove_dir_all(&profile).is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            } else {
                break;
            }
        }
    });
    Ok(browser)
}

fn login_ticket(value: &Value, expected: Option<&str>, mode: &str, tunnel: bool) -> Option<(Url, String)> {
    let raw = value["authorize"].as_str()?;
    let url = Url::parse(raw).ok()?;
    let token = |v: &str| {
        v.len() == 43
            && v.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
    };
    let state = value["nativeState"].as_str()?;
    let origin = url.origin().ascii_serialization();
    if url.scheme() != "https"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.query().is_some()
        || expected.is_some_and(|v| origin != v)
        || !matches!(mode, "internal" | "external")
        || value["mode"] != mode
        || (value["nativeIdentityTransport"] == "tunnel") != tunnel
        || !token(state)
        || !token(url.path().strip_prefix("/_ddh/start/")?)
        || raw != format!("{origin}{}", url.path())
    {
        return None;
    }
    Some((url, state.to_owned()))
}

async fn login(state: State<Shared>, h: HeaderMap, body: Json<Value>) -> Outcome<Json<Value>> {
    login_with_opener(
        state,
        h,
        body,
        #[cfg(windows)]
        open_isolated,
    )
    .await
}

async fn login_with_opener(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(v): Json<Value>,
    #[cfg(windows)] opener: impl FnOnce(&Url, bool, u16) -> Outcome<Arc<SpawnedBrowser>>
    + Send
    + 'static,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    let mode = v["mode"].as_str().unwrap_or("external").to_owned();
    #[cfg(any(windows, target_os = "android"))]
    profiles::trust::refresh(&s, Some(&h), false).await?;
    let (start, tunnel, session_gen, http_snap, entry_snap, routing_snap, tool, authority) = {
        let mut lock = s.connection.lock().await;
        check(&s, &h)?;
        let c = lock.as_mut().ok_or_else(bad)?;
        if !c.modes.iter().any(|m| m == &mode) {
            return Err(fail(StatusCode::FORBIDDEN, "AUTH_METHOD_DISABLED"));
        }
        if c.pending.is_some() || c.session.is_some() || c.staged.is_some() {
            return Err(fail(StatusCode::CONFLICT, "LOGOUT_REQUIRED"));
        }
        #[cfg(any(windows, target_os = "android"))]
        let tool = c.automation.bind_login(v.get("pairing"))?;
        #[cfg(not(any(windows, target_os = "android")))]
        let tool = ();
        if mode == "internal" && !c.tunnel {
            return Err(fail(StatusCode::CONFLICT, "IDENTITY_TRANSPORT_UNAVAILABLE"));
        }
        #[cfg(any(windows, target_os = "android"))]
        let authority = Some(c.binding.services.authority()?);
        #[cfg(not(any(windows, target_os = "android")))]
        let authority: Option<String> = None;
        let tunnel = mode == "internal";
        let mut start = c
            .http
            .post(format!("{}/client/login", c.entry))
            .query(&[("mode", mode.as_str())])
            .json(&json!({"legal":v["legal"]}))
            .header("origin", &c.entry)
            .header("x-daydream", "4")
            .header("x-loopback-port", s.port);
        #[cfg(any(windows, target_os = "android"))]
        if let Some(candidate) = &tool {
            let mut header = HeaderValue::from_str(&candidate.header()).map_err(|_| bad())?;
            header.set_sensitive(true);
            start = start.header("x-hotel-login-tool", header)
        }
        if tunnel {
            start = start.header("x-identity-transport", "tunnel")
        }
        (
            start,
            tunnel,
            c.session_gen,
            c.http.clone(),
            c.entry.clone(),
            c.routing.clone(),
            tool,
            authority,
        )
    };
    #[cfg(not(any(windows, target_os = "android")))]
    let _ = tool;
    let reply = start.send().await.map_err(|_| upstream())?;
    if !reply.status().is_success() {
        return Err(upstream());
    }
    let pending = credential(&reply, &format!("__Host-ddh-{}-pending", s.product))?;
    let value = parse(reply).await?;
    let Some((url, state)) = login_ticket(&value, authority.as_deref(), &mode, tunnel) else {
        let _ = revoke_cloud_session(&http_snap, &entry_snap, &routing_snap, &pending).await;
        return Err(upstream());
    };
    let ticket_expires_at = value["ticketExpiresAt"].as_u64();
    let login_expires_at = value["loginExpiresAt"].as_u64();
    let attempt = next_session_gen();
    let with_expiry = |mut body: Value| {
        body["loginAttempt"] = json!(attempt.to_string());
        if let Some(ts) = ticket_expires_at {
            body["ticketExpiresAt"] = json!(ts);
        }
        if let Some(ts) = login_expires_at {
            body["loginExpiresAt"] = json!(ts);
        }
        body
    };
    #[cfg_attr(not(windows), allow(unused_mut))]
    let mut channel = if tunnel {
        Some(BrowserChannel::new(&url).ok_or_else(upstream)?)
    } else {
        None
    };
    #[cfg(windows)]
    let auth_browser = if mode == "internal" {
        let launch_url = url.clone();
        let port = s.port;
        let browser = match tokio::task::spawn_blocking(move || opener(&launch_url, tunnel, port))
            .await
            .map_err(|_| upstream())?
        {
            Ok(b) => b,
            Err(e) => {
                let _ = revoke_cloud_session(&http_snap, &entry_snap, &routing_snap, &pending).await;
                return Err(e);
            }
        };
        if let Some(ch) = channel.as_mut() {
            ch.attach_browser(browser.clone());
        }
        Some(browser)
    } else {
        None
    };
    let pending_entry = Pending {
        #[cfg(any(windows, target_os = "android"))]
        tool,
        login: approval::Login {
            internal: mode == "internal",
            tunnel,
            origin: url.origin().ascii_serialization(),
        },
        state,
        credential: pending.clone(),
        channel: channel.map(Arc::new),
        #[cfg(windows)]
        auth_browser: auth_browser.clone(),
        expires: tokio::time::Instant::now() + Duration::from_secs(300),
    };
    {
        let mut lock = s.connection.lock().await;
        let still_valid = check(&s, &h).is_ok()
            && lock.as_ref().is_some_and(|c| {
                c.session_gen == session_gen
                    && c.pending.is_none()
                    && c.session.is_none()
                    && c.staged.is_none()
            });
        if !still_valid {
            drop(lock);
            #[cfg(windows)]
            if let Some(browser) = auth_browser {
                browser.close();
            }
            let _ = revoke_cloud_session(&http_snap, &entry_snap, &routing_snap, &pending).await;
            return Err(fail(StatusCode::CONFLICT, "LOGOUT_REQUIRED"));
        }
        let current = lock.as_mut().unwrap();
        current.session_gen = attempt;
        current.choices = Default::default();
        current.pending = Some(pending_entry);
        #[cfg(windows)]
        if let Some(browser) = auth_browser.as_ref()
            && browser.start().is_err()
        {
            lock.as_mut().unwrap().pending = None;
            drop(lock);
            browser.close();
            let _ = revoke_cloud_session(&http_snap, &entry_snap, &routing_snap, &pending).await;
            return Err(fail(
                StatusCode::SERVICE_UNAVAILABLE,
                "ISOLATED_LOGIN_REQUIRED",
            ));
        }
    }
    #[cfg(windows)]
    if mode == "internal" {
        return Ok(Json(with_expiry(json!({"opened":true,"mode":mode}))));
    }
    #[cfg(target_os = "android")]
    if mode == "internal" {
        let auth_url = url.to_string();
        let port = s.port;
        let opened =
            tokio::task::spawn_blocking(move || android::login(&auth_url, port, tunnel, attempt))
                .await
                .ok()
                .and_then(Result::ok)
                .is_some();
        if !opened {
            let mut lock = s.connection.lock().await;
            if let Some(c) = lock.as_mut()
                && c.session_gen == attempt
            {
                c.pending = None;
            }
            drop(lock);
            let _ = revoke_cloud_session(&http_snap, &entry_snap, &routing_snap, &pending).await;
            return Err(fail(
                StatusCode::SERVICE_UNAVAILABLE,
                "ISOLATED_LOGIN_REQUIRED",
            ));
        }
        return Ok(Json(with_expiry(json!({"opened":true,"mode":mode}))));
    }
    Ok(Json(with_expiry(
        json!({"authorize":url.as_str(),"mode":mode}),
    )))
}
async fn callback(State(s): State<Shared>, RawQuery(raw): RawQuery) -> Outcome<Response> {
    callback_with_confirm(s, raw, choices::begin_staged_confirmation).await
}

async fn callback_with_confirm(
    s: Shared,
    raw: Option<String>,
    start_confirm: fn(&Shared, &mut Connection, &Value),
) -> Outcome<Response> {
    let query = raw.filter(|v| v.len() < 8192).ok_or_else(bad)?;
    let params: Vec<(String, String)> = url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    let states: Vec<(String, String)> = params
        .iter()
        .filter(|(k, _)| k == "state")
        .cloned()
        .collect();
    // Retire a cancelled operation at the hotel as well, without forwarding
    // an ambiguous code or allowing any consent from this failed sign-in.
    let mut codes = params.iter().filter(|(k, _)| k == "code");
    let cancelled = params.iter().any(|(k, _)| k == "error")
        || codes.next().is_none_or(|(_, v)| v.is_empty())
        || codes.next().is_some();
    let forward_params = if cancelled && !states.is_empty() {
        vec![states[0].clone()]
    } else {
        params
    };
    let (pending, http, entry, routing, session_gen, binding_retention, req) = {
        let mut lock = s.connection.lock().await;
        let c = lock.as_mut().ok_or_else(bad)?;
        if c.session.is_some()
            || c.staged.is_some()
            || states.len() != 1
            || !c.pending.as_ref().is_some_and(|p| {
                p.expires > tokio::time::Instant::now()
                    && bool::from(p.state.as_bytes().ct_eq(states[0].1.as_bytes()))
            })
        {
            return Err(signed_out());
        }
        #[cfg(any(windows, target_os = "android"))]
        if c.binding.services.authority()? != c.pending.as_ref().unwrap().login.origin {
            return Err(fail(StatusCode::CONFLICT, "CONNECTION_REVIEW_REQUIRED"));
        }
        let pending = c.pending.take().unwrap();
        let req = c
            .http
            .get(format!("{}/client/callback", c.entry))
            .query(&forward_params)
            .header(header::COOKIE, combine(&c.routing, &pending.credential)?);
        let req = if pending.login.tunnel {
            req.header("x-hotel-privacy-transport", "tunnel")
        } else {
            req
        };
        #[cfg(any(windows, target_os = "android"))]
        let binding_retention: login_policy::AccountRetention = c.binding.policy.into();
        #[cfg(not(any(windows, target_os = "android")))]
        let binding_retention =
            login_policy::AccountRetention::for_preset(login_policy::LoginPreset::Personal);
        (
            pending,
            c.http.clone(),
            c.entry.clone(),
            c.routing.clone(),
            c.session_gen,
            binding_retention,
            req,
        )
    };
    #[cfg(windows)]
    let auth_browser = pending.auth_browser;
    #[cfg(windows)]
    let close_auth_later = |browser: Option<Arc<SpawnedBrowser>>, port: u16| {
        if let Some(browser) = browser {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(150)).await;
                browser.close();
                let _ = system_verification::focus_window(port);
            });
        }
    };
    let res = match req.send().await {
        Ok(r) => r,
        Err(_) => {
            #[cfg(windows)]
            close_auth_later(auth_browser, s.port);
            return Err(upstream());
        }
    };
    if res.status() != StatusCode::SEE_OTHER {
        #[cfg(windows)]
        close_auth_later(auth_browser, s.port);
        return Err(signed_out());
    }
    if cancelled || res.headers().get(header::LOCATION).is_some_and(|v| v == "/?cancelled") {
        if let Some(c) = s.connection.lock().await.as_mut()
            && c.session_gen == session_gen
            && c.pending.is_none()
            && c.session.is_none()
            && c.staged.is_none()
        {
            c.choices.cancel_local_confirmation(None);
        }
        #[cfg(windows)]
        close_auth_later(auth_browser, s.port);
        return Err(fail(StatusCode::UNAUTHORIZED, "LOGIN_CANCELLED"));
    }
    // A callback never contains a business session, only a one-use summary receipt.
    let staged = match credential(&res, &format!("__Host-ddh-{}-staged", s.product)) {
        Ok(cookie) => cookie,
        Err(e) => {
            #[cfg(windows)]
            close_auth_later(auth_browser, s.port);
            return Err(e);
        }
    };
    let visit = res
        .headers()
        .get("x-hotel-visit")
        .filter(|v| v.as_bytes().len() == 43 && v.as_bytes().iter().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')
        }))
        .cloned()
        .map(|mut v| {
            v.set_sensitive(true);
            v
        });
    let privacy = approval::Session::receive(pending.login, res.headers());
    let summary = async {
        let response = staged_request(
            &http, &entry, &routing, &staged, visit.as_ref(), privacy.as_ref(), "native-summary",
        )?.send().await.map_err(|_| upstream())?;
        if response.status() != StatusCode::OK {
            return Err(signed_out());
        }
        let confirm = credential(&response, &format!("__Host-ddh-{}-confirm", s.product))?;
        let me = parse(response).await?;
        Ok((confirm, me))
    }.await;
    let (session, me_preview) = match summary {
        Ok(pair) => pair,
        Err(e) => {
            let _ = revoke_cloud_session(&http, &entry, &routing, &staged).await;
            #[cfg(windows)]
            close_auth_later(auth_browser, s.port);
            return Err(e);
        }
    };
    let matches_account = s.connection.lock().await.as_ref().is_some_and(|c| {
        if c.session_gen != session_gen || me_preview["instance"] != c.instance
            || me_preview["product"] != s.product
            || me_preview["id"].as_str().and_then(|id| id.parse::<uuid::Uuid>().ok()).is_none()
            || !me_preview["name"].is_string() || !me_preview["loginChoices"].is_object()
        {
            return false;
        }
        #[cfg(any(windows, target_os = "android"))]
        if !c.binding.accepts_identity(&me_preview) {
            return false;
        }
        true
    });
    if !matches_account {
        let _ = revoke_cloud_session(&http, &entry, &routing, &session).await;
        #[cfg(windows)]
        close_auth_later(auth_browser, s.port);
        return Err(fail(StatusCode::CONFLICT, "ACCOUNT_CHANGED"));
    }
    let (chosen_preset, retention) = choices::effective_staged_retention(
        me_preview["loginChoices"]["preset"].as_str(),
        binding_retention,
    );
    let mut cloud_granted = std::collections::BTreeSet::new();
    if let Some(items) = me_preview["loginChoices"]["cloudAllowed"].as_array() {
        for item in items {
            if let Ok(perm) = serde_json::from_value::<login_policy::LoginPermission>(item.clone())
                && perm.authority() == login_policy::PermissionAuthority::Cloud
                && (!perm.studio_only() || s.product == "studio")
            {
                cloud_granted.insert(perm);
            }
        }
    }
    if visit.is_some() && me_preview["loginChoices"]["cloudPrivacy"] == true {
        cloud_granted.insert(login_policy::LoginPermission::CloudPrivacyRead);
    }
    let op_id = uuid::Uuid::new_v4();
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let staged_choices = match choices::Choices::stage_handshake(
        op_id,
        &s.product,
        session.clone(),
        chosen_preset,
        retention,
        cloud_granted,
        now_secs,
        120,
    ) {
        Ok(staged) => staged,
        Err(_) => {
            let _ = revoke_cloud_session(&http, &entry, &routing, &session).await;
            #[cfg(windows)]
            close_auth_later(auth_browser, s.port);
            return Err(signed_out());
        }
    };
    {
        let mut lock = s.connection.lock().await;
        let Some(c) = lock
            .as_mut()
            .filter(|c| c.session_gen == session_gen && c.session.is_none() && c.staged.is_none())
        else {
            drop(lock);
            let _ = revoke_cloud_session(&http, &entry, &routing, &session).await;
            #[cfg(windows)]
            close_auth_later(auth_browser, s.port);
            return Err(signed_out());
        };
        c.network = Default::default();
        c.staged = Some(StagedLogin {
            operation_id: op_id,
            session,
            visit,
            privacy,
            #[cfg(any(windows, target_os = "android"))]
            tool: pending.tool,
            #[cfg(windows)]
            auth_browser,
        });
        c.choices = staged_choices;
        start_confirm(&s, c, &me_preview);
    }
    Ok((
        StatusCode::SEE_OTHER,
        [
            (header::LOCATION, HeaderValue::from_static("/client/callback/done")),
            (header::REFERRER_POLICY, HeaderValue::from_static("no-referrer")),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
            (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
        ],
    )
        .into_response())
}

async fn callback_done() -> Response {
    (
        StatusCode::OK,
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            (header::REFERRER_POLICY, HeaderValue::from_static("no-referrer")),
            (header::X_CONTENT_TYPE_OPTIONS, HeaderValue::from_static("nosniff")),
            (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(
                    "default-src 'none'; img-src data:; style-src 'unsafe-inline'; script-src 'none'; form-action 'none'; frame-ancestors 'none'; base-uri 'none'",
                ),
            ),
        ],
        choices::render_callback_done_html(),
    )
        .into_response()
}

async fn info(State(s): State<Shared>, h: HeaderMap) -> Outcome<Json<Value>> {
    if let Some(site) = h.get("sec-fetch-site").and_then(|v| v.to_str().ok())
        && !site.eq_ignore_ascii_case("same-origin")
        && !site.eq_ignore_ascii_case("none")
    {
        return Err(fail(StatusCode::FORBIDDEN, "UNTRUSTED_CALLER"));
    }
    #[cfg(any(windows, target_os = "android"))]
    let channel = preferences::channel().unwrap_or("stable");
    #[cfg(not(any(windows, target_os = "android")))]
    let channel = "stable";
    let lock = s.connection.lock().await;
    let (authenticated, instance, modes, legal, transport) = match lock.as_ref() {
        Some(c) => (
            c.session.is_some(),
            json!(c.instance),
            json!(c.modes),
            c.legal.clone(),
            if c.tunnel { "tunnel" } else { "direct" },
        ),
        None => (false, Value::Null, json!([]), Value::Null, "direct"),
    };
    Ok(Json(json!({
        "product": s.product,
        "native": true,
        "version": env!("CARGO_PKG_VERSION"),
        "channel": channel,
        "authenticated": authenticated,
        "instance": instance,
        "modes": modes,
        "legal": legal,
        "nativeIdentityTransport": transport,
    })))
}
#[cfg(windows)]
async fn focus(State(s): State<Shared>, h: HeaderMap) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    let lock = s.connection.lock().await;
    let c = lock
        .as_ref()
        .filter(|c| c.session.is_some() && s.product == "traveler")
        .ok_or_else(signed_out)?;
    c.binding.verify(&h)?;
    let desk = c.surfaces.as_ref().ok_or_else(signed_out)?;
    Ok(Json(
        json!({"shortcut":desktop::take_shortcut(s.port),"focus":desk.poll().into_iter().map(|x|x.to_string()).collect::<Vec<_>>()}),
    ))
}
#[cfg(target_os = "android")]
async fn shortcut_request(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    let lock = s.connection.lock().await;
    let c = lock
        .as_ref()
        .filter(|c| c.session.is_some() && s.product == "traveler")
        .ok_or_else(signed_out)?;
    c.binding.verify(&h)?;
    let ack = v["ack"].as_str().unwrap_or("");
    if !ack.is_empty() && ack.parse::<uuid::Uuid>().is_err() {
        return Err(bad());
    }
    let queued = android::pending(ack).map_err(|_| upstream())?;
    match queued.split_once(':') {
        Some((request, target)) if request.parse::<uuid::Uuid>().is_ok() => {
            Ok(Json(json!({"request":request,"target":target})))
        }
        _ => Ok(Json(json!({}))),
    }
}
#[cfg(any(windows, target_os = "android"))]
async fn shortcut_file(
    State(s): State<Shared>,
    h: HeaderMap,
    Json(v): Json<Value>,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    let id = v["dream"]
        .as_str()
        .and_then(|v| v.parse::<uuid::Uuid>().ok())
        .ok_or_else(bad)?;
    let (http, entry, routing, cookie, target) = {
        let lock = s.connection.lock().await;
        let c = lock
            .as_ref()
            .filter(|_| s.product == "traveler")
            .ok_or_else(signed_out)?;
        c.binding.verify(&h)?;
        #[cfg(windows)]
        let desk = c.surfaces.as_ref().ok_or_else(signed_out)?;
        #[cfg(target_os = "android")]
        let traveler = c.binding.owner.as_ref().ok_or_else(signed_out)?;
        let cookie = c.session.clone().ok_or_else(signed_out)?;
        #[cfg(windows)]
        let target = desk.target(id);
        #[cfg(target_os = "android")]
        let target = {
            use ring::digest::{SHA256, digest};
            let key = json!([c.instance, traveler]).to_string();
            let hash: String = digest(&SHA256, key.as_bytes())
                .as_ref()
                .iter()
                .map(|n| format!("{n:02x}"))
                .collect();
            format!("{id}.{hash}")
        };
        c.binding.services.require(Service::Business)?;
        (c.http.clone(), c.entry.clone(), c.routing.clone(), cookie, target)
    };
    let reply = http
        .post(format!("{entry}/client/rpc"))
        .header(header::COOKIE, combine(&routing, &cookie)?)
        .header("origin", &entry)
        .header("x-daydream", "4")
        .json(&json!({"command":"catalog","data":{"ids":[id],"limit":1}}))
        .send()
        .await
        .map_err(|_| upstream())?;
    if !reply.status().is_success() {
        return Err(upstream());
    }
    let catalog = parse(reply).await?;
    let title = catalog
        .as_array()
        .ok_or_else(upstream)?
        .iter()
        .find(|x| x["id"] == id.to_string())
        .and_then(|x| x["title"].as_str())
        .ok_or_else(bad)?
        .to_owned();
    #[cfg(target_os = "android")]
    let created = tokio::task::spawn_blocking(move || android::pin(&title, &target))
        .await
        .map_err(|_| upstream())?
        .map_err(|_| fail(StatusCode::CONFLICT, "SHORTCUT_UNAVAILABLE"))?;
    #[cfg(windows)]
    let created = tokio::task::spawn_blocking(move || shortcut::create(title, target))
        .await
        .map_err(|_| upstream())?
        .map_err(|_| fail(StatusCode::CONFLICT, "SHORTCUT_FAILED"))?;
    Ok(Json(json!({"created":created})))
}
fn with_connection(offline: bool, mut response: Response) -> Response {
    if offline {
        response
            .headers_mut()
            .insert("x-hotel-offline", HeaderValue::from_static("1"));
    }
    response
}
fn probe_request_parts(
    http: &reqwest::Client,
    entry: &str,
    routing: &str,
    cookie: &str,
    probe: &Value,
) -> Outcome<reqwest::RequestBuilder> {
    Ok(http
        .post(format!("{entry}/client/rpc"))
        .header(header::COOKIE, combine(routing, cookie)?)
        .header("origin", entry)
        .header("x-daydream", "4")
        .json(&json!({"command":"check","data":probe})))
}
fn probe_request(c: &Connection, cookie: &str, probe: &Value) -> Outcome<reqwest::RequestBuilder> {
    #[cfg(any(windows, target_os = "android"))]
    c.binding.services.require(Service::Business)?;
    probe_request_parts(&c.http, &c.entry, &c.routing, cookie, probe)
}
fn location_probe_allowed(choices: &choices::Choices, loc: &Value) -> bool {
    if loc["precision"] != "coarse" || loc.get("background").is_some()
        || loc.get("continuous").is_some()
    {
        return false;
    }
    match loc["mode"].as_str() {
        Some("once") => choices.allows_location(false),
        Some("foreground") => choices.allows_location(true),
        // Precise and background positioning always need separate confirmation.
        _ => false,
    }
}
// A policy 403 can mean either the device or the whole program was
// disabled. Only keep a run when the hotel still accepts its exact package.
// This repeats a read-only base check, never the denied operation.
async fn only_device_refused(
    c: &Connection, cookie: &str, status: StatusCode, check: &Value, failure: &Value,
) -> bool {
    if status != StatusCode::FORBIDDEN
        || !matches!(failure["error"].as_str(),
            Some("CAPABILITY_DISABLED" | "POLICY_DENIED" | "APPROVAL_REQUIRED"))
    {
        return false;
    }
    let Some(base) = c.runs.revoke_device_probe(check) else {
        return false;
    };
    let Ok(request) = probe_request(c, cookie, &base) else {
        return false;
    };
    let Ok(reply) = request.timeout(Duration::from_secs(4)).send().await else {
        return false;
    };
    if !reply.status().is_success() {
        return false;
    }
    let Ok(mut checked) = parse(reply).await else {
        return false;
    };
    matches!(checked["state"].as_str(), Some("CURRENT" | "UPDATE_AVAILABLE"))
        && checked["epoch"] == base["epoch"]
        && c.runs.accepted("check", &base, &mut checked).await.is_ok()
}
#[cfg(any(windows, target_os = "android"))]
async fn invalidate_legal_login_value(c: &Connection, reason: Option<&Value>) -> Outcome<()> {
    if reason.is_some_and(|r| r["error"] == "LEGAL_LOGIN_REQUIRED")
        && let Some(cookie) = c.session.as_deref()
    {
        profiles::offline::withdrawn(&c.binding, cookie, None).await?;
    }
    Ok(())
}
#[cfg(any(windows, target_os = "android"))]
async fn invalidate_legal_login(c: &Connection, response: reqwest::Response) -> Outcome<()> {
    let reason = parse(response).await.ok();
    invalidate_legal_login_value(c, reason.as_ref()).await
}
#[cfg(any(windows, target_os = "android"))]
async fn revalidate(c: &Connection, cookie: &str) -> Outcome<()> {
    for probe in profiles::offline::probes(&c.binding).await? {
        let response = probe_request(c, cookie, &probe)?
            .send()
            .await
            .map_err(|_| upstream())?;
        let status = response.status();
        if status == StatusCode::UNAUTHORIZED {
            if invalidate_legal_login(c, response).await.is_err() {
                // Preserve the unauthorized status so the caller also drops the login.
                return Err(fail(StatusCode::UNAUTHORIZED, "LOCAL_STORAGE_UNAVAILABLE"));
            }
            return Err(signed_out());
        }
        if status.is_success() {
            let reply = parse(response).await?;
            profiles::offline::refresh(&c.binding, &probe, &reply).await?;
        } else if matches!(status.as_u16(), 400 | 403 | 404 | 409 | 410) {
            profiles::offline::denied(&c.binding, &probe).await?;
            c.runs.forget_checked(&probe);
        } else {
            return Err(upstream());
        }
    }
    Ok(())
}
async fn call(State(s): State<Shared>, h: HeaderMap, Json(mut body): Json<Value>) -> Outcome<Response> {
    check(&s, &h)?;
    if body["command"]=="pushListen" || body["command"]=="watchEditions" {return Err(bad())}
    #[cfg(any(windows, target_os = "android"))]
    if body["command"] == "me" && body["data"]["reconnect"] == true {
        profiles::trust::refresh(&s, Some(&h), true).await?;
    }
    #[cfg(any(windows, target_os = "android"))]
    if body["command"]=="versionChannel" && s.product=="traveler" {
        let lock=s.connection.lock().await;
        let c=lock.as_ref().ok_or_else(signed_out)?;
        c.binding.verify(&h)?;
        if c.session.is_none() {
            return Err(signed_out());
        }
        // An offline profile still owns its local capability and data.
        if c.disconnected {
            return Err(fail(StatusCode::SERVICE_UNAVAILABLE, "OFFLINE"));
        }
        drop(lock);
        return editions::issue(s,h,body["data"]["bindings"].clone())
    }
    #[cfg(any(windows, target_os = "android"))]
    if s.product=="traveler"
        && let Some(cmd @ ("localVault" | "lockVault" | "setLocalVault"))=body["command"].as_str()
    {
        return locker::control(&s,&h,cmd,&body["data"]).await;
    }
    if s.product == "traveler" && body["command"] == "netIO" {
        {
            let connection = s.connection.lock().await;
            let c = connection.as_ref().ok_or_else(signed_out)?;
            #[cfg(any(windows,target_os="android"))]
            c.binding.verify(&h)?;
            if c.session.is_none() { return Err(signed_out()); }
            c.runs.verify_business("netIO",&mut body["data"]).map_err(|e|fail(StatusCode::FORBIDDEN,e))?;
        }
        return network::dispatch(&s,&h,&body["data"]).await;
    }
    let mut lock = s.connection.lock().await;
    check(&s, &h)?;
    let c = lock.as_mut().ok_or_else(signed_out)?;
    if body["command"] == "me"
        && let Some(generation) = body["data"]["loginAttempt"].as_str()
    {
        if generation != c.session_gen.to_string() {
            return Err(fail(StatusCode::CONFLICT, "LOGIN_SUPERSEDED"));
        }
        if c.session.is_none()
            && c.pending.is_none()
            && c.staged.is_none()
            && let Some(reason) = c.choices.rollback_notice()
        {
            return Err(fail(StatusCode::UNAUTHORIZED, reason));
        }
    }
    if c.session.is_none() {
        return Err(signed_out());
    }
    #[cfg(any(windows, target_os = "android"))]
    if body["command"] != "me" || c.binding.owner.is_some() {
        c.binding.verify(&h)?;
    }
    let mls_ticket = device_runtime::Sessions::mls_ticket(
        body["command"].as_str().unwrap_or_default(), &body["data"],
    );
    #[cfg(windows)]
    let background_ticket = if s.product == "traveler" && body["command"] == "backgroundRun" {
        c.runs.pending_background(&body["data"])
            .map_err(|e| fail(StatusCode::FORBIDDEN, e))?
    } else {
        None
    };
    if s.product == "traveler" {
        let command = body["command"].clone();
        c.runs.verify_business(command.as_str().ok_or_else(bad)?,&mut body["data"])
            .map_err(|e|fail(StatusCode::FORBIDDEN,e))?;
    }
    #[cfg(any(windows, target_os = "android"))]
    let permission = if s.product == "traveler"
        && body["command"] == "local"
        && matches!(body["data"]["method"].as_str(), Some("invoke" | "resource"))
        && let Some(scope) = c
            .runs
            .disclosure(&body["data"])
            .map_err(|e| fail(StatusCode::FORBIDDEN, e))?
    {
        if c.choices.allows_private() {
            Some((scope, false))
        } else {
            let store = c.binding.vault().ok_or_else(signed_out)?;
            drop(lock);
            let decision = profiles::offline::confirm(store, scope.clone()).await?;
            lock = s.connection.lock().await;
            check(&s, &h)?;
            let current = lock.as_mut().ok_or_else(signed_out)?;
            current.binding.verify(&h)?;
            if current
                .runs
                .disclosure(&body["data"])
                .map_err(|_| signed_out())?
                .as_ref()
                != Some(&scope)
            {
                return Err(signed_out());
            }
            if decision == 3 {
                let remember_vault = current.binding.vault().ok_or_else(signed_out)?;
                let remember_gen = current.session_gen;
                let scope_for_write = scope.clone();
                drop(lock);
                tokio::task::spawn_blocking(move || remember_vault.remember_read(&scope_for_write))
                    .await
                    .map_err(|_| upstream())?
                    .map_err(|e| fail(StatusCode::CONFLICT, e))?;
                lock = s.connection.lock().await;
                check(&s, &h)?;
                let current = lock.as_mut().ok_or_else(signed_out)?;
                current.binding.verify(&h)?;
                if current.session_gen != remember_gen {
                    return Err(signed_out());
                }
            }
            Some((scope, decision == 2))
        }
    } else {
        None
    };
    #[cfg(not(any(windows, target_os = "android")))]
    let permission = None;
    #[cfg(any(windows, target_os = "android"))]
    let guard = if s.product == "traveler" && body["command"] == "local" {
        if let Some((scope, vault, epoch)) =
            locker::Pending::inspect(lock.as_ref().ok_or_else(signed_out)?, s.port, &body["data"])?
        {
            drop(lock);
            let pref = locker::load_preference(vault).await?;
            lock = s.connection.lock().await;
            check(&s, &h)?;
            let current = lock.as_mut().ok_or_else(signed_out)?;
            current.binding.verify(&h)?;
            let mut g =
                locker::Pending::prepare_with_pref(current, s.port, scope, epoch, &pref)?;
            drop(lock);
            g.approve().await?;
            lock = s.connection.lock().await;
            check(&s, &h)?;
            lock.as_ref().ok_or_else(signed_out)?.binding.verify(&h)?;
            Some(g)
        } else {
            None
        }
    } else {
        None
    };
    let c = lock.as_mut().ok_or_else(signed_out)?;
    if matches!(
        body["command"].as_str(),
        Some("closeLoginChoice" | "forgetLocalPrivacy" | "forgetPrivacy")
    ) {
        return Err(fail(StatusCode::FORBIDDEN, "HIGHER_PRIVILEGE_REQUIRED"));
    }
    #[cfg(any(windows, target_os = "android"))]
    if body["command"] == "manageLocalPermissions" {
        let owner = connection_owner(c).ok_or_else(signed_out)?.to_owned();
        let instance = c.instance.clone();
        let session_gen = c.session_gen;
        let focus_object = body["data"]["object"].as_str().map(str::to_owned);
        let active_local = c.choices.active_local_permissions();
        let preset = c.choices.staged_preset();
        let vault_for_read = (s.product == "traveler").then(|| c.binding.vault()).flatten();
        drop(lock);
        let local_preferences: Vec<choices::LocalManagePreferenceItem> =
            if let Some(v) = vault_for_read {
                tokio::task::spawn_blocking(move || {
                    if let Ok(Value::Array(items)) =
                        v.manage_read("localPrivacyPreferences", &Value::Null)
                    {
                        items
                            .into_iter()
                            .filter_map(|item| {
                                let object = item["object"].as_str()?.to_owned();
                                let dream = item["dream"].as_str().unwrap_or_default().to_owned();
                                let resource =
                                    item["resource"].as_str().unwrap_or_default().to_owned();
                                let label = item["label"].as_str().unwrap_or(&resource).to_owned();
                                let purpose = item["declaration"]["purpose"]
                                    .as_str()
                                    .unwrap_or_default()
                                    .to_owned();
                                let contents = item["declaration"]["contents"]
                                    .as_array()
                                    .map(|a| {
                                        a.iter()
                                            .filter_map(|v| v.as_str().map(str::to_owned))
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                Some(choices::LocalManagePreferenceItem {
                                    object,
                                    dream,
                                    resource,
                                    label,
                                    purpose,
                                    contents,
                                })
                            })
                            .collect()
                    } else {
                        Vec::new()
                    }
                })
                .await
                .unwrap_or_default()
            } else {
                Vec::new()
            };
        let req = choices::LocalManageRequest {
            summary: format!(
                "{} · 独立本机权限与隐私管理\n仅限本次登录；撤销后立即生效并中止无其他授权的在途采集、联网或后台任务。",
                choices::product_label(&s.product)
            ),
            preset,
            active_local,
            local_preferences,
            focus_object,
        };
        let decision = tokio::task::spawn_blocking(move || choices::ask_manage(&req))
            .await
            .unwrap_or(None);
        let Some(decision) = decision else {
            return Ok(Json(json!({"managed":true,"changed":false,"revoked":[],"clearedLocal":[]})).into_response());
        };
        let (revoked, vault_for_forget, objects_to_forget,reminder_cleanup) = {
            let mut lock = s.connection.lock().await;
            check(&s, &h)?;
            let c = lock.as_mut().ok_or_else(signed_out)?;
            c.binding.verify(&h)?;
            if c.session_gen != session_gen
                || c.instance != instance
                || connection_owner(c) != Some(owner.as_str())
            {
                return Err(signed_out());
            }
            let mut revoked = Vec::new();
            for scope in decision.revoke_permissions {
                let valid_local = matches!(scope.as_str(), "localPrivacy" | "device")
                    || login_policy::LoginPermission::from_wire_name(&scope)
                        .is_ok_and(|p| p.authority() == login_policy::PermissionAuthority::Local);
                if !valid_local {
                    continue;
                }
                let before = c.choices.active_local_permissions();
                if c.choices.close(&scope) {
                    let after = c.choices.active_local_permissions();
                    revoked.extend(before.difference(&after).map(|p| p.wire_name().to_owned()));
                    match scope.as_str() {
                        "device" => {
                            c.network.withdraw_presets();
                            #[cfg(windows)]
                            {
                                let apps: Vec<String> = c.automation.jobs_keys();
                                for app in apps {
                                    automation::background::retire(
                                        &mut c.automation,
                                        &c.runs,
                                        c.surfaces.as_mut(),
                                        &app,
                                    );
                                }
                            }
                        }
                        "backgroundRun" => {
                            #[cfg(windows)]
                            {
                                let apps: Vec<String> = c.automation.jobs_keys();
                                for app in apps {
                                    automation::background::retire(
                                        &mut c.automation,
                                        &c.runs,
                                        c.surfaces.as_mut(),
                                        &app,
                                    );
                                }
                            }
                        }
                        "lanAndLocalhost" => {
                            c.network
                                .withdraw_permission(login_policy::LoginPermission::LanAndLocalhost);
                        }
                        "plaintextNetwork" => {
                            c.network
                                .withdraw_permission(login_policy::LoginPermission::PlaintextNetwork);
                        }
                        "outboundNetwork" => {
                            c.network
                                .withdraw_permission(login_policy::LoginPermission::OutboundNetwork);
                        }
                        _ => {}
                    }
                }
            }
            let reminder_cleanup = s.product == "traveler"
                && revoked.iter().any(|p|p=="notifications")
                && reminders::clear_login(c).await.is_err();
            let vault = (s.product == "traveler" && !decision.forget_local_objects.is_empty())
                .then(|| c.binding.vault())
                .flatten();
            (revoked, vault, decision.forget_local_objects,reminder_cleanup)
        };
        let cleared_local = if let Some(v) = vault_for_forget {
            tokio::task::spawn_blocking(move || {
                let mut cleared = Vec::new();
                for obj in objects_to_forget {
                    if let Ok(res) = v.manage_read("forgetLocalPrivacy", &json!({"object": obj}))
                        && res["cleared"] == true
                    {
                        cleared.push(obj);
                    }
                }
                cleared
            })
            .await
            .unwrap_or_default()
        } else {
            Vec::new()
        };
        let changed = !revoked.is_empty() || !cleared_local.is_empty();
        return Ok(Json(json!({
            "managed": true,
            "changed": changed,
            "revoked": revoked,
            "reminders":reminder_cleanup.then_some("SYSTEM_CLEANUP_REQUIRED"),
            "clearedLocal": cleared_local,
        }))
        .into_response());
    }
    #[cfg(any(windows, target_os = "android"))]
    if s.product == "traveler" && body["command"] == "localPrivacyPreferences" {
        let v = c
            .binding
            .vault()
            .ok_or_else(|| fail(StatusCode::CONFLICT, "LOCAL_STORAGE_UNAVAILABLE"))?;
        let data = body["data"].clone();
        drop(lock);
        let out = tokio::task::spawn_blocking(move || v.manage_read("localPrivacyPreferences", &data))
            .await
            .map_err(|_| upstream())?
            .map_err(|e| fail(StatusCode::CONFLICT, e))?;
        return Ok(Json(out).into_response());
    }
    #[cfg(any(windows, target_os = "android"))]
    if s.product == "traveler" && body["command"] == "syncCachedRead" {
        // SEC-04: Never trust renderer-supplied syncKey material; host SyncKeyCache is authoritative.
        if body["data"]
            .get("syncKey")
            .is_some_and(|v| !v.is_null())
        {
            return Err(fail(StatusCode::BAD_REQUEST, "SYNC_KEY_NOT_ALLOWED"));
        }
        let dream = body["data"]["dream"]
            .as_str()
            .and_then(|v| v.parse::<uuid::Uuid>().ok())
            .ok_or_else(bad)?
            .to_string();
        let owner = connection_owner(c).ok_or_else(signed_out)?.to_owned();
        let session_gen = c.session_gen;
        let vault_opt = c.binding.vault();
        drop(lock);
        let saved_packets = if let Some(vault) = vault_opt {
            let dream_for_load = dream.clone();
            tokio::task::spawn_blocking(move || vault.load_sync_packets(&dream_for_load))
                .await
                .ok()
                .and_then(Result::ok)
                .flatten()
        } else {
            None
        };
        let mut lock = s.connection.lock().await;
        check(&s, &h)?;
        let c = lock.as_mut().ok_or_else(signed_out)?;
        c.binding.verify(&h)?;
        if c.session_gen != session_gen || connection_owner(c) != Some(owner.as_str()) {
            return Err(signed_out());
        }
        if let Some(saved) = saved_packets
            && let Some(objects) = saved["objects"].as_array()
        {
            c.sync_keys
                .restore_pulled_objects(&c.instance, &owner, &dream, objects);
        }
        let opened = c
            .sync_keys
            .read_authorized(&c.instance, &owner, &body["data"])
            .map_err(|code| fail(StatusCode::CONFLICT, code))?;
        return Ok(with_connection(c.disconnected, Json(opened).into_response()));
    }
    #[cfg(any(windows, target_os = "android"))]
    if s.product == "traveler"
        && matches!(
            body["command"].as_str(),
            Some("offlineStatus" | "removeDownload" | "clearCloudSnapshot")
        )
    {
        let cmd = body["command"].as_str().ok_or_else(bad)?.to_string();
        let data = body["data"].clone();
        let out = profiles::offline::dispatch(&c.binding, &cmd, data).await?;
        return Ok(Json(out).into_response());
    }
    if body["command"]=="peer" && s.product=="traveler" {
        let request = body["data"].clone();
        let reject=|e|fail(StatusCode::FORBIDDEN,e);
        let check_probe = c.runs.peer_probe(&request).map_err(reject)?;
        let answer = if let Some(binding) = &check_probe {
            if c.disconnected {
                return Err(reject("OFFLINE"));
            }
            let session_gen = c.session_gen;
            #[cfg(any(windows, target_os = "android"))]
            c.binding.services.require(Service::Business)?;
            let req = probe_request_parts(
                &c.http,
                &c.entry,
                &c.routing,
                c.session.as_deref().ok_or_else(signed_out)?,
                binding,
            )?
            .timeout(Duration::from_secs(5));
            drop(lock);
            let response = req.send().await.map_err(|_| upstream())?;
            let status = response.status();
            let result = parse(response).await?;
            if !status.is_success() {
                return Ok((status, Json(result)).into_response());
            }
            lock = s.connection.lock().await;
            check(&s, &h)?;
            let current = lock.as_mut().ok_or_else(signed_out)?;
            #[cfg(any(windows, target_os = "android"))]
            current.binding.verify(&h)?;
            if current.session_gen != session_gen {
                return Err(signed_out());
            }
            result
        } else {
            Value::Null
        };
        let c = lock.as_mut().ok_or_else(signed_out)?;
        return Ok(Json(c.runs.peer_call(&request, check_probe, answer).await.map_err(reject)?).into_response());
    }
    if body["command"] == "local" && s.product == "traveler" {
        if let Some(check_probe) = c
            .runs
            .probe(&body["data"])
            .map_err(|e| fail(StatusCode::FORBIDDEN, e))?
        {
            let session_gen = c.session_gen;
            #[cfg(any(windows, target_os = "android"))]
            let can_disconnect = c.binding.can_disconnect();
            #[cfg(not(any(windows, target_os = "android")))]
            let can_disconnect = false;
            let remote = if c.disconnected {
                None
            } else {
                #[cfg(any(windows, target_os = "android"))]
                c.binding.services.require(Service::Business)?;
                let req = probe_request_parts(
                    &c.http,
                    &c.entry,
                    &c.routing,
                    c.session.as_deref().ok_or_else(signed_out)?,
                    &check_probe,
                )?;
                drop(lock);
                let res = match req.send().await {
                    Ok(r) => {
                        let status = r.status();
                        let parsed = if status.is_redirection() {
                            None
                        } else {
                            Some(parse(r).await)
                        };
                        Some((status, parsed))
                    }
                    Err(e) if (e.is_connect() || e.is_timeout()) && can_disconnect => None,
                    Err(_) => return Err(upstream()),
                };
                lock = s.connection.lock().await;
                check(&s, &h)?;
                let current = lock.as_mut().ok_or_else(signed_out)?;
                #[cfg(any(windows, target_os = "android"))]
                current.binding.verify(&h)?;
                if current.session_gen != session_gen {
                    return Err(signed_out());
                }
                res
            };
            let c = lock.as_mut().ok_or_else(signed_out)?;
            #[cfg(any(windows, target_os = "android"))]
            if remote.is_none() {
                c.disconnected = true;
                c.verified_custody = None;
                c.sync_keys.discard_all();
                let mut local =
                    profiles::offline::dispatch(&c.binding, "check", check_probe.clone()).await?;
                c.runs
                    .accepted("check", &check_probe, &mut local)
                    .await
                    .map_err(|e| fail(StatusCode::FORBIDDEN, e))?;
                let answer = locker::execute(c,body["data"].clone(),permission,guard).await?;
                return Ok(with_connection(true, Json(answer).into_response()));
            }
            let (status, parsed_body) = remote.ok_or_else(upstream)?;
            if status == StatusCode::UNAUTHORIZED {
                #[cfg(any(windows, target_os = "android"))]
                let reason = parsed_body.and_then(Result::ok);
                #[cfg(not(any(windows, target_os = "android")))]
                let _ = parsed_body;
                #[cfg(any(windows, target_os = "android"))]
                let cleanup = invalidate_legal_login_value(c, reason.as_ref()).await;
                #[cfg(any(windows, target_os = "android"))]
                c.binding.expire(&s.product).await?;
                #[cfg(any(windows, target_os = "android"))]
                {
                    c.verified_custody = None;
                    c.custody_cache.lock().await.clear();
                }
                c.sync_keys.discard_all();
                *lock = None;
                #[cfg(any(windows, target_os = "android"))]
                cleanup?;
                return Err(signed_out());
            }
            if status.is_redirection() {
                return Err(upstream());
            }
            let mut answer = parsed_body.ok_or_else(upstream)??;
            if !status.is_success() {
                let cookie_now = c.session.clone().unwrap_or_default();
                if status.is_client_error()
                    && !only_device_refused(c, &cookie_now, status, &check_probe, &answer).await
                {
                    #[cfg(any(windows, target_os = "android"))]
                    profiles::offline::denied(&c.binding, &check_probe).await?;
                    c.runs.forget_checked(&check_probe)
                }
                return Ok((status, Json(answer)).into_response());
            }
            #[cfg(any(windows, target_os = "android"))]
            profiles::offline::refresh(&c.binding, &check_probe, &answer).await?;
            c.runs
                .accepted("check", &check_probe, &mut answer)
                .await
                .map_err(|e| fail(StatusCode::FORBIDDEN, e))?;
        }
        let c = lock.as_mut().ok_or_else(signed_out)?;
        #[cfg(any(windows, target_os = "android"))]
        let answer = locker::execute(c,body["data"].clone(),permission,guard).await?;
        #[cfg(not(any(windows, target_os = "android")))]
        let answer = c
            .runs
            .call_approved(body["data"].clone(), permission)
            .await
            .map_err(|e| fail(StatusCode::FORBIDDEN, e))?;
        c.network.end_run(&body["data"]);
        #[cfg(windows)]
        let answer = {
            let mut checked = answer;
            let current_gen = c.session_gen;
            drop(lock);
            automation::media::effect(&s, current_gen, &body["data"], &mut checked).await?;
            checked
        };
        return Ok(Json(answer).into_response());
    }
    if s.product == "traveler" {
        let command = body["command"].as_str().ok_or_else(bad)?;
        // A Windows background task can resume its existing instance.
        #[cfg(windows)]
        let resume = command == "open"
            && body["data"].get("restart").is_none()
            && body["data"]["dream"].as_str().is_some_and(|app|
                c.automation.deck.contains(app) || c.automation.jobs.contains(app));
        #[cfg(not(windows))]
        let resume = false;
        if !resume {
            c.runs.preflight(command, &body["data"])
                .map_err(|e| fail(StatusCode::CONFLICT, e))?;
        }
    }
    #[cfg(windows)]
    let admitted =
        if body["command"] == "open" && s.product == "traveler" && body["data"]["download"] != true
        {
            let app = body["data"]["dream"]
                .as_str()
                .and_then(|v| v.parse::<uuid::Uuid>().ok())
                .ok_or_else(bad)?;
            let surfaces = c.surfaces.as_mut().ok_or_else(signed_out)?;
            match surfaces.reserve(app).map_err(|_| upstream())? {
                shortcut::Reservation::OtherProcess => {
                    return Err(fail(StatusCode::CONFLICT, "ALREADY_RUNNING"));
                }
                guard => Some(guard),
            }
        } else {
            None
        };
    #[cfg(windows)]
    if body["command"] == "close"
        && let Some(app) = body["data"]["dream"]
            .as_str()
            .and_then(|v| v.parse::<uuid::Uuid>().ok())
        && let Some(surfaces) = c.surfaces.as_mut()
    {
        if !c.runs.owns_view(&body["data"]) {
            return Err(fail(StatusCode::CONFLICT, "SESSION_CLOSED"));
        }
        if c.automation.jobs.contains(&app.to_string()) {
            c.automation.jobs.close_view(&app.to_string(),true);
            c.runs.detach_hosted(&app.to_string());
            return Ok(Json(json!({"background":true})).into_response());
        }
        surfaces.close(app);
        c.automation.deck.stop(&app.to_string());
    }
    let cmd = body["command"].as_str().ok_or_else(bad)?;
    if s.product == "traveler" && cmd == "close" {
        c.runs.close_view(&body["data"])
            .map_err(|e| fail(StatusCode::CONFLICT, e))?;
    }
    #[cfg(any(windows, target_os = "android"))]
    let initial_verification = c.binding.owner.is_none();
    #[cfg(any(windows, target_os = "android"))]
    if !c.binding.policy.keys
        && (matches!(cmd, "beginDevice" | "confirmDevice" | "recoverDevice")
            || (cmd == "openCloudManage"
                && matches!(body["data"]["kind"].as_str(), Some("device" | "recovery"))))
    {
        return Err(fail(StatusCode::FORBIDDEN, "TEMPORARY_DEVICE"));
    }
    #[cfg(any(windows, target_os = "android"))]
    if cmd == "notifications" && body["data"]["decision"] == "login"
        && !c.choices.allows_local_permission(login_policy::LoginPermission::Notifications)
    {
        return Err(fail(StatusCode::FORBIDDEN, "LOCAL_PERMISSION_DENIED"));
    }
    if body["data"].get("pairedReader").is_some() {
        return Err(fail(StatusCode::FORBIDDEN,"AUTOMATION_DENIED"));
    }
    #[cfg(any(windows, target_os = "android"))]
    let snapshot = s.product == "traveler" && cmd == "records"
        && body["data"]["operation"]["kind"] == "cacheGet";
    #[cfg(not(any(windows, target_os = "android")))]
    let snapshot = false;
    #[cfg(any(windows, target_os = "android"))]
    if s.product == "traveler" && cmd == "records" {
        let q = &body["data"];
        let kind = &q["operation"]["kind"];
        if kind == "cacheClear" || (snapshot && c.disconnected) {
            let value = profiles::offline::record_cache::read(&c.binding, q.clone(), None).await?;
            return Ok(with_connection(c.disconnected, Json(value).into_response()));
        }
        if kind == "commit" {
            // A write with an unknown outcome must not leave a stale snapshot.
            profiles::offline::record_cache::invalidate(&c.binding, q).await?;
        }
    }
    // Ending the local frontend ends its grant even if the network is gone.
    if s.product == "traveler" && cmd == "endPrivacyRun"
        && let Some(run) = body["data"]["run"].as_str()
    {
        c.sync_keys.discard_run(run);
    }
    let sync_revision = c.sync_keys.revision();
    let reconnect = cmd == "me" && body["data"]["reconnect"] == true;
    let session_gen = c.session_gen;
    let snap_cookie = c.session.clone().ok_or_else(signed_out)?;
    #[cfg(any(windows, target_os = "android"))]
    let can_disconnect = c.binding.can_disconnect();
    #[cfg(not(any(windows, target_os = "android")))]
    let can_disconnect = false;
    #[cfg(any(windows, target_os = "android"))]
    let vault_for_review = (s.product == "traveler" && cmd == "open")
        .then(|| c.binding.vault())
        .flatten();
    let offline_only = c.disconnected && !reconnect;
    let delivery = s.product == "traveler" && cmd == "sealed" && mls_ticket.is_some()
        && body["data"]["sealed"]["action"] == "send";

    enum UpstreamOutcome {
        Offline,
        NetworkDisconnect,
        DeliveryInterrupted,
        Response {
            status: StatusCode,
            value: Option<Outcome<Value>>,
        },
    }

    // PERF-04: Snapshot immutable routing/auth headers under the brief lock above and DROP
    // `s.connection` BEFORE awaiting the upstream HTTP request and JSON body read.
    let upstream_result = if offline_only {
        drop(lock);
        UpstreamOutcome::Offline
    } else {
        #[cfg(any(windows, target_os = "android"))]
        c.binding.services.require(Service::command(cmd))?;
        let mut request = c.http.post(format!("{}/client/rpc", c.entry));
        if let Some(session) = &c.privacy {
            request = request.header("x-hotel-privacy", session.guard.clone());
        }
        if let Some(proof) = &c.visit {
            request = request.header("x-hotel-visit", proof.clone());
        }
        let mut packet;
        let upstream_body = if matches!(cmd, "open" | "close") {
            packet = body.clone();
            packet["data"] = device_runtime::remote_data(cmd, &body["data"]);
            &packet
        } else {
            &body
        };
        let built = request
            .header(header::COOKIE, combine(&c.routing, &snap_cookie)?)
            .header("origin", &c.entry)
            .header("x-daydream", "4")
            .json(upstream_body);
        drop(lock);
        match built.send().await {
            Ok(reply) if delivery && reply.status().is_success() => {
                let status = reply.status();
                match read_reply(reply).await {
                    Ok(value) => UpstreamOutcome::Response { status, value: Some(Ok(value)) },
                    Err(ReadReplyError::Interrupted) => UpstreamOutcome::DeliveryInterrupted,
                    Err(ReadReplyError::Invalid) => return Err(upstream()),
                }
            }
            Ok(reply) => {
                let status = reply.status();
                let value = if status.is_redirection() {
                    None
                } else {
                    Some(parse(reply).await)
                };
                UpstreamOutcome::Response { status, value }
            }
            Err(e)
                if s.product == "traveler"
                    && !reconnect
                    && (snapshot
                        || matches!(
                            cmd,
                            "check" | "me" | "open" | "catalog" | "permissions" | "legalRead"
                        ))
                    && (e.is_connect() || e.is_timeout())
                    && can_disconnect =>
            {
                UpstreamOutcome::NetworkDisconnect
            }
            Err(e) if delivery && !e.is_builder() && !e.is_redirect() && !e.is_status()
                && (e.is_connect() || e.is_timeout() || e.is_request() || e.is_body()) =>
            {
                UpstreamOutcome::DeliveryInterrupted
            }
            Err(_) => return Err(upstream()),
        }
    };

    // Offload blocking `vault.review_open` DPAPI/disk check before re-acquiring `s.connection`.
    let (from_server, status, parsed_value) = match upstream_result {
        UpstreamOutcome::Offline => (false, StatusCode::OK, None),
        UpstreamOutcome::DeliveryInterrupted => {
            let lock = s.connection.lock().await;
            check(&s, &h)?;
            let c = lock.as_ref().ok_or_else(signed_out)?;
            if c.session_gen != session_gen || c.session.as_deref() != Some(snap_cookie.as_str()) {
                return Err(signed_out());
            }
            #[cfg(any(windows, target_os = "android"))]
            c.binding.verify(&h)?;
            let ticket = mls_ticket.as_deref().ok_or_else(upstream)?;
            c.runs.lost_room_receipt(ticket, &body["data"])
                .map_err(|e| fail(StatusCode::FORBIDDEN, e))?;
            return Err(fail(StatusCode::BAD_GATEWAY, "DELIVERY_TRANSPORT_LOST"));
        }
        UpstreamOutcome::NetworkDisconnect => {
            let mut lock = s.connection.lock().await;
            check(&s, &h)?;
            let c = lock.as_mut().ok_or_else(signed_out)?;
            if c.session_gen != session_gen || c.session.as_deref() != Some(snap_cookie.as_str()) {
                return Err(signed_out());
            }
            #[cfg(any(windows, target_os = "android"))]
            if cmd != "me" || c.binding.owner.is_some() {
                c.binding.verify(&h)?;
            }
            c.disconnected = true;
            #[cfg(any(windows, target_os = "android"))]
            {
                c.verified_custody = None;
            }
            c.sync_keys.discard_all();
            #[cfg(any(windows, target_os = "android"))]
            if snapshot {
                let cached =
                    profiles::offline::record_cache::read(&c.binding, body["data"].clone(), None)
                        .await?;
                return Ok(with_connection(true, Json(cached).into_response()));
            }
            (false, StatusCode::OK, None)
        }
        UpstreamOutcome::Response { status, value } => {
            if status.is_redirection() {
                return Err(upstream());
            }
            if status == StatusCode::UNAUTHORIZED {
                #[cfg(any(windows, target_os = "android"))]
                let reason = value.and_then(Result::ok);
                #[cfg(not(any(windows, target_os = "android")))]
                let _ = value;
                let mut lock = s.connection.lock().await;
                #[cfg_attr(not(windows), allow(unused_mut))]
                let mut expired = signed_out();
                if let Some(c) = lock.as_mut()
                    && c.session_gen == session_gen
                {
                    #[cfg(windows)]
                    if let Some(id) = c.binding.profile_id() {
                        // One-shot recovery address for this window, never pick another default.
                        expired.1.0["reauthProfile"] = json!(id);
                    }
                    #[cfg(any(windows, target_os = "android"))]
                    let cleanup = if s.product == "traveler" {
                        invalidate_legal_login_value(c, reason.as_ref()).await
                    } else {
                        Ok(())
                    };
                    #[cfg(any(windows, target_os = "android"))]
                    c.binding.expire(&s.product).await?;
                    #[cfg(any(windows, target_os = "android"))]
                    {
                        c.verified_custody = None;
                        c.custody_cache.lock().await.clear();
                    }
                    c.sync_keys.discard_all();
                    *lock = None;
                    #[cfg(any(windows, target_os = "android"))]
                    cleanup?;
                }
                return Err(expired);
            }
            let val = value.ok_or_else(upstream)??;
            // HTTP responses never constitute evidence of a lost receipt.
            if delivery && val["error"] == "DELIVERY_TRANSPORT_LOST" {
                return Err(upstream());
            }
            #[cfg(any(windows, target_os = "android"))]
            if status.is_success()
                && let Some(vault) = vault_for_review
            {
                let req_data = body["data"].clone();
                let resp_val = val.clone();
                tokio::task::spawn_blocking(move || vault.review_open(&req_data, &resp_val))
                    .await
                    .map_err(|_| upstream())?
                    .map_err(|e| fail(StatusCode::CONFLICT, e))?;
            }
            (true, status, Some(val))
        }
    };

    // Re-acquire `s.connection` and re-verify session generation before committing post-response state.
    let mut lock = s.connection.lock().await;
    check(&s, &h)?;
    let c = lock.as_mut().ok_or_else(signed_out)?;
    if c.session_gen != session_gen || c.session.as_deref() != Some(snap_cookie.as_str()) {
        return Err(signed_out());
    }
    #[cfg(any(windows, target_os = "android"))]
    if !initial_verification || c.binding.owner.is_some() {
        c.binding.verify(&h)?;
    }
    let cookie = c.session.clone().ok_or_else(signed_out)?;
    #[cfg(any(windows, target_os = "android"))]
    if s.product == "traveler" && from_server
        && ((cmd == "records" && (!status.is_success() || body["data"]["operation"]["kind"] == "kvGet"))
            || (cmd == "revoke" && body["data"]["cap"] == "read")) {
        profiles::offline::record_cache::invalidate(&c.binding, &body["data"]).await?;
    }
    let mut value = match parsed_value {
        Some(v) => v,
        #[cfg(any(windows, target_os = "android"))]
        None => match profiles::offline::dispatch(&c.binding, cmd, body["data"].clone()).await {
            Ok(value) => value,
            Err(error) => {
                // An unavailable offline catalog cannot establish the initial identity.
                // Leave the saved sign-in intact; only release this unbound connection.
                if cmd == "me" && initial_verification && c.binding.borrowed_session(&cookie) {
                    *lock = None;
                }
                return Err(error);
            }
        },
        #[cfg(not(any(windows, target_os = "android")))]
        None => return Err(upstream()),
    };
    if s.product == "traveler" {
        if from_server && let Some(ticket) = mls_ticket {
            if status.is_success() {
                c.runs.accepted_mls(&ticket, cmd, &body["data"], &value)
                    .map_err(|e| fail(StatusCode::FORBIDDEN, e))?;
            } else if cmd == "mlsSubmitCommit" && status == StatusCode::CONFLICT
                && value["error"] == "MLS_EPOCH_CONFLICT"
            {
                c.runs.mls_conflict(&ticket, &body["data"], &value)
                    .map_err(|e| fail(StatusCode::FORBIDDEN, e))?;
            }
        }
        #[cfg(any(windows, target_os = "android"))]
        if from_server && status.is_success() {
            #[cfg(windows)]
            if let Some(ticket) = background_ticket {
                c.runs.accepted_background(&ticket, &body["data"], &value)
                    .map_err(|e| fail(StatusCode::FORBIDDEN, e))?;
            }
            if snapshot {
                value = profiles::offline::record_cache::read(&c.binding, body["data"].clone(), Some(value)).await?;
            }
            if cmd == "open" && body["data"]["download"] == true {
                let summary =
                    profiles::offline::download(&c.binding, body["data"].clone(), value).await?;
                return Ok(Json(summary).into_response());
            }
            if cmd == "check"
                && body["data"]["validationOnly"] == true
                && (body["data"].get("locationProbe").is_some()
                    || body["data"].get("captureProbe").is_some()
                    || body["data"].get("clipboardProbe").is_some())
                && let Some(result) = value["result"].as_object_mut()
            {
                // The hotel reports policy. Only the verified native login can
                // waive the matching per-capability prompt. A system grant is separate.
                let allowed_by_login = if let Some(cap) = body["data"].get("captureProbe") {
                    let dev = cap["device"].as_str().unwrap_or_default();
                    let bg = cap["background"] == true;
                    !bg && dev != "screen" && c.choices.allows_capture(dev, bg)
                } else if let Some(loc) = body["data"].get("locationProbe") {
                    location_probe_allowed(&c.choices, loc)
                } else if let Some(clip) = body["data"].get("clipboardProbe") {
                    let perm = match clip["direction"].as_str() {
                        Some("write") => Some(login_policy::LoginPermission::ClipboardWrite),
                        Some("read") => Some(login_policy::LoginPermission::ClipboardRead),
                        _ => None,
                    };
                    if let Some(p) = perm {
                        // Withdrawing advance permission only ends the shortcut.
                        // A new action may still ask its own explicit question.
                        !c.choices.is_local_denied(p) && c.choices.allows_local_permission(p)
                    } else {
                        false
                    }
                } else {
                    false
                };
                let automatic = c.binding.owner.is_some()
                    && !c.disconnected
                    && allowed_by_login
                    && result.get("allowed") == Some(&Value::Bool(true));
                result.insert("automaticDevice".into(), Value::Bool(automatic));
            }
            if matches!(cmd, "open" | "check") {
                profiles::offline::refresh(&c.binding, &body["data"], &value).await?;
            }
        }
        if status.is_success() {
            #[cfg(windows)]
            if cmd == "backgroundSettings" && body["data"]["op"] == "block" && let Some(app) = body["data"]["dream"].as_str(){
                automation::background::retire(&mut c.automation,&c.runs,c.surfaces.as_mut(),app);
            }
            #[cfg(windows)]
            let resumed = if cmd == "open" && body["data"]["download"] != true
                && let Some(app) = body["data"]["dream"].as_str()
                && (c.automation.deck.contains(app) || c.automation.jobs.contains(app))
            {
                if body["data"].get("restart").is_some() {
                    if !c.runs.owns_view(&body["data"]) {
                        return Err(fail(StatusCode::CONFLICT, "ALREADY_RUNNING"));
                    }
                    // Retire background work only once the replacement has
                    // actually passed local verification.
                    false
                } else if c.runs.resume_playing(&body["data"], &mut value) {
                    c.automation.jobs.close_view(app, false);
                    true
                } else {
                    return Err(fail(StatusCode::CONFLICT, "ALREADY_RUNNING"));
                }
            } else {
                false
            };
            #[cfg(not(windows))]
            let resumed = false;
            if !resumed && cmd != "close" {
                c.runs
                    .accepted(cmd, &body["data"], &mut value)
                    .await
                    .map_err(|e| fail(StatusCode::FORBIDDEN, e))?;
                #[cfg(windows)]
                if cmd == "open" && body["data"]["download"] != true && body["data"].get("restart").is_some()
                    && let Some(app) = body["data"]["dream"].as_str()
                {
                    c.automation.deck.stop(app);
                    c.automation.jobs.stop(&c.runs, app);
                }
            }
            if from_server && cmd == "releaseNetwork" && body["data"]["all"] == true
                && let Some(id) = body["data"]["dream"].as_str().and_then(|s| s.parse().ok())
            {
                c.network.withdraw(Some(id));
            }
            if from_server
                && cmd == "revoke"
                && (matches!(body["data"]["cap"].as_str(), Some("read" | "fileRead")) || device_runtime::closes_run(&body["data"]["cap"]))
                && let Some(dream) = body["data"]["dream"].as_str()
            {
                let owner = connection_owner(c).map(str::to_owned);
                c.sync_keys.discard_dream(&c.instance, owner.as_deref(), dream);
            }
            #[cfg(any(windows, target_os = "android"))]
            if from_server && cmd == "revoke" && device_runtime::closes_run(&body["data"]["cap"]) {
                let app = body["data"]["dream"].as_str()
                    .and_then(|s| s.parse::<uuid::Uuid>().ok()).ok_or_else(bad)?;
                c.network.withdraw(Some(app));
                #[cfg(windows)]
                {
                    c.automation.deck.stop(&app.to_string());
                    c.automation.jobs.stop(&c.runs,&app.to_string());
                    if let Some(surfaces) = c.surfaces.as_mut() {
                        surfaces.close(app);
                    }
                }
                // Stop the live execution above before attempting disk cleanup.
                profiles::offline::denied(&c.binding, &json!({"dream":app.to_string()})).await?;
            }
            #[cfg(any(windows, target_os = "android"))]
            if from_server && cmd == "legalWithdraw" {
                let scope = body["data"].get("dream");
                let app = scope
                    .map(|id| id.as_str().and_then(|s| s.parse::<uuid::Uuid>().ok()).ok_or_else(bad))
                    .transpose()?;
                c.network.withdraw(app);
                let dream = app.map(|id| id.to_string());
                if let Some(id) = dream.as_deref() {
                    let owner = connection_owner(c).map(str::to_owned);
                    c.sync_keys.discard_dream(&c.instance, owner.as_deref(), id);
                }
                let tools = dream.as_deref().map(|id| c.automation.withdraw(id)).transpose();
                #[cfg(windows)]
                if let Some(id) = app {
                    c.automation.deck.stop(&id.to_string());
                    c.automation.jobs.stop(&c.runs,&id.to_string());
                    if let Some(surfaces) = c.surfaces.as_mut() {
                        surfaces.close(id);
                    }
                }
                if app.is_none() {
                    c.automation = Default::default();
                    c.choices = Default::default();
                    c.sync_keys.discard_all();
                    c.verified_custody = None;
                    c.custody_cache.lock().await.clear();
                    c.privacy = None;
                    c.visit = None;
                    #[cfg(windows)]
                    { c.surfaces = None; }
                }
                let cleanup = profiles::offline::withdrawn(&c.binding, &cookie, dream).await;
                if scope.is_none() {
                    c.binding.expire(&s.product).await?;
                }
                if reminders::clear(c, scope).await.is_err() {
                    value["reminders"] = json!("SYSTEM_CLEANUP_REQUIRED");
                }
                cleanup?;
                tools?;
            }
        } else if matches!(cmd, "check" | "open") && status.is_client_error()
            && !(cmd == "check"
                && only_device_refused(c, &cookie, status, &body["data"], &value).await)
        {
            #[cfg(any(windows, target_os = "android"))]
            profiles::offline::denied(&c.binding, &body["data"]).await?;
            if cmd == "check" {
                c.runs.forget_checked(&body["data"]);
            }
        }
    }
    // Commit only after decoding an accepted response. On failure or
    // cancellation the pending handle drops with this request.
    #[cfg(windows)]
    if let Some(guard) = admitted
        && status.is_success()
        && let Some(surfaces) = c.surfaces.as_mut()
    {
        surfaces.commit(guard);
    }
    if body["command"] == "me"
        && status.is_success()
        && (value["instance"] != c.instance || value["product"] != s.product)
    {
        #[cfg(any(windows, target_os = "android"))]
        {
            c.binding.expire(&s.product).await?;
            c.verified_custody = None;
            c.custody_cache.lock().await.clear();
        }
        c.sync_keys.discard_all();
        *lock = None;
        return Err(signed_out());
    }
    #[cfg(any(windows, target_os = "android"))]
    if body["command"] == "me"
        && status.is_success()
        && let Err(e) = c
            .binding
            .identify(&s.product, &c.instance, &cookie, &mut value)
            .await
    {
        // A callback selecting the wrong traveler cannot claim the saved profile.
        let _ = profiles::release(c, &s.product, false).await;
        c.verified_custody = None;
        c.custody_cache.lock().await.clear();
        c.sync_keys.discard_all();
        *lock = None;
        return Err(e);
    }
    #[cfg(windows)]
    if s.product == "traveler" && body["command"] == "me" && status.is_success() {
        let user = value["id"]
            .as_str()
            .and_then(|v| v.parse::<uuid::Uuid>().ok())
            .ok_or_else(upstream)?;
        if c.surfaces
            .as_ref()
            .is_none_or(|v| !v.matches(&c.instance, user))
        {
            c.surfaces = Some(shortcut::Surfaces::new(&c.instance, user));
        }
    }
    if status.is_success() && body["command"] == "me" {
        if from_server {
            #[cfg(any(windows, target_os = "android"))]
            if s.product == "traveler"
                && (c.disconnected || initial_verification)
                && let Err(e) = revalidate(c, &cookie).await
            {
                if e.0 == StatusCode::UNAUTHORIZED {
                    c.binding.expire(&s.product).await?;
                    c.verified_custody = None;
                    c.custody_cache.lock().await.clear();
                    c.sync_keys.discard_all();
                    *lock = None;
                }
                return Err(e);
            }
            c.disconnected = false;
            // PERF-04: Bind verified `(instance, owner, generation)` in `Connection`
            // with bounded TTL (`SEC-07`) so hot-path session/MLS ops avoid redundant
            // cloud `me` RTTs without allowing indefinite stale cloud unlock.
            #[cfg(any(windows, target_os = "android"))]
            if let Some(owner) = c.binding.owner.as_ref() {
                c.verified_custody = Some(custody::VerifiedCustody {
                    instance: c.instance.clone(),
                    owner: owner.clone(),
                    generation: c.binding.generation.clone(),
                    session_gen: c.session_gen,
                    verified_at: std::time::Instant::now(),
                });
            }
        }
        #[cfg(any(windows, target_os = "android"))]
        if s.product == "traveler"
            && let Some(vault) = c.binding.vault()
        {
            c.runs.bind(Arc::new(vault));
        }
        #[cfg(any(windows, target_os = "android"))]
        if initial_verification && s.product == "traveler"
            && let Some((vault, login)) = c.automation.prepare_restore(&c.binding, &cookie)
        {
            drop(lock);
            let vault_for_load = vault.clone();
            let loaded = tokio::task::spawn_blocking(move || vault_for_load.load("automation-v1"))
                .await
                .unwrap_or(Err("LOCAL_STORAGE_UNAVAILABLE"));
            lock = s.connection.lock().await;
            check(&s, &h)?;
            let c = lock.as_mut().ok_or_else(signed_out)?;
            if c.session_gen != session_gen || c.session.as_deref() != Some(snap_cookie.as_str()) {
                return Err(signed_out());
            }
            // This is the first me, before the document receives its context.
            // Compare the verified response to the binding after reacquiring the lock.
            if c.instance != value["instance"] || value["product"] != s.product {
                return Err(signed_out());
            }
            c.binding.verify_identified(&value)?;
            c.automation.apply_restored(vault, login, loaded);
        }
        let c = lock.as_mut().ok_or_else(signed_out)?;
        value["disconnected"] = json!(c.disconnected);
        choices::confirm(&s, c, &mut value);
    }
    let c = lock.as_mut().ok_or_else(signed_out)?;
    #[cfg(any(windows, target_os = "android"))]
    let mut post_sync_save: Option<(profiles::offline::Vault, String, Value)> = None;
    #[cfg(any(windows, target_os = "android"))]
    let mut post_sync_forget: Option<(profiles::offline::Vault, String)> = None;
    if s.product == "traveler" && from_server && !status.is_success()
        && let Some(dream) = body["data"]["dream"].as_str()
    {
        let reason = value["error"].as_str();
        let table_denied = matches!(cmd, "syncPull" | "privacyRead")
            && matches!(reason, Some("TABLE_MODE_DISABLED" | "RECORD_DENIED" | "RECORD_SCHEMA_CHANGED"));
        if table_denied
            || matches!(reason, Some("DATA_GENERATION_CHANGED" | "VERSION_REVOKED" | "PRIVACY_CONTEXT_CHANGED"))
            || (status == StatusCode::FORBIDDEN && matches!(cmd, "syncPull" | "privacyRead" | "check"))
        {
            let owner = connection_owner(c).map(str::to_owned);
            if table_denied
                && let Some(user) = owner.as_deref()
                && let Some(resource) = body["data"]["resource"].as_str()
            {
                c.sync_keys.discard_resource(&c.instance, user, dream, resource);
            } else {
                c.sync_keys.discard_dream(&c.instance, owner.as_deref(), dream);
            }
        }
    }
    let should_present_approval = from_server && status.is_success();
    if should_present_approval {
        if s.product == "traveler" {
            #[cfg(any(windows, target_os = "android"))]
            if cmd == "notifications" {
                let data = &body["data"];
                if data["op"] == "save" {
                    reminders::clear_category(c, data, &value["cleared"]).await?;
                } else if data["op"] == "consent" && data["decision"] == "deny" {
                    reminders::clear_category(c, data, &json!([data["kind"]])).await?;
                }
            }
            #[cfg(any(windows, target_os = "android"))]
            if cmd == "revoke"
                && body["data"]["cap"] == "open"
                && reminders::clear(c, Some(&body["data"]["dream"]))
                    .await
                    .is_err()
            {
                value["reminders"] = json!("SYSTEM_CLEANUP_REQUIRED");
            }
            let owner = connection_owner(c).map(str::to_owned);
            if (cmd == "syncPull" || (cmd == "privacyRead" && value.get("syncKey").is_some()))
                && sync_revision != c.sync_keys.revision()
            {
                return Err(fail(StatusCode::CONFLICT, "PRIVACY_CONTEXT_CHANGED"));
            }
            if matches!(cmd, "open" | "check" | "startPrivacyRun" | "close")
                && let Some(user) = owner.as_deref()
            {
                c.sync_keys.transition(&c.instance, user, cmd, &body["data"], &value);
            }
            c.sync_keys.observe_rpc(
                &c.instance,
                owner.as_deref(),
                cmd,
                &body["data"],
                &value,
            );
            // SEC-04: Never leak raw `syncKey` plaintext into the WebView renderer.
            if cmd == "privacyRead"
                && let Some(obj) = value.as_object_mut()
            {
                obj.remove("syncKey");
            }
            #[cfg(any(windows, target_os = "android"))]
            if cmd == "syncPull" {
                let user = owner.as_deref().ok_or_else(signed_out)?;
                let dream = body["data"]["dream"].as_str().ok_or_else(bad)?;
                let complete = c.sync_keys.accept_pull(&c.instance, user, &body["data"], &value)
                    .map_err(|code| fail(StatusCode::CONFLICT, code))?;
                if complete && let Some(vault) = c.binding.vault() {
                    let snapshot = c.sync_keys.export_dream_packets(&c.instance, user, dream);
                    post_sync_save = Some((vault, dream.to_owned(), snapshot));
                }
            }
            #[cfg(any(windows, target_os = "android"))]
            if matches!(cmd, "revoke" | "legalWithdraw")
                && let (Some(dream), Some(vault)) = (
                    body["data"]["dream"].as_str(),
                    c.binding.vault(),
                )
            {
                post_sync_forget = Some((vault, dream.to_owned()));
            }
        }
    }
    let is_disconnected = c.disconnected;
    drop(lock);
    #[cfg(windows)]
    if cmd == "studioCapabilities" && s.product == "studio" && status.is_success() {
        studio_build::report_host(&mut value);
    }
    if should_present_approval {
        approval::present_shared(&s, session_gen, cmd, &body["data"], &mut value).await?;
    }
    #[cfg(any(windows, target_os = "android"))]
    if let Some((vault, dream, snapshot)) = post_sync_save {
        tokio::task::spawn_blocking(move || vault.save_sync_packets(&dream, snapshot))
            .await.map_err(|_| upstream())?
            .map_err(|_| fail(StatusCode::CONFLICT, "SYNC_PULL_INCOMPLETE"))?;
    }
    #[cfg(any(windows, target_os = "android"))]
    if let Some((vault, dream)) = post_sync_forget {
        tokio::task::spawn_blocking(move || vault.forget_sync_packets(&dream))
            .await.map_err(|_| upstream())?
            .map_err(|_| fail(StatusCode::CONFLICT, "LOCAL_STORAGE_UNAVAILABLE"))?;
    }
    Ok(with_connection(
        is_disconnected,
        (status, Json(value)).into_response(),
    ))
}
async fn logout(
    State(s): State<Shared>,
    h: HeaderMap,
    body: Option<Json<Value>>,
) -> Outcome<Json<Value>> {
    check(&s, &h)?;
    let cancel_pending = body
        .as_ref()
        .and_then(|Json(v)| v.get("cancelPending").and_then(Value::as_bool))
        .unwrap_or(false);
    let mut lock = s.connection.lock().await;
    check(&s, &h)?;
    if cancel_pending {
        let c = lock.as_mut().ok_or_else(signed_out)?;
        if let Some(attempt) = body.as_ref().and_then(|Json(v)| v["loginAttempt"].as_str())
            && attempt != c.session_gen.to_string()
        {
            return Err(fail(StatusCode::CONFLICT, "LOGIN_SUPERSEDED"));
        }
        // Cancelling a pending login must never sign out a session already in use.
        if c.session.is_some() {
            return Err(fail(StatusCode::CONFLICT, "LOGIN_COMPLETED"));
        }
        #[cfg(any(windows, target_os = "android"))]
        if c.binding.owner.is_some() {
            c.binding.verify(&h)?;
        }
        #[cfg(windows)]
        let mut browsers_to_close = Vec::new();
        let mut revoke_targets = Vec::new();
        #[cfg_attr(not(windows), allow(unused_mut))]
        if let Some(mut pending) = c.pending.take() {
            #[cfg(windows)]
            if let Some(browser) = pending.auth_browser.take() {
                browsers_to_close.push(browser);
            }
            if !pending.credential.is_empty() {
                revoke_targets.push((
                    c.http.clone(),
                    c.entry.clone(),
                    c.routing.clone(),
                    pending.credential,
                ));
            }
        }
        #[cfg_attr(not(windows), allow(unused_mut))]
        if let Some(mut staged) = c.staged.take() {
            #[cfg(windows)]
            if let Some(browser) = staged.auth_browser.take() {
                browsers_to_close.push(browser);
            }
            let sid = c
                .choices
                .cancel_local_confirmation(Some(staged.session.clone()))
                .unwrap_or(staged.session);
            if !sid.is_empty() {
                revoke_targets.push((c.http.clone(), c.entry.clone(), c.routing.clone(), sid));
            }
        }
        c.choices = Default::default();
        // A callback may already be waiting on the hotel outside this lock.
        c.session_gen = next_session_gen();
        drop(lock);
        #[cfg(windows)]
        for browser in browsers_to_close {
            browser.close();
        }
        let mut revoked = true;
        for (http, entry, routing, cookie) in revoke_targets {
            if revoke_cloud_session(&http, &entry, &routing, &cookie)
                .await
                .is_err()
            {
                revoked = false;
            }
        }
        return Ok(Json(
            json!({"ok": true, "revoked": revoked, "cancelled": true}),
        ));
    }
    #[cfg(any(windows, target_os = "android"))]
    {
        let mut revoked = true;
        if let Some(c) = lock.as_mut() {
            if c.binding.owner.is_some() {
                c.binding.verify(&h)?
            }
            #[cfg(windows)]
            {
                if let Some(browser) = c.pending.as_mut().and_then(|p| p.auth_browser.take()) {
                    browser.close();
                }
                if let Some(browser) = c.staged.as_mut().and_then(|st| st.auth_browser.take()) {
                    browser.close();
                }
            }
            if s.product == "traveler" && c.binding.owner.is_some() {
                // Logout must still revoke the authenticated session even if
                // the OS has already removed access to its notification store.
                if reminders::clear(c, None).await.is_err() {
                    eprintln!("system reminder cleanup unavailable")
                }
            }
            revoked = profiles::release(c, &s.product, true).await?;
            c.verified_custody = None;
            c.custody_cache.lock().await.clear();
            c.sync_keys.discard_all();
        }
        let boot = lock
            .as_ref()
            .filter(|c| c.binding.owner.is_some())
            .map(|_| rotate(&s, "new"));
        *lock = None;
        Ok(Json(json!({"ok":true,"revoked":revoked,"boot":boot})))
    }
    #[cfg(not(any(windows, target_os = "android")))]
    {
        let taken = lock.take();
        drop(lock);
        if let Some(mut c) = taken {
            c.sync_keys.discard_all();
            if let Some(cookie) = c
                .session
                .or_else(|| c.staged.map(|v| v.session))
                .or_else(|| c.pending.map(|v| v.credential))
            {
                let _ = revoke_cloud_session(&c.http, &c.entry, &c.routing, &cookie).await;
            }
        }
        Ok(Json(json!({"ok":true})))
    }
}
pub async fn launch(
    root: PathBuf,
    product: String,
) -> std::io::Result<(String, impl Future<Output = std::io::Result<()>>)> {
    let (url,_,server)=listener(root,product).await?;
    Ok((url,server))
}
async fn listener(root: PathBuf,product:String)->std::io::Result<(String,Shared,impl Future<Output = std::io::Result<()>>)> {
    let index = std::fs::read_to_string(root.join("index.html"))?;
    if !matches!(product.as_str(), "traveler" | "studio" | "admin")
        || !index.contains(&format!("data-product=\"{product}\""))
    {
        return Err(std::io::Error::other("Invalid client bundle"));
    }
    let access = Access::new("restore");
    let ticket = access.boot.as_deref().unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let port_guard = register_local_port(port);
    let url = format!("http://127.0.0.1:{port}/#native={ticket}");
    let state = Arc::new(Local {
        port,
        product,
        access: std::sync::Mutex::new(access),
        connection: Mutex::new(None),
    });
    #[cfg(any(windows, target_os = "android"))]
    profiles::trust::watch(&state);
    let router = Router::new();
    #[cfg(windows)]
    let router = router
        .route("/client/studio-build",post(studio_build::native))
        .route("/agent/v1/studio-build",post(studio_build::agent))
        .route("/client/forge-ui", post(community::launch))
        .route("/client/git", post(git::console))
        .route("/git/{owner}/{repo}/info/refs",get(git::transport))
        .route("/git/{owner}/{repo}/{service}",post(git::transport))
        .route("/client/transfer", post(transfer::handle))
        .route("/client/focus", post(focus));
    #[cfg(target_os = "android")]
    let router = router.route("/client/shortcut-request", post(shortcut_request));
    #[cfg(any(windows, target_os = "android"))]
    let router = router
        .route("/client/shortcut", post(shortcut_file))
        .route("/client/push", post(push::listen))
        .route("/client/versions", get(editions::upgrade))
        .route("/client/reminders",post(reminders::handle))
        .route("/client/login-tools", post(automation::login::console))
        .route("/client/automation", post(automation::console))
        .route("/agent/v1", post(automation::client))
        .route("/client/accounts", post(profiles::handle))
        .route("/client/device", post(custody::handle))
        .route("/client/preferences", post(preferences::handle));
    #[cfg(windows)]
    let router=router.route("/client/audio",post(automation::media::play))
        .route("/client/playback",post(automation::media::manage))
        .route("/client/background",post(automation::background::manage));
    let router = router
        .route("/client/info", get(info))
        .route("/client/activate", post(activate))
        .route("/client/connect", post(connect))
        .route("/client/login", post(login))
        .route("/client/logout", post(logout))
        .route("/client/callback", get(callback))
        .route("/client/callback/done", get(callback_done))
        .route("/client/rpc", post(call));
    let router=device_worker::assets(router,root)
 .layer(axum::middleware::from_fn_with_state(state.clone(),browser_channel))
 .layer(axum::extract::DefaultBodyLimit::max(1024*1024))
 .layer(SetResponseHeaderLayer::if_not_present(header::CONTENT_SECURITY_POLICY,HeaderValue::from_static("default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; media-src 'self' blob:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'")))
 .layer(SetResponseHeaderLayer::overriding(header::X_CONTENT_TYPE_OPTIONS,HeaderValue::from_static("nosniff")))
 .layer(SetResponseHeaderLayer::overriding(header::X_FRAME_OPTIONS,HeaderValue::from_static("DENY")))
 .layer(SetResponseHeaderLayer::overriding(header::CACHE_CONTROL,HeaderValue::from_static("no-store")))
 .layer(SetResponseHeaderLayer::overriding(header::REFERRER_POLICY,HeaderValue::from_static("no-referrer"))).with_state(state.clone());
    Ok((url, state, async move {
        let _port_guard = port_guard;
        axum::serve(
            listener,
            router.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
    }))
}
#[cfg(any(target_os = "android", test))]
mod android;
#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    #[test]
    fn only_an_established_tcp_peer_has_an_active_owner() {
        use windows::Win32::NetworkManagement::IpHelper::{
            MIB_TCP_STATE_CLOSE_WAIT, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_LISTEN,
            MIB_TCP_STATE_TIME_WAIT, MIB_TCPROW_OWNER_PID,
        };
        let peer = SocketAddr::from(([127, 0, 0, 1], 45678));
        let active = MIB_TCPROW_OWNER_PID {
            dwState: MIB_TCP_STATE_ESTAB.0 as u32,
            dwLocalAddr: u32::from_ne_bytes([127, 0, 0, 1]),
            dwLocalPort: peer.port().to_be().into(),
            dwRemoteAddr: u32::from_ne_bytes([127, 0, 0, 1]),
            dwRemotePort: 54321u16.to_be().into(),
            dwOwningPid: 101,
        };
        for state in [
            MIB_TCP_STATE_LISTEN,
            MIB_TCP_STATE_CLOSE_WAIT,
            MIB_TCP_STATE_TIME_WAIT,
        ] {
            let stale = MIB_TCPROW_OWNER_PID {
                dwState: state.0 as u32,
                dwOwningPid: 100,
                ..active
            };
            assert_eq!(established_tcp_peer(&[stale], peer, 54321), None);
            assert_eq!(
                established_tcp_peer(&[stale, active], peer, 54321),
                Some(101)
            );
        }
        assert_eq!(established_tcp_peer(&[active], peer, 54320), None);
    }

    #[tokio::test]
    async fn one_use() {
        let s = Arc::new(Local {
            access: std::sync::Mutex::new(Access {
                ticket: "session".to_string(),
                boot: Some("boot".to_owned()),
                ..Access::new("restore")
            }),
            port: 54321,
            product: "admin".to_string(),
            connection: Mutex::new(None),
        });
        let mut h = HeaderMap::new();
        h.insert("origin", HeaderValue::from_static("http://127.0.0.1:54321"));
        h.insert("x-native-session", HeaderValue::from_static("boot"));
        assert!(check(&s, &h).is_err());
        assert!(
            activate(State(s.clone()), axum::http::Extensions::new(), h.clone())
                .await
                .is_ok()
        );
        assert!(
            activate(State(s.clone()), axum::http::Extensions::new(), h.clone())
                .await
                .is_err()
        );
        h.insert("x-native-session", HeaderValue::from_static("session"));
        assert!(check(&s, &h).is_ok());
        #[cfg(any(windows, target_os = "android"))]
        {
            let next = rotate(&s, "new");
            assert!(check(&s, &h).is_err());
            h.insert("x-native-session", HeaderValue::from_str(&next).unwrap());
            let reply = activate(State(s.clone()), axum::http::Extensions::new(), h.clone())
                .await
                .unwrap();
            assert_eq!(reply.0["initial"], "new");
            assert_eq!(reply.0["platform"], std::env::consts::OS);
            assert!(
                activate(State(s.clone()), axum::http::Extensions::new(), h.clone())
                    .await
                    .is_err()
            );
            h.insert(
                "x-native-session",
                HeaderValue::from_str(reply.0["session"].as_str().unwrap()).unwrap(),
            );
            assert!(check(&s, &h).is_ok());
        }
        h.insert("origin", HeaderValue::from_static("http://127.0.0.1:54322"));
        assert!(check(&s, &h).is_err());
    }
    #[test]
    fn cookies() {
        let mut h = HeaderMap::new();
        h.insert(
            "cookie",
            HeaderValue::from_static("route=1; __Host-ddh-admin-session=forged"),
        );
        assert!(routing_cookie(&h).is_err());
        h.insert("cookie", HeaderValue::from_static("route=1"));
        let h = combine(&routing_cookie(&h).unwrap(), "__Host-ddh-admin-session=abc").unwrap();
        assert_eq!(h, "route=1; __Host-ddh-admin-session=abc");
        assert!(h.is_sensitive());
    }
    #[test]
    fn both_login_methods_require_a_bound_gateway_start_ticket() {
        let origin = "https://identity.example.test";
        let id = "t".repeat(43);
        for mode in ["external", "internal"] {
            let tunnel = mode == "internal";
            let mut reply = json!({
                "authorize": format!("{origin}/_ddh/start/{id}"),
                "mode": mode,
                "nativeIdentityTransport": if tunnel { "tunnel" } else { "direct" },
                "nativeState": "s".repeat(43),
            });
            let valid = |v: &Value| login_ticket(v, Some(origin), mode, tunnel).is_some();
            assert!(valid(&reply));
            for url in [
                format!("{origin}/auth/v1/oidc/authorize?state={id}&code_challenge_method=S256"),
                format!("https://elsewhere.example.test/_ddh/start/{id}"),
                format!("{origin}/_ddh/start/{id}?next=/"),
                format!("{origin}/_ddh/extra/../start/{id}"),
                format!("{origin}/_ddh/start/invalid"),
            ] {
                let mut malformed = reply.clone();
                malformed["authorize"] = json!(url);
                assert!(!valid(&malformed));
            }
            reply["nativeState"] = Value::Null;
            assert!(!valid(&reply));
            reply["nativeState"] = json!("!".repeat(43));
            assert!(!valid(&reply));
        }
    }
    #[test]
    fn product_route_never_overrides_the_authorized_application() {
        assert!(product_route(
            "x-hotel-product",
            &json!("traveler"),
            "traveler"
        ));
        assert!(!product_route(
            "x-hotel-product",
            &json!("admin"),
            "traveler"
        ));
        assert!(!product_route(
            "x-hotel-key",
            &json!("traveler"),
            "traveler"
        ));
        assert!(!product_route("x-hotel-privacy", &json!("admin"), "admin"));
    }
    #[test]
    fn exact_browser_destination() {
        use axum::{body::Body, extract::Request};
        let endpoint = Url::parse("https://login.example.test:16090/_ddh/start/test").unwrap();
        let channel = BrowserChannel::new(&endpoint).unwrap();
        let request = |target: &str| {
            Request::builder()
                .method("CONNECT")
                .uri(target)
                .header("Host", "login.example.test:16090")
                .body(Body::empty())
                .unwrap()
        };
        assert!(channel.accepts(&request("login.example.test:16090")));
        for dst in [
            "login.example.test:443",
            "login.example.test:80",
            "127.0.0.1:16090",
            "other.example.test:16090",
            "https://login.example.test:16090/path",
        ] {
            assert!(!channel.accepts(&request(dst)), "{dst}");
        }
        for (k, v) in [
            ("host", "second.example.test:16090"),
            ("origin", "https://untrusted.invalid"),
            ("upgrade", "websocket"),
            ("content-length", "6"),
        ] {
            let mut r = request("login.example.test:16090");
            r.headers_mut().append(k, HeaderValue::from_static(v));
            assert!(!channel.accepts(&r))
        }
        assert_eq!(
            BrowserChannel::new(&Url::parse("https://login.example.test").unwrap())
                .unwrap()
                .authority,
            "login.example.test:443"
        );
    }

    #[tokio::test]
    async fn listener_refuses_connect_outside_window() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = std::env::temp_dir().join(format!("ddh-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("index.html"), r#"<body data-product="traveler">"#).unwrap();
        let (url, srv) = launch(dir.clone(), "traveler".into()).await.unwrap();
        let task = tokio::spawn(srv);
        let mut conn = tokio::net::TcpStream::connect((
            "127.0.0.1",
            Url::parse(&url).unwrap().port().unwrap(),
        ))
        .await
        .unwrap();
        conn.write_all(b"CONNECT login.example.test:443 HTTP/1.1\r\nHost: login.example.test:443\r\nConnection: close\r\n\r\n").await.unwrap();
        let mut response = vec![0; 1024];
        let n = tokio::time::timeout(Duration::from_secs(3), conn.read(&mut response))
            .await
            .unwrap()
            .unwrap();
        task.abort();
        let _ = task.await;
        std::fs::remove_file(dir.join("index.html")).unwrap();
        std::fs::remove_dir(dir).unwrap();
        assert!(response[..n].starts_with(b"HTTP/1.1 401 "));
    }

    #[test]
    fn endpoints() {
        for url in [
            "http://example.org",
            "https://user@host",
            "javascript:alert(1)",
            "https://host/p",
            "https://host/?q=1",
        ] {
            assert!(address(url).is_err())
        }
        assert_eq!(
            address("https://hotel.example/").unwrap(),
            "https://hotel.example"
        );
    }

    #[tokio::test]
    async fn stage2_local_cancel_and_timeout_revoke_cloud_session_atomically() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let active_cloud = Arc::new(AtomicBool::new(false));
        let activate = active_cloud.clone();
        let delivery = format!("__Host-ddh-traveler-session={}", "d".repeat(43));
        let delivery_for_server = delivery.clone();
        let revoked_cookie = Arc::new(std::sync::Mutex::new(Option::<String>::None));
        let active_for_logout = active_cloud.clone();
        let revoked_for_logout = revoked_cookie.clone();
        let active_for_rpc = active_cloud.clone();
        let mock = Router::new()
            .route(
                "/client/native-confirm",
                post(move |headers: HeaderMap| {
                    let active = activate.clone();
                    let delivery = delivery_for_server.clone();
                    async move {
                        assert!(headers[header::COOKIE].to_str().unwrap().starts_with("__Host-ddh-traveler-confirm="));
                        assert_eq!(headers["x-daydream"], "4");
                        assert!(!active.swap(true, Ordering::SeqCst));
                        (StatusCode::NO_CONTENT, [(header::SET_COOKIE, delivery)])
                    }
                }),
            )
            .route(
                "/client/logout",
                post(move |h: HeaderMap| {
                    let active = active_for_logout.clone();
                    let revoked = revoked_for_logout.clone();
                    async move {
                        let cookie = h
                            .get(header::COOKIE)
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_owned);
                        *revoked.lock().unwrap() = cookie;
                        active.store(false, Ordering::SeqCst);
                        Json(json!({"signedOut": true}))
                    }
                }),
            )
            .route(
                "/client/rpc",
                post(move || {
                    let active = active_for_rpc.clone();
                    async move {
                        if active.load(Ordering::SeqCst) {
                            (StatusCode::OK, Json(json!({"id": "user-1"})))
                        } else {
                            (StatusCode::UNAUTHORIZED, Json(json!({"error": "SIGNED_OUT"})))
                        }
                    }
                }),
            );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock).await;
        });
        let entry = format!("http://{addr}");
        let session_cookie = format!("__Host-ddh-traveler-confirm={}", "a".repeat(43));

        let make_state = |session_cookie: String, op_id: uuid::Uuid, now_secs: u64| {
            let mut staged_choices = choices::Choices::stage_handshake(
                op_id,
                "traveler",
                session_cookie.clone(),
                login_policy::LoginPreset::Personal,
                login_policy::AccountRetention::for_preset(login_policy::LoginPreset::Personal),
                std::collections::BTreeSet::new(),
                now_secs,
                60,
            )
            .unwrap();
            assert_eq!(staged_choices.begin(), Some(op_id));
            let conn = Connection {
                disconnected: false,
                choices: staged_choices,
                privacy: None,
                visit: None,
                runs: Default::default(),
                network: Default::default(),
                sync_keys: Default::default(),
                #[cfg(any(windows, target_os = "android"))]
                automation: Default::default(),
                #[cfg(any(windows, target_os = "android"))]
                binding: profiles::Binding::new(
                    profiles::Route {
                        entry: entry.clone(),
                        proxy: String::new(),
                        headers: Default::default(),
                    },
                    &json!({}),
                )
                .unwrap(),
                #[cfg(windows)]
                surfaces: None,
                entry: entry.clone(),
                routing: String::new(),
                instance: uuid::Uuid::new_v4().to_string(),
                http: reqwest::Client::builder().no_proxy().build().unwrap(),
                pending: None,
                staged: Some(StagedLogin {
                    operation_id: op_id,
                    session: session_cookie,
                    visit: None,
                    privacy: None,
                    #[cfg(any(windows, target_os = "android"))]
                    tool: None,
                    #[cfg(windows)]
                    auth_browser: None,
                }),
                tunnel: false,
                session: None,
                modes: vec!["external".into()],
                legal: Value::Null,
                session_gen: next_session_gen(),
                #[cfg(any(windows, target_os = "android"))]
                verified_custody: None,
                #[cfg(any(windows, target_os = "android"))]
                custody_cache: Arc::new(Mutex::new(custody::VaultSessionCache::default())),
            };
            Arc::new(Local {
                access: std::sync::Mutex::new(Access::new("restore")),
                port: 54321,
                product: "traveler".into(),
                connection: Mutex::new(Some(conn)),
            })
        };

        // 1. A cancelled receipt never reaches the activation endpoint.
        let op1 = uuid::Uuid::new_v4();
        let s1 = make_state(session_cookie.clone(), op1, 1000);
        let res = choices::resolve_staged_confirmation(&s1, op1, choices::CANCELLED, 1010).await;
        assert_eq!(
            res,
            choices::HandshakeResolution::RolledBack {
                cloud_session_to_revoke: Some(session_cookie.clone()),
                reason: "LOCAL_CONFIRM_CANCELLED",
            }
        );
        {
            let guard = s1.connection.lock().await;
            let c = guard.as_ref().unwrap();
            assert!(c.session.is_none(), "cancelled login must not commit session");
            assert!(c.staged.is_none(), "staged login must be cleared on rollback");
            assert!(matches!(
                c.choices.handshake_state(),
                Some(login_policy::HandshakeState::RolledBack {
                    cloud_session_to_revoke: Some(sid),
                    reason: "LOCAL_CONFIRM_CANCELLED",
                    ..
                }) if sid == &session_cookie
            ));
        }
        assert_eq!(
            revoked_cookie.lock().unwrap().as_deref(),
            Some(session_cookie.as_str())
        );
        // Host me returns 401 SIGNED_OUT
        let mut h = HeaderMap::new();
        h.insert("origin", HeaderValue::from_static("http://127.0.0.1:54321"));
        h.insert(
            "x-native-session",
            HeaderValue::from_str(&s1.access.lock().unwrap().ticket).unwrap(),
        );
        let attempt = s1
            .connection
            .lock()
            .await
            .as_ref()
            .unwrap()
            .session_gen
            .to_string();
        for (id, expected) in [
            (attempt, "LOGIN_CANCELLED"),
            ("old".into(), "LOGIN_SUPERSEDED"),
        ] {
            let r = call(
                State(s1.clone()),
                h.clone(),
                Json(json!({"command":"me","data":{"loginAttempt":id}})),
            )
            .await;
            assert_eq!(r.unwrap_err().1.0["error"], expected);
        }
        let me_host = call(State(s1.clone()), h, Json(json!({"command":"me","data":{}}))).await;
        assert_eq!(me_host.unwrap_err().0, StatusCode::UNAUTHORIZED);
        // Mock hotel me also returns 401 because /client/logout revoked the cloud session
        let me_cloud = reqwest::Client::new()
            .post(format!("{entry}/client/rpc"))
            .json(&json!({"command":"me","data":{}}))
            .send()
            .await
            .unwrap();
        assert_eq!(me_cloud.status(), StatusCode::UNAUTHORIZED);

        // 2. Timeout path: past deadline rolls back and revokes cloud session
        active_cloud.store(true, Ordering::SeqCst);
        *revoked_cookie.lock().unwrap() = None;
        let op2 = uuid::Uuid::new_v4();
        let s2 = make_state(session_cookie.clone(), op2, 2000);
        let res2 = choices::resolve_staged_confirmation(&s2, op2, 3, 2065).await;
        assert_eq!(
            res2,
            choices::HandshakeResolution::RolledBack {
                cloud_session_to_revoke: Some(session_cookie.clone()),
                reason: "LOCAL_CONFIRM_TIMEOUT",
            }
        );
        assert_eq!(
            revoked_cookie.lock().unwrap().as_deref(),
            Some(session_cookie.as_str())
        );
        assert!(!active_cloud.load(Ordering::SeqCst));

        // 3. Confirmation rotates the receipt before anything becomes active.
        active_cloud.store(false, Ordering::SeqCst);
        *revoked_cookie.lock().unwrap() = None;
        let op3 = uuid::Uuid::new_v4();
        let s3 = make_state(session_cookie.clone(), op3, 3000);
        let res3 = choices::resolve_staged_confirmation(&s3, op3, 2, 3010).await;
        assert!(matches!(res3, choices::HandshakeResolution::Confirmed { .. }));
        {
            let guard = s3.connection.lock().await;
            let c = guard.as_ref().unwrap();
            assert_eq!(c.session.as_deref(), Some(delivery.as_str()));
            assert!(c.staged.is_none());
            assert!(c.choices.allows_device());
            assert!(!c.choices.allows_private());
        }
        assert!(revoked_cookie.lock().unwrap().is_none());
        assert!(active_cloud.load(Ordering::SeqCst));

        srv.abort();
    }

    #[tokio::test]
    async fn direct_frontend_permission_mutations_require_higher_privilege() {
        use login_policy::{LoginPermission, LoginPreset, UnifiedLoginPolicy};

        let access = Access::new("restore");
        let mut h = HeaderMap::new();
        h.insert("origin", HeaderValue::from_static("http://127.0.0.1:54322"));
        h.insert(
            "x-native-session",
            HeaderValue::from_str(&access.ticket).unwrap(),
        );
        #[cfg(any(windows, target_os = "android"))]
        let binding = {
            let mut b = profiles::Binding::new(
                profiles::Route {
                    entry: "http://127.0.0.1:1".into(),
                    proxy: String::new(),
                    headers: Default::default(),
                },
                &json!({}),
            )
            .unwrap();
            b.owner = Some(uuid::Uuid::new_v4().to_string());
            h.insert(
                "x-daydream-context",
                HeaderValue::from_str(&b.generation).unwrap(),
            );
            b
        };
        let mut choices = choices::Choices::default();
        choices.apply_unified_policy(
            UnifiedLoginPolicy::from_preset(LoginPreset::Script, "traveler").unwrap(),
        );
        let conn = Connection {
            disconnected: false,
            choices,
            privacy: None,
            visit: None,
            runs: Default::default(),
            network: Default::default(),
            sync_keys: Default::default(),
            #[cfg(any(windows, target_os = "android"))]
            automation: Default::default(),
            #[cfg(any(windows, target_os = "android"))]
            binding,
            #[cfg(windows)]
            surfaces: None,
            entry: "http://127.0.0.1:1".into(),
            routing: String::new(),
            instance: uuid::Uuid::new_v4().to_string(),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            pending: None,
            staged: None,
            tunnel: false,
            session: Some("hotel=local".into()),
            modes: vec!["external".into()],
            legal: Value::Null,
            session_gen: next_session_gen(),
            #[cfg(any(windows, target_os = "android"))]
            verified_custody: None,
            #[cfg(any(windows, target_os = "android"))]
            custody_cache: Arc::new(Mutex::new(custody::VaultSessionCache::default())),
        };
        let host = Arc::new(Local {
            access: std::sync::Mutex::new(access),
            port: 54322,
            product: "traveler".into(),
            connection: Mutex::new(Some(conn)),
        });

        for payload in [
            json!({"command":"closeLoginChoice","data":{"scope":"all"}}),
            json!({"command":"closeLoginChoice","data":{"scope":"foregroundMicrophone"}}),
            json!({"command":"forgetLocalPrivacy","data":{"object":"obj-1"}}),
            json!({"command":"forgetPrivacy","data":{"object":uuid::Uuid::new_v4().to_string()}}),
        ] {
            let err = call(State(host.clone()), h.clone(), Json(payload))
                .await
                .unwrap_err();
            assert_eq!(err.0, StatusCode::FORBIDDEN);
            assert_eq!(err.1.0["error"], "HIGHER_PRIVILEGE_REQUIRED");
        }
        // None of the rejected direct calls mutated any permission!
        let guard = host.connection.lock().await;
        let c = guard.as_ref().unwrap();
        assert!(c.choices.allows_local_permission(LoginPermission::ForegroundMicrophone));
        assert!(c.choices.allows_local_permission(LoginPermission::Notifications));
    }

    #[cfg(any(windows, target_os = "android"))]
    #[tokio::test]
    async fn clipboard_capture_location_and_script_minus_each_normal_permission() {
        use login_policy::{LoginPermission, LoginPreset, UnifiedLoginPolicy};

        let mock = Router::new().route(
            "/client/rpc",
            post(|| async {
                Json(json!({
                    "state": "CURRENT",
                    "epoch": 1,
                    "result": { "allowed": true, "clipboardBytes": 8192, "revision": "1" }
                }))
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, mock).await;
        });
        let entry = format!("http://{addr}");

        let access = Access::new("restore");
        let mut binding = profiles::Binding::new(
            profiles::Route {
                entry: entry.clone(),
                proxy: String::new(),
                headers: Default::default(),
            },
            &json!({}),
        )
        .unwrap();
        binding.owner = Some(uuid::Uuid::new_v4().to_string());
        let mut h = HeaderMap::new();
        h.insert("origin", HeaderValue::from_static("http://127.0.0.1:54323"));
        h.insert(
            "x-native-session",
            HeaderValue::from_str(&access.ticket).unwrap(),
        );
        h.insert(
            "x-daydream-context",
            HeaderValue::from_str(&binding.generation).unwrap(),
        );
        let mut choices = choices::Choices::default();
        choices.apply_unified_policy(
            UnifiedLoginPolicy::from_preset(LoginPreset::Script, "traveler").unwrap(),
        );
        let conn = Connection {
            disconnected: false,
            choices,
            privacy: None,
            visit: None,
            runs: Default::default(),
            network: Default::default(),
            sync_keys: Default::default(),
            automation: Default::default(),
            binding,
            #[cfg(windows)]
            surfaces: None,
            entry,
            routing: String::new(),
            instance: uuid::Uuid::new_v4().to_string(),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            pending: None,
            staged: None,
            tunnel: false,
            session: Some("hotel=local".into()),
            modes: vec!["external".into()],
            legal: Value::Null,
            session_gen: next_session_gen(),
            verified_custody: None,
            custody_cache: Arc::new(Mutex::new(custody::VaultSessionCache::default())),
        };
        let host = Arc::new(Local {
            access: std::sync::Mutex::new(access),
            port: 54323,
            product: "traveler".into(),
            connection: Mutex::new(Some(conn)),
        });

        let check_probe = |probe: Value| {
            let host = host.clone();
            let h = h.clone();
            async move {
                let mut data = json!({
                    "dream": uuid::Uuid::new_v4().to_string(),
                    "version": "1.0.0",
                    "digest": "a".repeat(64),
                    "epoch": 1,
                    "sdk": 5,
                    "protocolVersion": 5,
                    "manifestVersion": 1,
                    "validationOnly": true
                });
                for (k, v) in probe.as_object().unwrap() {
                    data[k] = v.clone();
                }
                data["hostSdkVersion"]=json!("0.6.0");
                data["source"]=json!("main");
                let runs=host.connection.lock().await.as_ref().unwrap().runs.clone();
                let (name,input) = if probe.get("clipboardProbe").is_some() {
                    if probe["clipboardProbe"]["direction"]=="read" {
                        ("clipboard.read", json!({"format":"text"}))
                    } else { ("clipboard.write",json!({"format":"text","text":"test"})) }
                } else if probe.get("locationProbe").is_some() {
                    ("location.once",json!({"mode":"once","precision":probe["locationProbe"]["precision"]}))
                } else {
                    ("capture.start",json!({"device":probe["captureProbe"]["device"],"background":probe["captureProbe"]["background"]}))
                };
                data["dreamCall"]=device_runtime::business::test_business(&runs,&data,name,input)
                    .await.unwrap()["ticket"].clone();
                let dream=data["dream"].clone();
                let resp = call(State(host), h, Json(json!({"command":"check","data":data})))
                    .await
                    .unwrap();
                assert_eq!(resp.status(),StatusCode::OK);
                runs.forget(&dream);
                let bytes = axum::body::to_bytes(resp.into_body(), 65536).await.unwrap();
                serde_json::from_slice::<Value>(&bytes).unwrap()
            }
        };

        for (precision,automatic) in [("coarse",true),("precise",false)] {
            let loc=check_probe(json!({"locationProbe":{"source":"main","precision":precision,"mode":"once"}})).await;
            assert_eq!(loc["result"]["automaticDevice"],automatic);
        }
        for (device,background,automatic) in [("microphone",false,true),("microphone",true,false),("screen",false,false)] {
            let cap=check_probe(json!({"captureProbe":{"source":"main","device":device,"background":background}})).await;
            assert_eq!(cap["result"]["automaticDevice"],automatic);
        }

        // Under Script preset: ClipboardWrite is automatic=true, ClipboardRead is automatic=false.
        let cw = check_probe(json!({"clipboardProbe": {"source":"main","direction":"write","format":"text","bytes":4}})).await;
        assert_eq!(cw["result"]["automaticDevice"], true);
        let cr = check_probe(json!({"clipboardProbe": {"source":"main","direction":"read","format":"text","bytes":4}})).await;
        assert_eq!(cr["result"]["automaticDevice"], false);

        // Removing a single pre-approval restores the prompt and leaves ClipboardWrite alone.
        {
            let mut guard = host.connection.lock().await;
            let c = guard.as_mut().unwrap();
            let mut p = UnifiedLoginPolicy::from_preset(LoginPreset::Script, "traveler").unwrap();
            p.set_local_permission(LoginPermission::ClipboardRead, true)
                .unwrap();
            c.choices.apply_unified_policy(p);
        }
        let cr_on = check_probe(json!({"clipboardProbe": {"source":"main","direction":"read","format":"text","bytes":4}})).await;
        assert_eq!(cr_on["result"]["automaticDevice"], true);
        {
            let mut guard = host.connection.lock().await;
            assert!(guard.as_mut().unwrap().choices.close("clipboardRead"));
        }
        let cr_revoked = check_probe(json!({"clipboardProbe": {"source":"main","direction":"read","format":"text","bytes":4}})).await;
        assert_eq!(cr_revoked["result"]["automaticDevice"], false);
        assert_eq!(cr_revoked["result"]["allowed"], true);
        let cw_still_on = check_probe(json!({"clipboardProbe": {"source":"main","direction":"write","format":"text","bytes":4}})).await;
        assert_eq!(cw_still_on["result"]["automaticDevice"], true);
        srv.abort();
    }

    #[test]
    fn script_preset_minus_each_normal_permission_leaves_others_active() {
        use login_policy::{LoginPermission, LoginPreset, UnifiedLoginPolicy};

        // Script preset minus ANY 1 of the 6 normal SDK permissions leaves ONLY that 1 denied and the other 5 allowed!
        for &removed in LoginPermission::NORMAL_SDK_PERMISSIONS {
            let mut policy =
                UnifiedLoginPolicy::from_preset(LoginPreset::Script, "traveler").unwrap();
            policy.set_local_permission(removed, false).unwrap();
            assert_eq!(policy.preset, LoginPreset::Custom);
            let mut ch = choices::Choices::default();
            ch.apply_unified_policy(policy);
            assert!(
                !ch.allows_local_permission(removed),
                "removed {removed:?} must be denied"
            );
            for &other in LoginPermission::NORMAL_SDK_PERMISSIONS {
                if other != removed {
                    assert!(
                        ch.allows_local_permission(other),
                        "removing {removed:?} must not disable {other:?}"
                    );
                }
            }
            for &high in LoginPermission::HIGH_RISK_LOCAL_PERMISSIONS {
                assert!(!ch.allows_local_permission(high));
            }
        }
    }

    #[test]
    fn loopback_test_ca_ignores_non_loopback_hosts() {
        assert!(loopback_test_ca("https://example.com").is_none());
        assert!(loopback_test_ca("https://hotel.daydream.test:8443").is_none());
        assert!(loopback_test_ca("http://127.0.0.1:8080").is_none());
    }

    #[test]
    fn sec10_location_probe_maps_modes_fail_closed() {
        use login_policy::{LoginPermission, LoginPreset, UnifiedLoginPolicy};

        let mut policy = UnifiedLoginPolicy::from_preset(LoginPreset::Personal, "traveler").unwrap();
        policy
            .set_local_permission(LoginPermission::SingleLocation, true)
            .unwrap();
        let mut ch = choices::Choices::default();
        ch.apply_unified_policy(policy);

        let coarse = |mode: &str| json!({"mode":mode,"precision":"coarse"});
        let precise = |mode: &str| json!({"mode":mode,"precision":"precise"});
        assert!(location_probe_allowed(&ch, &coarse("once")));
        for mode in ["foreground", "background", "single", "unknown"] {
            assert!(!location_probe_allowed(&ch, &coarse(mode)));
        }
        assert!(!location_probe_allowed(&ch, &precise("once")));
        assert!(!location_probe_allowed(&ch, &json!({"mode":"once"})));
        assert!(!location_probe_allowed(&ch, &json!({})));
        assert!(!location_probe_allowed(
            &ch,
            &json!({"mode":"once","precision":"coarse","background":true})
        ));
        let mut continuous = UnifiedLoginPolicy::from_preset(LoginPreset::Personal, "traveler").unwrap();
        continuous.set_local_permission(LoginPermission::ContinuousLocation, true).unwrap();
        let mut ch2 = choices::Choices::default();
        ch2.apply_unified_policy(continuous);
        assert!(location_probe_allowed(&ch2, &coarse("foreground")));
        assert!(!location_probe_allowed(&ch2, &coarse("background")));
        assert!(!location_probe_allowed(&ch2, &coarse("once")));
        assert!(!location_probe_allowed(&ch2, &precise("foreground")));
    }

    #[tokio::test]
    async fn sec27_listener_sets_nosniff_and_x_frame_options_deny() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let dir = std::env::temp_dir().join(format!("ddh-sec27-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("index.html"), r#"<body data-product="traveler">"#).unwrap();
        let (url, srv) = launch(dir.clone(), "traveler".into()).await.unwrap();
        let port = Url::parse(&url).unwrap().port().unwrap();
        let task = tokio::spawn(srv);
        assert!(is_active_local_port(port));

        let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        conn.write_all(
            format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")
                .as_bytes(),
        )
        .await
        .unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), conn.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        let text = String::from_utf8_lossy(&response).to_ascii_lowercase();
        assert!(text.contains("x-content-type-options: nosniff"), "missing nosniff: {text}");
        assert!(text.contains("x-frame-options: deny"), "missing XFO: {text}");

        task.abort();
        let _ = task.await;
        std::fs::remove_file(dir.join("index.html")).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn sec01_connect_rejects_untrusted_peer_pid_and_enforces_bounded_stream_cap() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // 1. Bounded multi-stream privacy tunnel cap: 6 concurrent streams succeed, 7th fails.
        let ch = BrowserChannel::new_privacy(
            &Url::parse("https://id.example.test/_ddh/privacy/00000000-0000-0000-0000-000000000001")
                .unwrap(),
        )
        .unwrap();
        let mut leases = Vec::new();
        for _ in 0..PRIVACY_TUNNEL_MAX_STREAMS {
            leases.push(ch.acquire_lease(Duration::from_secs(30)).expect("within cap"));
        }
        assert!(
            ch.acquire_lease(Duration::from_secs(30)).is_none(),
            "privacy tunnel must cap at {PRIVACY_TUNNEL_MAX_STREAMS} concurrent streams"
        );
        drop(leases.pop());
        assert!(ch.acquire_lease(Duration::from_secs(30)).is_some());

        // 2. Non-Edge socket sending CONNECT to active privacy tunnel MUST receive 403 Forbidden.
        let dir = std::env::temp_dir().join(format!("ddh-sec01-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        std::fs::write(dir.join("index.html"), r#"<body data-product="traveler">"#).unwrap();
        let (url, state, srv) = listener(dir.clone(), "traveler".into()).await.unwrap();
        let port = Url::parse(&url).unwrap().port().unwrap();
        let task = tokio::spawn(srv);

        // Spawn an unrelated short-lived child process whose PID != current test process!
        let mut decoy = std::process::Command::new("cmd")
            .args(["/C", "ping -n 10 127.0.0.1 >NUL"])
            .spawn()
            .unwrap();
        let decoy_browser = Arc::new(SpawnedBrowser::from_child(&decoy).unwrap());

        let target_url = Url::parse("https://id.example.test:443/_ddh/start/test").unwrap();
        let mut pending_ch = BrowserChannel::new_privacy(&target_url).unwrap();
        pending_ch.attach_browser(decoy_browser);

        {
            let conn = Connection {
                disconnected: false,
                choices: choices::Choices::default(),
                privacy: None,
                visit: None,
                runs: Default::default(),
                network: Default::default(),
                sync_keys: Default::default(),
                automation: Default::default(),
                binding: profiles::Binding::new(
                    profiles::Route {
                        entry: "https://hotel.invalid".into(),
                        proxy: String::new(),
                        headers: Default::default(),
                    },
                    &json!({}),
                )
                .unwrap(),
                surfaces: None,
                entry: "https://hotel.invalid".into(),
                routing: String::new(),
                instance: uuid::Uuid::new_v4().to_string(),
                http: reqwest::Client::builder().no_proxy().build().unwrap(),
                pending: Some(Pending {
                    tool: None,
                    login: approval::Login {
                        internal: true,
                        tunnel: true,
                        origin: "https://id.example.test".into(),
                    },
                    state: "s".repeat(43),
                    credential: format!("__Host-ddh-traveler-pending={}", "p".repeat(43)),
                    expires: tokio::time::Instant::now() + Duration::from_secs(60),
                    channel: Some(Arc::new(pending_ch)),
                    auth_browser: None,
                }),
                staged: None,
                tunnel: true,
                session: None,
                modes: vec!["internal".into()],
                legal: Value::Null,
                session_gen: next_session_gen(),
                verified_custody: None,
                custody_cache: Arc::new(Mutex::new(custody::VaultSessionCache::default())),
            };
            conn.binding.services.test_identity("https://id.example.test");
            *state.connection.lock().await = Some(conn);
        }

        // Connect from THIS test process (not `decoy` or its child) -> MUST get 403 AUTH_PEER_DENIED!
        let mut conn = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        conn.write_all(
            b"CONNECT id.example.test:443 HTTP/1.1\r\nHost: id.example.test:443\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let mut resp = vec![0u8; 1024];
        let n = tokio::time::timeout(Duration::from_secs(3), conn.read(&mut resp))
            .await
            .unwrap()
            .unwrap();
        let text = String::from_utf8_lossy(&resp[..n]);
        assert!(
            text.starts_with("HTTP/1.1 403 "),
            "non-Edge peer CONNECT must be rejected 403, got: {text}"
        );

        let _ = decoy.kill();
        let _ = decoy.wait();
        task.abort();
        let _ = task.await;
        std::fs::remove_file(dir.join("index.html")).unwrap();
        std::fs::remove_dir(dir).unwrap();
    }

    #[cfg(any(windows, target_os = "android"))]
    #[tokio::test]
    async fn sec04_privacy_read_strips_synckey_and_synccachedread_rejects_forged_key() {
        use base64::engine::general_purpose::STANDARD;
        use daydream_device::sync_cipher::{SyncItemScope, SyncObjectKey};

        let instance = uuid::Uuid::new_v4().to_string();
        let owner = uuid::Uuid::new_v4().to_string();
        let dream = uuid::Uuid::new_v4().to_string();
        let runs = crate::device_runtime::Sessions::default();
        let identity = json!({"dream":dream,"epoch":1,"digest":"pkg","version":"0.1.0","sdk":5,
            "manifestVersion":1,"protocolVersion":5,"hostSdkVersion":"0.6.0"});
        let tx = crate::device_runtime::business::test_business(
            &runs,
            &identity,
            "records.request",
            json!({"resource":"diary","operation":{"kind":"syncCachedRead","authorize":true}}),
        )
        .await
        .unwrap();
        let mut context = identity.clone();
        context["session"] = tx["session"].clone();
        context["channel"] = tx["channel"].clone();
        let dispatch = || {
            let mut req = context.clone();
            req["method"] = json!("dispatch");
            req["request"] = json!(uuid::Uuid::new_v4());
            req["intent"] = json!({"name":"sample.business","version":1,"input":{}});
            req
        };
        let module_digest = tx["moduleDigest"].clone();
        let sync_key = SyncObjectKey::generate("obj-sec04", 1).unwrap();
        let pkt = sync_key
            .seal_item(
                SyncItemScope {
                    instance_id: instance.clone(),
                    user_id: owner.clone(),
                    dream_id: dream.clone(),
                    object_id: "obj-sec04".into(),
                    key_version: 1,
                    item_id: "n1".into(),
                    revision: 1,
                },
                br#"{"note":"top-secret"}"#,
            )
            .unwrap();
        let key_b64 = STANDARD.encode(sync_key.as_bytes());
        let key_b64_srv = key_b64.clone();
        let dream_srv = dream.clone();
        let pkt_val = serde_json::to_value(&pkt).unwrap();

        let mock = Router::new().route(
            "/client/rpc",
            post(move |Json(req): Json<Value>| {
                let key_b64 = key_b64_srv.clone();
                let dream = dream_srv.clone();
                let pkt_val = pkt_val.clone();
                let module_digest = module_digest.clone();
                async move {
                    assert!(req["data"].get("dreamCall").is_none());
                    if req["command"] == "privacyRead" {
                        assert_eq!(req["data"]["issuingModule"], "bridge");
                    }
                    match req["command"].as_str() {
                        Some("syncPull") => Json(json!({
                            "epoch": 1,
                            "dream": dream,"digest":"pkg",
                            "objects": [{
                                "objectId": "obj-sec04","kind":"database",
                                "resource": "diary",
                                "localDigests": [module_digest],
                                "keyVersion": 1,
                                "items": [pkt_val]
                            }]
                        })),
                        Some("privacyRead") => Json(json!({
                            "state": "approved",
                            "value": {"authorized": true},
                            "syncKey": {
                                "digest":"pkg", "epoch":1,
                                "expires":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()+3600,
                                "objectId": "obj-sec04",
                                "issuingModule": "bridge","localDigest": module_digest,
                                "mode": "once",
                                "version": 1,
                                "keyB64": key_b64
                            }
                        })),
                        _ => Json(json!({})),
                    }
                }
            }),
        );
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(l, mock).await;
        });
        let entry = format!("http://{addr}");

        let access = Access::new("restore");
        let mut binding = profiles::Binding::new(
            profiles::Route {
                entry: entry.clone(),
                proxy: String::new(),
                headers: Default::default(),
            },
            &json!({}),
        )
        .unwrap();
        binding.owner = Some(owner.clone());
        let mut h = HeaderMap::new();
        h.insert("origin", HeaderValue::from_static("http://127.0.0.1:54328"));
        h.insert(
            "x-native-session",
            HeaderValue::from_str(&access.ticket).unwrap(),
        );
        h.insert(
            "x-daydream-context",
            HeaderValue::from_str(&binding.generation).unwrap(),
        );
        let conn = Connection {
            disconnected: false,
            choices: choices::Choices::default(),
            privacy: None,
            visit: None,
            runs: runs.clone(),
            network: Default::default(),
            sync_keys: Default::default(),
            automation: Default::default(),
            binding,
            #[cfg(windows)]
            surfaces: None,
            entry,
            routing: String::new(),
            instance,
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            pending: None,
            staged: None,
            tunnel: false,
            session: Some("hotel=local".into()),
            modes: vec!["external".into()],
            legal: Value::Null,
            session_gen: next_session_gen(),
            verified_custody: None,
            custody_cache: Arc::new(Mutex::new(custody::VaultSessionCache::default())),
        };
        let host = Arc::new(Local {
            access: std::sync::Mutex::new(access),
            port: 54328,
            product: "traveler".into(),
            connection: Mutex::new(Some(conn)),
        });

        // Background synchronization carries ciphertext only.
        call(
            State(host.clone()),
            h.clone(),
            Json(json!({"command":"syncPull","data":{"dream":dream,"digest":"pkg","epoch":1,
                "pullId":uuid::Uuid::new_v4()}})),
        )
        .await
        .unwrap();

        let run = uuid::Uuid::new_v4();
        let request = uuid::Uuid::new_v4();
        let read = |ticket: &Value| json!({
            "dream":dream,"digest":"pkg","epoch":1,"run":run,"resource":"diary",
            "dreamCall":ticket,"localDigest":tx["moduleDigest"],"issuingModule":"untrusted"
        });
        let first = call(
            State(host.clone()),
            h.clone(),
            Json(json!({"command":"syncCachedRead","data":read(&tx["ticket"])})),
        )
        .await
        .unwrap_err();
        assert_eq!(first.1.0["error"], "SYNC_KEY_REQUIRED");

        // The issuer is supplied by the business ticket. The renderer sees only the decision.
        let pr_resp = call(
            State(host.clone()),
            h.clone(),
            Json(json!({"command":"privacyRead","data":{
                "dream":dream,"digest":"pkg","epoch":1,"request":request,"dreamCall":tx["ticket"],
                "issuingModule":"untrusted","run":run,"resource":"diary",
                "operation":{"kind":"authorizeCacheRead"}
            }})),
        )
        .await
        .unwrap();
        let pr_bytes = axum::body::to_bytes(pr_resp.into_body(), 65536).await.unwrap();
        let pr_text = String::from_utf8_lossy(&pr_bytes);
        assert!(!pr_text.contains("syncKey") && !pr_text.contains(&key_b64));
        assert_eq!(serde_json::from_slice::<Value>(&pr_bytes).unwrap()["value"]["authorized"], true);

        let mut retry = read(&tx["ticket"]);
        retry["cacheRequest"] = json!(request);
        let read1 = call(
            State(host.clone()),
            h.clone(),
            Json(json!({"command":"syncCachedRead","data":retry})),
        )
        .await
        .unwrap();
        let bytes = axum::body::to_bytes(read1.into_body(), 65536).await.unwrap();
        let mut present = context.clone();
        present["method"] = json!("present");
        present["ticket"] = tx["ticket"].clone();
        present["value"] = serde_json::from_slice(&bytes).unwrap();
        let displayed = runs.call(present).await.unwrap();
        assert_eq!(displayed["value"]["items"][0]["value"]["note"], "top-secret");

        // A fresh, valid call has no remaining authorization.
        let second = runs.call(dispatch()).await.unwrap();
        let read2 = call(
            State(host.clone()),
            h.clone(),
            Json(json!({"command":"syncCachedRead","data":read(&second["ticket"])})),
        )
        .await
        .unwrap_err();
        assert_eq!(read2.0, StatusCode::CONFLICT);
        assert_eq!(read2.1.0["error"], "SYNC_KEY_REQUIRED");

        // A valid ticket does not allow the renderer to provide any key material.
        let third = runs.call(dispatch()).await.unwrap();
        let mut forged = read(&third["ticket"]);
        forged["syncKey"] = json!({"version":1,"keyB64":key_b64});
        let err = call(
            State(host.clone()),
            h.clone(),
            Json(json!({"command":"syncCachedRead","data":forged})),
        )
        .await
        .unwrap_err();
        assert_eq!(err.0, StatusCode::BAD_REQUEST);
        assert_eq!(err.1.0["error"], "SYNC_KEY_NOT_ALLOWED");

        srv.abort();
    }

    #[cfg(any(windows, target_os = "android"))]
    #[tokio::test]
    async fn perf04_parallel_rpcs_do_not_block_on_slow_upstream_and_reject_stale_session_gen() {
        let slow_entered = Arc::new(tokio::sync::Notify::new());
        let slow_release = Arc::new(tokio::sync::Notify::new());
        let slow_entered_srv = slow_entered.clone();
        let slow_release_srv = slow_release.clone();

        let mock = Router::new().route(
            "/client/rpc",
            post(move |Json(req): Json<Value>| {
                let entered = slow_entered_srv.clone();
                let release = slow_release_srv.clone();
                async move {
                    if req["command"] == "slowOp" {
                        entered.notify_one();
                        release.notified().await;
                        Json(json!({"done": "slow"}))
                    } else {
                        Json(json!({"done": "fast"}))
                    }
                }
            }),
        );
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(l, mock).await;
        });
        let entry = format!("http://{addr}");

        let access = Access::new("restore");
        let mut binding = profiles::Binding::new(
            profiles::Route {
                entry: entry.clone(),
                proxy: String::new(),
                headers: Default::default(),
            },
            &json!({}),
        )
        .unwrap();
        binding.owner = Some(uuid::Uuid::new_v4().to_string());
        let mut h = HeaderMap::new();
        h.insert("origin", HeaderValue::from_static("http://127.0.0.1:54329"));
        h.insert(
            "x-native-session",
            HeaderValue::from_str(&access.ticket).unwrap(),
        );
        h.insert(
            "x-daydream-context",
            HeaderValue::from_str(&binding.generation).unwrap(),
        );
        let conn = Connection {
            disconnected: false,
            choices: choices::Choices::default(),
            privacy: None,
            visit: None,
            runs: Default::default(),
            network: Default::default(),
            sync_keys: Default::default(),
            automation: Default::default(),
            binding,
            #[cfg(windows)]
            surfaces: None,
            entry,
            routing: String::new(),
            instance: uuid::Uuid::new_v4().to_string(),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            pending: None,
            staged: None,
            tunnel: false,
            session: Some("hotel=local".into()),
            modes: vec!["external".into()],
            legal: Value::Null,
            session_gen: next_session_gen(),
            verified_custody: None,
            custody_cache: Arc::new(Mutex::new(custody::VaultSessionCache::default())),
        };
        let host = Arc::new(Local {
            access: std::sync::Mutex::new(access),
            port: 54329,
            product: "traveler".into(),
            connection: Mutex::new(Some(conn)),
        });

        // Launch a blocked slow RPC, wait until it reaches mock server, then run fast RPC!
        let h_slow = h.clone();
        let host_slow = host.clone();
        let slow_task = tokio::spawn(async move {
            call(
                State(host_slow),
                h_slow,
                Json(json!({"command":"slowOp","data":{}})),
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(2), slow_entered.notified())
            .await
            .expect("slowOp should reach upstream");

        // Fast RPC MUST complete immediately while slowOp is still awaiting upstream!
        let fast_resp = tokio::time::timeout(
            Duration::from_secs(2),
            call(
                State(host.clone()),
                h.clone(),
                Json(json!({"command":"fastOp","data":{}})),
            ),
        )
        .await
        .expect("fastOp must not block on slowOp holding s.connection")
        .unwrap();
        assert_eq!(fast_resp.status(), StatusCode::OK);

        // Simulate session change/logout while slowOp is still in-flight -> slowOp MUST fail 401!
        {
            let mut guard = host.connection.lock().await;
            guard.as_mut().unwrap().session_gen = next_session_gen();
        }
        slow_release.notify_one();
        let slow_res = tokio::time::timeout(Duration::from_secs(2), slow_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(slow_res.unwrap_err().0, StatusCode::UNAUTHORIZED);

        srv.abort();
    }

    #[tokio::test]
    async fn a2_callback_redirects_to_clean_done_page_without_code_or_state_and_serves_branded_card() {
        let instance = uuid::Uuid::new_v4();
        let session_cookie = format!("__Host-ddh-traveler-staged={}", "b".repeat(43));
        let cookie_for_srv = session_cookie.clone();
        let mock = Router::new()
            .route(
                "/client/callback",
                get(move || {
                    let cookie = cookie_for_srv.clone();
                    async move {
                        (
                            StatusCode::SEE_OTHER,
                            [
                                (header::LOCATION, HeaderValue::from_static("/")),
                                (
                                    header::SET_COOKIE,
                                    HeaderValue::from_str(&format!(
                                        "{cookie}; Path=/; HttpOnly; SameSite=Lax"
                                    ))
                                    .unwrap(),
                                ),
                            ],
                        )
                    }
                }),
            )
            .route(
                "/client/native-summary",
                post(move |headers: HeaderMap| async move {
                    assert!(headers[header::COOKIE].to_str().unwrap().starts_with("__Host-ddh-traveler-staged="));
                    ([(header::SET_COOKIE, format!("__Host-ddh-traveler-confirm={}", "m".repeat(43)))],
                    Json(json!({
                        "instance": instance.to_string(), "product": "traveler",
                        "id": uuid::Uuid::new_v4().to_string(),
                        "name": "小梦",
                        "loginChoices": {"preset": "personal", "cloudAllowed": [], "cloudPrivacy": false}
                    })))
                }),
            );
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(l, mock).await;
        });
        let entry = format!("http://{addr}");
        let state_val = "s".repeat(43);

        let conn = Connection {
            disconnected: false,
            choices: choices::Choices::default(),
            privacy: None,
            visit: None,
            runs: Default::default(),
            network: Default::default(),
            sync_keys: Default::default(),
            #[cfg(any(windows, target_os = "android"))]
            automation: Default::default(),
            #[cfg(any(windows, target_os = "android"))]
            binding: profiles::Binding::new(
                profiles::Route {
                    entry: entry.clone(),
                    proxy: String::new(),
                    headers: Default::default(),
                },
                &json!({}),
            )
            .unwrap(),
            #[cfg(windows)]
            surfaces: None,
            entry,
            routing: String::new(),
            instance: instance.to_string(),
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .build()
                .unwrap(),
            pending: Some(Pending {
                #[cfg(any(windows, target_os = "android"))]
                tool: None,
                login: approval::Login {
                    internal: true,
                    tunnel: false,
                    origin: "https://id.example.test".into(),
                },
                state: state_val.clone(),
                credential: format!("__Host-ddh-traveler-pending={}", "p".repeat(43)),
                expires: tokio::time::Instant::now() + Duration::from_secs(60),
                channel: None,
                #[cfg(windows)]
                auth_browser: None,
            }),
            staged: None,
            tunnel: false,
            session: None,
            modes: vec!["internal".into()],
            legal: Value::Null,
            session_gen: next_session_gen(),
            #[cfg(any(windows, target_os = "android"))]
            verified_custody: None,
            #[cfg(any(windows, target_os = "android"))]
            custody_cache: Arc::new(Mutex::new(custody::VaultSessionCache::default())),
        };
        let host = Arc::new(Local {
            access: std::sync::Mutex::new(Access::new("restore")),
            port: 54330,
            product: "traveler".into(),
            connection: Mutex::new(Some(conn)),
        });

        #[cfg(any(windows, target_os = "android"))]
        host.connection.lock().await.as_ref().unwrap().binding.services.test_identity("https://id.example.test");
        let noop_confirm: fn(&Shared, &mut Connection, &Value) = |_, _, _| {};
        let resp = callback_with_confirm(
            host.clone(),
            Some(format!("code=secret-auth-code&state={state_val}&iss=https%3A%2F%2Fid.example.test")),
            noop_confirm,
        )
        .await
        .unwrap();

        {
            let lock = host.connection.lock().await;
            let conn = lock.as_ref().unwrap();
            assert!(conn.session.is_none());
            assert!(conn.staged.as_ref().unwrap().session.starts_with("__Host-ddh-traveler-confirm="));
        }
        assert_eq!(resp.status(), StatusCode::SEE_OTHER);
        let loc = resp.headers()[header::LOCATION].to_str().unwrap();
        assert_eq!(loc, "/client/callback/done");
        assert!(!loc.contains('?'));
        assert!(!loc.contains("code"));
        assert!(!loc.contains("state"));
        assert_eq!(resp.headers()[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");

        // Verify /client/callback/done serves crisp branded Fluent 2 HTML with strict CSP.
        let done_resp = callback_done().await;
        assert_eq!(done_resp.status(), StatusCode::OK);
        assert_eq!(done_resp.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(done_resp.headers()[header::REFERRER_POLICY], "no-referrer");
        assert_eq!(done_resp.headers()[header::X_FRAME_OPTIONS], "DENY");
        assert_eq!(done_resp.headers()[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        let csp = done_resp.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap();
        assert!(csp.contains("default-src 'none'"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(csp.contains("base-uri 'none'"));
        let done_body = axum::body::to_bytes(done_resp.into_body(), 65536)
            .await
            .unwrap();
        let done_html = String::from_utf8(done_body.to_vec()).unwrap();
        assert!(done_html.contains("<title>认证已完成 · 白日梦酒店</title>"));
        assert!(done_html.contains("认证已完成，您可以安全关闭此标签页"));
        assert!(done_html.contains("<svg class=\"emblem\""));

        srv.abort();
    }

    #[cfg(windows)]
    #[test]
    fn isolated_process_waits_for_registration_and_abandoned_launch_is_reaped() {
        let spawn = || {
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            cmd.arg("--list").stdout(std::process::Stdio::null());
            SpawnedBrowser::prepare(&mut cmd, None).unwrap()
        };
        let (mut cancelled, pending) = spawn();
        let (mut child, ready) = spawn();
        assert!(cancelled.try_wait().unwrap().is_none());
        assert!(ready.job_handle().is_some() && ready.is_alive());
        // Exercise the identity check without launching a browser or
        // authorizing any requests from the synthetic child processes.
        let mut access = Access::new("restore");
        access.require_renderer = true;
        assert!(verify_current_renderer(&access, None).is_err());
        access.renderer = Some(pending.clone());
        assert!(verify_current_renderer(&access, Some(&pending)).is_ok());
        access.renderer = None;
        assert!(verify_current_renderer(&access, Some(&pending)).is_err());
        access.renderer = Some(ready.clone());
        assert!(verify_current_renderer(&access, Some(&pending)).is_err());
        assert!(verify_current_renderer(&access, Some(&ready)).is_ok());
        drop(pending);
        cancelled.wait().unwrap();
        assert!(child.try_wait().unwrap().is_none());
        ready.start().unwrap();
        assert!(ready.start().is_err());
        assert!(child.wait().unwrap().success());
        assert!(verify_current_renderer(&access, Some(&ready)).is_err());
        let mut missing =
            std::process::Command::new(std::env::temp_dir().join(uuid::Uuid::new_v4().to_string()));
        assert!(SpawnedBrowser::prepare(&mut missing, None).is_err());
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn a2_stage2_resolution_closes_spawned_internal_auth_browser() {
        let mut dummy = std::process::Command::new("cmd")
            .args(["/C", "ping -n 10 127.0.0.1 >NUL"])
            .spawn()
            .unwrap();
        let (close_tx, close_rx) = std::sync::mpsc::sync_channel::<()>(1);
        let browser = Arc::new(SpawnedBrowser::from_child_with_close(&dummy, close_tx).unwrap());

        let op_id = uuid::Uuid::new_v4();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let entry = format!("http://{}", listener.local_addr().unwrap());
        let app = Router::new().route("/client/native-confirm", post(|| async {
            (StatusCode::NO_CONTENT, [(header::SET_COOKIE, format!("__Host-ddh-traveler-session={}", "a".repeat(43)))])
        }));
        let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        let session_cookie = format!("__Host-ddh-traveler-confirm={}", "c".repeat(43));
        let mut staged_choices = choices::Choices::stage_handshake(
            op_id,
            "traveler",
            session_cookie.clone(),
            login_policy::LoginPreset::Personal,
            login_policy::AccountRetention::for_preset(login_policy::LoginPreset::Personal),
            std::collections::BTreeSet::new(),
            1000,
            60,
        )
        .unwrap();
        assert_eq!(staged_choices.begin(), Some(op_id));
        let conn = Connection {
            disconnected: false,
            choices: staged_choices,
            privacy: None,
            visit: None,
            runs: Default::default(),
            network: Default::default(),
            sync_keys: Default::default(),
            automation: Default::default(),
            binding: profiles::Binding::new(
                profiles::Route {
                    entry: entry.clone(),
                    proxy: String::new(),
                    headers: Default::default(),
                },
                &json!({}),
            )
            .unwrap(),
            surfaces: None,
            entry: entry.clone(),
            routing: String::new(),
            instance: uuid::Uuid::new_v4().to_string(),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            pending: None,
            staged: Some(StagedLogin {
                operation_id: op_id,
                session: session_cookie,
                visit: None,
                privacy: None,
                tool: None,
                auth_browser: Some(browser),
            }),
            tunnel: false,
            session: None,
            modes: vec!["internal".into()],
            legal: Value::Null,
            session_gen: next_session_gen(),
            verified_custody: None,
            custody_cache: Arc::new(Mutex::new(custody::VaultSessionCache::default())),
        };
        let host = Arc::new(Local {
            access: std::sync::Mutex::new(Access::new("restore")),
            port: 54331,
            product: "traveler".into(),
            connection: Mutex::new(Some(conn)),
        });

        let res = choices::resolve_staged_confirmation(&host, op_id, 0, 1010).await;
        assert!(matches!(res, choices::HandshakeResolution::Confirmed { .. }));
        assert!(
            close_rx.try_recv().is_ok(),
            "internal auth browser must receive close signal after Stage 2 completes"
        );
        let _ = dummy.kill();
        let _ = dummy.wait();
        server.abort();
    }

    #[tokio::test]
    async fn b8_client_info_reports_authenticated_state_accurately() {
        let host = Arc::new(Local {
            access: std::sync::Mutex::new(Access::new("restore")),
            port: 54332,
            product: "traveler".into(),
            connection: Mutex::new(None),
        });

        // 1. Disconnected -> authenticated: false
        let Json(v0) = info(State(host.clone()), HeaderMap::new()).await.unwrap();
        assert_eq!(v0["product"], "traveler");
        assert_eq!(v0["native"], true);
        assert_eq!(v0["authenticated"], false);

        // 2. Cross-site Sec-Fetch-Site rejected 403
        let mut bad_h = HeaderMap::new();
        bad_h.insert("sec-fetch-site", HeaderValue::from_static("cross-site"));
        assert_eq!(
            info(State(host.clone()), bad_h).await.unwrap_err().0,
            StatusCode::FORBIDDEN
        );

        // 3. Connected without live session (staged only) -> authenticated: false
        let conn = Connection {
            disconnected: false,
            choices: choices::Choices::default(),
            privacy: None,
            visit: None,
            runs: Default::default(),
            network: Default::default(),
            sync_keys: Default::default(),
            #[cfg(any(windows, target_os = "android"))]
            automation: Default::default(),
            #[cfg(any(windows, target_os = "android"))]
            binding: profiles::Binding::new(
                profiles::Route {
                    entry: "https://hotel.invalid".into(),
                    proxy: String::new(),
                    headers: Default::default(),
                },
                &json!({}),
            )
            .unwrap(),
            #[cfg(windows)]
            surfaces: None,
            entry: "https://hotel.invalid".into(),
            routing: String::new(),
            instance: uuid::Uuid::new_v4().to_string(),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            pending: None,
            staged: None,
            tunnel: true,
            session: None,
            modes: vec!["internal".into(), "external".into()],
            legal: json!({"version": 1}),
            session_gen: next_session_gen(),
            #[cfg(any(windows, target_os = "android"))]
            verified_custody: None,
            #[cfg(any(windows, target_os = "android"))]
            custody_cache: Arc::new(Mutex::new(custody::VaultSessionCache::default())),
        };
        *host.connection.lock().await = Some(conn);
        let Json(v1) = info(State(host.clone()), HeaderMap::new()).await.unwrap();
        assert_eq!(v1["authenticated"], false);
        assert_eq!(v1["nativeIdentityTransport"], "tunnel");

        // 4. Live signed-in session -> authenticated: true
        host.connection.lock().await.as_mut().unwrap().session =
            Some(format!("__Host-ddh-traveler-session={}", "z".repeat(43)));
        let Json(v2) = info(State(host.clone()), HeaderMap::new()).await.unwrap();
        assert_eq!(v2["authenticated"], true);
    }

    #[test]
    fn b2_spki_pin_extraction_matches_openssl_and_rejects_non_loopback_hosts() {
        let dir = std::env::temp_dir().join(format!("ddh-spki-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir(&dir).unwrap();
        let run = |args: &[&str]| {
            let mut cmd = std::process::Command::new("openssl");
            #[cfg(windows)]
            {
                use std::os::windows::process::CommandExt;
                cmd.creation_flags(0x08000000);
            }
            let out = cmd.current_dir(&dir).args(args).output().unwrap();
            assert!(
                out.status.success(),
                "openssl failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            out.stdout
        };
        std::fs::write(
            dir.join("openssl.cnf"),
            "[req]\ndistinguished_name=subject\n[subject]\n",
        )
        .unwrap();
        run(&[
            "req",
            "-config",
            "openssl.cnf",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-days",
            "1",
            "-subj",
            "/CN=Loopback Test CA",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-keyout",
            "ca.key",
            "-out",
            "ca.pem",
        ]);
        // Extract expected SPKI DER via openssl and hash with SHA-256 + standard Base64.
        let pub_pem = run(&["x509", "-in", "ca.pem", "-pubkey", "-noout"]);
        std::fs::write(dir.join("pub.pem"), &pub_pem).unwrap();
        let spki_der = run(&["pkey", "-pubin", "-in", "pub.pem", "-outform", "DER"]);
        let expected_hash = ring::digest::digest(&ring::digest::SHA256, &spki_der);
        let expected_pin =
            base64::engine::general_purpose::STANDARD.encode(expected_hash.as_ref());

        let ca_path = dir.join("ca.pem");
        // Loopback HTTPS hosts return the exact SPKI pin.
        for allowed in [
            "https://localhost:8444/_ddh/start/abc",
            "https://127.0.0.1:8444/_ddh/start/abc",
            "https://localhost/",
        ] {
            let url = Url::parse(allowed).unwrap();
            assert_eq!(
                loopback_test_ca_spki_for_path(&url, &ca_path).as_deref(),
                Some(expected_pin.as_str()),
                "expected SPKI pin for {allowed}"
            );
        }
        // Non-loopback hosts and plaintext HTTP MUST be rejected!
        for rejected in [
            "https://example.com/_ddh/start/abc",
            "https://localhost.evil.test/_ddh/start/abc",
            "https://127.0.0.2:8444/_ddh/start/abc",
            "http://localhost:8444/_ddh/start/abc",
            "http://127.0.0.1:8444/_ddh/start/abc",
        ] {
            let url = Url::parse(rejected).unwrap();
            assert!(
                loopback_test_ca_spki_for_path(&url, &ca_path).is_none(),
                "must reject non-loopback or non-https URL: {rejected}"
            );
        }
        // Corrupted or non-cert PEM fails closed without panicking.
        assert!(extract_pem_spki_pins(b"not a pem").is_none());
        assert!(
            extract_pem_spki_pins(
                b"-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"
            )
            .is_none()
        );
        assert!(extract_cert_spki_der(&[0x30, 0x80, 0x00, 0x00]).is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn b3_login_forwards_ticket_and_login_expiry_timestamps() {
        let state_val = "s".repeat(43);
        let pending_cookie = format!("__Host-ddh-traveler-pending={}", "p".repeat(43));
        let auth_url = format!("https://id.example.test/_ddh/start/{}", "t".repeat(43));
        let cookie_srv = pending_cookie.clone();
        let auth_srv = auth_url.clone();
        let mock = Router::new().route(
            "/client/login",
            post(move || {
                let cookie = cookie_srv.clone();
                let authorize = auth_srv.clone();
                let state = state_val.clone();
                async move {
                    (
                        StatusCode::OK,
                        [(
                            header::SET_COOKIE,
                            HeaderValue::from_str(&format!("{cookie}; Path=/; HttpOnly")).unwrap(),
                        )],
                        Json(json!({
                            "authorize": authorize,
                            "mode": "external",
                            "nativeState": state,
                            "ticketExpiresAt": 1766540180000_u64,
                            "loginExpiresAt": 1766540300000_u64,
                        })),
                    )
                }
            }),
        );
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(l, mock).await;
        });
        let entry = format!("http://{addr}");
        let access = Access::new("restore");
        let mut h = HeaderMap::new();
        h.insert("origin", HeaderValue::from_static("http://127.0.0.1:54333"));
        h.insert(
            "x-native-session",
            HeaderValue::from_str(&access.ticket).unwrap(),
        );
        let conn = Connection {
            disconnected: false,
            choices: choices::Choices::default(),
            privacy: None,
            visit: None,
            runs: Default::default(),
            network: Default::default(),
            sync_keys: Default::default(),
            #[cfg(any(windows, target_os = "android"))]
            automation: Default::default(),
            #[cfg(any(windows, target_os = "android"))]
            binding: profiles::Binding::new(
                profiles::Route {
                    entry: entry.clone(),
                    proxy: String::new(),
                    headers: Default::default(),
                },
                &json!({}),
            )
            .unwrap(),
            #[cfg(windows)]
            surfaces: None,
            entry,
            routing: String::new(),
            instance: uuid::Uuid::new_v4().to_string(),
            http: reqwest::Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .build()
                .unwrap(),
            pending: None,
            staged: None,
            tunnel: false,
            session: None,
            modes: vec!["external".into()],
            legal: Value::Null,
            session_gen: next_session_gen(),
            #[cfg(any(windows, target_os = "android"))]
            verified_custody: None,
            #[cfg(any(windows, target_os = "android"))]
            custody_cache: Arc::new(Mutex::new(custody::VaultSessionCache::default())),
        };
        let host = Arc::new(Local {
            access: std::sync::Mutex::new(access),
            port: 54333,
            product: "traveler".into(),
            connection: Mutex::new(Some(conn)),
        });

        #[cfg(any(windows, target_os = "android"))]
        host.connection.lock().await.as_ref().unwrap().binding.services.test_identity("https://id.example.test");
        let Json(resp) = login(
            State(host),
            h,
            Json(json!({"mode": "external", "legal": null})),
        )
        .await
        .unwrap();
        assert_eq!(resp["mode"], "external");
        assert_eq!(resp["authorize"], auth_url);
        assert_eq!(resp["ticketExpiresAt"], 1766540180000_u64);
        assert_eq!(resp["loginExpiresAt"], 1766540300000_u64);
        srv.abort();
    }

    #[tokio::test]
    async fn b4_cancel_pending_login_preserves_saved_account_connection_without_rotating_boot() {
        let revoked_cookies = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let revoked_srv = revoked_cookies.clone();
        let mock = Router::new().route(
            "/client/logout",
            post(move |h: HeaderMap| {
                let revoked = revoked_srv.clone();
                async move {
                    if let Some(cookie) = h.get(header::COOKIE).and_then(|v| v.to_str().ok()) {
                        revoked.lock().unwrap().push(cookie.to_owned());
                    }
                    Json(json!({"signedOut": true}))
                }
            }),
        );
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(l, mock).await;
        });
        let entry = format!("http://{addr}");
        #[cfg(any(windows, target_os = "android"))]
        let owner_id = uuid::Uuid::new_v4().to_string();
        let legal_doc = json!({"digest": "d".repeat(64), "revision": 2});
        let access = Access::new("restore");
        let original_ticket = access.ticket.clone();

        let mut h = HeaderMap::new();
        h.insert("origin", HeaderValue::from_static("http://127.0.0.1:54334"));
        h.insert(
            "x-native-session",
            HeaderValue::from_str(&original_ticket).unwrap(),
        );
        #[cfg(any(windows, target_os = "android"))]
        let binding = {
            let mut b = profiles::Binding::new(
                profiles::Route {
                    entry: entry.clone(),
                    proxy: String::new(),
                    headers: Default::default(),
                },
                &json!({}),
            )
            .unwrap();
            b.owner = Some(owner_id.clone());
            h.insert(
                "x-daydream-context",
                HeaderValue::from_str(&b.generation).unwrap(),
            );
            b
        };

        #[cfg(windows)]
        let (mut dummy, auth_browser, close_rx) = {
            let child = std::process::Command::new("cmd")
                .args(["/C", "ping -n 10 127.0.0.1 >NUL"])
                .spawn()
                .unwrap();
            let (tx, rx) = std::sync::mpsc::sync_channel::<()>(1);
            let browser = Arc::new(SpawnedBrowser::from_child_with_close(&child, tx).unwrap());
            (child, browser, rx)
        };

        let pending_cookie = format!("__Host-ddh-traveler-pending={}", "p".repeat(43));
        let conn = Connection {
            disconnected: false,
            choices: choices::Choices::default(),
            privacy: None,
            visit: None,
            runs: Default::default(),
            network: Default::default(),
            sync_keys: Default::default(),
            #[cfg(any(windows, target_os = "android"))]
            automation: Default::default(),
            #[cfg(any(windows, target_os = "android"))]
            binding,
            #[cfg(windows)]
            surfaces: None,
            entry: entry.clone(),
            routing: String::new(),
            instance: uuid::Uuid::new_v4().to_string(),
            http: reqwest::Client::builder().no_proxy().build().unwrap(),
            pending: Some(Pending {
                #[cfg(any(windows, target_os = "android"))]
                tool: None,
                login: approval::Login {
                    internal: true,
                    tunnel: false,
                    origin: "https://id.example.test".into(),
                },
                state: "s".repeat(43),
                credential: pending_cookie.clone(),
                expires: tokio::time::Instant::now() + Duration::from_secs(60),
                channel: None,
                #[cfg(windows)]
                auth_browser: Some(auth_browser),
            }),
            staged: None,
            tunnel: false,
            session: None,
            modes: vec!["internal".into(), "external".into()],
            legal: legal_doc.clone(),
            session_gen: next_session_gen(),
            #[cfg(any(windows, target_os = "android"))]
            verified_custody: None,
            #[cfg(any(windows, target_os = "android"))]
            custody_cache: Arc::new(Mutex::new(custody::VaultSessionCache::default())),
        };
        let host = Arc::new(Local {
            access: std::sync::Mutex::new(access),
            port: 54334,
            product: "traveler".into(),
            connection: Mutex::new(Some(conn)),
        });

        // 1. Saved account + pending login -> cancelPending preserves Connection, clears pending, no boot rotation.
        let Json(r1) = logout(
            State(host.clone()),
            h.clone(),
            Some(Json(json!({"cancelPending": true}))),
        )
        .await
        .unwrap();
        assert_eq!(r1["ok"], true);
        assert_eq!(r1["revoked"], true);
        assert_eq!(r1["cancelled"], true);
        assert!(r1.get("boot").is_none(), "cancelPending must not return boot: {r1}");
        assert_eq!(host.access.lock().unwrap().ticket, original_ticket);
        assert!(check(&host, &h).is_ok());
        #[cfg(windows)]
        {
            assert!(
                close_rx.try_recv().is_ok(),
                "cancelPending must close pending auth browser"
            );
            let _ = dummy.kill();
            let _ = dummy.wait();
        }
        {
            let guard = host.connection.lock().await;
            let c = guard.as_ref().expect("connection must stay intact");
            assert_eq!(c.entry, entry);
            assert_eq!(c.modes, vec!["internal".to_string(), "external".to_string()]);
            assert_eq!(c.legal, legal_doc);
            assert!(c.pending.is_none());
            assert!(c.staged.is_none());
            assert!(c.session.is_none());
            #[cfg(any(windows, target_os = "android"))]
            assert_eq!(c.binding.owner.as_deref(), Some(owner_id.as_str()));
        }
        assert_eq!(
            revoked_cookies.lock().unwrap().as_slice(),
            &[pending_cookie]
        );

        // 2. Staged login with cloud session -> clears staged & choices, revokes cloud session, keeps Connection & no boot.
        revoked_cookies.lock().unwrap().clear();
        let staged_cookie = format!("__Host-ddh-traveler-session={}", "q".repeat(43));
        let op_id = uuid::Uuid::new_v4();
        {
            let mut staged_choices = choices::Choices::stage_handshake(
                op_id,
                "traveler",
                staged_cookie.clone(),
                login_policy::LoginPreset::Personal,
                login_policy::AccountRetention::for_preset(login_policy::LoginPreset::Personal),
                std::collections::BTreeSet::new(),
                1000,
                60,
            )
            .unwrap();
            assert_eq!(staged_choices.begin(), Some(op_id));
            let mut guard = host.connection.lock().await;
            let c = guard.as_mut().unwrap();
            c.choices = staged_choices;
            c.staged = Some(StagedLogin {
                operation_id: op_id,
                session: staged_cookie.clone(),
                visit: None,
                privacy: None,
                #[cfg(any(windows, target_os = "android"))]
                tool: None,
                #[cfg(windows)]
                auth_browser: None,
            });
        }
        let Json(r2) = logout(
            State(host.clone()),
            h.clone(),
            Some(Json(json!({"cancelPending": true}))),
        )
        .await
        .unwrap();
        assert_eq!(r2["ok"], true);
        assert_eq!(r2["revoked"], true);
        assert_eq!(r2["cancelled"], true);
        assert!(r2.get("boot").is_none(), "staged cancelPending must not return boot: {r2}");
        assert_eq!(host.access.lock().unwrap().ticket, original_ticket);
        assert_eq!(
            revoked_cookies.lock().unwrap().as_slice(),
            &[staged_cookie]
        );
        {
            let mut guard = host.connection.lock().await;
            let c = guard.as_mut().expect("connection must stay intact after staged cancel");
            assert!(c.staged.is_none());
            assert!(c.pending.is_none());
            assert!(c.session.is_none());
            assert!(c.choices.handshake_state().is_none());
            assert_eq!(c.choices.status(false)["pending"], false);
            assert!(c.choices.begin().is_none());
        }

        // 3. A delayed cancel is not an explicit sign-out of an active account.
        revoked_cookies.lock().unwrap().clear();
        let live_cookie = format!("__Host-ddh-traveler-session={}", "z".repeat(43));
        host.connection.lock().await.as_mut().unwrap().session = Some(live_cookie.clone());
        let delayed = logout(
            State(host.clone()),
            h.clone(),
            Some(Json(json!({"cancelPending": true}))),
        )
        .await
        .unwrap_err();
        assert_eq!(delayed.1.0["error"], "LOGIN_COMPLETED");
        assert_eq!(
            host.connection
                .lock()
                .await
                .as_ref()
                .unwrap()
                .session
                .as_deref(),
            Some(live_cookie.as_str())
        );
        assert!(revoked_cookies.lock().unwrap().is_empty());
        let Json(r3) = logout(State(host.clone()), h.clone(), None).await.unwrap();
        assert_eq!(r3["ok"], true);
        assert!(
            r3.get("cancelled").is_none(),
            "active session must fall through to full logout: {r3}"
        );
        assert!(host.connection.lock().await.is_none());
        assert_eq!(revoked_cookies.lock().unwrap().as_slice(), &[live_cookie]);
        #[cfg(any(windows, target_os = "android"))]
        {
            assert!(r3["boot"].as_str().is_some());
            assert_ne!(host.access.lock().unwrap().ticket, original_ticket);
            assert!(check(&host, &h).is_err());
        }

        srv.abort();
    }

    #[test]
    fn sec_p1_3_ancestor_creation_time_blocks_pid_reuse_and_dead_intermediates() {
        use std::collections::HashMap;
        // Genuine tree: root(100, t=1000) -> mid(200, t=1100) -> leaf(300, t=1200)
        let parents = HashMap::from([(200u32, 100u32), (300u32, 200u32)]);
        let times = HashMap::from([(100u32, 1000u64), (200u32, 1100u64), (300u32, 1200u64)]);
        assert!(verify_ancestor_chain_creation_times(
            100,
            1000,
            300,
            &parents,
            |pid| times.get(&pid).copied()
        ));
        assert!(verify_ancestor_chain_creation_times(
            100,
            1000,
            100,
            &parents,
            |pid| times.get(&pid).copied()
        ));

        // PID reuse attack: attacker leaf(300, t=1200) claims parent mid(200, t=500 < root t=1000)
        let reused_times = HashMap::from([(100u32, 1000u64), (200u32, 500u64), (300u32, 1200u64)]);
        assert!(!verify_ancestor_chain_creation_times(
            100,
            1000,
            300,
            &parents,
            |pid| reused_times.get(&pid).copied()
        ));

        // Monotonic violation: leaf(300, t=1050) older than mid(200, t=1100)
        let inverted_times =
            HashMap::from([(100u32, 1000u64), (200u32, 1100u64), (300u32, 1050u64)]);
        assert!(!verify_ancestor_chain_creation_times(
            100,
            1000,
            300,
            &parents,
            |pid| inverted_times.get(&pid).copied()
        ));

        // Dead intermediate: mid(200) exited so creation_time returns None
        let missing_mid = HashMap::from([(100u32, 1000u64), (300u32, 1200u64)]);
        assert!(!verify_ancestor_chain_creation_times(
            100,
            1000,
            300,
            &parents,
            |pid| missing_mid.get(&pid).copied()
        ));

        // Cycle protection: 200 -> 300 -> 200
        let cyclic = HashMap::from([(200u32, 300u32), (300u32, 200u32)]);
        assert!(!verify_ancestor_chain_creation_times(
            100,
            1000,
            300,
            &cyclic,
            |pid| times.get(&pid).copied()
        ));
    }

    #[test]
    fn sec_p1_2_bootstrap_redirect_escapes_html_and_builds_file_url() {
        let dir = std::env::temp_dir().join(format!("ddh-boot-test-{}", uuid::Uuid::new_v4()));
        create_private_temp_dir(&dir).unwrap();
        let target = "http://127.0.0.1:45678/#boot=secret&x=<script>\"";
        let (path, file_url) = write_bootstrap_redirect(&dir, target).unwrap();
        assert!(file_url.starts_with("file:///"));
        let contents = std::fs::read_to_string(&path).unwrap();
        assert!(contents.contains("http-equiv=\"refresh\""));
        assert!(contents.contains("secret&amp;x=&lt;script&gt;&quot;"));
        assert!(!contents.contains("<script>"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn sec_p2_1_loopback_router_rejects_dns_rebinding_missing_and_duplicate_host() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let dir = std::env::temp_dir().join(format!("ddh-host-guard-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("index.html"),
            r#"<html data-product="traveler">ok</html>"#,
        )
        .unwrap();
        let (url, _shared, server) = listener(dir.clone(), "traveler".into()).await.unwrap();
        let port = Url::parse(&url).unwrap().port().unwrap();
        let srv = tokio::spawn(server);

        let send_raw = |raw: String| async move {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            stream.write_all(raw.as_bytes()).await.unwrap();
            let mut resp = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut resp))
                .await;
            String::from_utf8_lossy(&resp).into_owned()
        };

        // Exact 127.0.0.1:{port} succeeds on / and /client/info.
        let ok_root = send_raw(format!(
            "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ))
        .await;
        assert!(ok_root.starts_with("HTTP/1.1 200 OK\r\n"), "ok_root={ok_root}");

        let ok_info = send_raw(format!(
            "GET /client/info HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
        ))
        .await;
        assert!(ok_info.starts_with("HTTP/1.1 200 OK\r\n"), "ok_info={ok_info}");

        // DNS rebinding / localhost / wrong port / duplicate Host / missing Host (HTTP/1.0) all rejected!
        for bad_req in [
            format!("GET / HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"),
            format!("GET / HTTP/1.1\r\nHost: evil.rebind:{port}\r\nConnection: close\r\n\r\n"),
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
                port.wrapping_add(1)
            ),
            format!(
                "GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: evil.rebind:{port}\r\nConnection: close\r\n\r\n"
            ),
            "GET / HTTP/1.0\r\nConnection: close\r\n\r\n".to_owned(),
            format!("GET /client/info HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"),
            format!("GET /client/info HTTP/1.1\r\nHost: evil.rebind:{port}\r\nConnection: close\r\n\r\n"),
            "GET /client/info HTTP/1.0\r\nConnection: close\r\n\r\n".to_owned(),
        ] {
            let r = send_raw(bad_req.clone()).await;
            assert!(
                r.starts_with("HTTP/1.1 403 Forbidden\r\n")
                    || r.starts_with("HTTP/1.0 403 Forbidden\r\n")
                    || r.starts_with("HTTP/1.1 400 Bad Request\r\n"),
                "expected 403/400 for {bad_req:?}, got {r:?}"
            );
        }

        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn internal_requires_tunnel_registers_the_browser_and_refuses_direct_downgrade() {
        let seen_transport = Arc::new(std::sync::Mutex::new(Vec::<Option<String>>::new()));
        let seen_clone = seen_transport.clone();
        let app = Router::new().route(
            "/client/login",
            post(move |headers: HeaderMap| {
                let seen_clone = seen_clone.clone();
                async move {
                    let hdr = headers
                        .get("x-identity-transport")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_owned);
                    seen_clone.lock().unwrap().push(hdr);
                    let cookie = format!("__Host-ddh-traveler-pending={}; HttpOnly", "c".repeat(43));
                    let start_id = "a".repeat(43);
                    let native_state = "s".repeat(43);
                    (
                        [(header::SET_COOKIE, HeaderValue::from_str(&cookie).unwrap())],
                        Json(json!({
                            "authorize": format!("https://login.example/_ddh/start/{start_id}"),
                            "nativeState": native_state,
                            "mode": "internal",
                            "nativeIdentityTransport": "tunnel"
                        })),
                    )
                }
            }),
        );
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = tcp.local_addr().unwrap();
        let srv = tokio::spawn(async move { axum::serve(tcp, app).await.unwrap() });

        let host: Shared = Arc::new(Local {
            access: std::sync::Mutex::new(Access::new("ticket")),
            port: 45555,
            product: "traveler".into(),
            connection: tokio::sync::Mutex::new(Some(Connection {
                disconnected: false,
                choices: choices::Choices::default(),
                privacy: None,
                visit: None,
                runs: Default::default(),
                network: Default::default(),
                sync_keys: Default::default(),
                #[cfg(any(windows, target_os = "android"))]
                automation: Default::default(),
                #[cfg(any(windows, target_os = "android"))]
                binding: profiles::Binding::new(
                    profiles::Route {
                        entry: format!("http://{addr}"),
                        proxy: String::new(),
                        headers: Default::default(),
                    },
                    &json!({}),
                )
                .unwrap(),
                #[cfg(windows)]
                surfaces: None,
                entry: format!("http://{addr}"),
                routing: String::new(),
                instance: uuid::Uuid::new_v4().to_string(),
                http: reqwest::Client::builder().no_proxy().build().unwrap(),
                pending: None,
                staged: None,
                tunnel: false,
                session: None,
                modes: vec!["internal".into(), "external".into()],
                legal: json!({}),
                session_gen: next_session_gen(),
                #[cfg(any(windows, target_os = "android"))]
                verified_custody: None,
                #[cfg(any(windows, target_os = "android"))]
                custody_cache: Arc::new(Mutex::new(custody::VaultSessionCache::default())),
            })),
        });
        #[cfg(any(windows, target_os = "android"))]
        host.connection.lock().await.as_ref().unwrap().binding.services.test_identity("https://login.example");
        let session_ticket = host.access.lock().unwrap().ticket.clone();
        let mut h = HeaderMap::new();
        h.insert("origin", HeaderValue::from_static("http://127.0.0.1:45555"));
        h.insert(
            "x-native-session",
            HeaderValue::from_str(&session_ticket).unwrap(),
        );

        let rejected = login_with_opener(
            State(host.clone()), h.clone(), Json(json!({"mode":"internal"})),
            #[cfg(windows)]
            |_, _, _| panic!("never open an unbound browser"),
        ).await.unwrap_err();
        assert_eq!(rejected.1.0["error"], "IDENTITY_TRANSPORT_UNAVAILABLE");
        assert!(seen_transport.lock().unwrap().is_empty());
        {
            let mut state = host.connection.lock().await;
            let connection = state.as_mut().unwrap();
            assert!(connection.pending.is_none());
            connection.tunnel = true;
        }
        #[cfg(windows)]
        let (child_tx, child_rx) = std::sync::mpsc::sync_channel(1);
        #[cfg(windows)]
        let expected_port = host.port;
        let res = login_with_opener(
            State(host.clone()),
            h,
            Json(json!({"mode": "internal"})),
            #[cfg(windows)]
            move |url: &Url, tunnel, port| {
                assert!(tunnel);
                let expected = format!("https://login.example/_ddh/start/{}", "a".repeat(43));
                assert_eq!(url.as_str(), expected);
                assert_eq!(port, expected_port);
                // Use the suspended test executable fixture without opening a URL.
                let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
                cmd.arg("--list")
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::null());
                let (child, browser) = SpawnedBrowser::prepare(&mut cmd, None).unwrap();
                child_tx.send(child).unwrap();
                Ok(browser)
            },
        )
        .await;
        assert!(res.is_ok(), "tunneled internal login failed: {:?}", res.err());
        assert_eq!(seen_transport.lock().unwrap().as_slice(), &[Some("tunnel".into())]);
        let guard = host.connection.lock().await;
        let pending = guard.as_ref().and_then(|c| c.pending.as_ref()).unwrap();
        assert!(pending.login.tunnel);
        assert!(pending.channel.is_some());
        #[cfg(windows)]
        {
            use std::process::{Child, ExitStatus};
            use tokio::time::{Duration, sleep, timeout};

            async fn poll_exit(child: &mut Child) -> std::io::Result<ExitStatus> {
                loop {
                    if let Some(status) = child.try_wait()? {
                        return Ok(status);
                    }
                    sleep(Duration::from_millis(20)).await;
                }
            }

            let mut child = child_rx.try_recv().expect("test opener was called");
            let registered = pending
                .auth_browser
                .as_ref()
                .expect("test child registered");
            assert_eq!(registered.pid, child.id());
            drop(guard);
            match timeout(Duration::from_secs(10), poll_exit(&mut child)).await {
                Ok(Ok(status)) => assert!(status.success(), "test opener child failed: {status}"),
                result => {
                    let kill = child.kill();
                    let reap = timeout(Duration::from_secs(2), poll_exit(&mut child)).await;
                    panic!(
                        "test opener child timed out or polling failed: {result:?}, kill={kill:?}, reap={reap:?}"
                    );
                }
            }
        }
        srv.abort();
    }
}
