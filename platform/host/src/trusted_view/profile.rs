use super::*;
use std::{
    fs::{self, File, OpenOptions},
    os::windows::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use webview2_com::{CoreWebView2EnvironmentOptions, take_pwstr};
use windows::{
    Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND},
        Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT,
        System::Registry::*,
        UI::Shell::GetCurrentProcessExplicitAppUserModelID,
    },
    core::PWSTR,
};

// WebResourceRequested does not cover every protocol. There is no proxy
// listener: DNS and the default transport both fail closed, including for
// IP literals, loopback, speculative requests and browser background jobs.
const FLAGS: &str = concat!(
    "--proxy-server=http://blocked.invalid:9 --proxy-bypass-list=<-loopback> ",
    "--host-resolver-rules=\"MAP * ~NOTFOUND\" --disable-quic ",
    "--force-webrtc-ip-handling-policy=disable_non_proxied_udp ",
    "--disable-background-networking --disable-sync --disable-extensions ",
    "--disable-breakpad --disable-crash-reporter --disable-logging ",
    "--disable-features=Translate,BackForwardCache,msEdgeSidebarV2,msEdgeAutofill,msEdgePasswordManager"
);

// WebView2Loader can append debugging switches, redirect the profile, or
// select another binary through process variables or per-app policies.
fn check_overrides() -> Result<()> {
    for key in [
        "WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
        "WEBVIEW2_USER_DATA_FOLDER",
        "WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
        "WEBVIEW2_CHANNEL_SEARCH_KIND",
        "WEBVIEW2_RELEASE_CHANNELS",
        "WEBVIEW2_RELEASE_CHANNEL_PREFERENCE",
        "WEBVIEW2_WAIT_FOR_SCRIPT_DEBUGGER",
        "WEBVIEW2_PIPE_FOR_SCRIPT_DEBUGGER",
        "CHROME_LOG_FILE",
        "SSLKEYLOGFILE",
    ] {
        if std::env::var_os(key).is_some_and(|v| !v.is_empty()) {
            return Err(denied());
        }
    }
    let executable = std::env::current_exe().map_err(|_| denied())?;
    let mut ids = vec![
        HSTRING::from("*"),
        HSTRING::from(executable.file_name().ok_or_else(denied)?),
    ];
    // SAFETY: shell returns an owned task-allocator string.
    if let Ok(id) = unsafe { GetCurrentProcessExplicitAppUserModelID() } {
        ids.push(HSTRING::from(take_pwstr(id)));
    }
    for name in [
        "BrowserExecutableFolder",
        "UserDataFolder",
        "AdditionalBrowserArguments",
        "ChannelSearchKind",
        "ReleaseChannels",
        "ReleaseChannelPreference",
    ] {
        let path = HSTRING::from(format!(r"Software\Policies\Microsoft\Edge\WebView2\{name}"));
        for root in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
            for id in &ids {
                let mut size = 0;
                // SAFETY: query presence only. Never read or import policy data.
                let status = unsafe {
                    RegGetValueW(root, &path, id, RRF_RT_ANY, None, None, Some(&mut size))
                };
                if !matches!(status, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
                    return Err(denied());
                }
            }
        }
    }
    Ok(())
}

pub(super) fn options() -> Result<ICoreWebView2EnvironmentOptions> {
    check_overrides()?;
    let options = CoreWebView2EnvironmentOptions::default();
    // SAFETY: no other reference to the mutable COM options exists yet.
    unsafe {
        options.set_release_channels(COREWEBVIEW2_RELEASE_CHANNELS_STABLE);
        options.set_exclusive_user_data_folder_access(true);
        options.set_allow_single_sign_on_using_os_primary_account(false);
        options.set_are_browser_extensions_enabled(false);
        options.set_is_custom_crash_reporting_enabled(true);
        options.set_additional_browser_arguments(FLAGS.into());
    }
    Ok(options.into())
}

const PREFIX: &str = "ddh-protected-";
const LEASE: &str = ".view-owner";

fn plain_dir(path: &Path) -> bool {
    path.symlink_metadata()
        .is_ok_and(|m| m.is_dir() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0)
}

fn remove_profile(root: &Path, directory: &Path, lease: File) {
    // Hold the exclusive file while removing browser data. Interrupted
    // cleanup keeps the marker so the next launch can retry safely.
    if directory.parent() != Some(root) || !plain_dir(directory) {
        return;
    }
    let profile = directory.join("data");
    if profile.try_exists().unwrap_or(true)
        && (!plain_dir(&profile) || fs::remove_dir_all(&profile).is_err())
    {
        return;
    }
    drop(lease);
    let _ = fs::remove_file(directory.join(LEASE));
    let _ = fs::remove_dir(directory);
}

fn reap(root: &Path) {
    let Ok(entries) = fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(suffix) = name.to_str().and_then(|s| s.strip_prefix(PREFIX)) else {
            continue;
        };
        if !uuid::Uuid::parse_str(suffix).is_ok_and(|id| id.to_string() == suffix) {
            continue;
        }
        let path = entry.path();
        let marker = path.join(LEASE);
        if plain_dir(&path)
            && marker.symlink_metadata().is_ok_and(|m| {
                m.is_file()
                    && m.len() == 0
                    && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT.0 == 0
            })
            && let Ok(lease) = OpenOptions::new().read(true).share_mode(0).open(marker)
        {
            remove_profile(root, &path, lease);
        }
    }
}

pub(super) struct Folder {
    root: PathBuf,
    directory: PathBuf,
    lease: Option<File>,
}

impl Folder {
    pub(super) fn new() -> Result<Self> {
        let root = std::env::temp_dir();
        if !root.is_absolute() || !plain_dir(&root) {
            return Err(denied());
        }
        reap(&root);
        let directory = root.join(format!("{PREFIX}{}", uuid::Uuid::new_v4()));
        crate::create_private_temp_dir(&directory).map_err(|_| denied())?;
        let lease = OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(directory.join(LEASE))
            .map_err(|_| denied())?;
        let folder = Self {
            root,
            directory,
            lease: Some(lease),
        };
        crate::create_private_temp_dir(&folder.directory.join("data")).map_err(|_| denied())?;
        Ok(folder)
    }

    pub(super) fn path(&self) -> HSTRING {
        HSTRING::from(self.directory.join("data").as_os_str())
    }

    pub(super) fn verify(&self, env: &ICoreWebView2Environment) -> Result<()> {
        let mut pointer = PWSTR::null();
        // SAFETY: WebView2 returns an owned task-allocator string.
        unsafe {
            env.cast::<ICoreWebView2Environment7>()?
                .UserDataFolder(&mut pointer)?
        }
        let actual = PathBuf::from(take_pwstr(pointer));
        if !plain_dir(&actual) || actual != self.directory.join("data") {
            return Err(denied());
        }
        check_overrides()
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        // Closing the controller is asynchronous. Other windows and other
        // instances hold exclusive leases and are never cleaned by this one.
        let profile = self.directory.join("data");
        for _ in 0..30 {
            if !plain_dir(&self.directory)
                || !plain_dir(&profile)
                || fs::remove_dir_all(&profile).is_ok()
            {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        if let Some(lease) = self.lease.take() {
            remove_profile(&self.root, &self.directory, lease);
        }
    }
}
