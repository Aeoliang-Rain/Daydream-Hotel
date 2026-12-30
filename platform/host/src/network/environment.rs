//! Process-local network generations. The device never sends an interface
//! identifier, address list or Wi-Fi name to the hotel or the guest.
use super::{Result, Uuid, watch};
use std::sync::OnceLock;

pub(super) const CHANGED: &str = "NETWORK_CHANGED";
const UNAVAILABLE: &str = "NETWORK_MONITOR_UNAVAILABLE";

fn changes() -> &'static watch::Sender<Option<Uuid>> {
    static CHANGES: OnceLock<watch::Sender<Option<Uuid>>> = OnceLock::new();
    CHANGES.get_or_init(|| watch::channel(None).0)
}

#[cfg(any(windows, target_os = "android"))]
fn changed() {
    changes().send_replace(Some(Uuid::new_v4()));
}

#[cfg(target_os = "android")]
#[unsafe(no_mangle)]
pub extern "system" fn Java_org_daydream_nativeapp_NetworkMonitor_networkChanged(
    _env: jni::JNIEnv<'_>,
    _class: jni::objects::JClass<'_>,
) {
    changed();
}

#[cfg(windows)]
fn register() -> Result<()> {
    use ::windows::{
        Networking::Connectivity::{NetworkInformation, NetworkStatusChangedEventHandler},
        Win32::System::WinRT::{RO_INIT_MULTITHREADED, RoInitialize, RoUninitialize},
    };
    // A dedicated apartment owns the registration for the lifetime of the
    // native process. It does no I/O and never holds a login/session lock.
    static REGISTERED: OnceLock<bool> = OnceLock::new();
    if *REGISTERED.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let thread = std::thread::Builder::new()
            .name("network-status".into())
            .spawn(move || {
                // SAFETY: this new thread owns and balances its WinRT apartment.
                if unsafe { RoInitialize(RO_INIT_MULTITHREADED) }.is_err() {
                    return;
                }
                let callback = NetworkStatusChangedEventHandler::new(|_| {
                    changed();
                    Ok(())
                });
                if let Ok(id) = NetworkInformation::NetworkStatusChanged(&callback) {
                    changed();
                    if tx.send(()).is_ok() {
                        loop {
                            std::thread::park();
                        }
                    }
                    let _ = NetworkInformation::RemoveNetworkStatusChanged(id);
                }
                unsafe { RoUninitialize() };
            });
        thread.is_ok() && rx.recv_timeout(std::time::Duration::from_secs(3)).is_ok()
    }) {
        Ok(())
    } else {
        Err(UNAVAILABLE)
    }
}

#[derive(Clone)]
pub(super) struct Link {
    id: Uuid,
    rx: watch::Receiver<Option<Uuid>>,
}
impl Link {
    pub(super) fn subscribe() -> Result<Self> {
        #[cfg(windows)]
        register()?;
        Self::from(changes().subscribe())
    }
    pub(super) fn from(mut rx: watch::Receiver<Option<Uuid>>) -> Result<Self> {
        let id = (*rx.borrow_and_update()).ok_or(UNAVAILABLE)?;
        Ok(Self { id, rx })
    }
    pub(super) fn id(&self) -> Uuid {
        self.id
    }
    pub(super) fn check(&self) -> Result<()> {
        if *self.rx.borrow() != Some(self.id) {
            return Err(CHANGED);
        }
        Ok(())
    }
    pub(super) async fn invalidated(&self) {
        let mut rx = self.rx.clone();
        if self.check().is_ok() {
            let _ = rx.changed().await;
        }
    }
    #[cfg(test)]
    pub(super) fn testing() -> Self {
        static TEST: OnceLock<watch::Sender<Option<Uuid>>> = OnceLock::new();
        let tx = TEST.get_or_init(|| watch::channel(Some(Uuid::new_v4())).0);
        Self::from(tx.subscribe()).unwrap()
    }
}
