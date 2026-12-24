//! The OS confirms local presence. No hotel authentication input or usable
//! credentials are passed over this boundary. Generation zero always denies.
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::{
    Registration, apply_titlebar_theme, available, epoch, focus_window, foreground, register,
    system_prefers_dark,
};

#[cfg(target_os = "android")]
mod android;
#[cfg(target_os = "android")]
pub(crate) use android::{available, epoch, foreground};

#[cfg(any(target_os = "android", windows))]
pub(crate) fn verify_for(port: u16) -> bool {
    #[cfg(target_os = "android")]
    use android::request;
    #[cfg(windows)]
    use windows::request;
    verify(port, epoch, foreground, request)
}

#[cfg(any(target_os = "android", windows, test))]
fn verify(
    port: u16,
    generation: impl Fn() -> u64,
    focused: impl Fn(u16) -> bool,
    confirm: impl FnOnce(u16) -> bool,
) -> bool {
    let before = generation();
    before != 0
        && port != 0
        && focused(port)
        && confirm(port)
        && focused(port)
        && before == generation()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    #[test]
    fn gated_before_and_after_without_prompting() {
        let generation = Cell::new(0);
        let active = Cell::new(true);
        let never = |_| panic!("must not open");
        let check = |ok: fn(u16) -> bool| verify(3, || generation.get(), |_| active.get(), ok);
        assert!(!check(never));
        generation.set(7);
        active.set(false);
        assert!(!check(never));
        active.set(true);
        assert!(!check(|_| false));
        assert!(check(|p| p == 3));
        assert!(!verify(
            3,
            || generation.get(),
            |_| true,
            |_| {
                generation.set(8);
                true
            }
        ));
        assert!(!verify(
            3,
            || 8,
            |_| active.get(),
            |_| {
                active.set(false);
                true
            }
        ));
    }
}
