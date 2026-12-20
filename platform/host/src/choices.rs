//! Local and device choices never go into the account vault or an RPC to the hotel.
//! Only a fresh interactive callback can schedule the native confirmation.
use serde_json::{Value, json};
use std::time::{Duration, Instant};

#[derive(Default)]
pub(super) struct Choices {
    #[cfg(any(windows, target_os = "android"))]
    pub(super) locks: crate::locker::Leases,
    pending: Option<(uuid::Uuid, Instant)>,
    shown: bool,
    privacy: bool,
    device: bool,
    denied: [bool; 2],
    policy: Option<crate::login_policy::UnifiedLoginPolicy>,
}
impl Choices {
    pub(super) fn interactive() -> Self {
        Self {
            pending: Some((
                uuid::Uuid::new_v4(),
                Instant::now() + Duration::from_secs(120),
            )),
            ..Self::default()
        }
    }
    fn begin(&mut self) -> Option<uuid::Uuid> {
        let (id, until) = self.pending?;
        if self.shown || until <= Instant::now() {
            return None;
        }
        self.shown = true;
        Some(id)
    }
    fn finish(&mut self, id: uuid::Uuid, result: i32) {
        if !self.shown || !self.pending.is_some_and(|(op, _)| op == id) {
            return;
        }
        let (_, until) = self.pending.take().unwrap();
        if until <= Instant::now() || !(0..=3).contains(&result) {
            return;
        }
        self.privacy = result & 1 == 1 && !self.denied[0];
        self.device = result & 2 == 2 && !self.denied[1];
    }
    pub(super) fn close(&mut self, scope: &str) {
        if matches!(scope, "all" | "localPrivacy") {
            self.privacy = false;
            self.denied[0] = true;
        }
        if matches!(scope, "all" | "device") {
            self.device = false;
            self.denied[1] = true;
        }
        if self.denied == [true, true] {
            self.pending = None;
        }
    }
    pub(super) fn allows_private(&self) -> bool {
        self.privacy
    }
    /// Only for the app prompt of an already permitted, foreground request.
    /// A system grant, the active user gesture and capability policy are
    /// independent checks. No permission is transferred to another agent.
    pub(super) fn allows_device(&self) -> bool {
        self.pending.is_none() && self.device && !self.denied[1]
    }
    pub(super) fn status(&self, cloud: bool) -> Value {
        json!({"cloudPrivacy":cloud,"localPrivacy":self.privacy,"device":self.allows_device(),
          "pending":self.pending.is_some_and(|(_,until)|until>Instant::now())})
    }
    #[allow(dead_code)]
    pub(super) fn apply_unified_policy(
        &mut self,
        policy: crate::login_policy::UnifiedLoginPolicy,
    ) {
        self.privacy = policy
            .local_allowed
            .contains(&crate::login_policy::LoginPermission::LocalPrivacyRead)
            && !self.denied[0];
        self.device = policy
            .local_allowed
            .iter()
            .any(|p| p.authority() == crate::login_policy::PermissionAuthority::Local && !matches!(p, crate::login_policy::LoginPermission::LocalPrivacyRead))
            && !self.denied[1];
        self.policy = Some(policy);
    }
    #[allow(dead_code)]
    pub(super) fn policy_summary(&self, cloud: bool) -> Value {
        let mut v = self.status(cloud);
        if let Some(p) = &self.policy {
            v["preset"] = json!(p.preset);
            v["localAllowed"] = json!(p.local_allowed);
        }
        v
    }
    #[allow(dead_code)]
    pub(super) fn cancel_local_confirmation(
        &mut self,
        cloud_session_id: Option<String>,
    ) -> Option<String> {
        let mut state = crate::login_policy::HandshakeState::AwaitingLocalConfirmation {
            cloud_session_id: cloud_session_id.unwrap_or_default(),
            chosen_preset: self
                .policy
                .as_ref()
                .map(|p| p.preset)
                .unwrap_or(crate::login_policy::LoginPreset::Personal),
            cloud_granted: self
                .policy
                .as_ref()
                .map(|p| p.cloud_allowed.clone())
                .unwrap_or_default(),
            expires_at_secs: 0,
        };
        let outcome = state.cancel_or_timeout_local();
        self.pending = None;
        self.privacy = false;
        self.device = false;
        self.denied = [true, true];
        self.policy = None;
        match outcome {
            crate::login_policy::HandshakeOutcome::RolledBack {
                cloud_session_to_revoke,
            } => cloud_session_to_revoke.filter(|s| !s.is_empty()),
            _ => None,
        }
    }
}
pub(super) fn private(summary: &str) -> i32 {
    #[cfg(windows)]
    {
        dialog::private(summary)
    }
    #[cfg(target_os = "android")]
    {
        super::android::private(summary).unwrap_or_default()
    }
    #[cfg(not(any(windows, target_os = "android")))]
    {
        let _ = summary;
        0
    }
}
pub(super) fn confirm(s: &super::Shared, c: &mut super::Connection, reply: &mut Value) {
    // Never render untrusted multiline strings as part of a system prompt.
    let label = |v: &str| {
        v.chars()
            .filter(|ch| {
                !ch.is_control()
                    && !matches!(*ch,
            '\u{200b}'..='\u{200f}'|'\u{2028}'..='\u{202e}'|'\u{2060}'..='\u{206f}'|'\u{feff}'|'&')
            })
            .take(40)
            .collect::<String>()
    };
    #[cfg(windows)]
    if let Some(name) = c.automation.selected_label() {
        reply["loginTool"] = json!(name);
    }
    if let Some(id) = c.choices.begin() {
        let product = match s.product.as_str() {
            "admin" => "白日梦酒店后台",
            "studio" => "造梦空间",
            _ => "白日梦酒店",
        };
        let origin = url::Url::parse(&c.entry)
            .map(|u| u.origin().ascii_serialization())
            .unwrap_or_default();
        let name = label(reply["name"].as_str().unwrap_or_default());
        let user = label(reply["id"].as_str().unwrap_or_default());
        #[cfg(any(windows, target_os = "android"))]
        let tool = c.automation.selected_label();
        #[cfg(not(any(windows, target_os = "android")))]
        let tool: Option<String> = None;
        let scope = tool
            .map(|name| format!("含另行授权的{name}。请核对编号。"))
            .unwrap_or_else(|| "不包含 AI。".into());
        let summary = format!(
            "{product} · {origin}\n旅者 {name} · {user}\n仅限本次登录。只对已有授权的梦境免除应用内询问。系统权限仍需单独确认。{scope}"
        );
        let s = std::sync::Arc::downgrade(s);
        tokio::spawn(async move {
            let answer = tokio::task::spawn_blocking(move || ask(&summary))
                .await
                .unwrap_or_default();
            if let Some(s) = s.upgrade()
                && let Some(current) = s.connection.lock().await.as_mut()
            {
                current.choices.finish(id, answer)
            }
        });
    }
    reply["loginChoices"] = c
        .choices
        .status(c.visit.is_some() && reply["loginChoices"]["cloudPrivacy"] == true);
}
#[cfg(target_os = "android")]
fn ask(summary: &str) -> i32 {
    super::android::choose(summary).unwrap_or_default()
}
#[cfg(not(any(windows, target_os = "android")))]
fn ask(_: &str) -> i32 {
    0
}
#[cfg(windows)]
fn ask(summary: &str) -> i32 {
    dialog::show(summary)
}
#[cfg(windows)]
mod dialog {
    use windows::Win32::{
        Foundation::{HWND, LPARAM, WPARAM},
        UI::WindowsAndMessaging::*,
    };
    // Standard Win32 dialog resource in DWORD-aligned storage. Native
    // buttons stay outside the browser and cannot receive DOM events.
    struct Template(Vec<u32>, usize);
    impl Template {
        fn word(&mut self, n: u16) {
            if self.1.is_multiple_of(2) {
                self.0.push(n as u32)
            } else {
                *self.0.last_mut().unwrap() |= (n as u32) << 16
            }
            self.1 += 1;
        }
        fn long(&mut self, n: u32) {
            self.word(n as u16);
            self.word((n >> 16) as u16);
        }
        fn text(&mut self, s: &str) {
            for c in s.encode_utf16() {
                self.word(c)
            }
            self.word(0)
        }
        fn control(&mut self, id: u16, box_: [u16; 4], style: u32, title: &str) {
            if self.1 % 2 == 1 {
                self.word(0);
            }
            self.long(WS_CHILD.0 | WS_VISIBLE.0 | style);
            self.long(0);
            for n in box_ {
                self.word(n)
            }
            self.word(id);
            self.word(0xffff);
            self.word(match id {
                100 => 0x82,
                105 => 0x81,
                _ => 0x80,
            });
            self.text(title);
            self.word(0);
        }
    }
    #[test]
    fn native_dialog_starts_empty_and_maps_both_checkboxes() {
        // The dialog closes synchronously during initialization, before display.
        unsafe extern "system" fn exercise(
            window: HWND,
            msg: u32,
            param: WPARAM,
            l: LPARAM,
        ) -> isize {
            // SAFETY: only test-owned controls of this thread's new dialog.
            unsafe {
                if msg == WM_INITDIALOG {
                    for (id, mask) in [(101, 1), (102, 2)] {
                        if SendDlgItemMessageW(window, id, BM_GETCHECK, WPARAM(0), LPARAM(0)).0 != 0
                        {
                            let _ = EndDialog(window, 0);
                            return 1;
                        }
                        if l.0 & mask != 0 {
                            SendDlgItemMessageW(window, id, BM_SETCHECK, WPARAM(1), LPARAM(0));
                        }
                    }
                    return events(
                        window,
                        WM_COMMAND,
                        WPARAM(if l.0 == 7 { 2 } else { 1 }),
                        LPARAM(0),
                    );
                }
                events(window, msg, param, l)
            }
        }
        for value in [0, 1, 2, 3, 7] {
            assert_eq!(
                open("本机权限测试", Some(exercise), value),
                if value == 7 { 0 } else { value as i32 }
            );
        }
    }
    unsafe extern "system" fn events(window: HWND, msg: u32, param: WPARAM, _: LPARAM) -> isize {
        // SAFETY: the system supplies a live handle on the owning UI thread.
        unsafe {
            match msg {
                WM_INITDIALOG => {
                    if SetTimer(Some(window), 1, 110000, None) == 0 {
                        let _ = EndDialog(window, 0);
                    }
                    return 1;
                }
                WM_CLOSE | WM_TIMER => {
                    let _ = EndDialog(window, 0);
                }
                WM_COMMAND if param.0 & 0xffff == 2 => {
                    let _ = EndDialog(window, 0);
                }
                WM_COMMAND if param.0 & 0xffff == 1 => {
                    let checked = |id| {
                        isize::from(
                            SendDlgItemMessageW(window, id, BM_GETCHECK, WPARAM(0), LPARAM(0)).0
                                == 1,
                        )
                    };
                    let _ = EndDialog(window, checked(101) + 2 * checked(102));
                }
                _ => return 0,
            }
        }
        1
    }
    unsafe extern "system" fn private_event(
        window: HWND,
        msg: u32,
        param: WPARAM,
        _: LPARAM,
    ) -> isize {
        // SAFETY: only the native dialog's own controls may complete a read.
        unsafe {
            match msg {
                WM_INITDIALOG => {
                    if SetTimer(Some(window), 1, 110000, None) == 0 {
                        let _ = EndDialog(window, 0);
                    }
                    return 1;
                }
                WM_CLOSE | WM_TIMER => {
                    let _ = EndDialog(window, 0);
                }
                WM_COMMAND => {
                    let id = param.0 & 0xffff;
                    if id == 2 {
                        let _ = EndDialog(window, 0);
                    } else if (201..=203).contains(&id) {
                        let _ = EndDialog(window, (id - 200) as isize);
                    } else {
                        return 0;
                    }
                }
                _ => return 0,
            }
        }
        1
    }
    pub(super) fn private(summary: &str) -> i32 {
        present(summary, Some(private_event), 0)
    }
    fn present(summary: &str, handler: DLGPROC, init: isize) -> i32 {
        let mut t = Template(Vec::new(), 0);
        t.long(WS_CAPTION.0 | WS_SYSMENU.0 | (DS_CENTER | DS_SETFONT | DS_MODALFRAME) as u32);
        t.long(0);
        for n in [4, 0, 0, 338, 226, 0, 0] {
            t.word(n)
        }
        t.text("白日梦酒店 · 即将读取本地隐私数据");
        t.word(10);
        t.text("MS Shell Dlg 2");
        t.control(
            105,
            [12, 10, 314, 165],
            WS_TABSTOP.0 | WS_VSCROLL.0 | (ES_READONLY | ES_MULTILINE | ES_AUTOVSCROLL) as u32,
            &summary.replace('\n', "\r\n"),
        );
        for (i, title) in ["单次", "单运行", "永久（危险：不再问）"]
            .into_iter()
            .enumerate()
        {
            t.control(
                201 + i as u16,
                [12 + 107 * i as u16, 186, 100, 26],
                WS_TABSTOP.0,
                title,
            );
        }
        // SAFETY: aligned template, valid until the synchronous dialog exits.
        let choice = unsafe {
            DialogBoxIndirectParamW(None, t.0.as_ptr().cast(), None, handler, LPARAM(init))
        };
        if (1..=3).contains(&choice) {
            choice as i32
        } else {
            0
        }
    }
    #[test]
    fn local_privacy_has_no_automatic_affirmative_default() {
        unsafe extern "system" fn verify(w: HWND, m: u32, p: WPARAM, l: LPARAM) -> isize {
            // SAFETY: test closes the just-created dialog before display.
            unsafe {
                if m == WM_INITDIALOG {
                    return private_event(w, WM_COMMAND, WPARAM(l.0 as usize), LPARAM(0));
                }
                private_event(w, m, p, l)
            }
        }
        for id in [2, 201, 202, 203] {
            assert_eq!(
                present("样例", Some(verify), id),
                if id == 2 { 0 } else { id as i32 - 200 }
            );
        }
    }
    pub(super) fn show(summary: &str) -> i32 {
        open(summary, Some(events), 0)
    }
    fn open(summary: &str, handler: DLGPROC, init: isize) -> i32 {
        let mut t = Template(Vec::new(), 0);
        t.long(WS_CAPTION.0 | WS_SYSMENU.0 | (DS_CENTER | DS_SETFONT | DS_MODALFRAME) as u32);
        t.long(0);
        let extra = if summary.contains("配对号") { 74 } else { 0 };
        for n in [5, 0, 0, 306, 193 + extra, 0, 0] {
            t.word(n)
        }
        t.text("本次登录的本机权限");
        t.word(10);
        t.text("MS Shell Dlg 2");
        t.control(100, [14, 12, 278, 78 + extra], 0x80, summary);
        let checkbox = WS_TABSTOP.0 | BS_AUTOCHECKBOX as u32;
        t.control(
            101,
            [14, 93 + extra, 278, 21],
            checkbox,
            "自动允许本地隐私数据读取",
        );
        t.control(
            102,
            [14, 117 + extra, 278, 21],
            checkbox,
            "自动允许设备权限",
        );
        t.control(2, [112, 153 + extra, 88, 25], WS_TABSTOP.0, "保持关闭");
        t.control(
            1,
            [207, 153 + extra, 85, 25],
            WS_TABSTOP.0 | BS_DEFPUSHBUTTON as u32,
            "继续",
        );
        // SAFETY: aligned, complete DLGTEMPLATE and five items, with
        // NUL-terminated UTF-16 strings. The Vec outlives the modal loop.
        let result = unsafe {
            DialogBoxIndirectParamW(None, t.0.as_ptr().cast(), None, handler, LPARAM(init))
        };
        if (0..=3).contains(&result) {
            result as i32
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn eight_states_revoke_independently_and_never_restore() {
        for cloud in [false, true] {
            for bits in 0..4 {
                let mut c = Choices::interactive();
                let id = c.begin().unwrap();
                assert!(!c.allows_device());
                assert!(c.begin().is_none());
                c.finish(id, bits);
                assert_eq!(
                    c.status(cloud),
                    json!({"cloudPrivacy":cloud,"localPrivacy":bits&1==1,"device":bits&2==2,"pending":false})
                );
                assert_eq!(c.allows_device(), bits & 2 == 2);
                c.close("device");
                c.finish(id, 3);
                assert!(!c.allows_device());
                assert_eq!(c.privacy, bits & 1 == 1);
                c.close("all");
                assert!(!c.privacy && !c.device);
                assert!(Choices::default().begin().is_none());
            }
        }
    }
    #[test]
    fn revoke_while_pending_and_ignore_late_or_unrelated_answers() {
        let mut a = Choices::interactive();
        let mut b = Choices::interactive();
        let id = a.begin().unwrap();
        b.begin();
        b.finish(id, 3);
        assert!(!b.privacy && !b.device);
        a.close("localPrivacy");
        a.finish(id, 3);
        assert!(!a.privacy && a.device);
        let mut c = Choices::interactive();
        let id = c.begin().unwrap();
        c.pending = Some((id, Instant::now()));
        c.finish(id, 3);
        assert!(!c.device && !c.privacy);
    }
}
