//! A browser can keep session cookies after its last hotel tab disappears.
//! Page activity can only shorten a non-persistent login. It never extends the
//! hotel's expiry, restores a visit or grants access to a business operation.
use super::*;
use std::sync::Weak;
use tokio::sync::watch;

const REFRESH: Duration = Duration::from_secs(10);
const SILENCE: Duration = Duration::from_secs(180);
const MAX_PAGES: usize = 256;

struct Pages {
    until: Instant,
    live: BTreeMap<Uuid, Instant>,
    // A delayed heartbeat must not reopen a document that has already left.
    retired: BTreeMap<Uuid, Instant>,
}

impl Pages {
    fn new(at: Instant) -> Self {
        Self {
            until: at + SILENCE,
            live: BTreeMap::new(),
            retired: BTreeMap::new(),
        }
    }

    fn report(&mut self, page: Uuid, closing: bool, at: Instant) -> Res<()> {
        if at >= self.until {
            return Err(EXPIRED);
        }
        self.live.retain(|_, deadline| *deadline > at);
        self.retired.retain(|_, deadline| *deadline > at);
        if self.retired.contains_key(&page) {
            return if closing { Ok(()) } else { Err(CHANGED) };
        }
        if !self.live.contains_key(&page) && self.live.len() + self.retired.len() >= MAX_PAGES {
            return Err(LIMIT);
        }
        if closing {
            self.live.remove(&page);
            self.retired.insert(page, at + SILENCE);
            // Closing a second time, or receiving an out-of-order close, can
            // never postpone an already scheduled clean-up.
            self.until = self.live.values().max().copied()
                .unwrap_or_else(|| self.until.min(at + REFRESH));
        } else {
            self.until = at + SILENCE;
            self.live.insert(page, self.until);
        }
        Ok(())
    }
}

pub(in crate::client) struct Windows {
    site: Weak<Site>,
    pages: Pages,
    timer: watch::Sender<Instant>,
}

impl Windows {
    pub(in crate::client) fn start(site: &Shared, id: String, context: Uuid) -> Self {
        let pages = Pages::new(Instant::now());
        let (timer, mut changes) = watch::channel(pages.until);
        let owner = Arc::downgrade(site);
        // One timer per transient login. Removing or rotating the browser
        // drops the sender, so an old timer cannot retire its successor.
        tokio::spawn(async move {
            loop {
                let until = *changes.borrow_and_update();
                match tokio::time::timeout_at(until.into(), changes.changed()).await {
                    Ok(Ok(())) => continue,
                    Ok(Err(_)) => return,
                    Err(_) => {}
                }
                let Some(site) = owner.upgrade() else { return };
                let mut sessions = site.sessions.lock().unwrap();
                let Some(browser) = sessions.get_mut(&id) else { return };
                if browser.context != context { return; }
                // Recheck the actual deadline under the same lock as renewals.
                if !browser.expire() {
                    sessions.remove(&id);
                    return;
                }
                if browser.windows.is_none() { return; }
            }
        });
        Self { site: Arc::downgrade(site), pages, timer }
    }

    pub(in crate::client) fn expired_site(&self) -> Option<Shared> {
        if Instant::now() >= self.pages.until { self.site.upgrade() } else { None }
    }
}

pub(in crate::client) fn update(
    browser: &mut Browser, site: &Shared, headers: &HeaderMap, value: &Value,
) -> Res<Response> {
    if !browser.web || !browser.expire() { return Err(EXPIRED); }
    browser.guard(headers)?;
    if ["origin", "x-daydream"].iter().any(|key| headers.get_all(*key).iter().count() != 1) {
        return Err(CHANGED);
    }
    let access = browser.active.as_ref().and_then(|a| a.auth.web_access.as_ref()).ok_or(CHANGED)?;
    if !access.current(site, headers) { return Err(EXPIRED); }
    let windows = browser.windows.as_mut().ok_or(CHANGED)?;
    let invalid = || Fault(400, "INVALID_COMMAND");
    let page = hotel::id(value, "page")?;
    let closing = value["closing"].as_bool().ok_or_else(invalid)?;
    if page.is_nil() || value.as_object().is_none_or(|fields| fields.len() != 3) {
        return Err(invalid());
    }
    windows.pages.report(page, closing, Instant::now())?;
    windows.timer.send_replace(windows.pages.until);
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn last_tab_leaves_but_a_reload_can_replace_it() {
        let t = Instant::now();
        let mut pages = Pages::new(t);
        let a = Uuid::new_v4();
        let b = Uuid::new_v4();
        pages.report(a, false, t).unwrap();
        pages.report(b, false, t).unwrap();
        pages.report(a, true, t).unwrap();
        assert_eq!(pages.until, t + SILENCE);
        let later = t + REFRESH;
        pages.report(b, false, later).unwrap();
        pages.report(b, true, later).unwrap();
        assert_eq!(pages.until, later + REFRESH);
        assert!(pages.report(b, false, later).is_err());
        pages.report(b, true, later + Duration::from_secs(1)).unwrap();
        assert_eq!(pages.until, later + REFRESH);
        let next = later + REFRESH - Duration::from_millis(1);
        pages.report(Uuid::new_v4(), false, next).unwrap();
        assert_eq!(pages.until, next + SILENCE);
    }

    #[test]
    fn close_before_first_heartbeat_cannot_revive_an_old_page() {
        let t = Instant::now();
        let page = Uuid::new_v4();
        let mut pages = Pages::new(t);
        pages.report(page, true, t).unwrap();
        assert!(pages.report(page, false, t).is_err());
        assert!(pages.report(Uuid::new_v4(), false, t + REFRESH).is_err());
    }

    #[test]
    fn a_crashed_page_is_bounded_even_without_an_unload_event() {
        let t = Instant::now();
        let mut pages = Pages::new(t);
        let page = Uuid::new_v4();
        assert!(pages.report(page, false, t + SILENCE).is_err());
        let mut pages = Pages::new(t);
        pages.report(page, false, t).unwrap();
        let later = t + Duration::from_secs(60);
        let b = Uuid::new_v4();
        pages.report(b, false, later).unwrap();
        pages.report(b, true, later).unwrap();
        assert_eq!(pages.until, t + SILENCE);
        assert!(pages.report(page, false, t + SILENCE).is_err());
    }

    #[test]
    fn page_limit_still_allows_an_existing_page_to_close() {
        let t = Instant::now();
        let mut pages = Pages::new(t);
        let page = Uuid::new_v4();
        pages.report(page, false, t).unwrap();
        for _ in 1..MAX_PAGES {
            pages.report(Uuid::new_v4(), true, t).unwrap();
        }
        assert!(pages.report(Uuid::new_v4(), false, t).is_err());
        pages.report(page, false, t).unwrap();
        pages.report(page, true, t).unwrap();
        assert_eq!(pages.until, t + REFRESH);
    }
}
