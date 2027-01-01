//! A confirmed route belongs to one product entry. Account headers are
//! attached only after checking the complete destination, never as defaults.
use super::*;
use axum::http::Method;
use reqwest::RequestBuilder;

#[derive(Clone)]
pub(crate) struct AccountHttp {
    client: reqwest::Client,
    entry: Arc<str>,
    headers: Arc<HeaderMap>,
}

impl AccountHttp {
    pub(super) fn new(
        entry: &str,
        builder: reqwest::ClientBuilder,
        headers: HeaderMap,
    ) -> Outcome<Self> {
        let client = builder
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .build()
            .map_err(|_| bad())?;
        Ok(Self {
            client,
            entry: entry.into(),
            headers: Arc::new(headers),
        })
    }

    pub(super) fn get(&self, target: String) -> RequestBuilder {
        self.request(Method::GET, target)
    }

    pub(super) fn post(&self, target: String) -> RequestBuilder {
        self.request(Method::POST, target)
    }

    pub(super) fn request(&self, method: Method, target: String) -> RequestBuilder {
        let path = target
            .strip_prefix(self.entry.as_ref())
            .and_then(|s| s.strip_prefix("/client/"))
            .unwrap_or_default();
        let permitted = match method {
            Method::GET => matches!(path, "info" | "callback" | "forge-ui" | "forge-socket"),
            Method::POST => matches!(
                path,
                "login"
                    | "logout"
                    | "native-summary"
                    | "native-confirm"
                    | "native-callback"
                    | "identity"
                    | "privacy"
                    | "rpc"
                    | "forge-ui"
                    | "git"
            ),
            Method::DELETE => path == "forge-ui",
            _ => false,
        };
        if !permitted {
            // Keep a failed builder. No redirect, fallback destination, or
            // accidental valid request without the required account headers.
            return self.client.request(method, "");
        }
        let mut fields = (*self.headers).clone();
        if !matches!(path, "info" | "login") {
            // Authenticated requests explicitly combine the route Cookie
            // with the one applicable product credential.
            fields.remove(header::COOKIE);
        }
        self.client.request(method, target).headers(fields)
    }

    #[cfg(test)]
    pub(crate) fn fixture(entry: &str) -> Self {
        Self::new(
            entry,
            reqwest::Client::builder().no_proxy(),
            HeaderMap::new(),
        )
        .unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credentials_are_confined_to_the_confirmed_endpoint() {
        let entry = "https://studio.example.test:9443";
        let mut fields = HeaderMap::new();
        for (name, value) in [("cookie", "route=one"), ("x-route", "one")] {
            let mut v = HeaderValue::from_static(value);
            v.set_sensitive(true);
            fields.insert(name, v);
        }
        let http = AccountHttp::new(entry, reqwest::Client::builder().no_proxy(), fields).unwrap();
        for path in [
            "https://studio.example.test/client/rpc",
            "https://studio.example.test:9443@other.example.test/client/rpc",
            "https://other.example.test:9443/client/rpc",
            "https://studio.example.test:9443/client/rpc/../login",
            "https://studio.example.test:9443/client/identity?target=elsewhere",
            "https://studio.example.test:9443/private/status",
        ] {
            assert!(http.post(path.to_owned()).build().is_err());
        }
        let info = http.get(format!("{entry}/client/info")).build().unwrap();
        assert_eq!(info.headers()[header::COOKIE], "route=one");
        let rpc = http
            .post(format!("{entry}/client/rpc"))
            .header(
                header::COOKIE,
                combine("route=one; ", "account=ok").unwrap(),
            )
            .build()
            .unwrap();
        assert!(rpc.headers()["x-route"].is_sensitive());
        assert_eq!(rpc.headers().get_all(header::COOKIE).iter().count(), 1);
        assert_eq!(rpc.headers()[header::COOKIE], "route=one; account=ok");
    }
}
