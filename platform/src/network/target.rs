//! Shared by the hotel policy evaluator and the native sender.
//! Only one exact, credential-free endpoint is valid for a lease.
use std::net::IpAddr;
use url::{Host, Url};

pub(crate) fn zone(ip: IpAddr) -> Option<&'static str> {
    if ip.is_loopback() {
        return Some("netLocal");
    }
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            if v.is_private() {
                return Some("netLan");
            }
            if a == 0
                || a >= 224
                || v.is_link_local()
                || v.is_documentation()
                || matches!(
                    (a, b, c),
                    (100, 64..=127, _) | (192, 0, 0) | (192, 88, 99) | (198, 18..=19, _)
                )
            {
                return None;
            }
        }
        IpAddr::V6(v) => {
            let [a, b, ..] = v.segments();
            if a & 0xfe00 == 0xfc00 {
                return Some("netLan");
            }
            if a & 0xe000 != 0x2000
                || matches!(
                    (a, b),
                    (0x2001, 0..=0x01ff | 0x0db8) | (0x2002, _) | (0x3fff, 0..=0x0fff)
                )
            {
                return None;
            }
        }
    }
    Some("netPublic")
}
pub(crate) fn address(input: &str, socket: bool) -> Option<(Url, &'static str)> {
    if input.len() > 512
        || !input.is_ascii()
        || input.contains(['%', '@', '\\', '?', '#'])
        || input.split('/').any(|s| s == "." || s == "..")
        || input.bytes().any(|x| !x.is_ascii_graphic())
    {
        return None;
    }
    let u = Url::parse(input).ok()?;
    if (!socket && !matches!(u.scheme(), "http" | "https"))
        || (socket && !matches!(u.scheme(), "ws" | "wss"))
        || u.port_or_known_default()? == 0
        || !u.username().is_empty()
        || u.password().is_some()
        || u.fragment().is_some()
        || u.query().is_some()
        || u.path().contains("//")
        || !u
            .path()
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"/_-.".contains(&c))
        || (!input.eq(u.as_str()) && format!("{input}/") != u.as_str())
    {
        return None;
    }
    let scope = match u.host()? {
        Host::Ipv4(ip) => zone(ip.into())?,
        Host::Ipv6(ip) => zone(ip.into())?,
        Host::Domain(domain) => {
            if !domain.contains('.')
                || domain.ends_with('.')
                || domain.ends_with(".local")
                || domain.ends_with(".localhost")
                || domain.ends_with(".internal")
                || !domain.split('.').all(|l| {
                    !l.is_empty()
                        && l.len() <= 63
                        && !l.starts_with('-')
                        && !l.ends_with('-')
                        && l.bytes().all(|x| x.is_ascii_alphanumeric() || x == b'-')
                })
            {
                return None;
            }
            // No local DNS target: private endpoints require an explicit
            // literal address chosen by the traveler.
            "netPublic"
        }
    };
    if scope != "netPublic"
        && matches!(
            u.path().split('/').nth(1)?.to_ascii_lowercase().as_str(),
            "native"
                | "client"
                | "identity"
                | "admin"
                | "v2"
                | "automation"
                | ".well-known"
                | "oauth"
                | "auth"
                | "login"
                | "agent"
                | "private"
                | "_ddh"
                | "git"
                | ".daydream-community"
                | "health"
                | "ready"
                | "legal"
        )
    {
        return None;
    }
    Some((u, scope))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn exact_target_and_zones() {
        for url in [
            "http://host.local/v1",
            "https://name@host.test/",
            "https://host.test/?token=x",
            "https://host.test/a/../b",
            "http://0.0.0.0/",
            "http://169.254.169.254/",
            "http://[::ffff:127.0.0.1]/",
            "https://host.test/a%2Fb",
            "http://127.0.0.1/client/rpc",
            "http://127.0.0.1/_ddh/start/x",
            "http://127.0.0.1/private/grant",
            "http://127.0.0.1/agent/v1",
            "http://127.0.0.1/git/repo",
            "http://127.0.0.1/.daydream-community",
            "http://127.0.0.1/health",
            "http://127.0.0.1/ready",
            "http://127.0.0.1/legal/abc",
            "https://192.168.1.5/_ddh/privacy/1",
            "https://host.test:0/",
            "ws://site.test/",
        ] {
            assert!(address(url, false).is_none(), "{url}");
        }
        for (u, k) in [
            ("http://127.0.0.1:3387/hello", "netLocal"),
            ("http://[::1]/", "netLocal"),
            ("https://192.168.7.3/", "netLan"),
            ("https://[fd12:34::1]/", "netLan"),
            ("https://service.example/data", "netPublic"),
        ] {
            assert_eq!(address(u, false).unwrap().1, k);
        }
        assert!(address("wss://host.example/events", true).is_some());
        assert!(address("https://host.example/events", true).is_none());
    }
}
