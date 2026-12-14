use super::*;
use sha2::{Digest, Sha256};
use std::sync::atomic::Ordering;

fn seed(os: &Harness, p: &Profile) {
    let stored = StoredSession {
        nonce: random().unwrap(),
        session: Session {
            user: "member".into(),
            epoch: "0".into(),
            token: "test-canary".into(),
        },
    };
    os.written
        .lock()
        .unwrap()
        .insert(p.key("session"), json!(stored).to_string());
}

#[tokio::test]
async fn resume_only_once_and_never_after_failed_erasure() {
    for reason in ["logged_out", "revoked", "profile_updated"] {
        let (h, os) = fixture();
        let p = profile();
        seed(&os, &p);
        h.shutdown().unwrap();
        let resumed = Host::new(os.clone()).unwrap();
        assert_eq!(resumed.lock().snapshot()["authenticatedUserId"], "member");
        os.refuse_delete.store(true, Ordering::SeqCst);
        if reason == "profile_updated" {
            // Persist the requirement, then interrupt the vault write.
            *os.edit.lock().unwrap() = Some(Header("X-Gateway-Key".into(), "example".into()));
            let edit = message(
                &resumed,
                "openNativeSecretHeaderEditor",
                json!([1, "one", "git"]),
            );
            assert_eq!(resumed.execute(1, &edit).await, Err(STORE));
        } else {
            assert_eq!(resumed.revoke(1, reason), Err(STORE));
        }
        assert!(resumed.lock().session.is_none());
        assert!(os.read(&p.key("session")).unwrap().is_some());
        let cold = Host::new(os.clone()).unwrap();
        assert!(cold.lock().session.is_none());
        assert!(cold.api(1).unwrap().session.is_none());
        if reason == "profile_updated" {
            assert!(cold.lock().active().unwrap().has_custom_headers["git"]);
        }
        os.refuse_delete.store(false, Ordering::SeqCst);
        assert!(Host::new(os.clone()).unwrap().lock().session.is_none());
        assert!(os.read(&p.key("session")).unwrap().is_none());
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn logout_reaches_server_on_delete_failure_and_retries_only_revocation() {
    for failure in ["timeout", "401", "local"] {
        let (h, os, p, config, l) = tls_fixture(Duration::from_millis(450));
        h.update(1, p.clone(), "switched").unwrap();
        seed(&os, &p);
        h.lock().session =
            Some(serde_json::from_str(&os.read(&p.key("session")).unwrap().unwrap()).unwrap());
        os.refuse_delete.store(failure == "local", Ordering::SeqCst);
        let server = std::thread::spawn(move || {
            let attempts = if failure == "local" { 1 } else { 2 };
            for attempt in 0..attempts {
                let (socket, _) = l.accept().unwrap();
                let mut tls = rustls::StreamOwned::new(
                    rustls::ServerConnection::new(config.clone()).unwrap(),
                    socket,
                );
                let mut buf = Vec::new();
                while !buf.ends_with(b"\r\n\r\n") {
                    let mut b = [0];
                    tls.read_exact(&mut b).unwrap();
                    buf.push(b[0]);
                }
                let head = String::from_utf8(buf).unwrap().to_lowercase();
                assert!(head.starts_with("post /api/v1/auth/logout "));
                assert!(head.contains("authorization: bearer test-canary"));
                if failure == "timeout" && attempt == 0 {
                    std::thread::sleep(Duration::from_millis(550));
                    continue;
                }
                let status = if attempt == 0 && failure == "401" {
                    "401 Unauthorized"
                } else {
                    "200 OK"
                };
                let body = json!({"ok":true,"data":{"loggedOut":true}}).to_string();
                write!(
                    tls,
                    "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
                tls.flush().unwrap();
            }
        });
        let result = h.logout(2).await;
        assert_eq!(
            result,
            Err(if failure == "local" {
                STORE
            } else {
                "LOGOUT_UNCONFIRMED"
            })
        );
        assert!(h.api(3).unwrap().session.is_none());
        assert!(!h.lock().snapshot().to_string().contains("test-canary"));
        os.refuse_delete.store(false, Ordering::SeqCst);
        h.logout(3).await.unwrap();
        server.join().unwrap();
        assert!(h.lock().pending_logout.is_none());
        assert!(Host::new(os).unwrap().lock().session.is_none());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn delayed_repo_and_header_grants_cannot_cross_invalidation() {
    for reason in ["logged_out", "revoked", "switched", "roundtrip"] {
        let (h, os) = fixture();
        os.written.lock().unwrap().insert(
            profile().key("git"),
            json!(["X-Gateway-Key", "example"]).to_string(),
        );
        let open = message(&h, "openIsolatedRepoWindow", json!([7]));
        h.execute(7, &open).await.unwrap();
        assert!(os.live.load(Ordering::SeqCst));
        let (started, seen) = std::sync::mpsc::channel();
        let (go, wait) = std::sync::mpsc::channel();
        *os.pause_git.lock().unwrap() = Some((started, wait));
        let host = h.clone();
        let pending = tokio::spawn(async move { host.execute(7, &open).await });
        seen.recv_timeout(Duration::from_secs(3)).unwrap();
        if matches!(reason, "switched" | "roundtrip") {
            let mut other = profile();
            other.instance_id = "two".into();
            h.update(7, other, "switched").unwrap();
            if reason == "roundtrip" {
                h.update(8, profile(), "switched").unwrap();
            }
        } else {
            h.revoke(7, reason).unwrap();
        }
        go.send(()).unwrap();
        assert_eq!(pending.await.unwrap(), Err(CHANGED));
        assert!(!os.live.load(Ordering::SeqCst));
        assert_eq!(*os.opened.lock().unwrap(), vec![7]);
        assert_eq!(
            h.with_repo(7, |_, _| panic!("delivered stale header")),
            Err::<(), _>(CHANGED)
        );
        let current = h.lock().generation;
        assert!(h.with_repo(current, |_, _| Ok(())).is_err());
    }
}

#[tokio::test]
async fn gateway_requirements_survive_missing_and_unreadable_entries() {
    for service in ["auth", "git", "platform"] {
        let (h, os) = fixture();
        let p = profile();
        h.lock()
            .profiles
            .entries
            .get_mut("one")
            .unwrap()
            .has_custom_headers
            .insert(service.into(), true);
        for fault in [Some(p.key(service)), None] {
            *os.missing.lock().unwrap() = fault;
            let mut edited = profile();
            edited.has_custom_headers.insert(service.into(), false);
            assert_eq!(h.update(7, edited, "profile_updated"), Err(STORE));
            assert_eq!(
                h.execute(7, &message(&h, "switchInstance", json!(["one", 7])))
                    .await,
                Err(STORE)
            );
            assert!(h.lock().active().unwrap().has_custom_headers[service]);
            match service {
                "platform" => assert!(h.api(7).is_err()),
                "git" => assert!(h
                    .with_repo::<()>(7, |_, _| panic!("unprotected request"))
                    .is_err()),
                _ => assert!(h.login(7, "one").await.is_err()),
            }
        }
        let editor = message(
            &h,
            "openNativeSecretHeaderEditor",
            json!([7, "one", service]),
        );
        assert_eq!(h.execute(7, &editor).await.unwrap().0, 7);
        *os.edit.lock().unwrap() = Some(Header("".into(), "".into()));
        assert_eq!(h.execute(7, &editor).await.unwrap().0, 8);
        assert!(
            !Host::new(os.clone())
                .unwrap()
                .lock()
                .active()
                .unwrap()
                .has_custom_headers[service]
        );
        os.written.lock().unwrap().insert(
            p.key(service),
            json!(["X-Gateway-Key", "test-canary"]).to_string(),
        );
        let snap = h.update(8, p, "switched").unwrap();
        assert_eq!(snap["profile"]["hasCustomHeaders"][service], true);
        assert!(!snap.to_string().contains("test-canary"));
    }
}

#[test]
fn reserved_header_families_and_gateway_allowlist() {
    for k in [
        "x-InTerNal-PrOxY-SeCrEt",
        "X-Internal-Auth",
        "X_Forwarded_For",
        "X-Forwarded-Host",
        "X-Original-URL",
        "X-Rewrite-Url",
        "X-Real-IP",
        "X-HTTP-Method-Override",
        "x-Daydream-Client",
        "X-Proxy-Authorization",
        "X-Sec-Fetch-Site",
        "X-Accel-Redirect",
        "X-CSRF-Token",
        "Cookie2",
        "set-cookie",
        "sec-ch-ua",
        "Sec-WebSocket-Key",
        "Sec-Fetch-X",
        "Origin",
        "Referer",
        "User-Agent",
        "Via",
        "DNT",
        "Connection",
        "Host",
        "TE",
        "Trailer",
        "Transfer-Encoding",
        "Upgrade",
        "Authorization",
        "Proxy-Authenticate",
        "content-length",
        "Accept-Encoding",
        "Access-Control-Request-Method",
    ] {
        assert!(
            transport::valid_custom(&Header(k.into(), "x".into())).is_err(),
            "{k}"
        );
        let req:transport::Request=parse(json!({"method":"GET","path":"/api/v1/auth/me","expectedGeneration":7,"headers":{(k):"v"}})).unwrap();
        assert!(req.validate("https://app.example.test").is_err(), "{k}");
    }
    for name in ["X-Gateway-Key", "X-Access-Token", "x-api-key"] {
        transport::valid_custom(&Header(name.into(), "value".into())).unwrap();
    }
}

#[tokio::test]
async fn rejected_expired_cancelled_and_offline_shares_leave_no_event() {
    let (h, os) = fixture();
    for why in [
        "instance",
        "user",
        "invalid",
        "expired",
        "cancel",
        "offline",
        "generation",
    ] {
        let id = h.quarantine(7, "image/png", vec![1, 2, 3]).unwrap();
        let claim = |instance: &str, user: &str| {
            message(
                &h,
                "claimQuarantinedShareBytes",
                json!([id, instance, user, 7]),
            )
        };
        match why {
            "instance" => assert!(h.execute(7, &claim("two", "member")).await.is_err()),
            "user" => assert!(h.execute(7, &claim("one", "other")).await.is_err()),
            "invalid" => assert!(h
                .execute(
                    7,
                    &message(&h, "claimQuarantinedShareBytes", json!([id, null, null, 7]))
                )
                .await
                .is_err()),
            "expired" => {
                let mut s = h.lock();
                s.shares.get_mut(&id).unwrap().expires = now();
                s.prune();
            }
            "cancel" => {
                h.execute(7, &message(&h, "discardQuarantinedShare", json!([id, 7])))
                    .await
                    .unwrap();
            }
            "offline" => h.lock().clear_shares(),
            _ => {
                let m = json!({"id":"claim","method":"claimQuarantinedShareBytes","capToken":h.lock().cap,"args":[id,"one","member",6]});
                h.clone().dispatch(main_frame(), m.to_string()).await;
            }
        }
        assert!(h.lock().shares.is_empty());
        assert!(h.lock().queue.is_empty());
        assert!(h.execute(7, &claim("one", "member")).await.is_err());
        assert!(!os
            .events
            .lock()
            .unwrap()
            .iter()
            .any(|p| p.to_string().contains("bytesBase64")));
    }
}

#[tokio::test]
async fn blocked_share_cannot_outlive_its_session_or_deadline() {
    for reason in [
        "offline",
        "logout",
        "switch",
        "generation",
        "cancel",
        "destroy",
        "expiry",
        "user",
        "epoch",
        "inactive",
        "instance",
        "lost_at_handoff",
        "expired_during_copy",
    ] {
        let (h, os) = fixture();
        h.begin_share("old", 7, "image/png", 300_000).unwrap();
        assert!(h.begin_share("old", 7, "image/png", 300_000).is_err());
        let (release, blocked) = std::sync::mpsc::channel();
        let reader = h.clone();
        let clock = os.clone();
        let worker = std::thread::spawn(move || {
            blocked.recv_timeout(Duration::from_secs(5)).unwrap();
            reader.finish_share("old", || {
                if reason == "expired_during_copy" {
                    clock.elapsed.store(300_000, Ordering::SeqCst);
                }
                Ok(vec![1, 2, 3])
            })
        });
        match reason {
            "offline" => h.lock().clear_shares(),
            "logout" => {
                // Only exercise local invalidation here. No network response is required.
                let _ = tokio::time::timeout(Duration::from_millis(50), h.logout(7)).await;
            }
            "switch" => {
                let mut p = profile();
                p.instance_id = "two".into();
                h.update(7, p, "switched").unwrap();
            }
            "generation" => {
                h.lock().invalidate(&*os, "profile_updated");
            }
            "cancel" => {
                let m = message(&h, "discardQuarantinedShare", json!(["old", 7]));
                h.execute(7, &m).await.unwrap();
            }
            "destroy" => {
                let _ = h.shutdown();
            }
            "expiry" => {
                os.elapsed.store(300_000, Ordering::SeqCst);
                h.lock().prune();
            }
            "user" => h.lock().session.as_mut().unwrap().user = "other".into(),
            "epoch" => h.lock().session.as_mut().unwrap().epoch = "1".into(),
            "inactive" => h.lock().session = None,
            "instance" => h.lock().profiles.active = "two".into(),
            "lost_at_handoff" => os.offline.store(true, Ordering::SeqCst),
            _ => {}
        }
        if matches!(
            reason,
            "offline" | "logout" | "switch" | "generation" | "cancel" | "destroy" | "expiry"
        ) {
            assert!(h.lock().share_reads.is_empty());
            assert_eq!(*os.cancelled.lock().unwrap(), ["old"]);
        }
        let empty = || {
            let s = h.lock();
            assert!(s.queue.is_empty() && s.shares.is_empty(), "{reason}");
            assert!(os.events.lock().unwrap().is_empty());
        };
        empty();
        release.send(()).unwrap();
        assert!(worker.join().unwrap().is_err(), "{reason}");
        assert!(h.lock().share_reads.is_empty());
        assert!(h.finish_share("old", || panic!("second copy")).is_err());
        empty();
    }
}

#[tokio::test]
async fn share_deadline_is_not_renewed_at_eof() {
    let (h, os) = fixture();
    h.begin_share("late", 7, "image/png", 300_000).unwrap();
    os.elapsed.store(299_500, Ordering::SeqCst);
    let before = now();
    h.finish_share("late", || Ok(vec![1])).unwrap();
    assert!(h.lock().shares["late"].expires <= before + 2);
    assert_eq!(h.lock().queue.len(), 1);
    os.elapsed.store(300_000, Ordering::SeqCst);
    h.lock().prune();
    assert!(h.lock().queue.is_empty());
    assert!(h.lock().shares.is_empty());
    assert!(h.finish_share("late", || panic!("expired copy")).is_err());
    h.begin_share("fresh", 7, "image/png", 600_000).unwrap();
    h.finish_share("fresh", || Ok(vec![2])).unwrap();
    assert!(h
        .finish_share("fresh", || panic!("duplicate copy"))
        .is_err());
    let claim = message(
        &h,
        "claimQuarantinedShareBytes",
        json!(["fresh", "one", "member", 7]),
    );
    assert_eq!(h.execute(7, &claim).await.unwrap().1["bytesBase64"], "Ag==");
    assert!(h.execute(7, &claim).await.is_err());
    assert!(h.finish_share("fresh", || panic!("claimed copy")).is_err());
    assert!(h.lock().queue.is_empty());
}

#[tokio::test]
async fn idle_read_is_cancelled_without_another_request() {
    let (h, os) = fixture();
    h.begin_share("blocked", 7, "image/png", 25).unwrap();
    tokio::time::timeout(Duration::from_secs(2), async {
        while os.cancelled.lock().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap();
    assert!(h.finish_share("blocked", || panic!("stale read")).is_err());
    let s = h.lock();
    assert!(s.share_reads.is_empty() && s.shares.is_empty() && s.queue.is_empty());
}

#[tokio::test]
async fn subscription_handles_are_bound_to_their_generation() {
    let (h, os) = fixture();
    let subscribe = |g| message(&h, "subscribeHostEvents", json!([g]));
    let first = h.execute(7, &subscribe(7)).await.unwrap().1;
    h.revoke(7, "revoked").unwrap();
    h.update(8, profile(), "switched").unwrap();
    assert_eq!(h.execute(8, &subscribe(8)).await, Err(CHANGED));
    let latest = h.execute(9, &subscribe(9)).await.unwrap().1;
    let old = message(
        &h,
        "unsubscribeHostEvents",
        json!([first["subscriptionId"], 7]),
    );
    assert_eq!(h.execute(7, &old).await, Err(CHANGED));
    assert_eq!(
        json!(h.lock().subscriptions),
        json!([latest["subscriptionId"]])
    );
    h.lock().emit(
        &*os,
        json!({"kind":"chat_ws_closed","generation":9,"socketId":"s"}),
    );
    assert_eq!(
        os.events.lock().unwrap().last().unwrap()["subscriptionId"],
        latest["subscriptionId"]
    );
}

#[tokio::test]
async fn changed_address_reads_only_new_keys_and_keeps_unchanged_requirements() {
    let (h, os) = fixture();
    let old = profile();
    os.written.lock().unwrap().insert(
        old.key("git"),
        json!(["X-Gateway-Key", "old-git"]).to_string(),
    );
    let snap = h.update(7, old.clone(), "profile_updated").unwrap();
    assert_eq!(snap["profile"]["hasCustomHeaders"]["git"], true);
    assert_eq!(snap["profile"]["hasCustomHeaders"]["platform"], false);
    let mut unchanged = old.clone();
    unchanged.has_custom_headers.insert("git".into(), false);
    let snap = h.update(8, unchanged, "profile_updated").unwrap();
    assert_eq!(snap["profile"]["hasCustomHeaders"]["git"], true);
    assert_eq!(h.header(&old, "git").unwrap().unwrap().1, "old-git");

    seed(&os, &old);
    let mut moved = old.clone();
    moved.services.git_origin = "https://git2.example.test".into();
    moved.has_custom_headers.insert("git".into(), false);
    os.written.lock().unwrap().insert(
        moved.key("git"),
        json!(["X-Gateway-Key", "new-git"]).to_string(),
    );
    let stale = StoredSession {
        nonce: random().unwrap(),
        session: Session {
            user: "member".into(),
            epoch: "0".into(),
            token: "stale-canary".into(),
        },
    };
    os.written
        .lock()
        .unwrap()
        .insert(moved.key("session"), json!(stale).to_string());
    let snap = h.update(9, moved.clone(), "profile_updated").unwrap();
    assert_eq!(snap["connectionGeneration"], 10);
    assert_eq!(snap["profile"]["hasCustomHeaders"]["git"], true);
    assert_eq!(snap["profile"]["hasCustomHeaders"]["platform"], false);
    assert_eq!(snap["profile"]["hasCustomHeaders"]["auth"], false);
    assert_eq!(h.header(&moved, "git").unwrap().unwrap().1, "new-git");
    assert!(h.header(&moved, "platform").unwrap().is_none());
    assert!(h.header(&moved, "auth").unwrap().is_none());
    assert!(h.lock().session.is_none());
    assert!(os.read(&old.key("session")).unwrap().is_none());
    assert!(os.read(&moved.key("session")).unwrap().is_none());
    assert_eq!(h.header(&old, "git").unwrap().unwrap().1, "old-git");
    assert!(!json!(snap).to_string().contains("stale-canary"));

    let mut moved_again = moved.clone();
    moved_again.services.platform_origin = "https://app2.example.test".into();
    moved_again.has_custom_headers.insert("git".into(), true);
    let snap = h.update(10, moved_again, "profile_updated").unwrap();
    assert_eq!(snap["connectionGeneration"], 11);
    for service in ["platform", "auth", "git"] {
        assert_eq!(snap["profile"]["hasCustomHeaders"][service], false);
    }
}

#[tokio::test]
async fn same_address_role_keys_are_isolated() {
    let (h, os) = fixture();
    let p = profile();
    assert_ne!(p.key("platform"), p.key("auth"));
    assert_ne!(p.key("auth"), p.key("git"));
    assert_ne!(p.key("platform"), p.key("git"));
    for service in ["platform", "auth", "git"] {
        assert!(p.key(service).ends_with(&format!("-{service}")));
        os.written.lock().unwrap().insert(
            p.key(service),
            json!(["X-Gateway-Key", format!("value-{service}")]).to_string(),
        );
    }
    let snap = h.update(7, p.clone(), "profile_updated").unwrap();
    let active = h.lock().active().unwrap().clone();
    for service in ["platform", "auth", "git"] {
        assert_eq!(snap["profile"]["hasCustomHeaders"][service], true);
        assert_eq!(
            h.header(&active, service).unwrap().unwrap().1,
            format!("value-{service}")
        );
    }
    *os.edit.lock().unwrap() = Some(Header("".into(), "".into()));
    let editor = message(
        &h,
        "openNativeSecretHeaderEditor",
        json!([8, "one", "git"]),
    );
    let snap = h.execute(8, &editor).await.unwrap().1;
    assert_eq!(snap["connectionGeneration"], 9);
    assert_eq!(snap["profile"]["hasCustomHeaders"]["git"], false);
    assert_eq!(snap["profile"]["hasCustomHeaders"]["platform"], true);
    assert_eq!(snap["profile"]["hasCustomHeaders"]["auth"], true);
    assert!(os.read(&p.key("git")).unwrap().is_none());
    let active = h.lock().active().unwrap().clone();
    assert!(h.header(&active, "git").unwrap().is_none());
    assert_eq!(
        h.header(&active, "platform").unwrap().unwrap().1,
        "value-platform"
    );
    assert_eq!(
        h.header(&active, "auth").unwrap().unwrap().1,
        "value-auth"
    );
}

#[test]
fn profile_keys_keep_legacy_format_and_disambiguate_pipe_fields() {
    let p = profile();
    let legacy = format!(
        "{}|{}|{}|{}|{}",
        p.instance_id,
        p.services.platform_origin,
        p.services.git_origin,
        p.services.auth_origin,
        p.oidc_issuer_url
    );
    for service in ["platform", "auth", "git", "session"] {
        assert_eq!(
            p.key(service),
            format!("{:x}-{service}", Sha256::digest(legacy.as_bytes()))
        );
    }
    let mut a = profile();
    a.services.platform_origin = "https://a.example.test|https://b.example.test".into();
    a.services.git_origin = "https://c.example.test".into();
    a.services.auth_origin = "https://d.example.test".into();
    a.oidc_issuer_url = "https://e.example.test/auth/v1/".into();
    let mut b = a.clone();
    b.services.platform_origin = "https://a.example.test".into();
    b.services.git_origin = "https://b.example.test|https://c.example.test".into();
    let joined = |v: &Profile| {
        format!(
            "{}|{}|{}|{}|{}",
            v.instance_id,
            v.services.platform_origin,
            v.services.git_origin,
            v.services.auth_origin,
            v.oidc_issuer_url
        )
    };
    assert_eq!(joined(&a), joined(&b));
    let legacy_hash = format!("{:x}", Sha256::digest(joined(&a).as_bytes()));
    for service in ["platform", "auth", "git", "session"] {
        assert_ne!(a.key(service), b.key(service));
        assert_ne!(a.key(service), format!("{legacy_hash}-{service}"));
        assert_ne!(b.key(service), format!("{legacy_hash}-{service}"));
    }
    let mut c = profile();
    c.instance_id = "one|https://a.example.test".into();
    c.services.platform_origin = "https://b.example.test".into();
    c.services.git_origin = "https://c.example.test".into();
    c.services.auth_origin = "https://d.example.test".into();
    c.oidc_issuer_url = "https://e.example.test/auth/v1/".into();
    let d = a.clone();
    assert_eq!(joined(&c), joined(&d));
    assert_ne!(c.key("git"), d.key("git"));
    assert_ne!(c.key("session"), d.key("session"));
}
