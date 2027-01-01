use super::*;
fn device_pair() -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[31; 32]).unwrap()
}
fn id() -> String {
    Uuid::new_v4().to_string()
}
fn ticket() -> Ticket {
    let key = base64::engine::general_purpose::STANDARD.encode(
        [
            b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20".as_slice(),
            &[32; 32],
        ]
        .concat(),
    );
    serde_json::from_value(
        json!({"instance":id(),"actor":id(),"package":id(),"action":"backup","generation":id(),
        "expiresAt":now()+60,"ticket":B64.encode([11;32]),"identity":key,"hostKey":key,
        "device":B64.encode(device_pair().public_key()),"authority":B64.encode([19;32]),
        "host":"backup.example","port":22,"gateway":5440,"user":"transfer"}),
    )
    .unwrap()
}
#[test]
fn strict_ticket_checks_device_account_lifetime_and_arguments() {
    let mut t = ticket();
    let owner = (t.instance.clone(), t.actor.clone());
    let key = device_pair();
    assert_eq!(t.validate(&key, None), Err(DENIED));
    assert_eq!(t.validate(&key, Some(&owner)), Ok(()));
    assert_eq!(
        t.validate(&key, Some(&(id(), t.actor.clone()))),
        Err(DENIED)
    );
    assert!(!t.summary().unwrap().to_string().contains(&t.ticket));
    t.expires_at = now();
    assert_eq!(t.validate(&key, Some(&owner)), Err(EXPIRED));
    t.expires_at += 60;
    for bad in [
        "test\nHost *",
        "-oProxyCommand=bad",
        "a@foo",
        "host:9",
        "foo/bar",
        "127.0.0.1 -L 9",
    ] {
        t.host = bad.into();
        assert!(t.validate(&key, Some(&owner)).is_err());
    }
    t.host = "localhost".into();
    t.action = "restore".into();
    assert!(t.validate(&key, None).is_err());
    t.target = Some(id());
    assert!(t.validate(&key, None).is_ok());
    t.device = B64.encode([55; 32]);
    assert!(t.validate(&key, None).is_err());
}
#[test]
fn only_signed_safe_names_and_lengths_are_accepted() {
    let pair = device_pair();
    let payload = vec![55; 100];
    let key = hash(&payload);
    let mut v = json!({"format":"daydream.transfer/1","instance":id(),"package":id(),"started":now(),"version":env!("CARGO_PKG_VERSION"),
        "revision":"local","channel":"local","checkpoints":5,"oldest":null,"newest":null,"catalog":[key],"blocks":{key.clone():100}});
    let sign = |v: Value| {
        let index: Index = serde_json::from_value(v).unwrap();
        let message = [
            b"daydream/transfer/index/1\n".as_slice(),
            &serde_json::to_vec(&index).unwrap(),
        ]
        .concat();
        serde_json::to_vec(&json!({"index":index,"signature":B64.encode(pair.sign(&message))}))
            .unwrap()
    };
    let raw = sign(v.clone());
    assert_eq!(
        Index::parse(&raw, pair.public_key().as_ref())
            .unwrap()
            .size(),
        100
    );
    assert!(Index::parse(&raw, &[1; 32]).is_err());
    v["blocks"][&key] = json!(BLOCK_LIMIT + 1);
    assert!(Index::parse(&sign(v.clone()), pair.public_key().as_ref()).is_err());
    v["blocks"] = json!({"../target":100});
    v["catalog"] = json!(["../target"]);
    assert!(Index::parse(&sign(v), pair.public_key().as_ref()).is_err());
}
#[tokio::test]
#[ignore = "spawned by transfer/check.mjs with ephemeral loopback SSH server"]
async fn ssh_fixture() {
    use crate::{Access, Local};
    assert_eq!(
        std::env::var("TRANSFER_TEST_DISPOSABLE").unwrap(),
        "isolated"
    );
    let root = PathBuf::from(std::env::var_os("DDH_SSH_FIXTURE").unwrap());
    assert_eq!(
        root.parent().unwrap().canonicalize().unwrap(),
        std::env::temp_dir().canonicalize().unwrap()
    );
    assert!(
        root.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("transfer-")
    );
    let mut t: Ticket =
        serde_json::from_slice(&read(&root.join("ssh-test.json"), 16384).unwrap()).unwrap();
    let key = || {
        Ed25519KeyPair::from_pkcs8_maybe_unchecked(
            &read(&root.join("device-test.pk8"), 512).unwrap(),
        )
        .unwrap()
    };
    let restore = t.action == "restore";
    let owner = (!restore).then(|| (t.instance.clone(), t.actor.clone()));
    t.validate(&key(), owner.as_ref()).unwrap();
    let clean = || {
        for entry in fs::read_dir(&root).unwrap() {
            let name = entry.unwrap().file_name();
            assert!(!valid_id(&name.to_string_lossy()), "stale SSH directory");
        }
    };
    let client = root.join("ssh-test-key");
    let authority = t.host_key.clone();
    t.host_key = t.identity.clone();
    {
        let mut wrong = Link::open_at(&t, key(), &root, Some(&client))
            .await
            .unwrap();
        assert!(
            wrong.status(false).await.is_err(),
            "wrong host key accepted"
        );
    }
    clean();
    t.host_key = authority;
    let local = Arc::new(Local {
        access: Mutex::new(Access::new("test")),
        port: 1,
        product: "admin".to_owned(),
        connection: tokio::sync::Mutex::new(None),
    });
    let p = panel(&local, owner).unwrap();
    let mut conn = Link::open_at(&t, key(), &root, Some(&client))
        .await
        .unwrap();
    let status = conn.status(false).await.unwrap();
    assert_eq!(status["phase"], "waiting");
    // Abort after the authenticated request. The same generation can resume
    // over a fresh direct channel without issuing a second backup.
    if !restore {
        conn.status(true).await.unwrap();
    }
    drop(conn);
    let mut conn = Link::open_at(&t, key(), &root, Some(&client))
        .await
        .unwrap();
    let folder = root.join("native-saved");
    if !restore {
        fs::create_dir(&folder).unwrap();
    }
    // Optional for large disposable packages. Interrupt after the first
    // acknowledged block, explicitly reconnect or revoke on the control link.
    if let Ok(mode) = std::env::var("DDH_SSH_INTERRUPT") {
        let already_saved = folder.join(&t.package).exists();
        let cancel = match mode.as_str() {
            "pause" => false,
            "cancel" => true,
            _ => panic!("unsupported SSH test mode"),
        };
        let state = conn.status(false).await.unwrap();
        p.begin().unwrap();
        let transfer = async {
            if restore {
                job::restore(&t, &p, &mut conn, &root.join("export"), state).await
            } else {
                job::backup(&t, &p, &mut conn, &folder, state).await
            }
        };
        let interrupt = async {
            loop {
                tokio::time::sleep(Duration::from_millis(5)).await;
                let status = p.status().unwrap();
                if matches!(status["phase"].as_str(), Some("uploading" | "downloading"))
                    && status["done"]
                        .as_u64()
                        .is_some_and(|n| n > 0 && n < status["total"].as_u64().unwrap())
                {
                    assert!(!status.to_string().contains(&t.ticket));
                    dispatch(
                        p.clone(),
                        json!({"action":if cancel {"cancel"} else {"pause"}}),
                    )
                    .await
                    .unwrap();
                    break;
                }
            }
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(120), async {
            tokio::join!(transfer, interrupt)
        })
        .await
        .unwrap();
        p.stop();
        assert_eq!(folder.join(&t.package).exists(), already_saved);
        if cancel {
            assert_eq!(result, Err(CANCELLED));
            conn.revoke().await.unwrap();
            assert!(conn.status(false).await.is_err());
            drop(conn);
            clean();
            return;
        }
        assert_eq!(result, Err("PAUSED"));
        drop(conn);
        p.control.store(ACTIVE, Ordering::Release);
        conn = Link::open_at(&t, key(), &root, Some(&client))
            .await
            .unwrap();
    }
    let state = conn.status(false).await.unwrap();
    if restore {
        let output = job::restore(&t, &p, &mut conn, &root.join("export"), state)
            .await
            .unwrap();
        assert_eq!(output["phase"], "quarantined");
    } else {
        p.control.store(PAUSE, Ordering::SeqCst);
        assert_eq!(
            job::backup(&t, &p, &mut conn, &folder, state).await,
            Err("PAUSED")
        );
        assert!(!folder.join(&t.package).exists());
        p.control.store(ACTIVE, Ordering::SeqCst);
        let state = conn.status(false).await.unwrap();
        let output = job::backup(&t, &p, &mut conn, &folder, state)
            .await
            .unwrap();
        assert_eq!(output["phase"], "saved");
        let history = history(&folder, &t.authority().unwrap(), &t.instance).unwrap();
        assert_eq!(history.len(), 1);
        let points: u64 = std::env::var("DDH_SSH_EXPECTED_POINTS")
            .expect("source checkpoint inventory")
            .parse()
            .unwrap();
        assert!(points >= 6);
        assert_eq!(history[0]["checkpoints"], points);
    }
    drop(conn);
    clean();
}
