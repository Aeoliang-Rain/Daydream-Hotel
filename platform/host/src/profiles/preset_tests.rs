//! Windows account-store round trip. No browser, user account or network service is used.
use super::*;
use crate::choices::{Choices, HandshakeResolution, LocalLoginDecision};
use crate::login_policy::{AccountRetention, LoginPreset};
use std::{env, os::windows::process::CommandExt, process::Command};

const PRODUCT: &str = "traveler";
const PHASE: &str = "DAYDREAM_TEST_PROFILE_PHASE";

// Each local confirmation receives an opaque in-memory test ID, never a
// credential from a running client. Only the normal store writer persists it.
fn confirm(wire: &str, allow: bool) -> Option<(Retention, String)> {
    let mut requested = AccountRetention::for_preset(LoginPreset::Personal);
    if wire == "custom" {
        requested.auto_login = false;
        requested.background_online = false;
    }
    let (preset, retention) = choices::effective_staged_retention(Some(wire), requested);
    let op = Uuid::new_v4();
    let id = Uuid::new_v4().to_string();
    let mut dialog = Choices::stage_handshake(
        op,
        PRODUCT,
        id.clone(),
        preset,
        retention,
        Default::default(),
        100,
        60,
    )
    .unwrap();
    assert_eq!(dialog.begin(), Some(op));
    let staged = dialog.staged_request(String::new());
    let decision = allow.then_some(LocalLoginDecision {
        retention: staged.retention,
        local_allowed: staged.local_allowed,
    });
    match dialog.complete_staged_decision(op, decision, 101) {
        HandshakeResolution::RolledBack {
            cloud_session_to_revoke,
            reason,
        } => {
            assert!(!allow && cloud_session_to_revoke.as_ref() == Some(&id));
            assert_eq!(reason, "LOCAL_CONFIRM_CANCELLED");
            None
        }
        HandshakeResolution::Confirmed { policy } => {
            assert!(allow);
            Some((policy.retention.into(), id))
        }
        _ => panic!("missing local decision"),
    }
}

fn route() -> Route {
    Route {
        entry: "https://sample.invalid".into(),
        proxy: String::new(),
        headers: BTreeMap::new(),
    }
}

async fn notes(vault: offline::Vault, wire: &str, cold: bool) {
    use offline::tests::{run, signed_notes};
    if !cold {
        let (q, data) = signed_notes(&vault, false, false);
        vault.download(&q, &data).unwrap();
        let write = run(&vault, &q, "notes.append", json!({"text":wire})).await;
        assert_eq!(write["revision"], 1);
    }
    // Select from the public offline catalog, not a remembered in-memory request.
    let list = vault.catalog().unwrap();
    assert_eq!(list.len(), 1);
    let app = &list[0];
    let doc = vault
        .offline(
            "legalRead",
            &json!({"dream":app["id"],"digest":app["digest"]}),
        )
        .unwrap();
    assert_eq!(doc["state"]["accepted"], true);
    assert_eq!(doc["readOnly"], true);
    let q = json!({"dream":app["id"],"digest":app["digest"],"version":app["version"],
        "sdk":5,"protocolVersion":5,"manifestVersion":1,"hostSdkVersion":"0.6.0"});
    let read = run(&vault, &q, "notes.list", json!({})).await;
    assert_eq!(read["value"]["lines"], json!([wire]));
}

fn sync_revision(vault: &offline::Vault, instance: &str, owner: &str, cold: bool) {
    use crate::sync_cache::SyncKeyCache;
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    use daydream_device::sync_cipher::{SyncItemScope, SyncObjectKey};

    // Both fixture processes model the same object. Only the sealed page crosses via the vault.
    let dream = Uuid::from_u128(11).to_string();
    let run = Uuid::new_v4().to_string();
    let key = SyncObjectKey::from_raw("diary", 2, [7; 32]).unwrap();
    let revision = if cold { 1 } else { 2 };
    let scope = SyncItemScope {
        instance_id: instance.into(),
        user_id: owner.into(),
        dream_id: dream.clone(),
        object_id: "diary".into(),
        key_version: 2,
        item_id: "one".into(),
        revision,
    };
    let item = key
        .seal_item(scope, &serde_json::to_vec(&revision).unwrap())
        .unwrap();
    let pull = |cache: &mut SyncKeyCache| {
        let result = cache.accept_pull(
            instance, owner,
            &json!({"dream":dream,"resource":"notes","epoch":2,"digest":"pkg","pullId":"p"}),
            &json!({"dream":dream,"epoch":2,"digest":"pkg","objects":[{
                "objectId":"diary","resource":"notes","localDigests":["edition"],"kind":"database",
                "keyVersion":2,"items":[item]
            }]}),
        );
        if cold {
            assert!(result.is_err());
        } else {
            assert_eq!(result, Ok(true));
        }
    };
    let read = |cache: &mut SyncKeyCache| {
        cache.open_cached_object(
            instance,
            owner,
            &dream,
            "notes",
            "edition",
            Some(&run),
            None,
        )
    };
    let mut cache = SyncKeyCache::new();
    if cold {
        let saved = vault.load_sync_packets(&dream).unwrap().unwrap();
        cache.restore_pulled_objects(
            instance,
            owner,
            &dream,
            saved["objects"].as_array().unwrap(),
        );
    } else {
        pull(&mut cache);
    }
    assert_eq!(read(&mut cache), Err("SYNC_KEY_REQUIRED"));
    cache.observe_rpc(
        instance,
        Some(owner),
        "privacyRead",
        &json!({"dream":dream,"resource":"notes","run":run,"epoch":2,"digest":"pkg","issuingModule":"bridge","request":"q"}),
        &json!({"state":"approved","syncKey":{"mode":"running","objectId":"diary",
            "epoch":2,"digest":"pkg","expires":std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs()+3600,
            "issuingModule":"bridge","localDigest":"edition","version":2,"keyB64":STANDARD.encode(key.as_bytes())}}),
    );
    let latest = read(&mut cache).unwrap();
    assert_eq!(
        latest["items"],
        json!([{"itemId":"one","revision":2,"value":2}])
    );
    if cold {
        pull(&mut cache); // A late revision 1 arrives after reading revision 2 from disk.
        assert_eq!(read(&mut cache).unwrap(), latest);
    }
    let snapshot = cache.export_dream_packets(instance, owner, &dream);
    vault.save_sync_packets(&dream, snapshot.clone()).unwrap();
    cache.observe_rpc(
        instance,
        Some(owner),
        "endPrivacyRun",
        &json!({"dream":dream,"run":run}),
        &json!({"closed":true}),
    );
    assert_eq!(read(&mut cache), Err("SYNC_KEY_REQUIRED"));
    cache.discard_all();
    assert!(cache.is_empty());
    assert_eq!(cache.packet_bytes_used(), 0);
    assert_eq!(read(&mut cache), Err("SYNC_CACHE_EMPTY"));
    assert_eq!(vault.load_sync_packets(&dream).unwrap(), Some(snapshot));
}

async fn exercise(cold: bool) {
    let instance = Uuid::from_u128(10).to_string();
    let mut live: Vec<Binding> = Vec::new();
    for (i, wire) in ["personal", "temporary", "incognito", "script", "custom"]
        .into_iter()
        .enumerate()
    {
        let owner = Uuid::from_u128(i as u128 + 1).to_string();
        let remember = wire != "incognito";
        let durable = matches!(wire, "personal" | "script" | "custom");
        let before = desktop_list(PRODUCT).await.unwrap();
        assert!(confirm(wire, false).is_none());
        assert_eq!(desktop_list(PRODUCT).await.unwrap(), before);
        let (policy, id) = confirm(wire, true).unwrap();
        assert_eq!(policy.remember, remember);
        assert_eq!(policy.keys, remember);
        assert_eq!(policy.stay, durable);
        assert_eq!(policy.cache, durable);
        assert_eq!(policy.auto, durable && wire != "custom");
        let account = owner.clone();
        let prior = store(PRODUCT, false, move |book| {
            Ok(book.profiles.iter().find(|p| p.user == account).cloned())
        })
        .await
        .unwrap();
        assert_eq!(prior.is_some(), cold && remember);
        if let Some(saved) = &prior {
            assert!(saved.policy == policy);
            assert_eq!(saved.session.is_some(), durable);
        }
        let mut new_binding = Binding::new(route(), &json!({"policy": policy})).unwrap();
        new_binding.expected = prior.clone();
        assert!(new_binding.vault().is_none());
        let mut me = json!({"id":owner, "instance":instance, "product":PRODUCT, "name":wire});
        new_binding
            .identify(PRODUCT, &instance, &id, &mut me)
            .await
            .unwrap();
        let mut hub = crate::automation::Hub::default();
        let restore = hub.prepare_restore(&new_binding, &id);
        assert_eq!(restore.is_some(), durable);
        if let Some((vault, login)) = restore {
            let loaded = vault.load("automation-v1");
            hub.apply_restored(vault, login, loaded);
        }
        new_binding.verify_identified(&me).unwrap();
        let mut h = HeaderMap::new();
        assert!(new_binding.verify(&h).is_err());
        h.insert(
            "x-daydream-context",
            me["context"].as_str().unwrap().parse().unwrap(),
        );
        new_binding.verify(&h).unwrap();
        for sibling in &live {
            assert!(sibling.verify(&h).is_err());
        }
        assert_eq!(new_binding.can_auto_start(), policy.auto);
        let db = Store::open(PRODUCT).unwrap();
        assert!(db.claim(&instance, &owner).is_err());
        let vault = new_binding.vault();
        assert_eq!(vault.is_some(), durable);
        if let Some(v) = vault {
            if wire == "personal" {
                sync_revision(&v, &instance, &owner, cold);
            }
            notes(v, wire, cold).await;
        }
        if cold && durable {
            // A late sign-out may clear only the login that it started with.
            let mut old = Binding::new(route(), &json!({})).unwrap();
            old.expected = prior;
            let (a, b) = tokio::join!(old.expire(PRODUCT), old.expire(PRODUCT));
            a.unwrap();
            b.unwrap();
            let list = desktop_list(PRODUCT).await.unwrap();
            let row = list["profiles"]
                .as_array()
                .unwrap()
                .iter()
                .find(|r| r["user"] == owner)
                .unwrap();
            assert_eq!(row["saved"], true);
            new_binding.verify(&h).unwrap();
        }
        live.push(new_binding);
    }
    let list = desktop_list(PRODUCT).await.unwrap();
    let rows = list["profiles"].as_array().unwrap();
    assert_eq!(rows.len(), 4);
    assert_eq!(rows.iter().filter(|r| r["saved"] == true).count(), 3);
    if cold {
        for binding in live {
            binding.expire_inner(PRODUCT, true).await.unwrap();
        }
        let list = desktop_list(PRODUCT).await.unwrap();
        assert!(
            list["profiles"]
                .as_array()
                .unwrap()
                .iter()
                .all(|r| r["saved"] == false)
        );
    }
}

#[tokio::test]
async fn five_preset_profiles_and_offline_notes_survive_process_restart() {
    const TEST: &str =
        "profiles::preset_tests::five_preset_profiles_and_offline_notes_survive_process_restart";
    let exe = env::current_exe().unwrap();
    let temp = env::temp_dir();
    if let Ok(phase) = env::var(PHASE) {
        assert!(matches!(phase.as_str(), "first" | "reopen"));
        let dir = exe.parent().unwrap();
        assert_eq!(
            dir.parent().unwrap().canonicalize().unwrap(),
            temp.canonicalize().unwrap()
        );
        assert!(
            dir.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("ddh-accounts-")
        );
        assert_eq!(
            preferences::root()
                .unwrap()
                .parent()
                .unwrap()
                .canonicalize()
                .unwrap(),
            dir.canonicalize().unwrap()
        );
        assert_eq!(preferences::channel().unwrap(), "preview");
        exercise(phase == "reopen").await;
        return;
    }
    // Separate processes isolate LOCALAPPDATA and exercise the production
    // BUILD channel selection without writing near the user's actual program.
    let dir = temp.join(format!("ddh-accounts-{}", Uuid::new_v4()));
    fs::create_dir(&dir).unwrap();
    let binary = dir.join("account-tests.exe");
    fs::copy(exe, &binary).unwrap();
    fs::write(
        dir.join("BUILD"),
        concat!("test\n", env!("CARGO_PKG_VERSION"), "-preview\n"),
    )
    .unwrap();
    for phase in ["first", "reopen"] {
        let child = Command::new(&binary)
            .args(["--exact", TEST])
            .creation_flags(0x08000000) // CREATE_NO_WINDOW
            .env("LOCALAPPDATA", &dir)
            .env(PHASE, phase)
            .output()
            .unwrap();
        assert!(
            child.status.success(),
            "account test phase {phase} failed: {}",
            String::from_utf8_lossy(&child.stdout)
        );
        assert!(String::from_utf8_lossy(&child.stdout).contains("1 passed"));
    }
    // Windows can briefly keep a sharing lock after both child processes
    // have exited. Retry only removal, never a phase or a failed assertion.
    let expected = temp.canonicalize().unwrap().join(dir.file_name().unwrap());
    for attempt in 0.. {
        assert_eq!(dir.canonicalize().unwrap(), expected);
        match fs::remove_dir_all(&dir) {
            Ok(()) => break,
            Err(e) if e.raw_os_error() == Some(32) && attempt < 40 => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            Err(e) => panic!("account test directory cleanup: {e}"),
        }
    }
    assert!(!dir.try_exists().unwrap());
}
