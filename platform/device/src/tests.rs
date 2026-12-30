use super::*;
use serde_json::{Value, json};

const DREAM: &str = "aaaa1111-1111-4111-8111-111111111111";
const ROOM: &str = "00000000-0000-0000-0000-000000000001";
const FILE: &str = "bbbb2222-2222-4222-8222-222222222222";
const ID: &str = "cccc3333-3333-4333-8333-333333333333";

fn uuid_group(n: u128) -> String {
    encode(n.to_be_bytes())
}

fn value(input: &str) -> Value {
    serde_json::from_str(input).unwrap()
}

fn reload(v: &DeviceVault) -> DeviceVault {
    let key = vec![31; 32];
    let record = v.protect(key.clone()).unwrap();
    DeviceVault::resume(&v.public_identity().unwrap(), key, &record).unwrap()
}

fn room(alice: &mut DeviceVault, bob: &mut DeviceVault, gid: &str) {
    let initial = value(&alice.mls_create_room(gid, DREAM).unwrap());
    let package = value(&bob.mls_generate_key_package().unwrap());
    let join = value(
        &alice
            .mls_prepare_add_member(gid, package["packageB64"].as_str().unwrap())
            .unwrap(),
    );
    let welcome = join["welcomeB64"].as_str().unwrap();
    let commit = join["commitB64"].as_str().unwrap();
    let tree = join["nextTreeHashHex"].as_str().unwrap();
    assert!(
        bob.mls_join_room(welcome, &uuid_group(2), 1, DREAM)
            .is_err()
    );
    assert!(bob.mls_join_room(welcome, gid, 2, DREAM).is_err());
    // Only the exact committed proposal can recover from a dropped response.
    *alice = reload(alice);
    let tree0 = initial["treeHashHex"].as_str().unwrap();
    assert!(alice.mls_pending_membership(gid, 1, tree0).is_err());
    assert!(alice.mls_pending_membership(gid, 0, tree).is_err());
    let pending = value(&alice.mls_pending_membership(gid, 0, tree0).unwrap());
    assert_eq!(pending["bundle"], join);
    assert_eq!(pending["addedDevices"][0]["deviceId"], "phone");
    assert_eq!(pending["removedDevices"], json!([]));
    assert_eq!(value(&alice.mls_group_summary(gid).unwrap()), initial);
    assert!(
        alice
            .mls_process_commit(gid, commit, &"0".repeat(64))
            .is_err()
    );
    let accepted = value(&alice.mls_process_commit(gid, commit, tree).unwrap());
    assert_eq!(accepted["epoch"], 1);
    assert_eq!(alice.mls_pending_membership(gid, 1, tree).unwrap(), "null");
    let joined = value(&bob.mls_join_room(welcome, gid, 1, DREAM).unwrap());
    assert_eq!(joined["treeHashHex"], accepted["treeHashHex"]);
    assert!(bob.mls_join_room(welcome, gid, 1, DREAM).is_err());
}

#[test]
fn purpose_and_identity_must_match_the_consent() {
    let v = DeviceVault::new("instance", "alice", "pc").unwrap();
    let d: Device = serde_json::from_str(&v.public_identity().unwrap()).unwrap();
    let allowed = json!({
        "instance":"instance","user":"alice","device":"pc","app":DREAM,"session":ROOM,
        "package":"1".repeat(64),"permission":"e2eeRead","purpose":"read","policy":"1",
        "generation":"2"
    });
    let proposal = json!({"scope": allowed, "nonce":"nonce","expires":100});
    let approval = v
        .permit(&proposal.to_string(), &allowed.to_string(), 0)
        .unwrap();
    let proof: Consent = serde_json::from_value(proposal.clone()).unwrap();
    proof.verify(&d, &approval, 5).unwrap();
    assert!(proof.verify(&d, &approval, 101).is_err());
    let mut revoked = d.clone();
    revoked.revoked_at = Some("revoked".into());
    assert!(proof.verify(&revoked, &approval, 1).is_err());
    for key in [
        "device",
        "app",
        "permission",
        "purpose",
        "session",
        "generation",
        "policy",
    ] {
        let mut other = allowed.clone();
        other[key] = json!("other");
        assert!(
            v.permit(&proposal.to_string(), &other.to_string(), 0)
                .is_err()
        );
    }
    let other = DeviceVault::new("instance", "alice", "other").unwrap();
    let sealed = v.protect(vec![1; 32]).unwrap();
    assert!(DeviceVault::resume(&other.public_identity().unwrap(), vec![1; 32], &sealed).is_err());
    assert!(DeviceVault::resume(&v.public_identity().unwrap(), vec![2; 32], &sealed).is_err());
}

#[test]
fn room_delivery_survives_restart_and_only_matching_receipt_can_settle_it() {
    let gid = uuid_group(1);
    let mut alice = DeviceVault::new("hotel", "alice", "pc").unwrap();
    let mut bob = DeviceVault::new("hotel", "bob", "phone").unwrap();
    room(&mut alice, &mut bob, &gid);
    let other = uuid_group(2);
    alice.mls_create_scoped(&other, DREAM).unwrap();
    let body = "私密文件的说明".as_bytes();
    let aad = json!(["daydream.delivery/1", ROOM, "room", ID, null, null, FILE]).to_string();
    let send = |a: &mut DeviceVault, file: Option<String>| {
        a.mls_queue_delivery(&gid, ID, body.to_vec(), aad.as_bytes(), file)
    };
    assert!(send(&mut alice, None).is_err());
    assert!(send(&mut alice, Some(DREAM.into())).is_err());
    let packet = send(&mut alice, Some(FILE.into())).unwrap();
    assert!(matches!(
        send(&mut alice, Some(FILE.into())),
        Err(Error::Replay)
    ));
    assert_eq!(value(&packet)["fileId"], FILE);
    let mut alice = reload(&alice);
    alice.mls_require_dream(&gid, DREAM).unwrap();
    alice.mls_require_mode(&gid, true).unwrap();
    assert!(alice.mls_require_mode(&gid, false).is_err());
    assert!(alice.mls_require_dream(&gid, FILE).is_err());
    assert!(alice.mls_pending_delivery(&other, ID).is_err());
    assert!(alice.mls_list_pending_deliveries(&other).is_err());
    assert_eq!(bob.mls_list_pending_deliveries(&gid).unwrap(), "[]");
    assert_eq!(
        value(&alice.mls_list_pending_deliveries(&gid).unwrap()),
        json!([{"id": ID, "attachment": true}])
    );
    assert!(alice.mls_settle_delivery(&gid, ID, "mismatch").is_err());
    assert_eq!(alice.mls_pending_delivery(&gid, ID).unwrap(), packet);
    let p = value(&packet);
    let ct = p["ciphertextB64"].as_str().unwrap();
    let own = alice.mls_open_delivery(&gid, ct).unwrap();
    let first = bob.mls_open_delivery(&gid, ct).unwrap();
    assert_eq!(first, own);
    assert_eq!(value(&first)["plaintextB64"], encode(body));
    assert_eq!(value(&first)["aadB64"], encode(aad));
    let mut bob = reload(&bob);
    assert_eq!(bob.mls_open_delivery(&gid, ct).unwrap(), first);
    assert!(bob.mls_decrypt_application(&gid, ct).is_err());
    assert!(alice.mls_settle_delivery(&gid, ID, ct).unwrap());
    assert_eq!(
        reload(&alice).mls_pending_delivery(&gid, ID).unwrap(),
        "null"
    );
    assert_eq!(
        alice.mls_settle_delivery(&gid, ID, ct),
        Err(Error::MissingKey)
    );
    bob.mls_leave_local(&gid).unwrap();
    bob.mls_create_room(&gid, DREAM).unwrap();
    assert!(bob.mls_open_delivery(&gid, ct).is_err());
}

#[test]
fn pending_ids_are_room_scoped_and_discard_matches_the_exact_packet() {
    let mut v = DeviceVault::new("hotel", "alice", "pc").unwrap();
    let group = uuid_group(1);
    let other = uuid_group(2);
    let second_room = "00000000-0000-0000-0000-000000000002";
    let earlier_id = "11111111-1111-4111-8111-111111111111";
    v.mls_create_room(&group, DREAM).unwrap();
    v.mls_create_room(&other, DREAM).unwrap();
    let enqueue = |v: &mut DeviceVault, gid: &str, room: &str, id: &str| {
        let aad = json!(["daydream.delivery/1", room, "room", id, null, null]).to_string();
        v.mls_queue_delivery(gid, id, b"sample".to_vec(), aad.as_bytes(), None)
            .unwrap()
    };
    let file_aad = json!(["daydream.delivery/1", ROOM, "room", ID, null, null, FILE]);
    let packet = v
        .mls_queue_delivery(
            &group,
            ID,
            b"file descriptor".to_vec(),
            file_aad.to_string().as_bytes(),
            Some(FILE.to_owned()),
        )
        .unwrap();
    let text = enqueue(&mut v, &group, ROOM, earlier_id);
    let peer = enqueue(&mut v, &other, second_room, ID);
    let mut v = reload(&v);
    let expected = json!([
        {"id": earlier_id, "attachment": false},
        {"id": ID, "attachment": true},
    ]);
    assert_eq!(
        value(&v.mls_list_pending_deliveries(&group).unwrap()),
        expected
    );
    assert_eq!(
        value(&v.mls_list_pending_deliveries(&other).unwrap()),
        json!([{"id": ID, "attachment": false}])
    );
    let p = value(&packet);
    let ct = p["ciphertextB64"].as_str().unwrap();
    assert_eq!(
        v.mls_discard_delivery(&group, FILE, ct),
        Err(Error::MissingKey)
    );
    assert_eq!(
        v.mls_discard_delivery(&group, earlier_id, ct),
        Err(Error::Integrity)
    );
    assert_eq!(
        v.mls_discard_delivery(&other, ID, ct),
        Err(Error::Integrity)
    );
    assert_eq!(
        v.mls_discard_delivery(&group, ID, "wrong"),
        Err(Error::Integrity)
    );
    assert_eq!(
        value(&reload(&v).mls_list_pending_deliveries(&group).unwrap()),
        expected
    );
    assert!(v.mls_discard_delivery(&group, ID, ct).unwrap());
    let mut v = reload(&v);
    assert_eq!(v.mls_pending_delivery(&group, earlier_id).unwrap(), text);
    assert_eq!(v.mls_pending_delivery(&other, ID).unwrap(), peer);
    assert_eq!(v.mls_pending_delivery(&group, ID).unwrap(), "null");
    assert_eq!(
        v.mls_settle_delivery(&group, ID, ct),
        Err(Error::MissingKey)
    );
    let replacement = enqueue(&mut v, &group, ROOM, ID);
    assert_eq!(
        v.mls_discard_delivery(&group, ID, ct),
        Err(Error::Integrity)
    );
    assert_eq!(v.mls_pending_delivery(&group, ID).unwrap(), replacement);
}

#[test]
fn byte_limit_can_be_reclaimed_before_all_slots_are_used() {
    let mut v = DeviceVault::new("hotel", "alice", "pc").unwrap();
    let gid = uuid_group(1);
    v.mls_create_room(&gid, DREAM).unwrap();
    let send = |v: &mut DeviceVault, id: &str| {
        let aad = json!(["daydream.delivery/1", ROOM, "room", id, null, null]).to_string();
        v.mls_queue_delivery(&gid, id, vec![42; 48 * 1024], aad.as_bytes(), None)
    };
    let mut count = 0;
    for n in 0..32 {
        let id = format!("cccc3333-3333-4333-8333-{n:012}");
        match send(&mut v, &id) {
            Ok(_) => count += 1,
            Err(Error::OutboxFull) => break,
            Err(_) => panic!("large packet rejected before reaching the outbox limit"),
        }
    }
    assert!((1..32).contains(&count));
    let mut v = reload(&v);
    let list = value(&v.mls_list_pending_deliveries(&gid).unwrap());
    assert_eq!(list.as_array().unwrap().len(), count);
    assert_eq!(send(&mut v, ID), Err(Error::OutboxFull));
    let id = list[0]["id"].as_str().unwrap();
    let packet = value(&v.mls_pending_delivery(&gid, id).unwrap());
    let ciphertext = packet["ciphertextB64"].as_str().unwrap();
    assert!(v.mls_discard_delivery(&gid, id, ciphertext).unwrap());
    let next = send(&mut v, ID).unwrap();
    assert_eq!(reload(&v).mls_pending_delivery(&gid, ID).unwrap(), next);
}

#[test]
fn room_queue_is_bounded_and_purged_on_leave() {
    let gid = uuid_group(1);
    let mut v = DeviceVault::new("hotel", "alice", "pc").unwrap();
    v.mls_create_room(&gid, DREAM).unwrap();
    for n in 0..=32 {
        let id = format!("cccc3333-3333-4333-8333-{n:012}");
        let aad = json!(["daydream.delivery/1", ROOM, "room", id, null, null]).to_string();
        let result = v.mls_queue_delivery(&gid, &id, vec![42], aad.as_bytes(), None);
        if n == 32 {
            assert_eq!(result, Err(Error::OutboxFull));
        } else {
            result.unwrap();
        }
    }
    let first = "cccc3333-3333-4333-8333-000000000000";
    let other = uuid_group(2);
    v.mls_create_room(&other, DREAM).unwrap();
    let room = "00000000-0000-0000-0000-000000000002";
    let aad = json!(["daydream.delivery/1", room, "room", ID, null, null]).to_string();
    let send =
        |v: &mut DeviceVault| v.mls_queue_delivery(&other, ID, vec![1], aad.as_bytes(), None);
    let mut v = reload(&v);
    assert_eq!(send(&mut v), Err(Error::OutboxFull));
    assert_eq!(v.mls_list_pending_deliveries(&other).unwrap(), "[]");
    let ids = value(&v.mls_list_pending_deliveries(&gid).unwrap());
    assert_eq!(ids.as_array().unwrap().len(), 32);
    assert_eq!(ids[0]["id"], first);
    let last = ids[31]["id"].as_str().unwrap();
    let packet = value(&v.mls_pending_delivery(&gid, last).unwrap());
    let ct = packet["ciphertextB64"].as_str().unwrap();
    assert!(v.mls_discard_delivery(&gid, last, ct).unwrap());
    let mut v = reload(&v);
    let second = send(&mut v).unwrap();
    assert_ne!(v.mls_pending_delivery(&gid, first).unwrap(), "null");
    v.mls_leave_local(&gid).unwrap();
    v.mls_create_room(&gid, DREAM).unwrap();
    assert_eq!(v.mls_pending_delivery(&gid, first).unwrap(), "null");
    assert_eq!(v.mls_list_pending_deliveries(&gid).unwrap(), "[]");
    assert_eq!(v.mls_pending_delivery(&other, ID).unwrap(), second);
}
