use super::*;
use serde_json::Value;

fn text(v: &Value) -> &str {
    v.as_str().unwrap()
}
fn key(v: &Value) -> Key {
    let s = text(v);
    assert_eq!(s.len(), 64);
    Zeroizing::new(std::array::from_fn(|i| {
        u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()
    }))
}

#[test]
fn original_protocol_interop() {
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../apps/web/src/chat/fixtures/protocol.json"
    ))
    .unwrap();
    let hp = &fixture["hpkeSealedSenderKey"];
    let instance = text(&hp["infoObject"]["instanceId"]);
    let make = |v: &Value| {
        let identity = Identity::build(
            instance,
            text(&v["userId"]),
            text(&v["deviceId"]),
            key(&v["identitySignPrivHex"]),
            key(&v["identityDhPrivHex"]),
        )
        .unwrap();
        assert_eq!(
            identity.device.identity_sign_pub_key_base64,
            v["identitySignPubKeyBase64"]
        );
        assert_eq!(
            identity.device.identity_dh_pub_key_base64,
            v["identityDhPubKeyBase64"]
        );
        identity
    };
    let a = make(&fixture["devices"]["aliceSender"]);
    let b = make(&fixture["devices"]["bobRecipient"]);
    let p = &fixture["devices"]["bobRecipient"]["oneTimePreKey1001"];
    let when = time::OffsetDateTime::parse(
        text(&p["signedPayload"]["issuedAt"]),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap()
    .unix_timestamp();
    let secret = key(&p["privHex"]);
    let pk = b.prekey(1001, when, &secret).unwrap();
    assert_eq!(pk.pre_key_dh_pub_key_base64, p["pubBase64"]);
    assert_eq!(pk.pre_key_signature_base64, p["signatureBase64"]);
    pk.verify(&b.device, when).unwrap();
    let mut data = hp["senderSignatureObject"].clone();
    data["sealedChainKeyBase64"] = hp["sealedChainKeyBase64"].clone();
    data["senderSignatureBase64"] = hp["senderSignatureBase64"].clone();
    let packet: Envelope = serde_json::from_value(data).unwrap();
    let mut keys = OneTimeKeys::default();
    keys.0.insert(1001, secret);
    let mut received = keys
        .accept(&packet, &a.device, &b.device, "1", "1")
        .unwrap();
    let m = &fixture["ratchetAndMessageStep0"];
    assert!(received.key == key(&m["chainKey0Hex"]));
    let mut sending = Chain::new(key(&m["chainKey0Hex"]), 0);
    let clear = text(&m["cleartext"]["markdown"]);
    let msg = Message::encrypt(
        &a,
        &mut sending,
        "1",
        text(&m["aadObject"]["clientMsgId"]),
        clear.into(),
        decode(text(&m["ivBase64"])).unwrap(),
    )
    .unwrap();
    assert_eq!(
        msg.padded_ciphertext_base64,
        m["paddedCiphertextWithTagBase64"]
    );
    assert_eq!(msg.ciphertext_sha256, m["ciphertextSha256"]);
    assert_eq!(msg.signature_base64, m["signatureBase64"]);
    assert_eq!(
        msg.open(&a.device, "1", &mut received).unwrap().as_str(),
        clear
    );
    assert!(received.key == key(&m["chainKey1Hex"]));
    assert!(matches!(
        msg.open(&a.device, "1", &mut received),
        Err(Error::Replay)
    ));
}

#[test]
fn no_early_consumption_or_cross_roster_use() {
    let alice = Identity::generate("hotel", "a", "device-a").unwrap();
    let bob = Identity::generate("hotel", "b", "device-b").unwrap();
    let mut keys = OneTimeKeys::default();
    let pk = keys.issue(&bob, 1, 0).unwrap();
    let mut send = Chain::fresh().unwrap();
    let wrap = |now| Envelope::seal(&alice, &bob.device, &pk, "epoch", "roster", &send, now);
    assert!(matches!(wrap(-1), Err(Error::Expired)));
    assert!(matches!(wrap(31 * 86400), Err(Error::Expired)));
    let packet = wrap(1).unwrap();
    let mut revoked = alice.device.clone();
    revoked.revoked_at = Some("revoked".into());
    let mut corrupted = packet.clone();
    corrupted.sender_signature_base64 = encode([4; 64]);
    for (e, who, epoch, roster) in [
        (&packet, &revoked, "epoch", "roster"),
        (&packet, &alice.device, "bad", "roster"),
        (&packet, &alice.device, "epoch", "different"),
        (&corrupted, &alice.device, "epoch", "roster"),
    ] {
        assert!(keys.accept(e, who, &bob.device, epoch, roster).is_err());
    }
    let mut recv = keys
        .accept(&packet, &alice.device, &bob.device, "epoch", "roster")
        .unwrap();
    assert!(matches!(
        keys.accept(&packet, &alice.device, &bob.device, "epoch", "roster"),
        Err(Error::MissingKey)
    ));
    let first = Message::seal(&alice, &mut send, "epoch", "m1", "旅者".into()).unwrap();
    let second = Message::seal(&alice, &mut send, "epoch", "m2", "🌙".into()).unwrap();
    let mut wrong = Chain::fresh().unwrap();
    let backup = wrong.key.clone();
    assert!(matches!(
        second.open(&alice.device, "epoch", &mut wrong),
        Err(Error::Integrity)
    ));
    assert!(backup == wrong.key && wrong.step == 0);
    assert!(second.open(&alice.device, "different", &mut recv).is_err());
    assert_eq!(
        second
            .open(&alice.device, "epoch", &mut recv)
            .unwrap()
            .as_str(),
        "🌙"
    );
    assert_eq!(
        first
            .open(&alice.device, "epoch", &mut recv)
            .unwrap()
            .as_str(),
        "旅者"
    );
    assert!(matches!(
        first.open(&alice.device, "epoch", &mut recv),
        Err(Error::Replay)
    ));
    assert!(Message::seal(&alice, &mut send, "epoch", "m3", "a".repeat(16385)).is_err());
    assert_eq!(send.position(), 2);
}
