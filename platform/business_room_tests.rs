//! Use the real dispatch, identity, transport and device authorization hooks.
//! The fixture supplies only the responses otherwise received from the hotel.
use super::*;
use base64::engine::general_purpose::STANDARD;
use std::time::{SystemTime, UNIX_EPOCH};

const SESSION: &str = "10000000-0000-4000-8000-000000000001";
const DEVICE: &str = "20000000-0000-4000-8000-000000000001";
const USER: &str = "30000000-0000-4000-8000-000000000001";
const REFERENCE: &str = "40000000-0000-4000-8000-000000000001";
const MESSAGE: &str = "50000000-0000-4000-8000-000000000001";
const PEER: &str = "60000000-0000-4000-8000-000000000001";
const FILE: &str = "70000000-0000-4000-8000-000000000001";

fn group() -> String {
    STANDARD.encode(Uuid::parse_str(SESSION).unwrap().as_bytes())
}
fn expires() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 300
}
fn embed(mut data: Value, fields: &Value) -> Value {
    data.as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    data
}
fn status() -> Value {
    json!({"owner":true,"manager":true,"managerAvailable":true,"initialized":true,"joined":true,"available":2,
        "devices":[{"deviceId":DEVICE,"userId":USER},{"deviceId":PEER,"userId":USER}]})
}
fn request(action: &str) -> Value {
    json!({"action":action})
}
fn control(cmd: &str, extra: Value) -> Value {
    json!({"action":"mls","command":cmd,"mls":embed(json!({"deviceId":DEVICE,"groupId":SESSION}),&extra)})
}
fn delivery() -> Value {
    json!({"id":MESSAGE,"groupId":SESSION,"transportGroup":SESSION,"route":"room","ciphertextB64":"ciphertext","epoch":6})
}

struct Room {
    runs: Sessions,
    ctx: Value,
    base: Value,
    auth: Value,
}
impl Room {
    async fn new(access: &str) -> Self {
        Self::with_flags(access, json!(["read", "send", "members", "media"])).await
    }
    async fn with_flags(access: &str, flags: Value) -> Self {
        let operations = [
            (
                "open",
                "sessions.open",
                json!({"access":access,"purpose":"review chat"}),
            ),
            ("watch", "sessions.watch", json!({"ref":REFERENCE})),
            (
                "send",
                "messages.send",
                json!({"id":MESSAGE,"ref":REFERENCE,"text":"hello"}),
            ),
            (
                "retry",
                "messages.retry",
                json!({"id":MESSAGE,"ref":REFERENCE}),
            ),
            ("pending", "messages.pending", json!({"ref":REFERENCE})),
            (
                "discard",
                "messages.discard",
                json!({"ref":REFERENCE,"id":MESSAGE}),
            ),
            ("file", "attachments.prepare", json!({"ref":REFERENCE})),
            (
                "preview",
                "attachments.open",
                json!({"ref":REFERENCE,"id":MESSAGE,"action":"preview"}),
            ),
            (
                "invite",
                "members.invite",
                json!({"ref":REFERENCE,"member":USER}),
            ),
            ("close", "sessions.close", json!({"ref":REFERENCE})),
            ("welcome", "mls.syncWelcomes", json!({})),
            ("help", "history.requestRecovery", json!({})),
            (
                "recover",
                "history.requestRecovery",
                json!({"ref":REFERENCE}),
            ),
        ];
        let routes:Vec<_>=operations.into_iter().map(|(key,op,input)|json!({
            "intent":format!("chat.{key}"),"operation":format!("secure.{op}"),"input":input,"display":"all"
        })).collect();
        let code = include_str!("sdk/bin/local-policy.js.in")
            .trim()
            .replace("__POLICY__", &json!({"routes":routes}).to_string());
        let package = json!({"sdk":5,"version":"0.1.0","requirements":{},"actions":[],"resources":[],
            "layers":{
                "main":{"role":"frontend","kind":"js","requires":{"bridge":1}},
                "bridge":{"role":"local","kind":"js","interface":1,"requires":{},"secure":flags,
                    "sha256":digest(code.as_bytes()),"body":URL_SAFE_NO_PAD.encode(code)}
            }
        });
        let runs = Sessions::default();
        let base = identity();
        let ctx = open(&runs, base.clone(), package, "main").await.unwrap();
        let permission = if access == "send" {
            "e2eeSend"
        } else {
            "e2eeRead"
        };
        let auth = json!({"ref":REFERENCE,"session":SESSION,"device":DEVICE,"permission":permission,"ticket":"room-ticket"});
        Self {
            runs,
            ctx,
            base,
            auth,
        }
    }
    async fn issue(&self, operation: &str) -> Value {
        let issued = dispatch(
            &self.runs,
            &self.ctx,
            &format!("chat.{operation}"),
            json!({}),
        )
        .await
        .unwrap();
        embed(
            self.base.clone(),
            &json!({"source":issued["module"],"dreamCall":issued["ticket"]}),
        )
    }
    fn check(&self, tx: &Value, fields: Value) -> Result<Value> {
        let mut d = tx.clone();
        d["sealed"] = embed(self.auth.clone(), &fields);
        let ticket = Sessions::mls_ticket("sealed", &d).ok_or(DENIED)?;
        assert_eq!(tx["dreamCall"], ticket);
        self.runs.verify_business("sealed", &mut d)?;
        assert!(d.get("dreamCall").is_none());
        Ok(d)
    }
    fn reply(&self, tx: &Value, data: &Value, result: Value) -> Result<()> {
        self.runs.accepted_mls(
            text(tx, "dreamCall")?,
            "sealed",
            data,
            &json!({"state":"CURRENT","epoch":3,"result":result}),
        )
    }
    fn rpc(&self, tx: &Value, fields: Value, result: Value) -> Result<()> {
        let data = self.check(tx, fields)?;
        self.reply(tx, &data, result)
    }
    fn browser(&self, tx: &Value, op: &str, args: &Value) -> Result<()> {
        let d = embed(
            embed(tx.clone(), &self.auth),
            &json!({"op":op,"nonce":key(),"args":args}),
        );
        self.runs.verify_web_room_device(op, &d, args)
    }
    async fn approve(&self) {
        let tx = self.issue("open").await;
        let rooms = self.check(&tx, request("rooms")).unwrap();
        let begin = json!({"action":"begin","purpose":"review chat"});
        assert!(self.check(&tx, begin.clone()).is_err());
        self.reply(&tx, &rooms, json!([{"session":SESSION}]))
            .unwrap();
        assert!(
            self.check(&tx, embed(begin.clone(), &json!({"session":key()})))
                .is_err()
        );
        let scope = json!({"app":tx["dream"],"package":tx["digest"],"generation":"3","session":SESSION,
            "device":DEVICE,"permission":self.auth["permission"],"purpose":"review chat","policy":"1","instance":key(),"user":USER});
        let challenge = json!({"scope":scope,"expires":expires(),"nonce":key()});
        self.rpc(&tx, begin, challenge.clone()).unwrap();
        let mut permit = embed(tx.clone(), &self.auth);
        permit.as_object_mut().unwrap().remove("ticket");
        let args = json!({"approved":scope,"challenge":challenge});
        let mut wrong = args.clone();
        wrong["approved"]["purpose"] = json!("other");
        assert!(
            self.runs
                .verify_room_device("permit", &permit, &wrong)
                .is_err()
        );
        self.runs
            .verify_room_device("permit", &permit, &args)
            .unwrap();
        self.runs
            .accepted_room_device("permit", &permit, &args, &json!("signed"))
            .unwrap();
        assert!(
            self.check(&tx, json!({"action":"confirm","signature":"substituted"}))
                .is_err()
        );
        self.rpc(
            &tx,
            json!({"action":"confirm","signature":"signed"}),
            json!({"ticket":self.auth["ticket"],"expires":expires()}),
        )
        .unwrap();
    }
    async fn show(&self, tx: &Value, value: Value) -> Result<Value> {
        present(
            &self.runs,
            &self.ctx,
            &json!({"ticket":tx["dreamCall"]}),
            value,
        )
        .await
    }
    fn outbox_status(&self, tx: &Value, changes: Value) -> Result<()> {
        let mut s = status();
        s["context"] = json!({"app":tx["dream"],"session":SESSION,"epoch":"3","roster":"roster"});
        s["owner"] = json!(false);
        s["manager"] = json!(false);
        s["managerAvailable"] = json!(false);
        self.rpc(tx, request("status"), embed(s, &changes))
    }
    fn sync(&self, tx: &Value, revoked: Value) {
        let mut s = status();
        s["context"] = json!({"app":tx["dream"],"session":SESSION,"epoch":"3","roster":"roster"});
        self.rpc(tx, request("status"), s).unwrap();
        self.rpc(
            tx,
            control("mlsGroupStatus", json!({})),
            json!({"groupId":SESSION,"epoch":6,"treeHash":"tree","revokedDeviceIds":revoked}),
        )
        .unwrap();
    }
}

#[tokio::test]
async fn history_recovery_is_a_read_only_informational_intent() {
    let r = Room::with_flags("read", json!(["read"])).await;
    let first = r.issue("help").await;
    assert!(r.check(&first, request("status")).is_err());
    assert!(r.check(&first, request("list")).is_err());
    assert!(
        r.browser(&first, "mlsGroupSummary", &json!({"groupIdB64":group()}))
            .is_err()
    );
    let ticket = json!({"ticket":first["dreamCall"]});
    assert!(
        present(&r.runs, &r.ctx, &ticket, json!({"completed":true}))
            .await
            .is_err()
    );
    let second = r.issue("help").await;
    assert_eq!(
        present(
            &r.runs,
            &r.ctx,
            &json!({"ticket":second["dreamCall"]}),
            json!({"completed":false})
        )
        .await
        .unwrap(),
        json!({"completed":false})
    );
    assert!(
        dispatch(&r.runs, &r.ctx, "chat.recover", json!({}))
            .await
            .is_err()
    );
    let sender = Room::with_flags("send", json!(["send", "members", "media"])).await;
    assert!(
        dispatch(&sender.runs, &sender.ctx, "chat.help", json!({}))
            .await
            .is_err()
    );
}

#[tokio::test]
async fn active_secondary_manager_must_sync_and_ack_before_changing_members() {
    let r = Room::new("send").await;
    r.approve().await;
    let tx = r.issue("invite").await;
    let invitation = json!({"action":"invite","member":USER});
    let mut state = status();
    state["context"] = json!({"app":tx["dream"],"session":SESSION,"epoch":"3","roster":"roster"});
    state["owner"] = json!(false);
    state["manager"] = json!(false);
    r.rpc(&tx, request("status"), state.clone()).unwrap();
    assert!(r.check(&tx, invitation.clone()).is_err());
    state["manager"] = json!(true);
    state["joined"] = json!(false);
    r.rpc(&tx, request("status"), state.clone()).unwrap();
    assert!(
        r.check(&tx, control("mlsFetchWelcomes", json!({})))
            .is_err()
    );
    state["joined"] = json!(true);
    r.rpc(&tx, request("status"), state.clone()).unwrap();
    r.rpc(
        &tx,
        control("mlsGroupStatus", json!({})),
        json!({"groupId":SESSION,"epoch":6,"treeHash":"tree","revokedDeviceIds":[]}),
    )
    .unwrap();
    assert!(r.check(&tx, invitation.clone()).is_err());
    let welcome = key();
    r.rpc(
        &tx,
        control("mlsFetchWelcomes", json!({})),
        json!({"welcomes":[{"id":welcome,"epoch":6,"groupId":SESSION,"welcomeB64":"welcome"}]}),
    )
    .unwrap();
    assert!(r.check(&tx, invitation.clone()).is_err());
    assert!(
        r.browser(&tx, "mlsLeaveLocal", &json!({"groupIdB64":group()}))
            .is_err()
    );
    r.browser(
        &tx,
        "mlsJoinFromWelcome",
        &json!({"groupIdB64":group(),"epoch":6,"welcomeB64":"welcome"}),
    )
    .unwrap();
    let ack = r
        .check(&tx, control("mlsAckWelcome", json!({"welcomeId":welcome})))
        .unwrap();
    assert!(r.check(&tx, invitation.clone()).is_err());
    r.reply(&tx, &ack, json!({"completed":true})).unwrap();
    r.rpc(&tx, request("status"), state).unwrap();
    assert!(
        r.check(
            &tx,
            control("mlsClaimKeyPackage", json!({"targetDevice":PEER}))
        )
        .is_err()
    );
    r.check(&tx, invitation).unwrap();
}

#[tokio::test]
async fn lost_receipt_is_transport_only_and_requires_fresh_scope_before_presentation() {
    for mode in [
        "ok",
        "no_attempt",
        "renderer",
        "no_refresh",
        "different_id",
        "extra",
        "roster",
        "dropped",
        "settled",
    ] {
        let r = Room::new("send").await;
        r.approve().await;
        let tx = r.issue("retry").await;
        r.sync(&tx, json!([]));
        let args = json!({"groupIdB64":group(),"id":MESSAGE,"delivery":{"epoch":6,"ciphertextB64":"ciphertext"}});
        r.browser(&tx, "mlsPendingDelivery", &args).unwrap();
        let key_ticket = text(&tx, "dreamCall").unwrap();
        if mode != "no_attempt" {
            let send = r
                .check(
                    &tx,
                    json!({"action":"send","roster":"roster","delivery":delivery()}),
                )
                .unwrap();
            assert!(r.check(&tx, request("status")).is_err());
            if mode == "settled" {
                r.reply(&tx,&send,json!({"stored":true,"id":MESSAGE,"groupId":SESSION,"transportGroup":SESSION,"route":"room","epoch":6,"seq":7})).unwrap();
                assert!(r.runs.lost_room_receipt(key_ticket, &send).is_err());
            } else if mode != "renderer" {
                let mut wrong = send.clone();
                wrong["sealed"]["delivery"]["id"] = json!(key());
                assert!(r.runs.lost_room_receipt(key_ticket, &wrong).is_err());
                r.runs.lost_room_receipt(key_ticket, &send).unwrap();
                assert!(r.runs.lost_room_receipt(key_ticket, &send).is_err());
                if mode != "no_refresh" {
                    let mut current = status();
                    current["context"] = json!({"app":tx["dream"],"session":SESSION,"epoch":"3","roster":if mode=="roster" {"changed"}else{"roster"}});
                    if mode == "dropped" {
                        current["joined"] = json!(false);
                    }
                    r.rpc(&tx, request("status"), current).unwrap();
                }
            }
        }
        let mut answer = json!({"error":"DELIVERY_UNCONFIRMED","retryId":MESSAGE});
        if mode == "different_id" {
            answer["retryId"] = json!(key());
        }
        if mode == "extra" {
            answer["debug"] = json!("private");
        }
        let ticket = json!({"ticket":key_ticket});
        let result = present(&r.runs, &r.ctx, &ticket, answer.clone()).await;
        if mode == "ok" {
            assert_eq!(result.unwrap(), answer);
        } else {
            assert!(result.is_err(), "{mode}");
        }
        assert!(present(&r.runs, &r.ctx, &ticket, answer).await.is_err());
    }
}

#[tokio::test]
async fn native_delivery_requires_backed_queue_and_real_correlated_ack() {
    let room = Room::new("send").await;
    room.approve().await;
    let tx = room.issue("send").await;
    for field in ["ref", "device", "session", "permission", "ticket"] {
        let mut status = request("status");
        status[field] = json!(key());
        assert!(room.check(&tx, status).is_err());
    }
    room.sync(&tx, json!([]));
    let business = embed(tx.clone(), &room.auth);
    let message = json!({"groupIdB64":group(),"id":MESSAGE,"plaintextB64":STANDARD.encode("hello"),
       "aadB64":STANDARD.encode(json!(["daydream.delivery/1",SESSION,"room",MESSAGE,null,null]).to_string())});
    let queue = |business: &Value, args: &Value| {
        room.runs
            .verify_room_device("mlsQueueDelivery", business, args)
    };
    for change in [
        json!({"source":"main"}),
        json!({"epoch":4}),
        json!({"digest":"other"}),
        json!({"device":key()}),
        json!({"dreamCall":key()}),
    ] {
        assert!(queue(&embed(business.clone(), &change), &message).is_err());
    }
    for change in [
        json!({"plaintextB64":"wrong"}),
        json!({"aadB64":"wrong"}),
        json!({"id":key()}),
        json!({"fileId":FILE}),
    ] {
        assert!(queue(&business, &embed(message.clone(), &change)).is_err());
    }
    queue(&business, &message).unwrap();
    let send = |m: Value| room.check(&tx, json!({"action":"send","roster":"roster","delivery":m}));
    assert!(send(delivery()).is_err());
    room.runs
        .accepted_room_device(
            "mlsQueueDelivery",
            &business,
            &message,
            &json!({"epoch":6,"ciphertextB64":"ciphertext"}),
        )
        .unwrap();
    for k in [
        "id",
        "groupId",
        "route",
        "transportGroup",
        "epoch",
        "ciphertextB64",
        "fileId",
        "sourceId",
    ] {
        let mut bad = delivery();
        bad[k] = json!(key());
        assert!(send(bad).is_err());
    }
    let request = send(delivery()).unwrap();
    let settle = |ciphertext: &str| {
        room.runs.verify_room_device(
            "mlsSettleDelivery",
            &business,
            &json!({"groupIdB64":group(),"id":MESSAGE,"ciphertextB64":ciphertext}),
        )
    };
    assert!(settle("ciphertext").is_err());
    let receipt = json!({"stored":true,"seq":9,"id":MESSAGE,"epoch":6,"groupId":SESSION,"route":"room","transportGroup":SESSION});
    assert!(
        room.reply(
            &tx,
            &request,
            embed(receipt.clone(), &json!({"transportGroup":key()}))
        )
        .is_err()
    );
    assert!(settle("ciphertext").is_err());
    room.reply(&tx, &request, receipt).unwrap();
    assert!(settle("other").is_err());
    settle("ciphertext").unwrap();
    assert!(settle("ciphertext").is_err());
    let ack = |cipher: &str, ok: bool| {
        room.runs.accepted_room_device(
            "mlsSettleDelivery",
            &business,
            &json!({"groupIdB64":group(),"id":MESSAGE,"ciphertextB64":cipher}),
            &json!(ok),
        )
    };
    assert!(ack("other", true).is_err());
    assert!(ack("ciphertext", false).is_err());
    ack("ciphertext", true).unwrap();
    assert!(ack("ciphertext", true).is_err());
    let shown = json!({"id":MESSAGE,"sequence":"9"});
    assert_eq!(room.show(&tx, shown.clone()).await.unwrap(), shown);
}

#[tokio::test]
async fn only_a_settled_send_can_display_its_canonical_sequence() {
    let room = Room::new("send").await;
    room.approve().await;
    let pending = json!({"groupIdB64":group(),"id":MESSAGE,
        "delivery":{"epoch":6,"ciphertextB64":"ciphertext"}});
    let args = json!({"groupIdB64":group(),"id":MESSAGE,"ciphertextB64":"ciphertext"});
    let receipt = json!({"stored":true,"seq":8,"id":MESSAGE,"epoch":6,"groupId":SESSION,"route":"room","transportGroup":SESSION});
    let success = json!({"id":MESSAGE,"sequence":"8"});
    for (stage, answer) in [
        ("read", success.clone()),
        ("sent", success.clone()),
        ("stored", success.clone()),
        ("native", success.clone()),
        ("settled", json!({"id":PEER,"sequence":"8"})),
        ("settled", json!({"id":MESSAGE,"sequence":8})),
        ("settled", json!({"id":MESSAGE,"sequence":"08"})),
        ("settled", json!({"id":MESSAGE,"sequence":"9"})),
        (
            "settled",
            json!({"id":MESSAGE,"sequence":"8","error":"CANCELLED"}),
        ),
        (
            "settled",
            json!({"id":MESSAGE,"sequence":"8","debug":"forbidden"}),
        ),
        ("ok", success.clone()),
    ] {
        let tx = room.issue("retry").await;
        room.sync(&tx, json!([]));
        room.browser(&tx, "mlsPendingDelivery", &pending).unwrap();
        if stage != "read" {
            let send = room
                .check(
                    &tx,
                    json!({"action":"send","roster":"roster","delivery":delivery()}),
                )
                .unwrap();
            if stage != "sent" {
                for invalid in [
                    json!({"stored":false}),
                    json!({"seq":0}),
                    json!({"seq":"8"}),
                ] {
                    assert!(
                        room.reply(&tx, &send, embed(receipt.clone(), &invalid))
                            .is_err()
                    );
                }
                room.reply(&tx, &send, receipt.clone()).unwrap();
                if stage == "native" {
                    let body = embed(tx.clone(), &room.auth);
                    room.runs
                        .verify_room_device("mlsSettleDelivery", &body, &args)
                        .unwrap();
                } else if stage != "stored" {
                    room.browser(&tx, "mlsSettleDelivery", &args).unwrap();
                    assert!(
                        room.reply(&tx, &send, embed(receipt.clone(), &json!({"seq":9})))
                            .is_err()
                    );
                }
            }
        }
        let shown = room.show(&tx, answer).await;
        if stage == "ok" {
            assert_eq!(shown.unwrap(), success);
        } else {
            assert!(shown.is_err(), "{stage}");
        }
    }
    for cause in [
        "MISSING_KEY",
        "ROOM_ACCESS_DENIED",
        "DELIVERY_STATUS_UNKNOWN",
        "CANCELLED",
    ] {
        let tx = room.issue("retry").await;
        let error = json!({"error":cause});
        assert_eq!(room.show(&tx, error.clone()).await.unwrap(), error);
    }
    let file = room.issue("file").await;
    assert_eq!(room.show(&file, Value::Null).await.unwrap(), Value::Null);
}

#[tokio::test]
async fn outbox_lists_exact_native_metadata_and_limits_web_to_sorted_public_entries() {
    let room = Room::new("send").await;
    room.approve().await;
    let op = "mlsListPendingDeliveries";
    let args = json!({"groupIdB64":group()});
    let list = json!([{"id":MESSAGE,"attachment":false},{"id":PEER,"attachment":true}]);
    for altered in [true, false] {
        let tx = room.issue("pending").await;
        let d = embed(tx.clone(), &room.auth);
        assert!(room.runs.verify_room_device(op, &d, &args).is_err());
        room.outbox_status(&tx, json!({})).unwrap();
        assert!(
            room.check(&tx, control("mlsGroupStatus", json!({})))
                .is_err()
        );
        assert!(
            room.check(
                &tx,
                json!({"action":"send","roster":"roster","delivery":delivery()})
            )
            .is_err()
        );
        room.runs.verify_room_device(op, &d, &args).unwrap();
        room.runs
            .accepted_room_device(op, &d, &args, &list)
            .unwrap();
        assert!(room.runs.verify_room_device(op, &d, &args).is_err());
        let mut answer = json!({"pending":list});
        if altered {
            answer["pending"][0]["attachment"] = json!(true);
        }
        let shown = room.show(&tx, answer.clone()).await;
        if altered {
            assert!(shown.is_err())
        } else {
            assert_eq!(shown.unwrap(), answer)
        }
    }
    let oversized: Vec<_> = (1..34)
        .map(|n| json!({"id":Uuid::from_u128(n),"attachment":false}))
        .collect();
    for items in [
        json!([list[1], list[0]]),
        json!([list[0], list[0]]),
        json!(oversized),
        json!([{"id":MESSAGE,"attachment":"yes"}]),
        json!([{"id":MESSAGE,"attachment":true,"body":"forbidden"}]),
    ] {
        let tx = room.issue("pending").await;
        room.outbox_status(&tx, json!({})).unwrap();
        assert!(
            room.browser(&tx, op, &embed(args.clone(), &json!({"items":list})))
                .is_err()
        );
        room.browser(&tx, op, &args).unwrap();
        assert!(room.show(&tx, json!({"pending":items})).await.is_err());
    }
    let tx = room.issue("pending").await;
    room.outbox_status(&tx, json!({})).unwrap();
    room.browser(&tx, op, &args).unwrap();
    assert_eq!(
        room.show(&tx, json!({"pending":[]})).await.unwrap(),
        json!({"pending":[]})
    );
}

#[tokio::test]
async fn discard_needs_live_membership_and_the_original_lookup_without_cloud_delivery() {
    let room = Room::new("send").await;
    room.approve().await;
    let read = Room::new("read").await;
    read.approve().await;
    let cmd = "mlsDiscardDelivery";
    let lookup = json!({"groupIdB64":group(),"id":MESSAGE});
    let args = embed(lookup.clone(), &json!({"ciphertextB64":"ciphertext"}));
    let packet = json!({"epoch":4,"ciphertextB64":"ciphertext","fileId":FILE});
    let pending = embed(lookup.clone(), &json!({"delivery":packet}));
    for name in ["pending", "discard"] {
        let tx = read.issue(name).await;
        assert!(read.outbox_status(&tx, json!({})).is_err());
        for invalid in [json!({"joined":false}), json!({"devices":[]})] {
            let tx = room.issue(name).await;
            room.outbox_status(&tx, invalid).unwrap();
            assert!(room.browser(&tx, "mlsPendingDelivery", &pending).is_err());
            assert!(
                room.browser(
                    &tx,
                    "mlsListPendingDeliveries",
                    &json!({"groupIdB64":group()})
                )
                .is_err()
            );
            assert!(
                room.show(&tx, json!({"error":"MISSING_KEY","id":MESSAGE}))
                    .await
                    .is_err()
            );
        }
    }
    let tx = room.issue("discard").await;
    assert_eq!(
        room.show(&tx, json!({"completed":false})).await.unwrap(),
        json!({"completed":false})
    );
    let tx = room.issue("discard").await;
    room.outbox_status(&tx, json!({})).unwrap();
    room.browser(&tx, "mlsPendingDelivery", &lookup).unwrap();
    assert!(room.browser(&tx, cmd, &args).is_err());
    assert_eq!(
        room.show(&tx, json!({"error":"MISSING_KEY"}))
            .await
            .unwrap(),
        json!({"error":"MISSING_KEY"})
    );
    for native in [false, true] {
        let tx = room.issue("discard").await;
        let d = embed(tx.clone(), &room.auth);
        assert!(room.browser(&tx, "mlsPendingDelivery", &pending).is_err());
        room.outbox_status(&tx, json!({})).unwrap();
        assert!(room.browser(&tx, cmd, &args).is_err());
        assert!(
            room.browser(
                &tx,
                "mlsPendingDelivery",
                &embed(pending.clone(), &json!({"id":PEER}))
            )
            .is_err()
        );
        if native {
            room.runs
                .verify_room_device("mlsPendingDelivery", &d, &lookup)
                .unwrap();
            room.runs
                .accepted_room_device("mlsPendingDelivery", &d, &lookup, &packet)
                .unwrap();
        } else {
            room.browser(&tx, "mlsPendingDelivery", &pending).unwrap();
        }
        assert!(room.browser(&tx, "mlsSettleDelivery", &args).is_err());
        assert!(
            room.check(
                &tx,
                json!({"action":"send","roster":"roster","delivery":delivery()})
            )
            .is_err()
        );
        for wrong in [
            json!({"groupIdB64":"other"}),
            json!({"id":PEER}),
            json!({"ciphertextB64":"stale"}),
        ] {
            assert!(
                room.browser(&tx, cmd, &embed(args.clone(), &wrong))
                    .is_err()
            );
        }
        if native {
            room.runs.verify_room_device(cmd, &d, &args).unwrap();
            assert!(
                room.runs
                    .accepted_room_device(cmd, &d, &args, &json!(false))
                    .is_err()
            );
            room.runs
                .accepted_room_device(cmd, &d, &args, &json!(true))
                .unwrap();
        } else {
            room.browser(&tx, cmd, &args).unwrap();
        }
        assert!(room.browser(&tx, cmd, &args).is_err());
        assert_eq!(
            room.show(&tx, json!({"completed":true})).await.unwrap(),
            json!({"completed":true})
        );
    }
}

#[tokio::test]
async fn compatibility_retry_and_membership_are_confined_to_the_approved_scope() {
    let room = Room::new("send").await;
    room.approve().await;
    let tx = room.issue("retry").await;
    room.sync(&tx, json!([PEER]));
    let pending = json!({"groupIdB64":group(),"id":MESSAGE,"delivery":{"epoch":5,"ciphertextB64":"ciphertext"}});
    assert!(room.browser(&tx, "mlsPendingDelivery", &pending).is_err());
    assert!(
        room.check(
            &tx,
            control("mlsClaimKeyPackage", json!({"targetDevice":PEER}))
        )
        .is_err()
    );
    let stale = json!({"commitB64":"remove","nextTreeHash":"next","addedDevices":[],"removedDevices":[PEER]});
    let change = |proposal: &Value| {
        room.browser(
            &tx,
            "mlsPendingMembership",
            &json!({"groupIdB64":group(),"epoch":6,"treeHash":"tree","pending":proposal}),
        )
    };
    assert!(change(&embed(stale.clone(), &json!({"removedDevices":[DEVICE]}))).is_err());
    change(&stale).unwrap();
    let submit = embed(stale, &json!({"expectedEpoch":6}));
    assert!(
        room.check(
            &tx,
            control(
                "mlsSubmitCommit",
                embed(submit.clone(), &json!({"commitB64":"wrong"}))
            )
        )
        .is_err()
    );
    let request = room.check(&tx, control("mlsSubmitCommit", submit)).unwrap();
    let confirm = || {
        room.browser(
            &tx,
            "mlsConfirmPendingCommit",
            &json!({"groupIdB64":group(),"epoch":7,"commitB64":"remove","treeHash":"next"}),
        )
    };
    assert!(confirm().is_err());
    room.reply(&tx, &request, json!({"epoch":7,"treeHash":"next"}))
        .unwrap();
    confirm().unwrap();
    for extra in [
        json!({"id":key()}),
        json!({"plaintextB64":"secret"}),
        json!({"groupIdB64":"other"}),
    ] {
        assert!(
            room.browser(&tx, "mlsPendingDelivery", &embed(pending.clone(), &extra))
                .is_err()
        );
    }
    room.browser(&tx, "mlsPendingDelivery", &pending).unwrap();
    let mut m = delivery();
    assert!(
        room.check(&tx, json!({"action":"send","roster":"roster","delivery":m}))
            .is_err()
    );
    m["epoch"] = json!(5);
    room.check(&tx, json!({"action":"send","roster":"roster","delivery":m}))
        .unwrap();
}

#[tokio::test]
async fn file_binding_and_member_commands_cannot_be_substituted() {
    let room = Room::new("send").await;
    room.approve().await;
    let invite = room.issue("invite").await;
    assert!(
        room.check(&invite, json!({"action":"invite","member":USER}))
            .is_err()
    );
    room.sync(&invite, json!([]));
    assert!(
        room.check(&invite, json!({"action":"invite","member":PEER}))
            .is_err()
    );
    assert!(
        room.check(&invite, json!({"action":"remove","member":USER}))
            .is_err()
    );
    room.check(&invite, json!({"action":"invite","member":USER}))
        .unwrap();
    let tx = room.issue("file").await;
    room.sync(&tx, json!([]));
    let key_upload = key();
    room.rpc(&tx,json!({"action":"fileBegin","name":"sealed.bin","kind":"application/ciphertext","request":key_upload}),json!({"id":FILE,"committed":false})).unwrap();
    assert!(
        room.check(
            &tx,
            json!({"action":"filePart","request":key(),"id":FILE,"part":0})
        )
        .is_err()
    );
    assert!(
        room.check(
            &tx,
            json!({"action":"fileCommit","request":key_upload,"id":key()})
        )
        .is_err()
    );
    let args = json!({"groupIdB64":group(),"id":MESSAGE,"fileId":FILE,"plaintextHash":"local file descriptor hash",
        "aadB64":STANDARD.encode(json!(["daydream.delivery/1",SESSION,"room",MESSAGE,null,null,FILE]).to_string()),
        "delivery":{"epoch":6,"ciphertextB64":"ciphertext","fileId":FILE}});
    assert!(room.browser(&tx, "mlsQueueDelivery", &args).is_err());
    room.rpc(
        &tx,
        json!({"action":"fileCommit","request":key_upload,"id":FILE}),
        json!({"staged":true}),
    )
    .unwrap();
    room.browser(&tx, "mlsQueueDelivery", &args).unwrap();
    assert!(
        room.check(
            &tx,
            json!({"action":"send","roster":"roster","delivery":delivery()})
        )
        .is_err()
    );
    room.rpc(&tx,json!({"action":"send","roster":"roster","delivery":embed(delivery(),&json!({"fileId":FILE}))}),
        json!({"stored":true,"seq":12,"id":MESSAGE,"epoch":6,"groupId":SESSION,"route":"room","transportGroup":SESSION})).unwrap();
    room.browser(
        &tx,
        "mlsSettleDelivery",
        &json!({"groupIdB64":group(),"id":MESSAGE,"ciphertextB64":"ciphertext"}),
    )
    .unwrap();
    let shown = json!({"id":MESSAGE,"sequence":"12"});
    assert_eq!(room.show(&tx, shown.clone()).await.unwrap(), shown);
}

#[tokio::test]
async fn preview_needs_a_current_list_entry_and_does_not_permit_export() {
    let room = Room::new("read").await;
    room.approve().await;
    let tx = room.issue("preview").await;
    room.sync(&tx, json!([]));
    let business = embed(tx.clone(), &room.auth);
    let open = |cipher: &str| {
        room.runs.verify_room_device(
            "mlsOpenDelivery",
            &business,
            &json!({"groupIdB64":group(),"ciphertextB64":cipher}),
        )
    };
    assert!(open("ciphertext").is_err());
    let list = json!({"action":"list","after":"0"});
    let m = embed(delivery(), &json!({"fileId":FILE}));
    room.rpc(
        &tx,
        list.clone(),
        json!({"items":[{"message":MESSAGE,"state":"SEALED","attachment":true,"delivery":m}]}),
    )
    .unwrap();
    assert!(open("other").is_err());
    open("ciphertext").unwrap();
    let read = json!({"action":"fileRead","message":MESSAGE,"id":FILE,"part":0});
    for extra in [
        json!({"id":key()}),
        json!({"message":key()}),
        request("fileExport"),
    ] {
        assert!(room.check(&tx, embed(read.clone(), &extra)).is_err());
    }
    room.check(&tx, read.clone()).unwrap();
    room.rpc(
        &tx,
        list,
        json!({"items":[{"message":MESSAGE,"state":"RETRACTED"}]}),
    )
    .unwrap();
    assert!(open("ciphertext").is_err());
    assert!(room.check(&tx, read).is_err());
}

#[tokio::test]
async fn explicit_join_requires_its_own_scoped_welcome_and_rejects_managed_rooms() {
    let room = Room::new("read").await;
    room.approve().await;
    let tx = room.issue("welcome").await;
    let business = embed(tx.clone(), &json!({"device":DEVICE}));
    let new_group = Uuid::new_v4();
    let encoded = STANDARD.encode(new_group.as_bytes());
    let join = |key: &str| {
        room.runs.verify_room_device(
            "mlsJoinFromWelcome",
            &business,
            &json!({"groupIdB64":key,"epoch":2,"welcomeB64":"approved"}),
        )
    };
    assert!(join(&encoded).is_err());
    let mut d = embed(
        tx.clone(),
        &json!({"mls":{"deviceId":DEVICE,"groupId":SESSION}}),
    );
    assert!(room.runs.verify_business("mlsGroupStatus", &mut d).is_err());
    let mut d = embed(tx.clone(), &json!({"mls":{"deviceId":DEVICE}}));
    room.runs
        .verify_business("mlsFetchWelcomes", &mut d)
        .unwrap();
    room.runs
        .accepted_mls(
            text(&tx, "dreamCall").unwrap(),
            "mlsFetchWelcomes",
            &d,
            &json!({"state":"CURRENT","epoch":3,"result":{"welcomes":[
            {"id":key(),"groupId":new_group,"epoch":2,"welcomeB64":"approved"}]}}),
        )
        .unwrap();
    assert!(join(&group()).is_err());
    join(&encoded).unwrap();
    assert!(join(&encoded).is_err());
    let watch = room.issue("watch").await;
    room.check(&watch, request("status")).unwrap();
    let close = room.issue("close").await;
    room.rpc(&close, request("close"), json!({"closed":true}))
        .unwrap();
    assert!(room.check(&watch, request("status")).is_err());
}
