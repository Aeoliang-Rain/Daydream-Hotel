use super::*;
use base64::engine::general_purpose::STANDARD;
const HASH: &str = "abababababababababababababababababababababababababababababababab";
const COMMIT: &str = "cmVtb3Zl";
const MESSAGE: &str = "90000000-0000-4000-8000-000000000001";
fn encoded(group: &str) -> String {
    STANDARD.encode(Uuid::parse_str(group).unwrap().as_bytes())
}
fn target(device: &str) -> Value {
    json!({"deviceId":device,"userId":TRAVELER,"instanceId":GROUP})
}
fn packet(message: &str) -> Value {
    json!({"id":message,"groupId":GROUP,"transportGroup":GROUP,"route":"room",
           "sourceId":null,"targetDeviceId":null,"ciphertextB64":"source"})
}
fn bundle(epoch: u64) -> Value {
    json!({"expectedEpoch":epoch,"commitB64":COMMIT,"nextTreeHashHex":HASH})
}

const GROUP: &str = "10000000-0000-4000-8000-000000000001";
const OTHER: &str = "10000000-0000-4000-8000-000000000002";
const ACTOR: &str = "20000000-0000-4000-8000-000000000001";
const ONE: &str = "20000000-0000-4000-8000-000000000002";
const TWO: &str = "20000000-0000-4000-8000-000000000003";
const TRAVELER: &str = "30000000-0000-4000-8000-000000000001";

struct Call {
    runs: Sessions,
    ctx: Value,
    ticket: String,
}

async fn setup(verb: &str, mut input: Value, members: bool) -> Call {
    input["groupId"] = json!(GROUP);
    input["route"] = json!("room");
    let policy = json!({"routes":[{
        "intent":"chat.perform","operation":format!("secure.mls.{verb}"),"input":input,"display":"all"
    }]});
    let code = include_str!("sdk/bin/local-policy.js.in")
        .trim()
        .replace("__POLICY__", &policy.to_string());
    let flags = if members { json!(["read","send","members"]) } else { json!(["send"]) };
    let package = json!({"sdk":5,"version":"0.1.0","requirements":{},"actions":[],"resources":[],
        "layers":{
            "main":{"role":"frontend","kind":"js","requires":{"sender":1}},
            "sender":{"role":"local","kind":"js","interface":1,"requires":{},"secure":flags,
                "sha256":digest(code.as_bytes()),"body":URL_SAFE_NO_PAD.encode(code)}
        }
    });
    let runs = Sessions::default();
    let mut ctx = open(&runs, identity(), package, "main").await.unwrap();
    let issued = dispatch(&runs, &ctx, "chat.perform", json!({})).await.unwrap();
    ctx["source"] = issued["module"].clone();
    ctx["dreamCall"] = issued["ticket"].clone();
    Call { runs, ctx, ticket: text(&issued, "ticket").unwrap().to_owned() }
}

fn receipt(result: Value) -> Value {
    json!({"state":"CURRENT","epoch":3,"result":result})
}
fn remove(device: &str, epoch: u64) -> Value {
    json!({"removedDevices":[device],"addedDevices":[],"expectedEpoch":epoch,"nextTreeHash":HASH,"commitB64":COMMIT})
}

impl Call {
    fn bindings(&self) -> Value {
        json!({"dream":self.ctx["dream"],"digest":self.ctx["digest"],"epoch":3,
            "source":"sender","dreamCall":self.ticket,"device":ACTOR})
    }
    fn web(&self, op: &str, args: Value) -> Result<()> {
        let mut d = self.bindings();
        d["nonce"] = json!(key());
        d["op"] = json!(op);
        d["args"] = args;
        self.runs.verify_web_room_device(op, &d, &d["args"])
    }
    fn prepare(&self, device: &str, epoch: u64) -> Result<()> {
        self.web("mlsPrepareRemoveMember", json!({"groupIdB64":encoded(GROUP),"target":target(device),"bundle":bundle(epoch)}))
    }
    fn add(&self, group: &str, epoch: u64) -> Result<()> {
        let mut proposal = bundle(epoch);
        proposal["welcomeB64"] = json!("welcome");
        self.web("mlsPrepareAddMember",json!({"groupIdB64":encoded(group),"packageB64":"kp","bundle":proposal}))
    }
    fn open_history(&self) -> Result<()> {
        self.web("mlsOpenDelivery",json!({"groupIdB64":encoded(GROUP),"ciphertextB64":"source","historySource":true}))
    }
    fn history(&self, source: &str) -> Result<Value> {
        let request=self.request("mlsGroupStatus",json!({"groupId":OTHER}))?;
        self.reply("mlsGroupStatus",&request,json!({"groupId":OTHER,"epoch":1,"revokedDeviceIds":[]}))?;
        let aad = json!(["daydream.delivery/1",GROUP,"room",MESSAGE,source,ONE]).to_string();
        self.web("mlsPrepareDelivery",json!({"groupIdB64":encoded(OTHER),"aadB64":STANDARD.encode(aad),
            "historySource":true,"delivery":{"epoch":1,"ciphertextB64":"wire"}}))?;
        Ok(json!({"transportGroup":OTHER,"route":"room","id":MESSAGE,"sourceId":source,
            "targetDeviceId":ONE,"epoch":1,"ciphertextB64":"wire"}))
    }
    fn request(&self, cmd: &str, mut body: Value) -> Result<Value> {
        if body.get("deviceId").is_none() {
            body["deviceId"] = json!(ACTOR);
        }
        if body.get("groupId").is_none() {
            body["groupId"] = json!(GROUP);
        }
        let mut data = self.ctx.clone();
        data["mls"] = body;
        self.runs.verify_business(cmd, &mut data)?;
        assert!(data.get("dreamCall").is_none());
        Ok(data)
    }
    fn reply(&self, cmd: &str, d: &Value, result: Value) -> Result<()> {
        self.runs.accepted_mls(&self.ticket, cmd, d, &receipt(result))
    }
    fn status(&self, epoch: u64, devices: Value) -> Result<()> {
        let request = self.request("mlsGroupStatus", json!({}))?;
        self.reply("mlsGroupStatus", &request, json!({
            "groupId":GROUP,"epoch":epoch,"revokedDeviceIds":devices
        }))
    }
    fn submit(&self, body: Value) -> Result<Value> {
        self.request("mlsSubmitCommit", body)
    }
    fn confirm(&self, request: &Value, epoch: u64) -> Result<()> {
        self.reply("mlsSubmitCommit", request, json!({"epoch":epoch,"treeHash":HASH}))?;
        self.web("mlsConfirmPendingCommit",json!({"groupIdB64":encoded(text(&request["mls"],"groupId")?),"commitB64":COMMIT,"epoch":epoch,"treeHash":HASH}))
    }
}

#[tokio::test]
async fn two_removals_need_confirmed_targets_and_sequential_acknowledgements() {
    let call = setup("post", json!({"text":"hello"}), true).await;
    let post = || call.request("mlsPostMessage", json!({"route":"room","transportGroup":GROUP,"epoch":5,"id":MESSAGE,"ciphertextB64":"wire"}));
    assert!(call.submit(remove(ONE, 3)).is_err());
    call.status(3, json!([ONE,TWO])).unwrap();
    assert!(post().is_err());
    assert!(call.submit(remove(OTHER, 3)).is_err());
    for (key, value) in [
        ("groupId", json!(OTHER)),
        ("deviceId", json!(OTHER)),
        ("removedDevices", json!([ONE,TWO])),
        ("addedDevices", json!([{"deviceId":OTHER}])),
    ] {
        let mut changed = remove(ONE, 3);
        changed[key] = value;
        assert!(call.submit(changed).is_err());
    }
    assert!(call.submit(remove(ONE, 3)).is_err());
    call.prepare(ONE, 3).unwrap();
    let first = call.submit(remove(ONE, 3)).unwrap();
    assert!(call.submit(remove(TWO, 4)).is_err());
    assert!(call.confirm(&first, 5).is_err());
    call.confirm(&first, 4).unwrap();
    assert!(call.submit(remove(ONE, 4)).is_err());
    assert!(call.status(4, json!([ONE,TWO])).is_err());
    call.prepare(TWO, 4).unwrap();
    let second = call.submit(remove(TWO, 4)).unwrap();
    call.confirm(&second, 5).unwrap();
    assert!(post().is_err());
    let aad = json!(["daydream.delivery/1",GROUP,"room",MESSAGE,null,null]).to_string();
    call.web("mlsPrepareDelivery",json!({"groupIdB64":encoded(GROUP),"plaintextHash":digest(b"hello"),
        "aadB64":STANDARD.encode(aad),"delivery":{"epoch":5,"ciphertextB64":"wire"}})).unwrap();
    post().unwrap();
    assert!(post().is_err());
    assert!(call.status(5, json!([])).is_err());
}

#[tokio::test]
async fn an_unrelated_stale_or_invalid_receipt_confers_no_authority() {
    let call = setup("encrypt", json!({}), true).await;
    let cmd = "mlsGroupStatus";
    let request = call.request(cmd, json!({})).unwrap();
    let mut result = json!({"groupId":OTHER,"epoch":3,"revokedDeviceIds":[ONE]});
    assert!(call.reply(cmd, &request, result.clone()).is_err());
    result["groupId"] = json!(GROUP);
    let mut reply = receipt(result.clone());
    reply["epoch"] = json!(4);
    assert!(call.runs.accepted_mls(&call.ticket, cmd, &request, &reply).is_err());
    assert!(call.status(3, json!([ACTOR])).is_err());
    assert!(call.status(3, json!([ONE,ONE])).is_err());
    assert!(call.status(3, json!((0..257).map(|_| key()).collect::<Vec<_>>())).is_err());
    assert!(call.submit(remove(ONE, 3)).is_err());
    call.runs.forget(&call.ctx["dream"]);
    assert!(call.reply(cmd, &request, result).is_err());
    let limited = setup("encrypt", json!({}), false).await;
    assert!(limited.status(3, json!([ONE])).is_err());
    assert!(limited.submit(remove(ONE, 3)).is_err());
}

#[tokio::test]
async fn conflict_requires_newer_status_and_allows_at_most_five_attempts() {
    let call = setup("encrypt", json!({}), true).await;
    call.status(0, json!([ONE,TWO])).unwrap();
    for epoch in 0..5 {
        call.prepare(ONE, epoch).unwrap();
        let d = call.submit(remove(ONE, epoch)).unwrap();
        let discard = || call.web("mlsDiscardPendingCommit", json!({"groupIdB64":encoded(GROUP),"commitB64":COMMIT}));
        assert!(discard().is_err());
        let winner = json!({"actorDevice":OTHER,"epoch":epoch+1,"commitB64":"win","treeHash":HASH});
        call.runs.mls_conflict(&call.ticket,&d,&json!({"error":"MLS_EPOCH_CONFLICT",
            "currentEpoch":epoch+1,"missingCommits":[winner]})).unwrap();
        discard().unwrap();
        call.web("mlsProcessCommit",json!({"groupIdB64":encoded(GROUP),"commitB64":"win","treeHash":HASH})).unwrap();
        assert!(call.status(epoch, json!([ONE,TWO])).is_err());
        assert!(call.submit(remove(ONE, epoch)).is_err());
        assert!(call.status(epoch + 1, json!([TWO])).is_err());
        assert!(call.status(epoch + 1, json!([ONE,TWO,OTHER])).is_err());
        call.status(epoch + 1, json!([ONE,TWO])).unwrap();
        assert!(call.submit(remove(TWO, epoch + 1)).is_err());
    }
    call.prepare(ONE, 5).unwrap();
    assert!(call.submit(remove(ONE, 5)).is_err());
}

#[tokio::test]
async fn explicit_member_and_self_updates_keep_their_approved_effect() {
    let call = setup("removeMember", json!({"target":target(ONE)}), true).await;
    assert!(call.prepare(TWO,1).is_err());
    call.prepare(ONE,1).unwrap();
    assert!(call.submit(remove(TWO, 1)).is_err());
    call.submit(remove(ONE, 1)).unwrap();
    assert!(call.submit(remove(ONE, 2)).is_err());
    let call = setup("selfUpdate", json!({}), true).await;
    call.web("mlsPrepareSelfUpdate",json!({"groupIdB64":encoded(GROUP),"bundle":bundle(1)})).unwrap();
    assert!(call.submit(remove(ONE, 1)).is_err());
    call.submit(json!({"addedDevices":[],"removedDevices":[],"commitB64":COMMIT,"expectedEpoch":1,"nextTreeHash":HASH})).unwrap();
    let call = setup("addMember", json!({"targetDevice":ONE}), true).await;
    let target = json!({"deviceId":ONE,"travelerId":TRAVELER,"historyMode":"after_join"});
    let invite = |item: &Value| call.submit(json!({"addedDevices":[item],"removedDevices":[],"commitB64":COMMIT,
        "expectedEpoch":1,"nextTreeHash":HASH,"welcomeB64":"welcome"}));
    assert!(invite(&target).is_err());
    let claim = call.request("mlsClaimKeyPackage", json!({"targetDevice":ONE})).unwrap();
    call.reply("mlsClaimKeyPackage", &claim, json!({"deviceId":ONE,"travelerId":TRAVELER,"packageB64":"kp"})).unwrap();
    call.add(GROUP,1).unwrap();
    for (key, value) in [("deviceId", TWO), ("travelerId",OTHER), ("historyMode","approved_history")] {
        let mut changed = target.clone();
        changed[key] = json!(value);
        assert!(invite(&changed).is_err());
    }
    invite(&target).unwrap();
}

#[tokio::test]
async fn history_cannot_change_transport_groups_or_authorize_general_removals() {
    let source = key();
    let address = json!({"targetDeviceId":ONE,"sourceId":source,"route":"room"});
    let call = setup("shareHistory", address.clone(), true).await;
    let plan = call.request("mlsPrepareHistory", address.clone()).unwrap();
    call.reply("mlsPrepareHistory", &plan, json!({
        "source":packet(&source),"targetDeviceId":ONE,"transportGroup":OTHER
    })).unwrap();
    let mut wrong = address.clone();
    wrong["transportGroup"] = json!(GROUP);
    assert!(call.request("mlsPostMessage", wrong).is_err());
    let mut change = remove(ONE, 1);
    change["groupId"] = json!(OTHER);
    assert!(call.submit(change).is_err());
    call.open_history().unwrap();
    let valid = call.history(&source).unwrap();
    call.request("mlsPostMessage", valid).unwrap();
}

#[tokio::test]
async fn new_history_pair_requires_creation_and_claim_receipts_from_the_same_call() {
    let source = key();
    let address = json!({"targetDeviceId":ONE,"sourceId":source,"route":"room"});
    let call = setup("shareHistory", address.clone(), true).await;
    let create = || call.request("mlsCreateGroup", json!({"groupId":OTHER}));
    assert!(create().is_err());
    let plan = call.request("mlsPrepareHistory", address.clone()).unwrap();
    call.reply("mlsPrepareHistory", &plan, json!({
        "source":packet(&source),"targetDeviceId":ONE,"transportGroup":null
    })).unwrap();
    call.open_history().unwrap();
    call.web("mlsCreateGroup",json!({"groupIdB64":encoded(OTHER)})).unwrap();
    let creation = create().unwrap();
    let claim = || call.request("mlsClaimKeyPackage", json!({"targetDevice":ONE}));
    assert!(claim().is_err());
    call.reply("mlsCreateGroup", &creation, json!({"groupId":OTHER})).unwrap();
    let item = json!({"deviceId":ONE,"travelerId":TRAVELER,"historyMode":"after_join"});
    call.reply("mlsClaimKeyPackage", &claim().unwrap(), json!({"deviceId":ONE,"travelerId":TRAVELER,"packageB64":"kp"})).unwrap();
    call.add(OTHER,0).unwrap();
    let pair = |group: &str| call.submit(json!({
        "groupId":group,"expectedEpoch":0,"addedDevices":[item],"removedDevices":[],
        "commitB64":COMMIT,"welcomeB64":"welcome","nextTreeHash":HASH
    }));
    assert!(pair(GROUP).is_err());
    let commit = pair(OTHER).unwrap();
    let mut delivery = address;
    delivery["transportGroup"] = json!(OTHER);
    assert!(call.request("mlsPostMessage", delivery.clone()).is_err());
    call.confirm(&commit, 1).unwrap();
    call.request("mlsPostMessage", call.history(&source).unwrap()).unwrap();
}

#[tokio::test]
async fn existing_local_group_needs_its_own_call_even_without_a_mailbox() {
    let call = setup("decrypt", json!({"ciphertextB64":"sealed"}), true).await;
    let mut d = call.bindings();
    let op = "mlsDecryptApplication";
    let args = json!({"groupIdB64":encoded(GROUP),"ciphertextB64":"sealed","deviceId":ACTOR,"dream":d["dream"]});
    for (key, wrong) in [
        ("source",json!("main")), ("dreamCall",json!(key())), ("epoch",json!(4)),
        ("ref",json!(OTHER)), ("session",json!(GROUP)), ("permission",json!("e2eeRead")),
        ("device",json!(OTHER)), ("digest",json!("old"))
    ] {
        let mut forged=d.clone();
        forged[key]=wrong;
        assert!(call.runs.verify_room_device(op,&forged,&args).is_err());
    }
    for (key, wrong) in [("groupIdB64",json!(encoded(OTHER))),("ciphertextB64",json!("other")),("historySource",json!(true))] {
        let mut forged=args.clone();
        forged[key]=wrong;
        assert!(call.runs.verify_room_device(op,&d,&forged).is_err());
    }
    for cmd in ["mlsLeaveLocal","mlsGroupSummary","mlsPrepareSelfUpdate","mlsExportSecret","mlsPendingMembership"] {
        assert!(call.runs.verify_room_device(cmd,&d,&json!({"groupIdB64":encoded(GROUP)})).is_err());
    }
    call.runs.verify_room_device(op,&d,&args).unwrap();
    assert!(call.runs.verify_room_device(op,&d,&args).is_err());
    call.runs.forget(&d["dream"]);
    assert!(call.runs.accepted_room_device(op,&d,&args,&Value::Null).is_err());
    let remote = setup("decrypt", json!({"ciphertextB64":"sealed"}), true).await;
    assert!(remote.web(op,args).is_err());
    assert!(remote.web(op,json!({"groupIdB64":encoded(GROUP),"ciphertextHash":HASH})).is_err());
    remote.web(op,json!({"groupIdB64":encoded(GROUP),"ciphertextHash":digest(b"sealed")})).unwrap();
    let summary=setup("summary",json!({}),true).await;
    d=summary.bindings();
    let args=json!({"groupIdB64":encoded(GROUP)});
    summary.runs.verify_room_device("mlsGroupSummary",&d,&args).unwrap();
    assert!(summary.runs.verify_room_device("mlsGroupSummary",&d,&args).is_err());
}

#[tokio::test]
async fn snapshot_and_encrypt_bind_group_epoch_label_and_input_bytes() {
    let snapshot = setup("exportSnapshotKey",json!({"epoch":256}),true).await;
    let args=json!({"groupIdB64":encoded(GROUP),"len":32,"labelB64":STANDARD.encode("ddh-snapshot"),
        "contextB64":STANDARD.encode(256u64.to_be_bytes())});
    for (key,wrong) in [
        ("labelB64",json!(STANDARD.encode("key"))),("contextB64",json!(STANDARD.encode(255u64.to_be_bytes()))),
        ("len",json!(64)),("groupIdB64",json!(encoded(OTHER)))
    ] {
        let mut forged=args.clone();
        forged[key]=wrong;
        assert!(snapshot.runs.verify_room_device("mlsExportSecret",&snapshot.bindings(),&forged).is_err());
    }
    assert!(snapshot.web("mlsExportSecret",args.clone()).is_err());
    snapshot.runs.verify_room_device("mlsExportSecret",&snapshot.bindings(),&args).unwrap();
    let call=setup("encrypt",json!({"text":"text","aad":"aad"}),true).await;
    let local=|body:&str,aad:&str| call.runs.verify_room_device("mlsEncryptApplication",&call.bindings(),
       &json!({"groupIdB64":encoded(GROUP),"plaintextB64":STANDARD.encode(body),"aadB64":STANDARD.encode(aad)}));
    assert!(local("text","aad").is_err());
    call.status(2,json!([])).unwrap();
    assert!(local("other","aad").is_err());
    assert!(local("text","other").is_err());
    local("text","aad").unwrap();
    assert!(local("text","aad").is_err());
}

#[tokio::test]
async fn explicit_conflict_can_only_confirm_the_matching_local_winner() {
    let call=setup("selfUpdate",json!({}),true).await;
    let d=call.bindings();
    let args=json!({"groupIdB64":encoded(GROUP)});
    let op="mlsPrepareSelfUpdate";
    call.runs.verify_room_device(op,&d,&args).unwrap();
    let mut proposed=bundle(2);
    proposed["groupIdB64"]=json!(encoded(GROUP));
    proposed["nextEpoch"]=json!(3);
    call.runs.accepted_room_device(op,&d,&args,&proposed).unwrap();
    let mut request=json!({"expectedEpoch":2,"commitB64":"other","nextTreeHash":HASH,"addedDevices":[],"removedDevices":[]});
    assert!(call.submit(request.clone()).is_err());
    request["commitB64"]=json!(COMMIT);
    let tx=call.submit(request).unwrap();
    let conflict=json!({"error":"MLS_EPOCH_CONFLICT","currentEpoch":3,"missingCommits":[
        {"actorDevice":ACTOR,"epoch":3,"commitB64":COMMIT,"treeHash":HASH}
    ]});
    let confirm=|| call.web("mlsConfirmPendingCommit",json!({"groupIdB64":encoded(GROUP),"epoch":3,"commitB64":COMMIT,"treeHash":HASH}));
    for (key,wrong) in [("error",json!("CONFLICT")),("currentEpoch",json!(2)),("missingCommits",json!([]))]{
        let mut forged=conflict.clone();
        forged[key]=wrong;
        assert!(call.runs.mls_conflict(&call.ticket,&tx,&forged).is_err());
    }
    assert!(confirm().is_err());
    call.runs.mls_conflict(&call.ticket,&tx,&conflict).unwrap();
    assert!(call.web("mlsDiscardPendingCommit",json!({"groupIdB64":encoded(GROUP),"commitB64":COMMIT})).is_err());
    confirm().unwrap();
    assert!(confirm().is_err());
}

#[tokio::test]
async fn automatic_welcomes_are_scoped_to_the_verified_page_and_manual_sync_is_independent() {
    const UNRELATED: &str = "10000000-0000-4000-8000-000000000003";
    let groups = [GROUP, OTHER, UNRELATED];
    let welcomes =
        groups.map(|group| json!({"id":key(),"groupId":group,"epoch":1,"welcomeB64":"welcome"}));
    for (verb, directed) in [("fetch", false), ("fetch", true), ("syncWelcomes", false)] {
        let call = setup(verb, json!({}), true).await;
        if verb == "fetch" {
            let page = call
                .request("mlsFetchMessages", json!({"route":"room","after":0}))
                .unwrap();
            assert!(call.request("mlsFetchWelcomes", json!({})).is_err());
            let mut messages = vec![];
            if directed {
                let mut copy = packet(MESSAGE);
                copy["transportGroup"] = json!(OTHER);
                copy["targetDeviceId"] = json!(ACTOR);
                copy["sourceId"] = json!(ONE);
                messages.push(copy);
            }
            call.reply("mlsFetchMessages", &page, json!({"messages":messages}))
                .unwrap();
        }
        let inbox = call.request("mlsFetchWelcomes", json!({})).unwrap();
        call.reply("mlsFetchWelcomes", &inbox, json!({"welcomes":welcomes}))
            .unwrap();
        for (group, w) in groups.into_iter().zip(&welcomes) {
            let summary = || call.web("mlsGroupSummary", json!({"groupIdB64":encoded(group)}));
            let join = || {
                call.web(
                    "mlsJoinFromWelcome",
                    json!({
                        "groupIdB64":encoded(group),"epoch":1,"welcomeB64":"welcome"
                    }),
                )
            };
            let sync = || call.request("mlsFetchCommits", json!({"groupId":group,"afterEpoch":1}));
            let ack = || call.request("mlsAckWelcome", json!({"welcomeId":w["id"]}));
            if verb == "fetch" && group != GROUP && !(directed && group == OTHER) {
                assert!(summary().is_err());
                assert!(join().is_err());
                assert!(sync().is_err());
                assert!(ack().is_err());
                continue;
            }
            summary().unwrap();
            join().unwrap();
            assert!(ack().is_err());
            let commits = sync().unwrap();
            call.reply(
                "mlsFetchCommits",
                &commits,
                json!({"commits":[],"hasMore":false}),
            )
            .unwrap();
            ack().unwrap();
            assert!(ack().is_err());
        }
    }
}

#[tokio::test]
async fn explicit_fetch_and_process_must_match_real_scoped_pages() {
    let call=setup("fetch",json!({}),true).await;
    let req=call.request("mlsFetchMessages",json!({"route":"room","after":0})).unwrap();
    let read=|| call.web("mlsOpenDelivery",json!({"groupIdB64":encoded(GROUP),"ciphertextB64":"source"}));
    assert!(read().is_err());
    let page=|| call.request("mlsFetchCommits",json!({"afterEpoch":1}));
    assert!(page().is_err());
    call.reply("mlsFetchMessages",&req,json!({"messages":[packet(MESSAGE)]})).unwrap();
    let sync=page().unwrap();
    let replay=|commit:&str|call.web("mlsProcessCommit",json!({"groupIdB64":encoded(GROUP),"commitB64":commit,"treeHash":HASH}));
    assert!(replay(COMMIT).is_err());
    call.reply("mlsFetchCommits",&sync,json!({"commits":[{"epoch":2,"actorDevice":ONE,"commitB64":COMMIT,"treeHash":HASH}]})).unwrap();
    assert!(replay("swapped").is_err());
    replay(COMMIT).unwrap();
    assert!(replay(COMMIT).is_err());
    assert!(call.open_history().is_err());
    read().unwrap();
    assert!(read().is_err());
}
