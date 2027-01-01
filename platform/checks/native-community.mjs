// Stateful tests with the real database, hotel, identity UI and native
// product service. Only the downstream OIDC and repository sites are fixtures.
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, randomBytes, randomUUID } from "node:crypto";
import { once } from "node:events";
import { createServer } from "node:http";
import { setTimeout as delay } from "node:timers/promises";
import pg from "pg";
import { frame, operation, unpack } from "./native-interaction.mjs";
import { readyAccounts, syntheticReceipt } from "../verify-legal.mjs";

const secret = () => randomBytes(32).toString("base64url");
const forge = "https://community.example.test";

function communityServer() {
  const stored = new Map();
  const upstream = (req) => {
    const h = req.headers;
    assert.equal(h.host, new URL(forge).host);
    assert.equal(h["x-forwarded-proto"], "https");
    for (const name of Object.keys(h)) {
      assert(!name.startsWith("x-hotel-") && !["x-daydream", "x-route", "authorization",
        "proxy-authorization"].includes(name));
    }
    if (h.cookie) assert(stored.has(h.cookie));
    return stored.get(h.cookie);
  };
  const server = createServer(async (req, res) => {
    const account = upstream(req);
    if (req.url === "/user/login") {
      assert(!account);
      const nonce = secret();
      const cookie = "i_like_gitea=" + secret();
      stored.set(cookie, nonce);
      res.setHeader("set-cookie", cookie + "; HttpOnly; Secure; Path=/; SameSite=Lax");
      return res.writeHead(200, { "content-type": "text/html" }).end(nonce);
    }
    if (req.url === "/redirect") return res.writeHead(302, { location: "https://other.test/" }).end();
    if (req.url === "/cookie") return res.writeHead(200, { "set-cookie": "wid=1; Domain=example.test" }).end();
    if (!account) return res.writeHead(401).end();
    if (req.url === "/user/settings") {
      assert.equal(req.method, "POST");
      assert.equal(req.headers.origin, forge);
      assert.equal(req.headers["x-csrf-token"], account);
      const body = [];
      for await (const chunk of req) body.push(chunk);
      return res.writeHead(200, { "content-type": "application/octet-stream" }).end(Buffer.concat(body));
    }
    if (req.url === "/") return res.writeHead(200, { "content-type": "text/html" }).end(account);
    assert.fail("unexpected community resource");
  });
  server.on("upgrade", (req, socket) => {
    assert(upstream(req));
    assert.equal(req.url, "/notifications");
    assert.equal(req.headers.origin, forge);
    const accept = createHash("sha1").update(req.headers["sec-websocket-key"] +
      "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
    socket.on("error", () => socket.destroy());
    socket.write("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" +
      "Sec-WebSocket-Accept: " + accept + "\r\n\r\n");
    socket.write(Buffer.from([129, 2, 79, 75]));
  });
  return server;
}

async function checkCommunity(db, origin, ingress, users, aa, bb, post) {
  const ask = (auth) => ingress.send("/client/forge-ui", {
    headers: { origin, "x-daydream":"4", ...auth },
  });
  const open = async (auth) => {
    const reply = await ask(auth);
    assert.equal(reply.status, 200);
    const data = await reply.json();
    assert.equal(data.origin, forge);
    assert(data.remaining > 0 && data.remaining <= 1800);
    assert.match(data.communityProof, /^[a-zA-Z0-9_-]{43}$/);
    return { ...auth, "x-hotel-community": data.communityProof };
  };
  const [a, b] = await Promise.all([open(aa), open(bb)]);
  const send = (token, path, options = {}) => ingress.send("/client/forge-ui",
    operation(origin, token, path, options));
  const read = async (...args) => unpack(await send(...args));
  const fork = await open(aa);
  assert.equal((await send(aa, "/")).status, 403);
  assert.equal((await send({ ...a, cookie: b.cookie }, "/")).status, 403);
  for (const path of ["/a/x.git/info/refs", "//other.test/", "/v2", "/redirect", "/cookie"])
    assert.equal((await send(a, path)).status, 403);
  for (const headers of [{origin}, {authorization:"test"}, {cookie:"route=a"}, {"sec-fetch-dest":"serviceworker"}])
    assert.equal((await send(a,"/",{headers})).status,403);
  const first = await read(a, "/user/login");
  assert.equal(first.status, 200);
  assert(!first.headers.has("set-cookie"));
  for (const other of [b, fork]) assert.equal((await read(other, "/")).status, 401);
  const second = await read(b, "/user/login");
  assert.notEqual(first.text, second.text);
  assert.equal((await read(a, "/")).text, first.text);
  const data = randomBytes(12_345);
  const headers = {origin: forge, "x-csrf-token": first.text, "content-type": "application/octet-stream"};
  const upload = await read(a, "/user/settings", {method:"POST", body:data, headers});
  assert(upload.body.equals(data));
  const close = (auth) => ingress.send("/client/forge-ui", {
    method: "DELETE", headers: {origin,"x-daydream":"4",...auth},
  });
  const socket = async (auth) => {
    const packet = frame({method:"GET", path:"/notifications", headers:[["origin",forge]]});
    const stream = await ingress.send("/client/forge-socket", { headers: {
      origin, "x-daydream":"4", ...auth, "x-hotel-window":packet.toString("base64url"),
      connection:"Upgrade",upgrade:"websocket","sec-websocket-version":"13",
      "sec-websocket-key":randomBytes(16).toString("base64"),
    }});
    assert.equal(stream.status, undefined);
    const chunks = [];
    stream.on("data", (d) => chunks.push(d));
    for (let n=0;n<40 && Buffer.concat(chunks).length<4;n++) await delay(50);
    assert(Buffer.concat(chunks).equals(Buffer.from([129,2,79,75])));
    return {closed:once(stream,"close")};
  };
  const untilClosed = async (pending, action) => {
    let ended=false;
    const done=(await pending).closed.then(()=>{ended=true;});
    await delay(350);
    assert(!ended);
    await action();
    await Promise.race([done, delay(5500,null,{ref:false})]);
    assert(ended, "community stream survived revocation");
  };
  await untilClosed(socket(a), async () => assert.equal((await close(a)).status,204));
  assert.equal((await send(a,"/")).status,403);
  assert.equal((await read(b,"/")).text, second.text);
  await untilClosed(socket(b), async () =>
    db.query("UPDATE traveler SET creator=false WHERE id=$1",[users.b]));
  assert.equal((await send(b,"/")).status,403);
  assert.equal((await ask(bb)).status,403);
  assert.equal((await close(fork)).status,204);
  assert.equal((await post("b","logout",bb)).status,200);
  assert([401,403].includes((await send(b,"/")).status));
  const last=await open(aa);
  await read(last,"/user/login");
  await untilClosed(socket(last), async () =>
    assert.equal((await post("a","logout",aa)).status,200));
  assert([401,403].includes((await send(last,"/")).status));
  console.log("Studio: community accounts, independent cookies, origin, binary form, WebSocket, permission withdrawal and logout passed");
}

export async function nativeHotel({instance, start, users, visit, origin, connect, stop}) {
  const database = process.env.TEST_DATABASE_URL;
  assert(/^postgres(?:ql)?:\/\/[^/]+@127\.0\.0\.1:\d+\/daydream_test$/.test(database));
  const schema = "application_" + randomBytes(12).toString("hex");
  const db = new pg.Client({ connectionString:database });
  const server = communityServer();
  const keys = {admin:secret(),studio:secret(),traveler:secret()};
  await db.connect();
  try {
    server.listen(0,"127.0.0.1");
    await once(server,"listening");
    await db.query("CREATE SCHEMA "+schema);
    await db.query("SET search_path="+schema);
    const url=new URL(database);
    url.searchParams.set("options","-csearch_path="+schema);
    const hotel = await start("hotel", {
      HOTEL_ID:instance, DATABASE_URL:url.href, KEY_STUDIO:keys.studio,
      KEY_ADMIN:keys.admin, KEY_TRAVELER:keys.traveler,
      HOTEL_VISIT_KEY:visit, HOTEL_DATA_KEY:secret(), HOTEL_SYNC_KEY:secret(),
      HOTEL_INITIAL_LOGIN_MODES:"internal,external",
      FORGEJO_ENDPOINT:"http://127.0.0.1:"+server.address().port,
      FORGEJO_SERVICE_ID:randomUUID(), FORGEJO_UI_ORIGIN:forge,
      BUILDER_PUBLIC_KEY:generateKeyPairSync("ed25519").publicKey.export({format:"jwk"}).x,
    });
    await db.query("INSERT INTO traveler(id,subject,name,operator,creator) VALUES "+
      "($1,'a','First',true,true),($2,'b','Second',false,true)",[users.a, users.b]);
    const login = async (product,legal) => {
      const client = await connect(product, hotel, keys[product], legal);
      const {post,authenticate,review,confirm} = client;
      const start = async (lane) => confirm(lane, await review(lane, await authenticate(lane)));
      const enter = async (lane) => {
        const account=await start(lane);
        const me=await post(lane,"rpc",account,"me");
        assert.equal(me.status,200);
        assert.equal((await me.json()).id,users[lane]);
        return account;
      };
      return {...client,start,enter};
    };
    const live = async () => (await db.query("SELECT operation,actor FROM cloud_login WHERE NOT ended")).rows;
    const ended = async (operation) => {
      const result = await db.query("SELECT ended FROM cloud_login WHERE operation=$1",[operation]);
      assert.deepEqual(result.rows,[{ended:true}]);
      for(const table of ["cloud_run","connector_consent","cloud_manage_prompt"])
        assert.equal((await db.query("SELECT 1 FROM "+table+" WHERE operation=$1",[operation])).rowCount,0);
    };
    const admin = await login("admin",null);
    for(const phase of ["summary","confirm","delivery"]) {
      const stage=await admin.authenticate("a");
      const auth=phase==="summary"?stage:await admin.review("a",stage);
      const cancel=phase==="delivery"?await admin.confirm("a",auth):auth;
      const quit=await admin.post("a","logout",cancel);
      assert.equal(quit.status,200);
      assert.equal((await admin.post("a","rpc",cancel,"me")).status,401);
      assert.deepEqual(await live(),[]);
    }
    const manager=await admin.enter("a");
    const [current]=await live();
    assert.equal(current.actor,users.a);
    assert.equal((await admin.post("a","rpc",manager,"endCloudLogin")).status,403);
    assert.equal((await admin.post("a","logout",manager)).status,200);
    await ended(current.operation);
    assert.equal((await admin.post("a","logout",manager)).status,200);
    assert.equal((await admin.post("a","rpc",manager,"me")).status,401);
    console.log("Admin: unpublished policy, staged and active cancellation, persistent revocation and replay denial passed");
    await readyAccounts(db,false);
    const studio=await login("studio",syntheticReceipt);
    const [aa,bb]=await Promise.all([studio.enter("a"),studio.enter("b")]);
    assert.equal((await live()).length,2);
    await checkCommunity(db,origin,studio.ingress,users,aa,bb,studio.post);
    assert.deepEqual(await live(),[]);
    const traveler=await login("traveler",syntheticReceipt);
    const [alice,bob]=await Promise.all([traveler.enter("a"),traveler.enter("b")]);
    const ops=await live();
    assert.equal(ops.length,2);
    await db.query("WITH req AS (INSERT INTO legal_case(account,kind,reason,status,due) "+
      "VALUES($1,'restrict','test','limited',now()) RETURNING id,account) "+
      "INSERT INTO legal_restriction(request,account,kind) SELECT id,account,'restrict' FROM req",[users.a]);
    assert.equal((await traveler.post("a","rpc",alice,"catalog")).status,403);
    await traveler.authenticate("a",true);
    const quit=await traveler.post("a","logout",alice);
    assert.equal(quit.status,200);
    await ended(ops.find(({actor})=>actor===users.a).operation);
    assert.equal((await traveler.post("a","rpc",alice,"me")).status,401);
    assert.equal((await traveler.post("b","rpc",bob,"catalog")).status,200);
    assert.equal((await traveler.post("b","logout",bob)).status,200);
    assert.deepEqual(await live(),[]);
    console.log("Traveler: processing restriction, database revocation and separate account continuity passed");
  } finally {
    await stop();
    server.closeAllConnections();
    server.close();
    await db.query("DROP SCHEMA IF EXISTS "+schema+" CASCADE");
    await db.end();
  }
}
