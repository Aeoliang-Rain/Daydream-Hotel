// Exercise the real client parser and request signatures in the synthetic
// loopback identity fixture. The browser end-to-end test separately drives the
// worker load, Fetch Metadata and the nonextractable WebCrypto signing key.
import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { request } from "node:http";

export async function browserSmoke({endpoint,origin,product,session,instance,member,prefix}) {
  assert(/^http:\/\/127\.0\.0\.1:\d{1,5}\/?$/.test(endpoint));
  const link=new URL(origin);
  assert(link.protocol==="https:"&&link.origin===origin);
  assert(/^\/(?:[a-zA-Z0-9_-]+\/)*$/.test(prefix));
  assert(["studio","admin","traveler"].includes(product));
  const call=(path,headers,body)=>new Promise((resolve,reject)=>{
    // A gateway strips its deployment prefix. Never send the synthetic
    // session to a configured public address or follow redirects.
    const req=request(new URL(path,endpoint),{
      method:body?"POST":"GET",headers:{Host:link.host,Origin:origin,Cookie:session,...headers}
    },response=>{
      const chunks=[];
      response.on("data",chunk=>chunks.push(chunk));
      response.on("error",reject);
      response.on("end",()=>{
        if(response.statusCode!==200)return reject(Error("browser fixture "+path+" "+response.statusCode));
        resolve(Buffer.concat(chunks).toString("utf8"));
      });
    });
    req.setTimeout(15000,()=>req.destroy(Error("browser fixture timeout")));
    req.on("error",reject);
    req.end(body);
  });
  const script=await call("/index.html-runtime/browser-worker.js",{
    "Sec-Fetch-Dest":"worker","Sec-Fetch-Site":"same-origin","Sec-Fetch-Mode":"same-origin"
  });
  const token=/^import '\.\.\/device\/browser\.worker\.js';\nglobalThis\.startHotelBackend\('([a-zA-Z0-9_-]{43})'\);\n$/.exec(script)?.[1];
  assert(token,"browser worker registration");
  const {privateKey,publicKey}=generateKeyPairSync("ec",{namedCurve:"P-256"});
  const {x,y}=publicKey.export({format:"jwk"});
  const key=Buffer.concat([Buffer.from([4]),Buffer.from(x,"base64url"),Buffer.from(y,"base64url")]).toString("base64url");
  async function rpc(command,seq,context="",route=""){
    const body=JSON.stringify({command,data:{}});
    const digest=createHash("sha256").update(body).digest("hex");
    const binding=["ddh.browser.v1",product,token,key,seq,context,route,digest].join("\n");
    const proof=sign("sha256",Buffer.from(binding),{key:privateKey,dsaEncoding:"ieee-p1363"}).toString("base64url");
    const reply=JSON.parse(await call("/client/rpc",{
      "Content-Type":"application/json","X-Daydream":"4",
      "X-Daydream-Worker":[token,key,seq,proof].join("."),
      ...(context?{"X-Daydream-Context":context}:{}),...(route?{"X-Daydream-Route":route}:{})
    },body));
    assert.equal(reply.id,member);
    assert.equal(reply.instance,instance);
    assert.equal(reply.product,product);
    return reply;
  }
  const me=await rpc("me",1);
  assert.match(me.context,/^[0-9a-f-]{36}$/);
  assert(/^[a-zA-Z0-9_-]{43}$/.test(me.route));
  const command={traveler:"catalog",studio:"projects",admin:"loginPolicy"}[product];
  const result=await rpc(command,2,me.context,me.route);
  assert.equal(result.operation,command);
  return me;
}
