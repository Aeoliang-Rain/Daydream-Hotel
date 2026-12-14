import {
  WASI_SUPERVISOR_CSP,
  type WasiRuntimeVersion,
  type WasiSupervisorEventMessage,
  inspectWasm,
} from "@daydream/contracts";
type Version = Exclude<WasiRuntimeVersion, "none">;
type Reason = "timeout" | "permission_revoked" | "room_closed" | "instance_switched";
type Files = Map<string, Uint8Array>;
type Policy = () => readonly [
  ReadonlySet<string>,
  ReadonlySet<string>,
  ReadonlySet<string>,
  ReadonlySet<string>,
];
export function authorized(policy: Policy, cap: string) {
  const sets = policy();
  return sets.length === 4 && sets.every((s) => s.has(cap));
}
// No guest script, URLs or dynamically generated JS enter either execution context.
// Components are lowered to a single core compute module during packaging.
const workerProgram = String.raw`
let api,version,gen,memory,fs,handles,dirty,vfs;
const send=(fields)=>postMessage({...fields,execGeneration:gen});
const view=()=>new DataView((api.memory||memory).buffer);
const range=(p,n)=>new Uint8Array(view().buffer,p,n);
const put=(p,n)=>view().setUint32(p,n,true);
let used=0;
function open(dir,flags,path,n,oflags,base,inherit,fdflags,fd){
 if(!vfs||dir!==3||n>128||handles.size>=64)return 8;
 const name=new TextDecoder("utf-8",{fatal:true}).decode(range(path,n));
 if(!/^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}$/.test(name))return 28;
 if(!fs.has(name)){
 if(!(oflags&1)||fs.size>=128)return 44;
 fs.set(name,new Uint8Array())
 }
 let id=4;while(handles.has(id))id++;handles.set(id,{name,pos:0});put(fd,id);return 0
}
function io(write,fd,vec,count,done){
 if(count>256)return 28;
 const h=handles.get(fd);if(!h)return 8;
 let total=0;
 for(let j=0;j<count;j++){
 const p=view().getUint32(vec+j*8,true),n=view().getUint32(vec+j*8+4,true);
 let file=fs.get(h.name);
 if(write){
 const end=h.pos+n;
 if(end>file.length){
 if(used+end-file.length>16777216)return 51;
 const next=new Uint8Array(end);next.set(file);used+=end-file.length;
 fs.set(h.name,next);file=next
 }
 file.set(range(p,n),h.pos);dirty.add(h.name);h.pos=end;total+=n
 }else{
 const slice=file.subarray(h.pos,h.pos+n);range(p,slice.length).set(slice);total+=slice.length;h.pos+=slice.length
 }
 }
 put(done,total);return 0
}
const put64=(p,n)=>view().setBigUint64(p,n,true);
const nano=(ms)=>BigInt(Math.floor(ms/10))*10000000n;
const random=(p,n)=>{
 if(n>1048576)return 28;
 for(let i=0;i<n;i+=65536)crypto.getRandomValues(range(p+i,Math.min(65536,n-i)));
 return 0
};
const preview={
 clock_time_get(id,precision,p){if(id!==0&&id!==1)return 28;put64(p,nano(id?performance.now():Date.now()));return 0},
 clock_res_get(id,p){if(id!==0&&id!==1)return 28;put64(p,10000000n);return 0},random_get:random,fd_write:(...a)=>io(true,...a),fd_read:(...a)=>io(false,...a),path_open:open,
 fd_close(fd){return handles.delete(fd)?0:8},
 fd_prestat_get(fd,p){if(!vfs||fd!==3)return 8;put(p,0);put(p+4,1);return 0},
 fd_prestat_dir_name(fd,p,n){if(!vfs||fd!==3||!n)return 8;range(p,1)[0]=47;return 0},
 args_sizes_get(p,n){put(p,0);put(n,0);return 0},environ_sizes_get(p,n){put(p,0);put(n,0);return 0},
 args_get(){return 0},environ_get(){return 0},proc_exit(n){throw Error(String(n))}
};
// A lowered list is written into guest memory allocated by the guest's
// canonical realloc. Never expose a host pointer, environment or handle.
function alloc(n,align=1){
 if(!Number.isSafeInteger(n)||n<0||n>1048576)throw Error();
 const p=api.cabi_realloc(0,0,align,n);
 range(p,n);return p
}
function empty(ret){put(ret,0);put(ret+4,0)}
function wall(ret,n){put64(ret,n/1000000000n);put(ret+8,Number(n%1000000000n))}
function outcome(ret,err,value){range(ret,1)[0]=err?1:0;put(ret+4,err||value)}
function stream(fd,offset,ret){
 const h=handles.get(fd);
 if(!vfs||!h||offset<0n||offset>BigInt(fs.get(h.name).length)||handles.size>=64)return outcome(ret,3,0);
 let id=4;while(handles.has(id))id++;
 handles.set(id,{name:h.name,pos:Number(offset),stream:true});outcome(ret,0,id)
}
const drop=id=>{handles.delete(id)};
const component={
 "wasi:clocks/monotonic-clock":{now:()=>nano(performance.now()),resolution:()=>10000000n},
 "wasi:clocks/wall-clock":{now:p=>wall(p,nano(Date.now())),resolution:p=>wall(p,10000000n)},
 "wasi:random/random":{
  "get-random-u64":()=>crypto.getRandomValues(new BigUint64Array(1))[0],
  "get-random-bytes"(len,ret){const n=Number(len),p=alloc(n);random(p,n);put(ret,p);put(ret+4,n)}
 },
 "wasi:cli/environment":{"get-arguments":empty,"get-environment":empty},
 "wasi:filesystem/preopens":{"get-directories"(ret){
   if(!vfs)return empty(ret);
   const p=alloc(12,4),root=alloc(1);range(root,1)[0]=47;
   put(p,3);put(p+4,root);put(p+8,1);put(ret,p);put(ret+4,1)
 }},
 "wasi:filesystem/types":{
  "[method]descriptor.open-at"(fd,flags,path,n,oflags,rights,ret){
   if(flags||oflags&~1)return outcome(ret,3,0);
   const err=open(fd,0,path,n,oflags,0,0,0,ret+4);
   outcome(ret,err?3:0,view().getUint32(ret+4,true))
  },
  "[method]descriptor.read-via-stream":stream,"[method]descriptor.write-via-stream":stream,"[resource-drop]descriptor":drop
 },
 "wasi:io/streams":{
   "[resource-drop]input-stream":drop,"[resource-drop]output-stream":drop,
   "[method]input-stream.read"(id,len,ret){
     const h=handles.get(id);if(!vfs||!h?.stream)throw Error();
     const file=fs.get(h.name),n=Math.min(file.length-h.pos,Number(len),1048576);
     if(!n)return outcome(ret,1,0);
     const p=alloc(n);range(p,n).set(file.subarray(h.pos,h.pos+n));h.pos+=n;
     outcome(ret,0,p);put(ret+8,n)
   },
   "[method]output-stream.write"(id,p,n,ret){
     if(!vfs||!handles.get(id)?.stream)throw Error();
     const vec=alloc(12,4);put(vec,p);put(vec+4,n);
     outcome(ret,io(true,id,vec,1,vec+8)?1:0,0)
   }
 }
};
onmessage=async({data:m})=>{
 try{
 if(m.type==="WASI_INIT"){
 gen=m.execGeneration;version=m.wasiVersion;vfs=m.grantedCapabilities.includes("wasi.vfs");handles=new Map();dirty=new Set();
 fs=new Map(m.vfsSnapshotEntries.map(e=>[e.path,e.bytes]));for(const b of fs.values())used+=b.length;
 const module=await WebAssembly.compile(m.wasmBytes);
 const imports=Object.create(null);
 for(const {module:key,name,kind} of WebAssembly.Module.imports(module)){
 const base=key.replace(/@0\.2\.\d+$/,"");
 const table=version==="preview1"?key==="wasi_snapshot_preview1"&&preview:component[base];
 if(kind!=="function"||!table||!Object.hasOwn(table,name)||!Object.hasOwn(version==="preview1"?{wasi_snapshot_preview1:1}:component,base))throw Error();
 (imports[key]??=Object.create(null))[name]=table[name]
 }
 api=(await WebAssembly.instantiate(module,imports)).exports;
 send({type:"WASI_READY",bootNonce:m.bootNonce});return
 }
 if(m.execGeneration!==gen||m.type!=="WASI_INVOKE")return;
 if(!Object.hasOwn(api,m.exportName)||typeof api[m.exportName]!=="function")throw Error();
 const result=api[m.exportName](...JSON.parse(m.argsJson));
 const vfsDirtyEntries=Array.from(dirty,path=>({path,bytes:fs.get(path)}));dirty.clear();
 send({type:"WASI_RESULT",callId:m.callId,ok:true,resultJson:JSON.stringify(typeof result==="bigint"?String(result):result??null),vfsDirtyEntries})
 }catch{send({type:"WASI_RESULT",callId:m.callId,ok:false,code:"INVALID_WASM_MODULE"})}
};
`;
const supervisor = String.raw`
const bootNonce=document.currentScript.dataset.nonce;
addEventListener("message",function receive(e){
 if(e.source!==parent||e.ports.length!==1||e.data!==bootNonce)return;
 removeEventListener("message",receive);
 const port=e.ports[0];let worker,gen;
 port.onmessage=({data:m})=>{
 if(m.type==="WASI_TERMINATE"){
 worker?.terminate();port.postMessage({type:"WASI_TERMINATED_ACK",execGeneration:m.execGeneration});port.close();return
 }
 if(m.type==="WASI_INIT"&&!worker&&m.bootNonce===bootNonce){
 gen=m.execGeneration;
 worker=new Worker("data:text/javascript;charset=utf-8,"+encodeURIComponent(${JSON.stringify(workerProgram)}));
 worker.onmessage=e=>port.postMessage(e.data);
 worker.onerror=()=>port.postMessage({type:"WASI_RESULT",ok:false,code:"INVALID_WASM_MODULE",execGeneration:gen});
 worker.postMessage(m,[m.wasmBytes])
 }else if(m.type==="WASI_INVOKE"&&gen===m.execGeneration)worker.postMessage(m)
 }
});
parent.postMessage({type:"WASI_BOOT",bootNonce},"*");
`;
function randomId() {
  return Array.from(crypto.getRandomValues(new Uint8Array(16)), (v) =>
    v.toString(16).padStart(2, "0"),
  ).join("");
}
export class WasiSupervisorFrame {
  readonly frame = document.createElement("iframe");
  readonly nonce = randomId();
  readonly channel = new MessageChannel();
  readonly ready: Promise<void>;
  execGeneration = 1;
  private closed = false;
  private watchdog = 0;
  private grantedVfs = false;
  isRevoked() {
    if (this.closed) return true;
    try {
      if (
        authorized(this.policy, "wasi.compute") &&
        (!this.grantedVfs || authorized(this.policy, "wasi.vfs"))
      )
        return false;
    } catch {
      /* A missing policy is a denial. */
    }
    this.terminate("permission_revoked");
    return true;
  }
  private timer = 0;
  private pending?: { id: string; resolve: (r: unknown) => void; reject: (e: Error) => void };
  private rejectReady?: (e: Error) => void;
  private handshake?: (e: MessageEvent) => void;
  constructor(
    readonly localAppUuid: string,
    version: Version,
    bytes: Uint8Array,
    readonly policy: Policy,
    readonly files: Files = new Map(),
  ) {
    if (!authorized(policy, "wasi.compute") || !["preview1", "0.2"].includes(version))
      throw Error("CAPABILITY_UNAVAILABLE");
    inspectWasm(bytes, version);
    this.validate(files);
    const frame = this.frame;
    frame.hidden = true;
    frame.sandbox.add("allow-scripts");
    const { port1, port2 } = this.channel;
    this.ready = new Promise<void>((resolve, reject) => {
      this.rejectReady = reject;
      const handshake = (e: MessageEvent) => {
        const sourceWindow = frame.contentWindow;
        if (
          !sourceWindow ||
          e.source !== sourceWindow ||
          e.origin !== "null" ||
          e.data?.type !== "WASI_BOOT" ||
          e.data.bootNonce !== this.nonce ||
          e.ports.length ||
          this.closed
        )
          return;
        window.removeEventListener("message", handshake);
        sourceWindow.postMessage(this.nonce, "*", [port2]);
        // Each verified package read owns its asset. Transfer when the view spans it.
        const wasmBytes =
          bytes.buffer instanceof ArrayBuffer && bytes.byteLength === bytes.buffer.byteLength
            ? bytes.buffer
            : new Uint8Array(bytes).buffer;
        if (this.isRevoked()) return;
        const vfs = authorized(policy, "wasi.vfs");
        this.grantedVfs = vfs;
        this.watchdog = window.setInterval(() => this.isRevoked(), 16);
        port1.postMessage(
          {
            type: "WASI_INIT",
            bootNonce: this.nonce,
            localAppUuid,
            execGeneration: this.execGeneration,
            wasiVersion: version,
            wasmBytes,
            grantedCapabilities: vfs ? ["wasi.compute", "wasi.vfs"] : ["wasi.compute"],
            vfsSnapshotEntries: vfs ? Array.from(files, ([path, bytes]) => ({ path, bytes })) : [],
          },
          [wasmBytes],
        );
      };
      this.handshake = handshake;
      window.addEventListener("message", handshake);
      port1.onmessage = ({ data: m }: { data: WasiSupervisorEventMessage }) => {
        if (this.closed) {
          if (m.type === "WASI_TERMINATED_ACK" && m.execGeneration === this.execGeneration)
            this.destroy();
          return;
        }
        if (m.execGeneration !== this.execGeneration) return;
        if (this.isRevoked()) return;
        if (m.type === "WASI_READY" && m.bootNonce === this.nonce) {
          clearTimeout(this.timer);
          resolve();
          return;
        }
        if (m.type !== "WASI_RESULT" || !m.ok || !this.pending || this.pending.id !== m.callId)
          return this.terminate("room_closed");
        try {
          const result = JSON.parse(m.resultJson);
          if (m.vfsDirtyEntries?.length) {
            const next = new Map(files);
            for (const e of m.vfsDirtyEntries) next.set(e.path, e.bytes);
            this.validate(next);
            if (
              this.closed ||
              m.execGeneration !== this.execGeneration ||
              !authorized(policy, "wasi.vfs")
            )
              return this.terminate("permission_revoked");
            for (const e of m.vfsDirtyEntries) files.set(e.path, e.bytes);
          }
          clearTimeout(this.timer);
          this.pending.resolve(result);
          this.pending = undefined;
        } catch {
          this.terminate("room_closed");
        }
      };
      this.timer = window.setTimeout(() => this.terminate("timeout"), 5000);
    });
    frame.srcdoc = `<!doctype html><meta http-equiv="Content-Security-Policy" content="${WASI_SUPERVISOR_CSP}"><script data-nonce="${this.nonce}">${supervisor}<\/script>`;
    document.body.appendChild(frame);
  }
  private validate(files: Files) {
    let total = 0;
    for (const [name, b] of files) {
      total += b.byteLength;
      if (
        files.size > 128 ||
        total > 16777216 ||
        !/^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}$/.test(name) ||
        !(b instanceof Uint8Array)
      )
        throw Error("VFS_QUOTA_EXCEEDED");
    }
  }
  async invoke(exportName: string, args: number[], timeout = 1000) {
    await this.ready;
    if (
      this.isRevoked() ||
      this.pending ||
      !this.frame.isConnected ||
      args.length > 32 ||
      !args.every(Number.isFinite) ||
      !/^[a-zA-Z_][a-zA-Z0-9_-]{0,63}$/.test(exportName)
    )
      throw Error("PERMISSION_DENIED");
    const callId = randomId();
    return new Promise<unknown>((resolve, reject) => {
      this.pending = { id: callId, resolve, reject };
      this.timer = window.setTimeout(() => this.terminate("timeout"), Math.min(5000, timeout));
      this.channel.port1.postMessage({
        type: "WASI_INVOKE",
        exportName,
        argsJson: JSON.stringify(args),
        execGeneration: this.execGeneration,
        callId,
      });
    });
  }
  terminate(reason: Reason) {
    if (this.closed) return;
    this.execGeneration++;
    this.closed = true;
    clearInterval(this.watchdog);
    clearTimeout(this.timer);
    if (this.handshake) window.removeEventListener("message", this.handshake);
    const error = Error(reason === "timeout" ? "EXEC_TIMEOUT" : "EXEC_GENERATION_STALE");
    this.pending?.reject(error);
    this.pending = undefined;
    this.rejectReady?.(error);
    this.timer = window.setTimeout(() => this.destroy(), 50);
    this.channel.port1.postMessage({
      type: "WASI_TERMINATE",
      reason,
      execGeneration: this.execGeneration,
    });
  }
  private destroy() {
    clearTimeout(this.timer);
    this.channel.port1.close();
    this.channel.port2.close();
    this.frame.remove();
  }
}
