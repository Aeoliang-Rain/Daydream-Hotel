import {
  type CommandDeclaration,
  CommandDeclarationSchema,
  type EffectiveLimits,
  WASI_SUPERVISOR_CSP,
  type WasiCommandOutput,
  type WasiRuntimeVersion,
  buildCommandInvocation,
  defaultLimits,
  inspectWasm,
} from "@daydream/contracts";
import { decodeBase64Strict, encodeBase64 } from "./binary.js";

type Version = Exclude<WasiRuntimeVersion, "none">;
type Reason = "timeout" | "permission_revoked" | "room_closed" | "instance_switched";
type Files = Map<string, Uint8Array>;
type Policy = () => readonly [
  ReadonlySet<string>,
  ReadonlySet<string>,
  ReadonlySet<string>,
  ReadonlySet<string>,
];

export interface WasiModuleBytes {
  bytes: Uint8Array;
  sha256?: string;
  wasmMaxPages?: number;
}

type ModuleEntry = Uint8Array | WasiModuleBytes;

export interface WasiCommandFileInput {
  name: string;
  bytes?: Uint8Array | ArrayBuffer | string;
  data?: Uint8Array | ArrayBuffer | string;
  maxBytes?: number;
  handleId?: string;
  virtualPath?: string;
}

export interface WasiRunCommandInput {
  commandId?: string;
  argv?: readonly string[];
  modulePath?: string;
  module?: string;
  entrypoint?: string;
  declaration?: CommandDeclaration;
  command?: CommandDeclaration;
  args?: Record<string, unknown>;
  stdin?: string | Uint8Array | ArrayBuffer | Record<string, unknown> | unknown[];
  stdinBytes?: Uint8Array | ArrayBuffer;
  stdinText?: string;
  stdinBase64?: string;
  timeoutMs?: number;
  slotId?: string;
  callId?: string;
  readFiles?: readonly WasiCommandFileInput[];
  writeFiles?: readonly WasiCommandFileInput[];
  onProgress?: (event: WasiProgressEvent) => void;
  signal?: AbortSignal;
}

export interface WasiProgressEvent {
  callId: string;
  slotId: string;
  commandId: string;
  percent?: number;
  message?: string;
  progress?: { percent?: number; message?: string };
  stdoutBytes?: number;
  stderrText?: string;
  elapsedMs?: number;
  timeoutMs: number;
}

export interface WasiCommandRunResult {
  ok: true;
  exitCode: number;
  stdoutBytes: number;
  stderrText: string;
  outputs: WasiCommandOutput[];
}

export interface WasiSupervisorOptions {
  modules: ReadonlyMap<string, ModuleEntry> | Record<string, ModuleEntry>;
  commands?: readonly CommandDeclaration[] | ReadonlyMap<string, CommandDeclaration>;
  files?: Files;
  subscribeRevocation?: (onPolicyChange: () => void) => () => void;
}

export class WasiSupervisorError extends Error {
  readonly code: string;
  readonly details?: Record<string, unknown>;

  constructor(code: string, message: string = code, details?: Record<string, unknown>) {
    super(message);
    this.name = "WasiSupervisorError";
    this.code = code;
    if (details !== undefined) this.details = details;
  }
}

function commandError(
  code: string,
  message: string = code,
  details?: Record<string, unknown>,
): WasiSupervisorError {
  return new WasiSupervisorError(code, message, details);
}

export function authorized(policy: Policy, cap: string) {
  const sets = policy();
  return sets.length === 4 && sets.every((set) => set.has(cap));
}

function normalizeComputeErrorCode(code: string): string {
  switch (code) {
    case "INVALID_WASM_MODULE":
      return "COMPUTE_INVALID_MODULE";
    case "MEMORY_LIMIT_EXCEEDED":
      return "COMPUTE_MEMORY_LIMIT";
    case "VFS_QUOTA_EXCEEDED":
      return "COMPUTE_VFS_QUOTA";
    case "EXEC_TIMEOUT":
      return "COMPUTE_TIMEOUT";
    case "EXEC_GENERATION_STALE":
      return "COMPUTE_CANCELLED";
    default:
      return code;
  }
}

function randomHex(bytes = 16): string {
  return Array.from(crypto.getRandomValues(new Uint8Array(bytes)), (value) =>
    value.toString(16).padStart(2, "0"),
  ).join("");
}

function randomUuid(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x40;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = Array.from(bytes, (value) => value.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function decodeBase64(value: string): Uint8Array {
  return decodeBase64Strict(value);
}

function toBytes(value: unknown): Uint8Array | null {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  if (typeof value === "string") return new TextEncoder().encode(value);
  return null;
}

// No guest script, URLs or dynamically generated JS enter either execution context.
// Components are lowered to a single core compute module during packaging.
const workerProgram = (stdoutLimit: number) => String.raw`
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
let slotVersion=null,slotModules=new Map(),moduleCache=new Map();
async function runWasiCommand(m){
 const startTime=performance.now();
 let exitCodeValue=null,fatalCode=null,fatalDetails=null;
 let progressTimer=0,pendingProgress=null,lastProgressAt=-Infinity;
 let cmdMemory=null;
 let apiExports=null;
 function fail(code,details){
  fatalCode=code;fatalDetails=details||null;
  throw Error(code);
 }
 function doExit(code){ exitCodeValue=code; throw Error("__wasi_exit__"); }
 function clearProgressTimer(){ if(progressTimer){ clearTimeout(progressTimer); progressTimer=0; } pendingProgress=null; }
 function sendError(code,details){
  clearProgressTimer();
  postMessage({type:"WASI_RESULT",execGeneration:m.execGeneration,callId:m.callId,slotId:m.slotId,ok:false,code:code,details:details||undefined});
 }
 try{
 const ver=m.wasiVersion||slotVersion;
 if(ver!=="preview1"&&ver!=="0.2"){ sendError("INVALID_WASM_MODULE"); return; }
 const modulePath=typeof m.modulePath==="string"?m.modulePath:"";
 const moduleBytes=slotModules.get(modulePath);
 if(!(moduleBytes instanceof Uint8Array)){ sendError("INVALID_WASM_MODULE"); return; }
 let compiled=null;
 try{
  const cached=moduleCache.get(modulePath);
  if(cached && cached.version===ver && cached.bytes===moduleBytes){
   compiled=cached.module;
  }else{
   compiled=await WebAssembly.compile(moduleBytes);
   moduleCache.set(modulePath,{version:ver,bytes:moduleBytes,module:compiled});
  }
 }catch(e){ sendError("INVALID_WASM_MODULE"); return; }
 const argv=Array.isArray(m.argv)?m.argv.map(function(v){return String(v);}):[];
 const encoder=new TextEncoder();
 const decoderStrict=new TextDecoder("utf-8",{fatal:true});
 const decoderLoose=new TextDecoder("utf-8");
 const stdinBytes=m.stdinBytes instanceof Uint8Array?m.stdinBytes:new Uint8Array(0);
 if(stdinBytes.byteLength>4194304){ sendError("PAYLOAD_TOO_LARGE",{maxBytes:4194304,stream:"stdin"}); return; }
 let stdinPos=0;
 const readMap=new Map(),writeMap=new Map(),fds=new Map();
 fds.set(0,{kind:"stdin"});
 fds.set(1,{kind:"stdout"});
 fds.set(2,{kind:"stderr"});
 fds.set(3,{kind:"preopen"});
 let usedBytes=0;
 for(const raw of (Array.isArray(m.readFiles)?m.readFiles:[])){
  const name=raw&&typeof raw.name==="string"?raw.name:"";
  if(!/^[A-Za-z][A-Za-z0-9_-]{0,31}$/.test(name)||readMap.has(name)||writeMap.has(name)){ sendError("INVALID_COMMAND_ARGS"); return; }
  const bytes=raw.bytes instanceof Uint8Array?raw.bytes:new Uint8Array(0);
  const maxBytes=raw.maxBytes===undefined?16777216:Number(raw.maxBytes);
  if(!Number.isSafeInteger(maxBytes)||maxBytes<1||maxBytes>16777216){ sendError("INVALID_COMMAND_ARGS"); return; }
  if(bytes.byteLength>maxBytes){ sendError("PAYLOAD_TOO_LARGE",{maxBytes:maxBytes,stream:"in"}); return; }
  readMap.set(name,{name:name,bytes:bytes,maxBytes:maxBytes});
  usedBytes+=bytes.byteLength;
 }
 for(const raw of (Array.isArray(m.writeFiles)?m.writeFiles:[])){
  const name=raw&&typeof raw.name==="string"?raw.name:"";
  if(!/^[A-Za-z][A-Za-z0-9_-]{0,31}$/.test(name)||readMap.has(name)||writeMap.has(name)){ sendError("INVALID_COMMAND_ARGS"); return; }
  const maxBytes=raw.maxBytes===undefined?8388608:Number(raw.maxBytes);
  if(!Number.isSafeInteger(maxBytes)||maxBytes<1||maxBytes>16777216){ sendError("INVALID_COMMAND_ARGS"); return; }
  writeMap.set(name,{name:name,virtualPath:typeof raw.virtualPath==="string"&&raw.virtualPath?raw.virtualPath:("/out/"+name),maxBytes:maxBytes,bytes:new Uint8Array(0)});
 }
 if(usedBytes>16777216){ sendError("COMPUTE_VFS_QUOTA",{maxBytes:16777216}); return; }
 const stdoutChunks=[];
 let stdoutLen=0;
 const stderrParts=[];
 let stderrRaw=0;
 let stderrLine=[];
 function postProgress(percent,message){
  postMessage({
   type:"WASI_PROGRESS",
   execGeneration:m.execGeneration,
   callId:m.callId,
   slotId:m.slotId,
   timeoutMs:m.timeoutMs,
   stdoutBytes:stdoutLen,
   stderrText:(stderrParts.join("")+(stderrLine.length?decoderLoose.decode(Uint8Array.from(stderrLine)):"")).slice(0,65536),
   elapsedMs:Math.max(0,Math.round(performance.now()-startTime)),
   percent:percent,
   message:message,
   progress:{percent:percent,message:message}
  });
 }
 function emitProgress(percent,message){
  const now=performance.now();
  if(now-lastProgressAt>=100){
   lastProgressAt=now;pendingProgress=null;
   if(progressTimer){ clearTimeout(progressTimer); progressTimer=0; }
   postProgress(percent,message);
  }else{
   pendingProgress={percent:percent,message:message};
   if(!progressTimer){
    const wait=Math.max(1,100-(now-lastProgressAt));
    progressTimer=setTimeout(function(){
     progressTimer=0;
     if(pendingProgress){
      const item=pendingProgress; pendingProgress=null;
      lastProgressAt=performance.now();
      postProgress(item.percent,item.message);
     }
    },wait);
   }
  }
 }
 function processStderrLine(lineBytes,hadNewline){
  const text=decoderLoose.decode(Uint8Array.from(lineBytes));
  const marker="::daydream-progress::";
  if(text.indexOf(marker)===0){
   const raw=text.slice(marker.length);
   try{
    const parsed=JSON.parse(raw);
    if(parsed && typeof parsed==="object" && typeof parsed.percent==="number" && Number.isFinite(parsed.percent) && typeof parsed.message==="string"){
     const percent=Math.max(0,Math.min(100,parsed.percent));
     const message=parsed.message.slice(0,256);
     emitProgress(percent,message);
     return;
    }
   }catch(e){}
  }
  stderrParts.push(hadNewline?text+"\n":text);
 }
 function feedStderr(bytes){
  for(let i=0;i<bytes.length;i++){
   const b=bytes[i];
   if(b===10){
    processStderrLine(stderrLine,true);
    stderrLine=[];
   }else{
    stderrLine.push(b);
   }
  }
 }
 function writeStderr(bytes){
  stderrRaw+=bytes.length;
  if(stderrRaw>262144) fail("PAYLOAD_TOO_LARGE",{maxBytes:262144,stream:"stderr"});
  feedStderr(bytes);
 }
 function appendStdout(bytes){
  if(stdoutLen+bytes.length>${stdoutLimit}) fail("PAYLOAD_TOO_LARGE",{maxBytes:${stdoutLimit},stream:"stdout"});
  stdoutChunks.push(bytes.slice());
  stdoutLen+=bytes.length;
 }
 function allocHandle(){
  let id=4;
  while(fds.has(id)) id++;
  return id;
 }
 function memoryBytes(p,n){
  if(!cmdMemory) throw Error("NO_MEMORY");
  const buffer=cmdMemory.buffer;
  if(!Number.isInteger(p)||!Number.isInteger(n)||p<0||n<0||p+n>buffer.byteLength) throw Error("OUT_OF_BOUNDS");
  return new Uint8Array(buffer,p,n);
 }
 function dataView(){
  if(!cmdMemory) throw Error("NO_MEMORY");
  return new DataView(cmdMemory.buffer);
 }
 function getU32(p){ return dataView().getUint32(p,true); }
 function putU32(p,v){ dataView().setUint32(p,v>>>0,true); }
 function setU8(p,v){ memoryBytes(p,1)[0]=v; }
 function putU64(p,v){ dataView().setBigUint64(p,BigInt(v),true); }
 function allocMem(size,align){
  align=align||1;
  if(!Number.isSafeInteger(size)||size<0||size>16777216) fail("COMPUTE_MEMORY_LIMIT",{maxBytes:16777216});
  if(!cmdMemory) fail("COMPUTE_MEMORY_LIMIT");
  if(typeof apiExports.cabi_realloc==="function"){
   const p=apiExports.cabi_realloc(0,0,align,size);
   if(!Number.isInteger(p)||p<0||p+size>cmdMemory.buffer.byteLength) fail("COMPUTE_MEMORY_LIMIT");
   return p;
  }
  if(size===0) return 0;
  const pages=Math.max(1,Math.ceil((size+align)/65536));
  const old=cmdMemory.grow(pages);
  if(old<0) fail("COMPUTE_MEMORY_LIMIT");
  return old*65536;
 }
 function writeOutputFile(entry,pos,data){
  const end=pos+data.length;
  if(end>entry.maxBytes) fail("COMPUTE_VFS_QUOTA",{maxBytes:entry.maxBytes});
  const oldLen=entry.bytes.length;
  const newLen=Math.max(oldLen,end);
  const delta=Math.max(0,newLen-oldLen);
  if(usedBytes+delta>16777216) fail("COMPUTE_VFS_QUOTA",{maxBytes:16777216});
  if(newLen!==oldLen){
   const next=new Uint8Array(newLen);
   next.set(entry.bytes);
   entry.bytes=next;
   usedBytes+=delta;
  }
  entry.bytes.set(data,pos);
  return end;
 }
 function writeFd(fd,bytes){
  if(fd===1){ appendStdout(bytes); return {ok:true}; }
  if(fd===2){ writeStderr(bytes); return {ok:true}; }
  const h=fds.get(fd);
  if(!h) return {err:8};
  if(h.kind==="file"||h.kind==="stream"){
   if(h.dir==="in"||h.writable===false) return {err:69};
   const out=writeMap.get(h.name);
   if(!out) return {err:69};
   if(h.append) h.pos=out.bytes.length;
   h.pos=writeOutputFile(out,h.pos,bytes);
   return {ok:true};
  }
  return {err:8};
 }
 function readFd(fd,maxLen){
  const len=Math.max(0,Math.min(Number.isFinite(Number(maxLen))?Number(maxLen):0,1048576));
  if(fd===0){
   const avail=stdinBytes.subarray(stdinPos,stdinPos+len);
   const copy=avail.slice();
   stdinPos+=copy.length;
   return {bytes:copy,eof:copy.length===0&&stdinPos>=stdinBytes.length};
  }
  const h=fds.get(fd);
  if(!h) return {err:8};
  if(h.kind==="file"||h.kind==="stream"){
   if(h.kind==="stream" && h.mode!=="read") return {err:8};
   let file=null;
   if(h.dir==="in") file=readMap.get(h.name)||null;
   else if(h.dir==="out") file=writeMap.get(h.name)||null;
   if(!file) return {err:8};
   const start=Math.max(0,h.pos);
   const slice=file.bytes.subarray(start,Math.min(file.bytes.length,start+len));
   const copy=slice.slice();
   h.pos=start+copy.length;
   return {bytes:copy,eof:copy.length===0&&start>=file.bytes.length};
  }
  return {err:8};
 }
 function inputBytesForRead(fd,len){
  if(fd===0||fd===1||fd===2||fd===3){
   if(fd===0) return readFd(0,len);
   return {err:8};
  }
  return readFd(fd,len);
 }
 function pathName(pathPtr,pathLen){
  const len=Number(pathLen);
  if(!Number.isInteger(len)||len<0||len>256) return null;
  let raw="";
  try{ raw=decoderStrict.decode(memoryBytes(pathPtr,len)); }catch(e){ return null; }
  const normalized=raw.charAt(0)==="/"?raw.slice(1):raw;
  return normalized;
 }
 function parseVfsPath(raw){
  if(typeof raw!=="string") return null;
  const match=/^(in|out)\/([A-Za-z][A-Za-z0-9_-]{0,31})$/.exec(raw);
  if(!match) return null;
  return {dir:match[1],name:match[2]};
 }
 const WRITE_RIGHTS=(1n<<0n)|(1n<<3n)|(1n<<4n)|(1n<<6n)|(1n<<8n)|(1n<<9n)|(1n<<10n)|(1n<<11n)|(1n<<12n)|(1n<<16n)|(1n<<17n)|(1n<<19n)|(1n<<20n)|(1n<<22n)|(1n<<23n)|(1n<<24n)|(1n<<25n)|(1n<<26n);
 function previewArgsSizes(argcPtr,bufSizePtr){
  let total=0;
  for(const arg of argv) total+=encoder.encode(arg).length+1;
  putU32(argcPtr,argv.length);
  putU32(bufSizePtr,total);
  return 0;
 }
 function previewArgsGet(argvPtr,bufPtr){
  let offset=0;
  for(let i=0;i<argv.length;i++){
   const bytes=encoder.encode(argv[i]);
   putU32(argvPtr+i*4,bufPtr+offset);
   memoryBytes(bufPtr+offset,bytes.length).set(bytes);
   memoryBytes(bufPtr+offset+bytes.length,1)[0]=0;
   offset+=bytes.length+1;
  }
  return 0;
 }
 function previewPathOpen(dirfd,dirflags,pathPtr,pathLen,oflags,rightsBase,rightsInherit,fdflags,outFdPtr){
  if(m.vfsAllowed!==true||Number(dirfd)!==3) return 8;
  const raw=pathName(pathPtr,pathLen);
  if(raw===null) return 28;
  const parsed=parseVfsPath(raw);
  if(!parsed) return 2;
  const of=Number(oflags),ff=Number(fdflags);
  if(!Number.isFinite(of)||!Number.isFinite(ff)||(of&~15)!==0||(ff&~31)!==0) return 28;
  let rights=0n;
  try{ rights=typeof rightsBase==="bigint"?rightsBase:BigInt(rightsBase||0); }catch(e){ return 28; }
  if(parsed.dir==="in"){
   const file=readMap.get(parsed.name);
   if(!file) return 2;
   if((of&1)!==0||(of&2)!==0||(of&8)!==0) return 2;
   if((ff&1)!==0) return 2;
   if((rights&WRITE_RIGHTS)!==0n) return 2;
   const id=allocHandle();
   fds.set(id,{kind:"file",name:parsed.name,dir:"in",pos:0,writable:false,readable:true});
   putU32(outFdPtr,id);
   return 0;
  }
  const out=writeMap.get(parsed.name);
  if(!out) return 2;
  if((of&2)!==0) return 2;
  if((of&8)!==0 && out.bytes.length>0){
   usedBytes=Math.max(0,usedBytes-out.bytes.length);
   out.bytes=new Uint8Array(0);
  }
  const id=allocHandle();
  fds.set(id,{kind:"file",name:parsed.name,dir:"out",pos:0,writable:true,readable:false,append:(ff&1)!==0});
  putU32(outFdPtr,id);
  return 0;
 }
 function previewFdWrite(fd,vecPtr,vecCount,nwrittenPtr){
  const count=Number(vecCount);
  if(!Number.isInteger(count)||count<0||count>256) return 28;
  let total=0;
  for(let i=0;i<count;i++){
   const ptr=getU32(vecPtr+i*8);
   const len=getU32(vecPtr+i*8+4);
   const bytes=memoryBytes(ptr,len).slice();
   const result=writeFd(Number(fd),bytes);
   if(result.err){
    putU32(nwrittenPtr,total);
    return result.err;
   }
   total+=bytes.length;
  }
  putU32(nwrittenPtr,total);
  return 0;
 }
 function previewFdRead(fd,vecPtr,vecCount,nreadPtr){
  const count=Number(vecCount);
  if(!Number.isInteger(count)||count<0||count>256) return 28;
  let total=0;
  for(let i=0;i<count;i++){
   const ptr=getU32(vecPtr+i*8);
   const len=getU32(vecPtr+i*8+4);
   const result=inputBytesForRead(Number(fd),len);
   if(result.err){
    putU32(nreadPtr,total);
    return result.err;
   }
   const bytes=result.bytes;
   if(bytes.length>0) memoryBytes(ptr,bytes.length).set(bytes);
   total+=bytes.length;
   if(bytes.length<len) break;
  }
  putU32(nreadPtr,total);
  return 0;
 }
 const previewImports={
  args_sizes_get:previewArgsSizes,
  args_get:previewArgsGet,
  environ_sizes_get(p1,p2){ putU32(p1,0); putU32(p2,0); return 0; },
  environ_get(){ return 0; },
  proc_exit(code){ doExit((Number(code)>>>0)&255); return 0; },
  clock_time_get(id,precision,p){
   const clockId=Number(id);
   if(clockId!==0&&clockId!==1) return 28;
   const ns=clockId===0?BigInt(Date.now())*1000000n:BigInt(Math.floor(performance.now()*1000000));
   putU64(p,ns);
   return 0;
  },
  clock_res_get(id,p){
   const clockId=Number(id);
   if(clockId!==0&&clockId!==1) return 28;
   putU64(p,1000000n);
   return 0;
  },
  random_get(p,n){
   const len=Number(n);
   if(!Number.isInteger(len)||len<0||len>1048576) return 28;
   const target=memoryBytes(p,len);
   for(let i=0;i<len;i+=65536) crypto.getRandomValues(target.subarray(i,Math.min(i+65536,len)));
   return 0;
  },
  fd_write:previewFdWrite,
  fd_read:previewFdRead,
  fd_close(fd){
   const id=Number(fd);
   if(id<4) return 8;
   return fds.delete(id)?0:8;
  },
  fd_prestat_get(fd,p){
   if(m.vfsAllowed!==true||Number(fd)!==3) return 8;
   putU32(p,0);
   putU32(p+4,1);
   return 0;
  },
  fd_prestat_dir_name(fd,p,n){
   if(m.vfsAllowed!==true||Number(fd)!==3||Number(n)<1) return 8;
   memoryBytes(p,1)[0]=47;
   return 0;
  },
  path_open:previewPathOpen
 };
 function stringListResult(ret,items){
  if(items.length===0){ putU32(ret,0); putU32(ret+4,0); return; }
  const arrPtr=allocMem(items.length*8,4);
  for(let i=0;i<items.length;i++){
   const bytes=encoder.encode(items[i]);
   let ptr=0;
   if(bytes.length>0){
    ptr=allocMem(bytes.length,1);
    memoryBytes(ptr,bytes.length).set(bytes);
   }
   putU32(arrPtr+i*8,ptr);
   putU32(arrPtr+i*8+4,bytes.length);
  }
  putU32(ret,arrPtr);
  putU32(ret+4,items.length);
 }
 function resOk(ret,value){
  setU8(ret,0);
  if(value!==undefined) putU32(ret+4,value>>>0);
 }
 function resErr(ret,code){
  setU8(ret,1);
  putU32(ret+4,code>>>0);
 }
 function streamListOk(ret,bytes){
  if(bytes.length===0){
   setU8(ret,0); putU32(ret+4,0); putU32(ret+8,0);
   return;
  }
  const ptr=allocMem(bytes.length,1);
  memoryBytes(ptr,bytes.length).set(bytes);
  setU8(ret,0);
  putU32(ret+4,ptr);
  putU32(ret+8,bytes.length);
 }
 function streamErrorResult(ret){
  setU8(ret,1);
  putU32(ret+4,1);
 }
 function streamOkEmpty(ret){ setU8(ret,0); }
 function componentReadStream(id,len,ret){
  const result=inputBytesForRead(Number(id),Number(len));
  if(result.err || result.eof){ streamErrorResult(ret); return; }
  streamListOk(ret,result.bytes);
 }
 function componentOutputWrite(id,ptr,len,ret){
  const bytes=memoryBytes(ptr,Number(len)).slice();
  const result=writeFd(Number(id),bytes);
  if(result.err){ streamErrorResult(ret); return; }
  streamOkEmpty(ret);
 }
 function componentCheckWrite(id,ret){
  const fd=Number(id);
  const h=fds.get(fd);
  let remaining=-1;
  if(fd===1) remaining=${stdoutLimit}-stdoutLen;
  else if(fd===2) remaining=262144-stderrRaw;
  else if(h && (h.kind==="file"||h.kind==="stream") && h.dir==="out"){
   const out=writeMap.get(h.name);
   if(out) remaining=Math.max(0,out.maxBytes-out.bytes.length);
  }
  if(remaining<0||remaining===undefined){ streamErrorResult(ret); return; }
  setU8(ret,0);
  dataView().setBigUint64(ret+8,BigInt(Math.max(0,remaining)),true);
 }
 function componentFlush(id,ret){
  const fd=Number(id);
  const h=fds.get(fd);
  if(fd===1||fd===2||(h && (h.kind==="stream"||h.kind==="file") && h.dir==="out" && h.writable!==false)) streamOkEmpty(ret);
  else streamErrorResult(ret);
 }
 function componentOpenAt(fd,pathFlags,pathPtr,pathLen,openFlags,descriptorFlags,ret){
  if(Number(fd)!==3){ resErr(ret,3); return; }
  const pf=Number(pathFlags),of=Number(openFlags),df=Number(descriptorFlags);
  if((pf&~1)!==0||(of&~15)!==0||(df&~63)!==0){ resErr(ret,12); return; }
  if(m.vfsAllowed!==true){ resErr(ret,0); return; }
  const raw=pathName(pathPtr,pathLen);
  if(raw===null){ resErr(ret,12); return; }
  const parsed=parseVfsPath(raw);
  if(!parsed){ resErr(ret,0); return; }
  if(parsed.dir==="in"){
   const file=readMap.get(parsed.name);
   if(!file){ resErr(ret,20); return; }
   if((of&(1|2|8))!==0||(df&(2|4|8|16|32))!==0){ resErr(ret,33); return; }
   const id=allocHandle();
   fds.set(id,{kind:"file",name:parsed.name,dir:"in",pos:0,writable:false,readable:true});
   resOk(ret,id);
   return;
  }
  const out=writeMap.get(parsed.name);
  if(!out){ resErr(ret,20); return; }
  if((of&2)!==0||(df&32)!==0){ resErr(ret,0); return; }
  if((of&8)!==0 && out.bytes.length>0){
   usedBytes=Math.max(0,usedBytes-out.bytes.length);
   out.bytes=new Uint8Array(0);
  }
  const id=allocHandle();
  fds.set(id,{kind:"file",name:parsed.name,dir:"out",pos:0,writable:true,readable:false});
  resOk(ret,id);
 }
 function componentStreamAt(fd,offset,ret,write){
  const id=Number(fd);
  const h=fds.get(id);
  if(!h||h.kind!=="file"){ resErr(ret,3); return; }
  if(write && h.dir==="in"){ resErr(ret,33); return; }
  startOffsetCheck:
  {
   let offsetNum=0;
   try{ offsetNum=Number(offset); }catch(e){ resErr(ret,34); break startOffsetCheck; }
   if(!Number.isSafeInteger(offsetNum)||offsetNum<0){ resErr(ret,34); break startOffsetCheck; }
   const outEntry=writeMap.get(h.name);
   if(h.dir==="out" && outEntry && offsetNum>outEntry.maxBytes){ resErr(ret,34); break startOffsetCheck; }
   const streamId=allocHandle();
   fds.set(streamId,{kind:"stream",name:h.name,dir:h.dir,pos:offsetNum,mode:write?"write":"read",writable:write,readable:!write});
   resOk(ret,streamId);
  }
 }
 const componentImports={
  "wasi:clocks/monotonic-clock":{
   now(){ return BigInt(Math.floor(performance.now()*1000000)); },
   resolution(){ return 1000000n; }
  },
  "wasi:clocks/wall-clock":{
   now(ret){
    const ms=Date.now();
    putU64(ret,BigInt(Math.floor(ms/1000)));
    putU32(ret+8,Math.floor((ms%1000)*1000000));
   },
   resolution(ret){
    putU64(ret,0n);
    putU32(ret+8,1000000);
   }
  },
  "wasi:random/random":{
   "get-random-u64":function(){ return crypto.getRandomValues(new BigUint64Array(1))[0]; },
   "get-random-bytes":function(len,ret){
    const n=Number(len);
    if(!Number.isSafeInteger(n)||n<0||n>1048576) fail("COMPUTE_MEMORY_LIMIT",{maxBytes:1048576});
    const ptr=allocMem(n,1);
    const target=memoryBytes(ptr,n);
    for(let i=0;i<n;i+=65536) crypto.getRandomValues(target.subarray(i,Math.min(i+65536,n)));
    putU32(ret,ptr);
    putU32(ret+4,n);
   }
  },
  "wasi:cli/environment":{
   "get-arguments":function(ret){ stringListResult(ret,argv); },
   "get-environment":function(ret){ putU32(ret,0); putU32(ret+4,0); }
  },
  "wasi:cli/stdin":{
   "get-stdin":function(){ if(!fds.has(0)) fds.set(0,{kind:"stdin"}); return 0; }
  },
  "wasi:cli/stdout":{
   "get-stdout":function(){ if(!fds.has(1)) fds.set(1,{kind:"stdout"}); return 1; }
  },
  "wasi:cli/stderr":{
   "get-stderr":function(){ if(!fds.has(2)) fds.set(2,{kind:"stderr"}); return 2; }
  },
  "wasi:cli/exit":{
   "exit":function(status){ doExit(Number(status)===0?0:1); }
  },
  "wasi:filesystem/preopens":{
   "get-directories":function(ret){
    if(m.vfsAllowed!==true){ putU32(ret,0); putU32(ret+4,0); return; }
    const rootPtr=allocMem(1,1);
    memoryBytes(rootPtr,1)[0]=47;
    const arrPtr=allocMem(12,4);
    putU32(arrPtr,3);
    putU32(arrPtr+4,rootPtr);
    putU32(arrPtr+8,1);
    putU32(ret,arrPtr);
    putU32(ret+4,1);
   }
  },
  "wasi:filesystem/types":{
   "[method]descriptor.open-at":componentOpenAt,
   "[method]descriptor.read-via-stream":function(fd,offset,ret){ componentStreamAt(fd,offset,ret,false); },
   "[method]descriptor.write-via-stream":function(fd,offset,ret){ componentStreamAt(fd,offset,ret,true); },
   "[resource-drop]descriptor":function(id){ fds.delete(Number(id)); }
  },
  "wasi:io/streams":{
   "[method]input-stream.read":componentReadStream,
   "[method]input-stream.blocking-read":componentReadStream,
   "[method]output-stream.write":componentOutputWrite,
   "[method]output-stream.blocking-write-and-flush":componentOutputWrite,
   "[method]output-stream.check-write":componentCheckWrite,
   "[method]output-stream.flush":componentFlush,
   "[resource-drop]input-stream":function(id){ fds.delete(Number(id)); },
   "[resource-drop]output-stream":function(id){ fds.delete(Number(id)); }
  },
  "wasi:io/error":{
   "[resource-drop]error":function(id){ fds.delete(Number(id)); }
  }
 };
 const imports=Object.create(null);
 for(const {module:key,name,kind} of WebAssembly.Module.imports(compiled)){
  const base=key.replace(/@0\.2\.\d+$/,"");
  const table=ver==="preview1"?(key==="wasi_snapshot_preview1"?previewImports:null):(Object.prototype.hasOwnProperty.call(componentImports,base)?componentImports[base]:null);
  if(kind!=="function"||!table||!Object.prototype.hasOwnProperty.call(table,name)){ sendError("INVALID_WASM_MODULE"); return; }
  if(!imports[key]) imports[key]=Object.create(null);
  imports[key][name]=table[name];
 }
 let instance=null;
 try{
  instance=new WebAssembly.Instance(compiled,imports);
 }catch(e){
  if(fatalCode){ sendError(fatalCode !== "INVALID_WASM_MODULE"?fatalCode:"COMPUTE_TRAP",fatalDetails||undefined); return; }
  const msg=String(e&&e.message||e);
  if(typeof WebAssembly.RuntimeError==="function" && e instanceof WebAssembly.RuntimeError){
   sendError(/out of memory|allocation/i.test(msg)?"COMPUTE_MEMORY_LIMIT":"COMPUTE_TRAP");
  }else{
   sendError("INVALID_WASM_MODULE");
  }
  return;
 }
 apiExports=instance.exports;
 cmdMemory=apiExports.memory&&typeof apiExports.memory==="object"?apiExports.memory:null;
 const entryName=typeof m.entrypoint==="string"&&m.entrypoint?m.entrypoint:"_start";
 let entry=apiExports[entryName];
 let usedRun=false;
 if(typeof entry!=="function"&&entryName==="_start"&&typeof apiExports.run==="function"){
  entry=apiExports.run;
  usedRun=true;
 }
 if(entryName==="run") usedRun=true;
 if(typeof entry!=="function"){ sendError("INVALID_WASM_MODULE"); return; }
 let exitCode=0;
 try{
  const returned=entry();
  if(exitCodeValue!==null) exitCode=exitCodeValue;
  else if(usedRun && (typeof returned==="number"||typeof returned==="bigint")){
   exitCode=Number(returned)&255;
  }
 }catch(e){
  if(exitCodeValue!==null){
   exitCode=exitCodeValue;
  }else if(fatalCode){
   sendError(fatalCode,fatalDetails||undefined);
   return;
  }else{
   const msg=String(e&&e.message||e);
   if(/out of memory|memory allocation|allocation failed|Maximum memory/i.test(msg)) sendError("COMPUTE_MEMORY_LIMIT");
   else sendError("COMPUTE_TRAP");
   return;
  }
 }
 if(stderrLine.length>0){ processStderrLine(stderrLine,false); stderrLine=[]; }
 clearProgressTimer();
 let stdoutData=null;
 if(stdoutChunks.length>0){
  stdoutData=new Uint8Array(stdoutLen);
  let offset=0;
  for(const chunk of stdoutChunks){ stdoutData.set(chunk,offset); offset+=chunk.length; }
 }else{
  stdoutData=new Uint8Array(0);
 }
 const stdoutText=decoderLoose.decode(stdoutData);
 const stderrText=stderrParts.join("");
 const outputs=[];
 const transfers=[];
 for(const [name,entryFile] of writeMap){
  const data=entryFile.bytes;
  const handleId=(function(){
   const b=new Uint8Array(16);
   crypto.getRandomValues(b);
   b[6]=(b[6]&15)|64;
   b[8]=(b[8]&63)|128;
   let s="";
   for(let i=0;i<16;i++){
    const h=b[i].toString(16);
    s+=(h.length===1?"0":"")+h;
    if(i===3||i===5||i===7||i===9) s+="-";
   }
   return s;
  })();
  outputs.push({name:name,virtualPath:entryFile.virtualPath,handleId:handleId,bytes:data.byteLength,sizeBytes:data.byteLength,data:data});
 }
 transfers.push(stdoutData.buffer);
 for(const out of outputs){
  if(out.data && out.data.buffer && transfers.indexOf(out.data.buffer)<0) transfers.push(out.data.buffer);
 }
 postMessage({
  type:"WASI_COMMAND_RESULT",
  execGeneration:m.execGeneration,
  callId:m.callId,
  slotId:m.slotId,
  exitCode:(exitCode>>>0)&255,
  stdoutBytes:stdoutLen,
  stdoutText:stdoutText,
  stdoutData:stdoutData,
  stderrText:stderrText,
  outputs:outputs,
  timeoutMs:m.timeoutMs,
  durationMs:Math.max(0,Math.round(performance.now()-startTime))
 },transfers);
 }catch(e){
  if(exitCodeValue!==null){
   const zero=new Uint8Array(0);
   postMessage({type:"WASI_COMMAND_RESULT",execGeneration:m.execGeneration,callId:m.callId,slotId:m.slotId,exitCode:(exitCodeValue>>>0)&255,stdoutBytes:0,stdoutText:"",stdoutData:zero,stderrText:"",outputs:[],timeoutMs:m.timeoutMs,durationMs:Math.max(0,Math.round(performance.now()-startTime))},[zero.buffer]);
   return;
  }
  if(fatalCode){ sendError(fatalCode,fatalDetails||undefined); return; }
  const msg=String(e&&e.message||e);
  if(/out of memory|memory allocation|allocation failed|Maximum memory/i.test(msg)) sendError("COMPUTE_MEMORY_LIMIT");
  else sendError("COMPUTE_TRAP");
 }
}
onmessage=async({data:m})=>{
 if(m&&m.type==="WASI_SLOT_INIT"){
  slotVersion=m.wasiVersion;
  slotModules=new Map();
  moduleCache=new Map();
  if(Array.isArray(m.modules)){
   for(const entry of m.modules){
    if(entry&&typeof entry.path==="string"){
     if(entry.bytes instanceof ArrayBuffer) slotModules.set(entry.path,new Uint8Array(entry.bytes));
     else if(entry.bytes instanceof Uint8Array) slotModules.set(entry.path,entry.bytes);
    }
   }
  }
  return;
 }
 if(m&&m.type==="WASI_RUN"){ await runWasiCommand(m); return; }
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
 }catch{ send({type:"WASI_RESULT",callId:m&&m.callId,ok:false,code:"INVALID_WASM_MODULE"}) }
};
`;

const supervisor = (stdoutLimit: number) => String.raw`
const bootNonce=document.currentScript.dataset.nonce;
addEventListener("message",function receive(e){
 if(e.source!==parent||e.ports.length!==1||e.data!==bootNonce)return;
 removeEventListener("message",receive);
 const port=e.ports[0];
 let legacyWorker=null,gen=0,version=null;
 let modulesStore=new Map();
 const slots=[
  {slotId:null,callId:null,worker:null,busy:false},
  {slotId:null,callId:null,worker:null,busy:false}
 ];
 function safeTerminate(worker){
  if(!worker)return;
  try{ worker.onmessage=null; worker.onerror=null; worker.onmessageerror=null; worker.terminate(); }catch(err){}
 }
 function terminateSlot(slot){
  if(slot.worker){ safeTerminate(slot.worker); slot.worker=null; }
  slot.busy=false; slot.callId=null; slot.slotId=null;
 }
 function postSlotError(slot,code){
  const callId=slot.callId,slotId=slot.slotId;
  const fatal=code==="COMPUTE_TRAP"||code==="COMPUTE_MEMORY_LIMIT"||code==="COMPUTE_VFS_QUOTA"||code==="INVALID_WASM_MODULE";
  if(fatal) terminateSlot(slot);
  else { slot.busy=false; slot.callId=null; slot.slotId=null; }
  port.postMessage({type:"WASI_RESULT",execGeneration:gen,callId:callId,slotId:slotId,ok:false,code:code});
 }
 function spawnSlot(slot){
  const worker=new Worker("data:text/javascript;charset=utf-8,"+encodeURIComponent(${JSON.stringify(workerProgram(stdoutLimit))}));
  slot.worker=worker;
  const transfers=[];
  const mods=[];
  for(const [path,bytes] of modulesStore){
   const copy=new Uint8Array(bytes);
   transfers.push(copy.buffer);
   mods.push({path:path,bytes:copy.buffer});
  }
  worker.postMessage({type:"WASI_SLOT_INIT",wasiVersion:version,modules:mods},transfers);
  worker.onmessage=function(event){
   if(slot.worker!==worker)return;
   const d=event.data;
   if(!d||typeof d!=="object"){ postSlotError(slot,"COMPUTE_TRAP"); return; }
   if(d.type==="WASI_PROGRESS"){
    port.postMessage({type:"WASI_PROGRESS",execGeneration:gen,callId:d.callId,slotId:d.slotId||slot.slotId,timeoutMs:d.timeoutMs,stdoutBytes:d.stdoutBytes,stderrText:d.stderrText,elapsedMs:d.elapsedMs,percent:d.percent,message:d.message,progress:d.progress});
    return;
   }
   if(d.type==="WASI_COMMAND_RESULT"){
    if(d.callId!==slot.callId)return;
    const callId=slot.callId;
    slot.busy=false; slot.callId=null; slot.slotId=null;
    port.postMessage({
     type:"WASI_COMMAND_RESULT",
     execGeneration:gen,
     callId:callId,
     slotId:d.slotId||slot.slotId,
     commandId:d.commandId,
     exitCode:d.exitCode,
     stdoutBytes:d.stdoutBytes,
     stdoutText:d.stdoutText,
     stdoutData:d.stdoutData,
     stderrText:d.stderrText,
     outputs:d.outputs,
     timeoutMs:d.timeoutMs,
     durationMs:d.durationMs
    });
    return;
   }
   if(d.type==="WASI_RESULT" && d.ok===false){
    if(d.callId!==slot.callId)return;
    const code=typeof d.code==="string"?d.code:"COMPUTE_TRAP";
    const slotId=d.slotId||slot.slotId;
    const callId=slot.callId;
    const fatal=code==="COMPUTE_TRAP"||code==="COMPUTE_MEMORY_LIMIT"||code==="COMPUTE_VFS_QUOTA"||code==="INVALID_WASM_MODULE";
    if(fatal) terminateSlot(slot);
    else { slot.busy=false; slot.callId=null; slot.slotId=null; }
    port.postMessage({type:"WASI_RESULT",execGeneration:gen,callId:callId,slotId:slotId,ok:false,code:code,details:d.details});
    return;
   }
  };
  worker.onerror=function(event){
   if(slot.worker!==worker)return;
   const msg=String(event&&event.message||"");
   postSlotError(slot,/memory|allocation/i.test(msg)?"COMPUTE_MEMORY_LIMIT":"COMPUTE_TRAP");
  };
  worker.onmessageerror=function(){
   if(slot.worker!==worker)return;
   postSlotError(slot,"COMPUTE_TRAP");
  };
  return worker;
 }
 port.onmessage=({data:m})=>{
  if(!m||typeof m!=="object")return;
  if(m.type==="WASI_INIT"){
   if(legacyWorker||m.bootNonce!==bootNonce)return;
   gen=m.execGeneration; version=m.wasiVersion;
   try{
    if(m.wasmBytes instanceof ArrayBuffer) modulesStore.set(m.modulePath||"main.wasm",new Uint8Array(m.wasmBytes).slice());
   }catch(err){}
   legacyWorker=new Worker("data:text/javascript;charset=utf-8,"+encodeURIComponent(${JSON.stringify(workerProgram(stdoutLimit))}));
   legacyWorker.onmessage=function(event){ port.postMessage(event.data); };
   legacyWorker.onerror=function(){ port.postMessage({type:"WASI_RESULT",ok:false,code:"INVALID_WASM_MODULE",execGeneration:gen}); };
   legacyWorker.postMessage(m,m.wasmBytes instanceof ArrayBuffer?[m.wasmBytes]:[]);
   return;
  }
  if(m.type==="WASI_INVOKE"){
   if(legacyWorker && gen===m.execGeneration) legacyWorker.postMessage(m);
   return;
  }
  if(m.type==="WASI_MODULES"){
   if(m.bootNonce!==bootNonce)return;
   gen=m.execGeneration; version=m.wasiVersion;
   modulesStore=new Map();
   if(Array.isArray(m.modules)){
    for(const entry of m.modules){
     if(entry&&typeof entry.path==="string"&&entry.bytes instanceof ArrayBuffer){
      modulesStore.set(entry.path,new Uint8Array(entry.bytes));
     }
    }
   }
   port.postMessage({type:"WASI_MODULES_ACK",bootNonce:bootNonce,execGeneration:gen});
   return;
  }
  if(m.type==="WASI_RUN_COMMAND"){
   if(gen!==m.execGeneration||!version)return;
   let index=typeof m.slotIndex==="number"?m.slotIndex:-1;
   if(index<0||index>=slots.length||slots[index].busy) index=slots.findIndex(function(slot){return !slot.busy;});
   if(index<0||index>=slots.length||slots[index].busy){
    port.postMessage({type:"WASI_RESULT",execGeneration:gen,callId:m.callId,slotId:m.slotId,ok:false,code:"COMPUTE_CONCURRENCY_LIMIT"});
    return;
   }
   const slot=slots[index];
   slot.busy=true; slot.callId=m.callId; slot.slotId=m.slotId;
   try{
    if(!slot.worker) spawnSlot(slot);
   }catch(err){
    terminateSlot(slot);
    port.postMessage({type:"WASI_RESULT",execGeneration:gen,callId:m.callId,slotId:m.slotId,ok:false,code:"COMPUTE_TRAP"});
    return;
   }
   let stdinBytes=null;
   if(typeof m.stdinBase64==="string"&&m.stdinBase64.length>0){
    try{
     const bin=atob(m.stdinBase64);
     stdinBytes=new Uint8Array(bin.length);
     for(let i=0;i<bin.length;i++) stdinBytes[i]=bin.charCodeAt(i);
    }catch(err){ stdinBytes=null; }
   }else if(typeof m.stdinText==="string"){
    stdinBytes=new TextEncoder().encode(m.stdinText);
   }
   if(stdinBytes===null) stdinBytes=new Uint8Array(0);
   const readFiles=[];
   if(Array.isArray(m.readFiles)){
    for(const file of m.readFiles){
     if(!file||typeof file!=="object")continue;
     const bytes=file.bytes instanceof Uint8Array?file.bytes:new Uint8Array(0);
     readFiles.push({name:file.name,bytes:bytes,maxBytes:file.maxBytes});
    }
   }
   const writeFiles=[];
   if(Array.isArray(m.writeFiles)){
    for(const file of m.writeFiles){
     if(!file||typeof file!=="object")continue;
     writeFiles.push({name:file.name,virtualPath:file.virtualPath,maxBytes:file.maxBytes});
    }
   }
   slot.worker.postMessage({
    type:"WASI_RUN",
    execGeneration:gen,
    callId:m.callId,
    slotId:m.slotId,
    commandId:m.commandId,
    modulePath:m.modulePath,
    entrypoint:m.entrypoint,
    argv:Array.isArray(m.argv)?m.argv:[],
    stdinBytes:stdinBytes,
    timeoutMs:m.timeoutMs,
    wasiVersion:version,
    vfsAllowed:m.vfsAllowed===true,
    readFiles:readFiles,
    writeFiles:writeFiles
   });
   return;
  }
  if(m.type==="WASI_CANCEL"){
   let index=typeof m.slotIndex==="number"?m.slotIndex:-1;
   if(index<0||index>=slots.length||!slots[index].busy||(m.callId&&slots[index].callId!==m.callId)||(m.slotId&&slots[index].slotId!==m.slotId)){
    index=slots.findIndex(function(slot){
     return slot.busy && ((m.callId&&slot.callId===m.callId)||(m.slotId&&slot.slotId===m.slotId));
    });
   }
   if(index>=0){
    const slot=slots[index];
    const callId=slot.callId,slotId=slot.slotId;
    terminateSlot(slot);
    const code=m.reason==="timeout"?"COMPUTE_TIMEOUT":"COMPUTE_CANCELLED";
    port.postMessage({type:"WASI_RESULT",execGeneration:gen,callId:callId,slotId:slotId,ok:false,code:code});
   }
   return;
  }
  if(m.type==="WASI_TERMINATE"){
   if(legacyWorker){ safeTerminate(legacyWorker); legacyWorker=null; }
   for(const slot of slots) terminateSlot(slot);
   port.postMessage({type:"WASI_TERMINATED_ACK",execGeneration:m.execGeneration});
   try{ port.close(); }catch(err){}
  }
 };
});
parent.postMessage({type:"WASI_BOOT",bootNonce},"*");
`;

export class WasiSupervisorFrame {
  readonly frame = document.createElement("iframe");
  readonly nonce = randomHex();
  readonly channel = new MessageChannel();
  readonly ready: Promise<void>;
  readonly modules: ReadonlyMap<string, Uint8Array>;
  readonly files: Files;
  execGeneration = 1;
  readonly localAppUuid: string;
  private readonly policy: Policy;
  readonly wasiVersion: Version;
  private readonly commandDeclarations = new Map<string, CommandDeclaration>();
  private readonly legacyBytes?: Uint8Array;
  private closed = false;
  private grantedVfs = false;
  private unsubscribeRevocation?: () => void;
  private rejectReady?: (error: Error) => void;
  private handshake?: (event: MessageEvent) => void;
  private timer = 0;
  private unmountTimer = 0;
  private pending?: {
    id: string;
    resolve: (value: unknown) => void;
    reject: (error: Error) => void;
  };
  private readonly pendingRuns = new Map<string, PendingRun>();
  private readonly progressListeners = new Set<(event: WasiProgressEvent) => void>();

  constructor(
    localAppUuid: string,
    version: Version,
    modules: Uint8Array,
    policy: Policy,
    files?: Files,
    limits?: Readonly<EffectiveLimits>,
  );
  constructor(
    localAppUuid: string,
    version: Version,
    modules: ReadonlyMap<string, ModuleEntry> | Record<string, ModuleEntry> | WasiSupervisorOptions,
    policy: Policy,
    files?: Files,
    limits?: Readonly<EffectiveLimits>,
  );
  constructor(
    localAppUuid: string,
    version: Version,
    source:
      | Uint8Array
      | ReadonlyMap<string, ModuleEntry>
      | Record<string, ModuleEntry>
      | WasiSupervisorOptions,
    policy: Policy,
    files: Files = new Map(),
    private readonly limits: Readonly<EffectiveLimits> = defaultLimits,
  ) {
    if (!authorized(policy, "wasi.compute") || !["preview1", "0.2"].includes(version)) {
      throw commandError("CAPABILITY_UNAVAILABLE");
    }
    this.localAppUuid = localAppUuid;
    this.policy = policy;
    this.wasiVersion = version;
    let normalizedModules: Map<string, Uint8Array>;
    let commands:
      | readonly CommandDeclaration[]
      | ReadonlyMap<string, CommandDeclaration>
      | undefined;
    let subscribeRevocation: ((onPolicyChange: () => void) => () => void) | undefined;
    let vfsFiles = files;
    if (source instanceof Uint8Array) {
      inspectWasm(source, version);
      if (
        typeof WebAssembly !== "undefined" &&
        typeof WebAssembly.validate === "function" &&
        !WebAssembly.validate(new Uint8Array(source))
      ) {
        throw Error("INVALID_WASM_MODULE");
      }
      this.legacyBytes = source;
      normalizedModules = new Map([["main.wasm", source]]);
    } else {
      const sourceRecord = source as unknown as Record<string, unknown>;
      const optionsLike =
        !(source instanceof Map) &&
        source !== null &&
        typeof source === "object" &&
        "modules" in sourceRecord &&
        !(sourceRecord.modules instanceof Uint8Array);
      if (optionsLike) {
        const options = source as WasiSupervisorOptions;
        commands = options.commands;
        subscribeRevocation = options.subscribeRevocation;
        if (options.files) {
          this.validateFiles(options.files);
          vfsFiles = options.files;
        }
        normalizedModules = this.normalizeModules(options.modules, version);
      } else {
        normalizedModules = this.normalizeModules(
          source as ReadonlyMap<string, ModuleEntry> | Record<string, ModuleEntry>,
          version,
        );
      }
    }
    this.validateFiles(vfsFiles);
    this.modules = normalizedModules;
    this.files = vfsFiles;
    if (commands) {
      const list = Array.isArray(commands)
        ? [...(commands as readonly CommandDeclaration[])]
        : [...(commands as ReadonlyMap<string, CommandDeclaration>).values()];
      for (const command of list) {
        const parsed = CommandDeclarationSchema.parse(command);
        this.commandDeclarations.set(parsed.id, parsed);
      }
    }
    const frame = this.frame;
    frame.hidden = true;
    frame.setAttribute("sandbox", "allow-scripts");
    frame.setAttribute("aria-hidden", "true");
    frame.tabIndex = -1;
    frame.title = "wasi-supervisor";
    const { port1, port2 } = this.channel;
    port1.onmessage = (event: MessageEvent) => this.handleMessage(event.data);
    this.ready = new Promise<void>((resolve, reject) => {
      this.readyResolve = () => resolve();
      this.rejectReady = reject;
      const handshake = (event: MessageEvent) => {
        const sourceWindow = frame.contentWindow;
        if (
          !sourceWindow ||
          event.source !== sourceWindow ||
          event.origin !== "null" ||
          event.ports.length > 0 ||
          this.closed
        )
          return;
        const data =
          event.data && typeof event.data === "object"
            ? (event.data as { type?: unknown; bootNonce?: unknown })
            : null;
        if (!data || data.type !== "WASI_BOOT" || data.bootNonce !== this.nonce) return;
        window.removeEventListener("message", handshake);
        sourceWindow.postMessage(this.nonce, "*", [port2]);
        if (this.isRevoked()) {
          this.failReady(commandError("CAPABILITY_UNAVAILABLE", "WASI 权限已撤销"));
          return;
        }
        this.grantedVfs = authorized(policy, "wasi.vfs");
        if (subscribeRevocation) {
          this.unsubscribeRevocation = subscribeRevocation(() => {
            this.isRevoked();
          });
        }
        this.timer = window.setTimeout(() => {
          this.failReady(commandError("COMPUTE_TIMEOUT", "WASI 初始化超时"));
          this.terminate("timeout");
        }, 30000);
        if (this.legacyBytes) {
          const bytes = this.legacyBytes;
          const wasmBytes =
            bytes.buffer instanceof ArrayBuffer && bytes.byteLength === bytes.buffer.byteLength
              ? bytes.buffer
              : new Uint8Array(bytes).buffer;
          port1.postMessage(
            {
              type: "WASI_INIT",
              bootNonce: this.nonce,
              localAppUuid,
              execGeneration: this.execGeneration,
              wasiVersion: version,
              modulePath: "main.wasm",
              wasmBytes,
              grantedCapabilities: this.grantedVfs
                ? ["wasi.compute", "wasi.vfs"]
                : ["wasi.compute"],
              vfsSnapshotEntries: this.grantedVfs
                ? Array.from(vfsFiles, ([path, bytes]) => ({ path, bytes }))
                : [],
            },
            [wasmBytes],
          );
        } else {
          const transfers: ArrayBuffer[] = [];
          const entries = Array.from(normalizedModules, ([path, bytes]) => {
            const copy = new Uint8Array(bytes);
            transfers.push(copy.buffer);
            return { path, bytes: copy.buffer };
          });
          port1.postMessage(
            {
              type: "WASI_MODULES",
              bootNonce: this.nonce,
              localAppUuid,
              execGeneration: this.execGeneration,
              wasiVersion: version,
              modules: entries,
            },
            transfers,
          );
        }
      };
      this.handshake = handshake;
      window.addEventListener("message", handshake);
    });
    void this.ready.catch(() => {});
    frame.srcdoc = `<!doctype html><meta http-equiv="Content-Security-Policy" content="${WASI_SUPERVISOR_CSP}"><script data-nonce="${this.nonce}">${supervisor(this.limits.maxCommandOutputBytes)}<\/script>`;
    document.body.appendChild(frame);
  }

  private moduleEntryBytes(source: ModuleEntry): Uint8Array | null {
    if (source instanceof Uint8Array) return source;
    if (source && typeof source === "object" && "bytes" in source) {
      const raw = source.bytes as unknown;
      if (raw instanceof Uint8Array) return raw;
      if (raw instanceof ArrayBuffer) return new Uint8Array(raw);
      if (ArrayBuffer.isView(raw)) {
        return new Uint8Array(raw.buffer, raw.byteOffset, raw.byteLength);
      }
    }
    return null;
  }

  private normalizeModules(
    input: ReadonlyMap<string, ModuleEntry> | Record<string, ModuleEntry>,
    version: Version,
  ): Map<string, Uint8Array> {
    const entries =
      input instanceof Map
        ? Array.from(input.entries())
        : Object.entries(input as Record<string, ModuleEntry>);
    if (entries.length === 0 || entries.length > 8) throw Error("INVALID_WASM_MODULE");
    let total = 0;
    const result = new Map<string, Uint8Array>();
    for (const [path, source] of entries) {
      if (
        !/^(?:[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\/)*[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.wasm$/.test(path) ||
        path.length > 256
      ) {
        throw Error("INVALID_WASM_MODULE");
      }
      const bytes = this.moduleEntryBytes(source);
      if (!(bytes instanceof Uint8Array)) throw Error("INVALID_WASM_MODULE");
      if (bytes.byteLength > 4194304) throw Error("INVALID_WASM_MODULE");
      total += bytes.byteLength;
      if (total > 4194304) throw Error("INVALID_WASM_MODULE");
      const pages = inspectWasm(bytes, version);
      const declaredPages =
        source instanceof Uint8Array ? undefined : (source as WasiModuleBytes).wasmMaxPages;
      if (declaredPages !== undefined && declaredPages !== pages) {
        throw Error("INVALID_WASM_MODULE");
      }
      if (pages > this.limits.maxWasmPages) throw Error("INVALID_WASM_MODULE");
      if (
        typeof WebAssembly !== "undefined" &&
        typeof WebAssembly.validate === "function" &&
        !WebAssembly.validate(new Uint8Array(bytes))
      ) {
        throw Error("INVALID_WASM_MODULE");
      }
      result.set(path, bytes);
    }
    return result;
  }

  private validateFiles(files: Files) {
    let total = 0;
    for (const [name, bytes] of files) {
      total += bytes.byteLength;
      if (
        files.size > 128 ||
        total > 16777216 ||
        !/^[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}$/.test(name) ||
        !(bytes instanceof Uint8Array)
      ) {
        throw commandError("COMPUTE_VFS_QUOTA", "VFS 工作集超出上限");
      }
    }
  }

  private failReady(error: Error) {
    this.rejectReady?.(error);
    this.rejectReady = undefined;
  }

  isRevoked() {
    if (this.closed) return true;
    try {
      if (
        authorized(this.policy, "wasi.compute") &&
        (!this.grantedVfs || authorized(this.policy, "wasi.vfs"))
      ) {
        return false;
      }
    } catch {
      /* A missing policy is a denial. */
    }
    this.terminate("permission_revoked");
    return true;
  }

  onProgress(listener: (event: WasiProgressEvent) => void): () => void {
    this.progressListeners.add(listener);
    return () => {
      this.progressListeners.delete(listener);
    };
  }

  private handleMessage(raw: unknown): void {
    if (this.closed) {
      if (
        raw &&
        typeof raw === "object" &&
        (raw as { type?: unknown }).type === "WASI_TERMINATED_ACK" &&
        (raw as { execGeneration?: unknown }).execGeneration === this.execGeneration
      ) {
        this.destroyFrame();
      }
      return;
    }
    if (!raw || typeof raw !== "object") return;
    const message = raw as Record<string, unknown>;
    const execGeneration =
      typeof message.execGeneration === "number" ? message.execGeneration : this.execGeneration;
    if (message.type === "WASI_MODULES_ACK") {
      if (message.bootNonce === this.nonce && execGeneration === this.execGeneration) {
        clearTimeout(this.timer);
        this.timer = 0;
        this.readyResolve?.();
        this.readyResolve = undefined;
      }
      return;
    }
    if (message.type === "WASI_READY" && message.bootNonce === this.nonce) {
      if (execGeneration !== this.execGeneration) return;
      clearTimeout(this.timer);
      this.timer = 0;
      this.readyResolve?.();
      this.readyResolve = undefined;
      return;
    }
    if (message.type === "WASI_PROGRESS" && typeof message.callId === "string") {
      const pending = this.pendingRuns.get(message.callId);
      if (!pending || execGeneration !== this.execGeneration) return;
      if (this.isRevoked()) return;
      const event: WasiProgressEvent = {
        callId: pending.callId,
        slotId: typeof message.slotId === "string" ? message.slotId : pending.slotId,
        commandId: pending.commandId,
        timeoutMs: pending.timeoutMs,
        ...(typeof message.percent === "number" ? { percent: message.percent } : {}),
        ...(typeof message.message === "string" ? { message: message.message } : {}),
        ...(message.progress && typeof message.progress === "object"
          ? { progress: message.progress as { percent?: number; message?: string } }
          : {}),
        ...(typeof message.stdoutBytes === "number" ? { stdoutBytes: message.stdoutBytes } : {}),
        ...(typeof message.stderrText === "string"
          ? { stderrText: message.stderrText.slice(0, 65536) }
          : {}),
        ...(typeof message.elapsedMs === "number" ? { elapsedMs: message.elapsedMs } : {}),
      };
      pending.onProgress?.(event);
      for (const listener of Array.from(this.progressListeners)) {
        try {
          listener(event);
        } catch {
          /* A broken listener must not block a running command. */
        }
      }
      return;
    }
    if (message.type === "WASI_COMMAND_RESULT" && typeof message.callId === "string") {
      const pending = this.pendingRuns.get(message.callId);
      if (!pending || execGeneration !== this.execGeneration) return;
      if (this.isRevoked()) return;
      this.settlePending(pending);
      try {
        pending.resolve(this.buildCommandResult(message, pending));
      } catch (error) {
        pending.reject(
          error instanceof Error ? error : commandError("COMPUTE_TRAP", "计算命令结果无效"),
        );
      }
      return;
    }
    if (
      message.type === "WASI_RESULT" &&
      message.ok === false &&
      typeof message.callId === "string" &&
      this.pendingRuns.has(message.callId)
    ) {
      const pending = this.pendingRuns.get(message.callId)!;
      if (execGeneration !== this.execGeneration) return;
      const rawCode =
        typeof message.code === "string" && message.code.length > 0 ? message.code : "COMPUTE_TRAP";
      const code = normalizeComputeErrorCode(rawCode);
      const details =
        message.details && typeof message.details === "object" && !Array.isArray(message.details)
          ? (message.details as Record<string, unknown>)
          : undefined;
      this.settlePending(pending);
      pending.reject(commandError(code, code, details));
      return;
    }
    if (message.type === "WASI_TERMINATED_ACK") return;
    if (message.type === "WASI_RESULT") {
      if (execGeneration !== this.execGeneration) return;
      if (this.isRevoked()) return;
      const activePending = this.pending;
      if (!activePending || message.ok !== true) {
        if (activePending) this.terminate("room_closed");
        return;
      }
      if (pendingCallMismatch(activePending.id, message.callId)) {
        this.terminate("room_closed");
        return;
      }
      try {
        const result =
          typeof message.resultJson === "string" ? JSON.parse(message.resultJson) : null;
        const dirtyEntries = Array.isArray(message.vfsDirtyEntries)
          ? (message.vfsDirtyEntries as Array<{ path?: unknown; bytes?: unknown }>)
          : [];
        if (dirtyEntries.length > 0) {
          const next = new Map(this.files);
          for (const entry of dirtyEntries) {
            if (!entry || typeof entry.path !== "string" || !(entry.bytes instanceof Uint8Array)) {
              this.terminate("room_closed");
              return;
            }
            next.set(entry.path, entry.bytes);
          }
          this.validateFiles(next);
          if (
            this.closed ||
            execGeneration !== this.execGeneration ||
            !authorized(this.policy, "wasi.vfs")
          ) {
            this.terminate("permission_revoked");
            return;
          }
          for (const entry of dirtyEntries) {
            this.files.set(entry.path as string, entry.bytes as Uint8Array);
          }
        }
        clearTimeout(this.timer);
        this.timer = 0;
        this.pending = undefined;
        activePending.resolve(result);
      } catch {
        this.terminate("room_closed");
      }
    }
  }

  private readyResolve?: () => void;

  private settlePending(pending: PendingRun) {
    if (this.pendingRuns.get(pending.callId) === pending) {
      this.pendingRuns.delete(pending.callId);
    }
    clearTimeout(pending.timer);
    pending.timer = 0;
    if (pending.signal && pending.abortListener) {
      pending.signal.removeEventListener("abort", pending.abortListener);
      pending.abortListener = undefined;
    }
  }

  private buildCommandResult(
    message: Record<string, unknown>,
    pending: PendingRun,
  ): WasiCommandRunResult {
    const exitCodeRaw = message.exitCode;
    if (
      typeof exitCodeRaw !== "number" ||
      !Number.isInteger(exitCodeRaw) ||
      exitCodeRaw < 0 ||
      exitCodeRaw > 255
    ) {
      throw commandError("COMPUTE_TRAP", "计算命令退出码无效");
    }
    const outputsRaw = Array.isArray(message.outputs) ? message.outputs : [];
    if (outputsRaw.length > 16) throw commandError("COMPUTE_TRAP", "计算输出数量超限");
    const outputs: WasiCommandOutput[] = [];
    const outputData = new Map<string, Uint8Array>();
    for (const rawOutput of outputsRaw) {
      if (!rawOutput || typeof rawOutput !== "object") continue;
      const entry = rawOutput as Record<string, unknown>;
      const name = typeof entry.name === "string" ? entry.name : "";
      const virtualPath = typeof entry.virtualPath === "string" ? entry.virtualPath : "";
      const handleId =
        typeof entry.handleId === "string" && entry.handleId.length > 0
          ? entry.handleId
          : randomUuid();
      const data = entry.data instanceof Uint8Array ? entry.data : undefined;
      const bytes =
        typeof entry.bytes === "number" && Number.isFinite(entry.bytes)
          ? Math.max(0, Math.floor(entry.bytes))
          : (data?.byteLength ?? 0);
      const output = {
        name,
        virtualPath,
        handleId,
        bytes,
      } as WasiCommandOutput;
      if (data) {
        Object.defineProperty(output, "data", {
          value: data,
          enumerable: false,
          configurable: false,
          writable: false,
        });
        Object.defineProperty(output, "content", {
          value: data,
          enumerable: false,
          configurable: false,
          writable: false,
        });
        if (name) outputData.set(name, data);
      }
      if (typeof entry.sizeBytes === "number") {
        Object.defineProperty(output, "sizeBytes", {
          value: entry.sizeBytes,
          enumerable: false,
          configurable: false,
          writable: false,
        });
      }
      outputs.push(output);
    }
    const stdoutData =
      message.stdoutData instanceof Uint8Array
        ? message.stdoutData
        : message.stdoutBase64 && typeof message.stdoutBase64 === "string"
          ? decodeBase64(message.stdoutBase64)
          : undefined;
    let stdoutText =
      typeof message.stdoutText === "string"
        ? message.stdoutText
        : stdoutData
          ? new TextDecoder().decode(stdoutData)
          : "";
    if (stdoutData && !stdoutData.byteLength) stdoutText = "";
    const stdoutBytes =
      typeof message.stdoutBytes === "number" && Number.isFinite(message.stdoutBytes)
        ? Math.max(0, Math.floor(message.stdoutBytes))
        : (stdoutData?.byteLength ?? new TextEncoder().encode(stdoutText).byteLength);
    const stderrText =
      typeof message.stderrText === "string" ? message.stderrText.slice(0, 65536) : "";
    const result = {
      ok: true as const,
      exitCode: exitCodeRaw,
      stdoutBytes,
      stderrText,
      outputs,
    } as WasiCommandRunResult;
    Object.defineProperties(result, {
      stdoutText: {
        value: stdoutText,
        enumerable: false,
        configurable: false,
        writable: false,
      },
      stdout: {
        value: stdoutText,
        enumerable: false,
        configurable: false,
        writable: false,
      },
      stderr: {
        value: stderrText,
        enumerable: false,
        configurable: false,
        writable: false,
      },
      stdoutData: {
        value: stdoutData,
        enumerable: false,
        configurable: false,
        writable: false,
      },
      outputData: {
        value: outputData,
        enumerable: false,
        configurable: false,
        writable: false,
      },
      callId: {
        value: pending.callId,
        enumerable: false,
        configurable: false,
        writable: false,
      },
      slotId: {
        value: pending.slotId,
        enumerable: false,
        configurable: false,
        writable: false,
      },
      timeoutMs: {
        value: pending.timeoutMs,
        enumerable: false,
        configurable: false,
        writable: false,
      },
      durationMs: {
        value:
          typeof message.durationMs === "number" && Number.isFinite(message.durationMs)
            ? Math.max(0, Math.floor(message.durationMs))
            : Math.max(0, Math.round(performance.now() - pending.startedAt)),
        enumerable: false,
        configurable: false,
        writable: false,
      },
    });
    return result;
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
    ) {
      throw Error("PERMISSION_DENIED");
    }
    const callId = randomHex();
    return new Promise<unknown>((resolve, reject) => {
      this.pending = { id: callId, resolve, reject };
      this.timer = window.setTimeout(() => this.terminate("timeout"), Math.min(30000, timeout));
      this.channel.port1.postMessage({
        type: "WASI_INVOKE",
        exportName,
        argsJson: JSON.stringify(args),
        execGeneration: this.execGeneration,
        callId,
      });
    });
  }

  runCommand(
    input: WasiRunCommandInput | CommandDeclaration | string,
    argsOrOptions?: Record<string, unknown> | WasiRunCommandInput | WasiSupervisorOptions,
    maybeOptions?: WasiRunCommandInput,
  ): Promise<WasiCommandRunResult> {
    return this.executeCommand(input, argsOrOptions, maybeOptions);
  }

  private async executeCommand(
    input: WasiRunCommandInput | CommandDeclaration | string,
    argsOrOptions?: Record<string, unknown> | WasiRunCommandInput | WasiSupervisorOptions,
    maybeOptions?: WasiRunCommandInput,
  ): Promise<WasiCommandRunResult> {
    if (this.closed) throw commandError("PERMISSION_DENIED_BY_USER", "WASI 已关闭");
    try {
      await this.ready;
    } catch (error) {
      if (this.closed) throw commandError("PERMISSION_DENIED_BY_USER", "WASI 已关闭");
      throw error;
    }
    if (this.closed) throw commandError("PERMISSION_DENIED_BY_USER", "WASI 已关闭");
    if (this.isRevoked()) throw commandError("PERMISSION_DENIED", "WASI 权限已撤销");
    if (this.pendingRuns.size >= this.limits.maxConcurrentCommands) {
      throw commandError("COMPUTE_CONCURRENCY_LIMIT", "计算并发已达上限");
    }
    const normalized = this.normalizeRunCommand(input, argsOrOptions, maybeOptions);
    if (!this.modules.has(normalized.modulePath)) {
      if (this.modules.size === 1 && normalized.modulePath === "main.wasm") {
        const only = this.modules.keys().next().value;
        if (typeof only === "string") normalized.modulePath = only;
      }
      if (!this.modules.has(normalized.modulePath)) {
        throw commandError("COMPUTE_INVALID_MODULE", "未找到已校验的 WASM 模块");
      }
    }
    if (
      (normalized.readFiles.length > 0 || normalized.writeFiles.length > 0) &&
      !authorized(this.policy, "wasi.vfs")
    ) {
      throw commandError("CAPABILITY_UNAVAILABLE", "缺少虚拟文件系统能力");
    }
    if (normalized.argv.length > 64) {
      throw commandError("INVALID_COMMAND_ARGS", "命令行参数数量超限");
    }
    let argvBytes = 0;
    for (const arg of normalized.argv) {
      if (typeof arg !== "string" || arg.includes("\0") || arg.length > 8192) {
        throw commandError("INVALID_COMMAND_ARGS", "命令行参数无效");
      }
      argvBytes += new TextEncoder().encode(arg).byteLength + 1;
    }
    if (argvBytes > 65536) throw commandError("INVALID_COMMAND_ARGS", "命令行参数过长");
    if (normalized.stdinBytes.byteLength > 4194304) {
      throw commandError("PAYLOAD_TOO_LARGE", "标准输入超出上限", { maxBytes: 4194304 });
    }
    const busySlots = new Set<number>();
    for (const run of this.pendingRuns.values()) busySlots.add(run.slotIndex);
    let slotIndex = 0;
    if (busySlots.has(0)) {
      if (busySlots.has(1)) {
        throw commandError("COMPUTE_CONCURRENCY_LIMIT", "计算并发已达上限");
      }
      slotIndex = 1;
    }
    const callId = normalized.callId ?? randomUuid();
    if (this.pendingRuns.has(callId)) {
      throw commandError("INVALID_COMMAND_ARGS", "计算调用 ID 冲突");
    }
    const slotId = normalized.slotId ?? `slot-${slotIndex + 1}`;
    const timeoutMs = Math.min(
      30000,
      Math.max(
        1,
        Math.floor(normalized.timeoutMs ?? normalized.declaration?.limits.timeoutMs ?? 30000),
      ),
    );
    return new Promise<WasiCommandRunResult>((resolve, reject) => {
      const pending: PendingRun = {
        callId,
        slotId,
        slotIndex,
        commandId: normalized.commandId,
        timeoutMs,
        startedAt: performance.now(),
        resolve,
        reject,
        timer: 0,
        onProgress: normalized.onProgress,
        signal: normalized.signal,
        abortListener: undefined,
      };
      pending.timer = window.setTimeout(() => {
        this.cancelPending(pending, "COMPUTE_TIMEOUT", "timeout");
      }, timeoutMs);
      if (normalized.signal) {
        const abortListener = () => {
          this.cancelPending(pending, "COMPUTE_CANCELLED", "user");
        };
        pending.abortListener = abortListener;
        normalized.signal.addEventListener("abort", abortListener, { once: true });
      }
      this.pendingRuns.set(callId, pending);
      if (normalized.signal?.aborted) {
        this.cancelPending(pending, "COMPUTE_CANCELLED", "user");
        return;
      }
      try {
        this.channel.port1.postMessage({
          type: "WASI_RUN_COMMAND",
          execGeneration: this.execGeneration,
          callId,
          slotId,
          slotIndex,
          commandId: normalized.commandId,
          modulePath: normalized.modulePath,
          entrypoint: normalized.entrypoint,
          argv: normalized.argv,
          ...(normalized.stdinBytes.byteLength > 0
            ? { stdinBase64: encodeBase64(normalized.stdinBytes) }
            : {}),
          timeoutMs,
          vfsAllowed: authorized(this.policy, "wasi.vfs"),
          readFiles: normalized.readFiles,
          writeFiles: normalized.writeFiles,
        });
      } catch {
        this.settlePending(pending);
        pending.reject(commandError("COMPUTE_TRAP", "WASI 消息通道不可用"));
      }
    });
  }

  private normalizeRunCommand(
    input: WasiRunCommandInput | CommandDeclaration | string,
    argsOrOptions?: Record<string, unknown> | WasiRunCommandInput | WasiSupervisorOptions,
    maybeOptions?: WasiRunCommandInput,
  ): NormalizedRunCommand {
    let declaration: CommandDeclaration | undefined;
    let argv: string[] = [];
    let modulePath = "";
    let entrypoint = "_start";
    let commandId = "command";
    let timeoutMs: number | undefined;
    let readSpecs: readonly unknown[] = [];
    let writeSpecs: readonly unknown[] = [];
    let options: WasiRunCommandInput = {};
    if (isCommandDeclaration(input)) {
      declaration = CommandDeclarationSchema.parse(input);
      const rawArgs =
        argsOrOptions && typeof argsOrOptions === "object" && !Array.isArray(argsOrOptions)
          ? (argsOrOptions as Record<string, unknown>)
          : {};
      const invocation = buildCommandInvocation(declaration, rawArgs);
      argv = invocation.argv;
      modulePath = declaration.module;
      entrypoint = declaration.entrypoint ?? "_start";
      commandId = declaration.id;
      timeoutMs = declaration.limits.timeoutMs;
      readSpecs = invocation.readFiles;
      writeSpecs = invocation.writeFiles;
      if (maybeOptions && typeof maybeOptions === "object") options = maybeOptions;
      if (argsOrOptions && "onProgress" in argsOrOptions) {
        options = { ...options, ...(argsOrOptions as WasiRunCommandInput) };
        if (options.readFiles) readSpecs = options.readFiles;
        if (options.writeFiles) writeSpecs = options.writeFiles;
      }
    } else if (typeof input === "string") {
      const found = this.commandDeclarations.get(input);
      if (!found) throw commandError("COMMAND_NOT_FOUND", "未找到计算命令");
      declaration = found;
      const second =
        argsOrOptions && typeof argsOrOptions === "object" && !Array.isArray(argsOrOptions)
          ? (argsOrOptions as Record<string, unknown>)
          : {};
      const looksLikeOptions =
        "argv" in second ||
        "stdin" in second ||
        "stdinBytes" in second ||
        "stdinText" in second ||
        "stdinBase64" in second ||
        "timeoutMs" in second ||
        "slotId" in second ||
        "callId" in second ||
        "modulePath" in second ||
        "entrypoint" in second ||
        "readFiles" in second ||
        "writeFiles" in second ||
        "onProgress" in second;
      let rawArgs: Record<string, unknown> = {};
      if (looksLikeOptions) {
        options = second as WasiRunCommandInput;
        if (options.args && typeof options.args === "object" && !Array.isArray(options.args)) {
          rawArgs = options.args;
        }
      } else {
        rawArgs = second;
        if (maybeOptions && typeof maybeOptions === "object") options = maybeOptions;
      }
      const invocation = buildCommandInvocation(declaration, rawArgs);
      argv = Array.isArray(options.argv)
        ? options.argv.map((item) => String(item))
        : invocation.argv;
      modulePath = options.modulePath ?? options.module ?? declaration.module;
      entrypoint = options.entrypoint ?? declaration.entrypoint ?? "_start";
      commandId = options.commandId ?? declaration.id;
      timeoutMs = options.timeoutMs ?? declaration.limits.timeoutMs;
      readSpecs = options.readFiles ?? invocation.readFiles;
      writeSpecs = options.writeFiles ?? invocation.writeFiles;
    } else if (input && typeof input === "object") {
      options = input as WasiRunCommandInput;
      const rawDeclaration = options.declaration ?? options.command;
      if (isCommandDeclaration(rawDeclaration)) {
        declaration = CommandDeclarationSchema.parse(rawDeclaration);
        const inputArgs =
          options.args && typeof options.args === "object" && !Array.isArray(options.args)
            ? options.args
            : {};
        const invocation = buildCommandInvocation(declaration, inputArgs);
        argv = Array.isArray(options.argv)
          ? options.argv.map((item) => String(item))
          : invocation.argv;
        modulePath = options.modulePath ?? options.module ?? declaration.module;
        entrypoint = options.entrypoint ?? declaration.entrypoint ?? "_start";
        commandId = options.commandId ?? declaration.id;
        timeoutMs = options.timeoutMs ?? declaration.limits.timeoutMs;
        readSpecs = options.readFiles ?? invocation.readFiles;
        writeSpecs = options.writeFiles ?? invocation.writeFiles;
      } else if (typeof options.commandId === "string" && options.argv === undefined) {
        const found = this.commandDeclarations.get(options.commandId);
        if (found) {
          declaration = found;
          const invocation = buildCommandInvocation(found, options.args ?? {});
          argv = invocation.argv;
          modulePath = options.modulePath ?? options.module ?? found.module;
          entrypoint = options.entrypoint ?? found.entrypoint ?? "_start";
          commandId = options.commandId;
          timeoutMs = options.timeoutMs ?? found.limits.timeoutMs;
          readSpecs = options.readFiles ?? invocation.readFiles;
          writeSpecs = options.writeFiles ?? invocation.writeFiles;
        } else {
          throw commandError("COMMAND_NOT_FOUND", "未找到计算命令");
        }
      } else {
        const rawArgv = options.argv ?? [];
        if (!Array.isArray(rawArgv)) throw commandError("INVALID_COMMAND_ARGS", "命令行参数无效");
        argv = rawArgv.map((item) => String(item));
        modulePath = options.modulePath ?? options.module ?? "";
        entrypoint = options.entrypoint ?? "_start";
        commandId = options.commandId ?? "command";
        timeoutMs = options.timeoutMs;
        readSpecs = Array.isArray(options.readFiles) ? [...options.readFiles] : [];
        writeSpecs = Array.isArray(options.writeFiles) ? [...options.writeFiles] : [];
      }
    } else {
      throw commandError("INVALID_COMMAND_ARGS", "计算命令参数无效");
    }
    if (!modulePath) {
      const first = this.modules.keys().next().value;
      if (typeof first === "string") modulePath = first;
    }
    const readFiles: NormalizedReadFile[] = [];
    const seen = new Set<string>();
    let usedBytes = 0;
    for (const raw of readSpecs) {
      const record = raw && typeof raw === "object" ? (raw as Record<string, unknown>) : {};
      const name = typeof record.name === "string" ? record.name : "";
      if (!/^[A-Za-z][A-Za-z0-9_-]{0,31}$/.test(name) || seen.has(name)) {
        throw commandError("INVALID_COMMAND_ARGS", "输入文件名无效");
      }
      seen.add(name);
      const maxBytes = typeof record.maxBytes === "number" ? record.maxBytes : 16777216;
      if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > 16777216) {
        throw commandError("INVALID_COMMAND_ARGS", "输入文件大小限制无效");
      }
      const rawBytes = record.bytes ?? record.data;
      let bytes: Uint8Array | null = null;
      if (typeof rawBytes === "string") {
        bytes = new TextEncoder().encode(rawBytes);
      } else if (rawBytes instanceof Uint8Array) {
        bytes = rawBytes;
      } else if (rawBytes instanceof ArrayBuffer) {
        bytes = new Uint8Array(rawBytes);
      } else if (ArrayBuffer.isView(rawBytes)) {
        bytes = new Uint8Array(rawBytes.buffer, rawBytes.byteOffset, rawBytes.byteLength);
      }
      if (!bytes) {
        const candidates = [
          typeof record.virtualPath === "string" ? record.virtualPath : "",
          typeof record.virtualPath === "string" ? record.virtualPath.replace(/^\/+/, "") : "",
          `/in/${name}`,
          `in/${name}`,
          name,
          typeof record.handleId === "string" ? record.handleId : "",
        ].filter((candidate) => candidate.length > 0);
        for (const candidate of candidates) {
          const found =
            this.files.get(candidate) ??
            this.files.get(candidate.replace(/^\/+/, "")) ??
            this.files.get(`/${candidate.replace(/^\/+/, "")}`);
          if (found instanceof Uint8Array) {
            bytes = found;
            break;
          }
        }
      }
      if (!bytes) {
        throw commandError("INVALID_COMMAND_ARGS", "缺少已解析的输入文件");
      }
      if (bytes.byteLength > maxBytes) {
        throw commandError("PAYLOAD_TOO_LARGE", "输入文件大小超出限制", { maxBytes });
      }
      usedBytes += bytes.byteLength;
      if (usedBytes > 16777216) {
        throw commandError("COMPUTE_VFS_QUOTA", "VFS 工作集超出上限", { maxBytes: 16777216 });
      }
      readFiles.push({
        name,
        virtualPath: `/in/${name}`,
        handleId:
          typeof record.handleId === "string" && record.handleId.length > 0
            ? record.handleId
            : randomUuid(),
        maxBytes,
        bytes,
      });
    }
    const writeFiles: NormalizedWriteFile[] = [];
    for (const raw of writeSpecs) {
      const record = raw && typeof raw === "object" ? (raw as Record<string, unknown>) : {};
      const name = typeof record.name === "string" ? record.name : "";
      if (!/^[A-Za-z][A-Za-z0-9_-]{0,31}$/.test(name) || seen.has(name)) {
        throw commandError("INVALID_COMMAND_ARGS", "输出文件名无效");
      }
      seen.add(name);
      const maxBytes = typeof record.maxBytes === "number" ? record.maxBytes : 8388608;
      if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > 16777216) {
        throw commandError("INVALID_COMMAND_ARGS", "输出文件大小限制无效");
      }
      writeFiles.push({
        name,
        virtualPath: `/out/${name}`,
        maxBytes,
      });
    }
    let stdinBytes = new Uint8Array(0);
    if (options.stdinBase64 !== undefined) {
      if (typeof options.stdinBase64 !== "string") {
        throw commandError("INVALID_COMMAND_ARGS", "标准输入编码无效");
      }
      try {
        stdinBytes = new Uint8Array(decodeBase64(options.stdinBase64));
      } catch {
        throw commandError("INVALID_COMMAND_ARGS", "标准输入编码无效");
      }
    } else if (options.stdinBytes !== undefined) {
      const bytes = toBytes(options.stdinBytes);
      if (!bytes) throw commandError("INVALID_COMMAND_ARGS", "标准输入无效");
      stdinBytes = new Uint8Array(bytes);
    } else if (options.stdinText !== undefined) {
      stdinBytes = new TextEncoder().encode(String(options.stdinText));
    } else if (options.stdin !== undefined) {
      if (typeof options.stdin === "string") {
        stdinBytes = new TextEncoder().encode(options.stdin);
      } else if (options.stdin instanceof Uint8Array || options.stdin instanceof ArrayBuffer) {
        const bytes = toBytes(options.stdin);
        stdinBytes = bytes ? new Uint8Array(bytes) : new Uint8Array(0);
      } else if (options.stdin && typeof options.stdin === "object") {
        stdinBytes = new TextEncoder().encode(JSON.stringify(options.stdin));
      } else {
        throw commandError("INVALID_COMMAND_ARGS", "标准输入无效");
      }
    }
    return {
      commandId,
      argv,
      modulePath,
      entrypoint,
      timeoutMs,
      stdinBytes,
      readFiles,
      writeFiles,
      onProgress: options.onProgress,
      signal: options.signal,
      slotId: options.slotId,
      callId: options.callId,
      declaration,
    };
  }

  private cancelPending(pending: PendingRun, code: string, reason: "user" | "timeout") {
    if (!this.pendingRuns.has(pending.callId)) return;
    this.settlePending(pending);
    try {
      this.channel.port1.postMessage({
        type: "WASI_CANCEL",
        execGeneration: this.execGeneration,
        callId: pending.callId,
        slotId: pending.slotId,
        slotIndex: pending.slotIndex,
        reason,
      });
    } catch {
      /* Channel may already be closed. */
    }
    pending.reject(commandError(code, code));
  }

  cancel(
    target?:
      | string
      | {
          callId?: string;
          runId?: string;
          jobId?: string;
          slotId?: string;
        },
  ): boolean {
    let cancelled = false;
    if (target === undefined) {
      for (const pending of Array.from(this.pendingRuns.values())) {
        this.cancelPending(pending, "COMPUTE_CANCELLED", "user");
        cancelled = true;
      }
      return cancelled;
    }
    const keys =
      typeof target === "string"
        ? [target]
        : [target.callId, target.runId, target.jobId, target.slotId].filter(
            (value): value is string => typeof value === "string" && value.length > 0,
          );
    for (const pending of Array.from(this.pendingRuns.values())) {
      if (keys.includes(pending.callId) || keys.includes(pending.slotId)) {
        this.cancelPending(pending, "COMPUTE_CANCELLED", "user");
        cancelled = true;
      }
    }
    return cancelled;
  }

  terminate(reason: Reason) {
    if (this.closed) return;
    this.execGeneration++;
    this.closed = true;
    this.unsubscribeRevocation?.();
    this.unsubscribeRevocation = undefined;
    clearTimeout(this.timer);
    clearTimeout(this.unmountTimer);
    this.timer = 0;
    if (this.handshake) window.removeEventListener("message", this.handshake);
    const legacyError = Error(reason === "timeout" ? "EXEC_TIMEOUT" : "EXEC_GENERATION_STALE");
    this.pending?.reject(legacyError);
    this.pending = undefined;
    this.failReady(legacyError);
    const commandCode =
      reason === "timeout"
        ? "COMPUTE_TIMEOUT"
        : reason === "permission_revoked"
          ? "PERMISSION_DENIED_BY_USER"
          : "COMPUTE_CANCELLED";
    for (const pending of Array.from(this.pendingRuns.values())) {
      this.settlePending(pending);
      pending.reject(commandError(commandCode, commandCode));
    }
    this.pendingRuns.clear();
    try {
      this.channel.port1.postMessage({
        type: "WASI_TERMINATE",
        reason,
        execGeneration: this.execGeneration,
      });
    } catch {
      this.destroyFrame();
      return;
    }
    // Allow a normal close to acknowledge worker termination. Revocation and timeouts
    // tear down immediately, and a missing acknowledgement cannot leave the frame alive.
    if (reason === "room_closed") {
      this.unmountTimer = window.setTimeout(() => this.destroyFrame(), 50);
    } else this.destroyFrame();
  }

  private destroyFrame() {
    clearTimeout(this.timer);
    clearTimeout(this.unmountTimer);
    this.unsubscribeRevocation?.();
    this.unsubscribeRevocation = undefined;
    this.channel.port1.onmessage = null;
    this.channel.port1.close();
    this.channel.port2.close();
    this.frame.remove();
  }
}

interface PendingRun {
  callId: string;
  slotId: string;
  slotIndex: number;
  commandId: string;
  timeoutMs: number;
  startedAt: number;
  resolve: (value: WasiCommandRunResult) => void;
  reject: (error: Error) => void;
  timer: number;
  onProgress?: (event: WasiProgressEvent) => void;
  signal?: AbortSignal;
  abortListener?: () => void;
}

interface NormalizedReadFile {
  name: string;
  virtualPath: string;
  handleId: string;
  maxBytes: number;
  bytes: Uint8Array;
}

interface NormalizedWriteFile {
  name: string;
  virtualPath: string;
  maxBytes: number;
}

interface NormalizedRunCommand {
  commandId: string;
  argv: string[];
  modulePath: string;
  entrypoint: string;
  timeoutMs?: number;
  stdinBytes: Uint8Array;
  readFiles: NormalizedReadFile[];
  writeFiles: NormalizedWriteFile[];
  onProgress?: (event: WasiProgressEvent) => void;
  signal?: AbortSignal;
  slotId?: string;
  callId?: string;
  declaration?: CommandDeclaration;
}

function isCommandDeclaration(value: unknown): value is CommandDeclaration {
  if (!value || typeof value !== "object" || Array.isArray(value)) return false;
  const record = value as Record<string, unknown>;
  return (
    typeof record.id === "string" &&
    typeof record.module === "string" &&
    typeof record.purpose === "string" &&
    Array.isArray(record.args)
  );
}

function pendingCallMismatch(pendingId: string, callId: unknown): boolean {
  return typeof callId === "string" && callId !== pendingId;
}
