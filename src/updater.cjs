// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
// Adapted from Temp Sanitize (MIT): see LICENSE-Temp-Sanitize.txt.
// Only the Desktop main process calls this factory.
function createDesktopUpdater(current) {
  const fs=require('node:fs'), path=require('node:path'), os=require('node:os');
  const {execFile}=require('node:child_process'), {randomUUID}=require('node:crypto');
// Desktop main process only. The renderer receives status, not paths or payloads.

const RELEASES = "https://api.github.com/repos/ItanBlackwell/opencode-session-recovery/releases";
const API = RELEASES + "/latest";
const REPO = "https://github.com/ItanBlackwell/opencode-session-recovery/releases/download/";
const modes = ["notify", "auto", "manual"];
const DAY = 86400000;
const version = (value) => typeof value === "string" && /^(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})\.(0|[1-9]\d{0,8})$/.test(value);
function newer(a,b) {
  if(!version(a)||!version(b))return false;
  const x=a.split(".").map(Number),y=b.split(".").map(Number);
  for(let i=0;i<3;i++)if(x[i]!==y[i])return x[i]>y[i];
  return false;
}
function selectRelease(data,current) {
  if(data?.draft!==false||data.prerelease!==false||typeof data.tag_name!=="string"||!data.tag_name.startsWith("v"))return null;
  const next=data.tag_name.slice(1);
  if(!newer(next,current))return null;
  const assets=Array.isArray(data.assets)?data.assets:[];
  for(const name of ["Session-Recovery-Portable-"+next+".zip","SHA256SUMS.txt"]){
    const found=assets.filter(a=>a?.name===name&&a.state==="uploaded"&&a.browser_download_url===REPO+"v"+next+"/"+name);
    if(found.length!==1||!Number.isSafeInteger(found[0].size)||found[0].size<1||found[0].size>100*1024*1024)throw new Error("Missing or invalid release assets");
  }
  return next;
}
// A public repository with no published releases returns 404 from /latest.
// Confirm the repository's release collection is reachable before treating that as normal.
function updateError(code){return Object.assign(new Error(code),{updateCode:code});}
async function releaseResponse(url,fetcher){
  try{return await fetcher(url,{redirect:"error",credentials:"omit",signal:AbortSignal.timeout(20000),headers:{"User-Agent":"Session-Recovery-Updater","Accept":"application/vnd.github+json"}});}
  catch(error){throw updateError(error?.name==="TimeoutError"||error?.name==="AbortError"?"TIMEOUT":"NETWORK");}
}
async function releaseJson(response){
  let raw;
  try{raw=await response.text();}catch{throw updateError("NETWORK");}
  if(raw.length>1024*1024)throw updateError("INVALID_RESPONSE");
  try{return JSON.parse(raw);}catch{throw updateError("INVALID_RESPONSE");}
}
async function checkRelease(current,fetcher=fetch){
  const response=await releaseResponse(API,fetcher);
  if(response.status===404){
    const listing=await releaseResponse(RELEASES+"?per_page=1",fetcher);
    if(!listing.ok)throw updateError("HTTP "+listing.status);
    if(!Array.isArray(await releaseJson(listing)))throw updateError("INVALID_RESPONSE");
    return {state:"noRelease",version:null};
  }
  if(!response.ok)throw updateError("HTTP "+response.status);
  const data=await releaseJson(response);
  if(!data||typeof data!=="object"||data.draft!==false||data.prerelease!==false||typeof data.tag_name!=="string"||!data.tag_name.startsWith("v")||!version(data.tag_name.slice(1)))throw updateError("INVALID_RELEASE");
  let next;
  try{next=selectRelease(data,current);}catch{throw updateError("INVALID_ASSETS");}
  return {state:next?"available":"current",version:next};
}
function assertSafe(target){
  let cursor=path.resolve(target);
  while(true){
    try{if(fs.lstatSync(cursor).isSymbolicLink())throw new Error("Redirected path");}
    catch(e){if(e.code!=="ENOENT")throw e;}
    const parent=path.dirname(cursor);if(parent===cursor)break;cursor=parent;
  }
}
// Reclaim only our abandoned atomic update-mode writes with a dead owner PID.
function pruneUpdaterTemps(settings){
  const directory=path.dirname(settings);
  assertSafe(directory);
  let entries;
  try{entries=fs.readdirSync(directory,{withFileTypes:true});}catch(error){if(error.code==="ENOENT")return;throw error;}
  for(const entry of entries){
    const match=/^update-mode\.json\.(\d+)\.[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}\.tmp$/.exec(entry.name);
    if(!match||!entry.isFile()||entry.isSymbolicLink())continue;
    const pid=Number(match[1]);
    if(!Number.isSafeInteger(pid)||pid<=0||pid>2147483647)continue;
    try{process.kill(pid,0);continue;}catch(error){if(error.code!=="ESRCH")continue;}
    const target=path.join(directory,entry.name);
    try{assertSafe(target);if(fs.lstatSync(target).isFile())fs.unlinkSync(target);}catch{}
  }
}
function createUpdater(current) {
  let mode="notify",state="unavailable",next=null,checkedAt=0,busy=null,timer,stopped=false,errorCode=null;
  let root,folder,manifest,script,settings;
  const status=()=>({mode,state,version:next,checkedAt,errorCode});
  function installed(){
    assertSafe(manifest);
    const p=JSON.parse(fs.readFileSync(manifest,"utf8"));
    if(p.name!=="opencode-session-recovery"||!version(p.version))throw new Error("Invalid installed package");
    return p.version;
  }
  try{
    if(process.platform!=="win32"||!version(current))throw new Error("Unsupported platform");
    const configured=process.env.OPENCODE_CONFIG_DIR;
    if(configured&&!path.isAbsolute(configured))throw new Error("Invalid config directory");
    root=configured||path.join(process.env.XDG_CONFIG_HOME||path.join(os.homedir(),".config"),"opencode");
    folder=path.join(root,"plugins","opencode-session-recovery");
    manifest=path.join(folder,"package.json");
    script=path.join(folder,"installer","Update.ps1");
    settings=path.join(root,"session-recovery","update-mode.json");
    assertSafe(script);assertSafe(path.join(folder,"installer","Common.ps1"));assertSafe(settings);
    if(!fs.lstatSync(script).isFile()||!fs.lstatSync(path.join(folder,"installer","Common.ps1")).isFile())throw new Error("Portable installer required");
    try{pruneUpdaterTemps(settings);}catch{}
    const v=installed();
    if(v!==current){next=v;state="restart";}
    else{
      try{const saved=JSON.parse(fs.readFileSync(settings,"utf8"));if(modes.includes(saved.mode))mode=saved.mode;}catch(e){if(e.code!=="ENOENT")throw e;}
      state="idle";
    }
  }catch{state="unavailable";errorCode="INSTALL_LOCATION";}
  function run(task){
    if(stopped||state==="unavailable"||state==="restart")return Promise.resolve(status());
    if(busy)return busy.then(status);
    errorCode=null;
    busy=Promise.resolve().then(task).catch(error=>{errorCode=error?.updateCode??(state==="installing"?"INSTALL_FAILED":"UPDATE_FAILED");state="error";}).finally(()=>{busy=null;});
    return busy.then(status);
  }
  async function install(){
    if(!next||!newer(next,current)||stopped)return;
    if(installed()!==current)throw new Error("Installed version changed");
    state="installing";
    const system=process.env.SystemRoot;
    if(!system||!path.isAbsolute(system))throw new Error("Missing system root");
    assertSafe(script);
    // Invoke the already installed, trusted script, never a script from the ZIP.
    await new Promise((resolve,reject)=>execFile(
      path.join(system,"System32","WindowsPowerShell","v1.0","powershell.exe"),
      ["-NoProfile","-NonInteractive","-ExecutionPolicy","Bypass","-File",script,"-NonInteractive","-ExpectedVersion",next],
      {windowsHide:true,timeout:180000,maxBuffer:256*1024,env:{...process.env,OPENCODE_CONFIG_DIR:root}},
      (error)=>error?reject(error):resolve()
    ));
    if(installed()!==next)throw new Error("Update did not commit");
    state="restart";
  }
  function check(force=false){
    if(!force&&(mode==="manual"||Date.now()-checkedAt<DAY))return Promise.resolve(status());
    return run(async()=>{
      if(installed()!==current){next=installed();state="restart";return;}
      state="checking";next=null;
      try{
        const result=await checkRelease(current);
        next=result.version;state=result.state;
        if(next&&mode==="auto")await install();
      }finally{checkedAt=Date.now();}
    });
  }
  function setMode(value){
    if(!modes.includes(value)||busy||stopped||["unavailable","restart"].includes(state))return Promise.resolve(status());
    try{
      assertSafe(settings);
      fs.mkdirSync(path.dirname(settings),{recursive:true});
      try{pruneUpdaterTemps(settings);}catch{}
      const tmp=settings+"."+process.pid+"."+randomUUID()+".tmp";
      try{fs.writeFileSync(tmp,JSON.stringify({mode:value}),{flag:"wx",mode:0o600});fs.renameSync(tmp,settings);}
      finally{if(fs.existsSync(tmp))fs.unlinkSync(tmp);}
      mode=value;
    }catch{state="error";errorCode="SETTINGS_WRITE";return Promise.resolve(status());}
    if(mode==="auto"&&next)return run(install);
    if(mode!=="manual"&&!checkedAt)return check();
    return Promise.resolve(status());
  }
  return {status,check:()=>check(true),install:()=>run(install),setMode,
    start(){if(stopped||timer||["unavailable","restart"].includes(state))return;void check();timer=setInterval(()=>void check(),DAY);timer.unref?.();},
    stop(){stopped=true;clearInterval(timer);timer=null;}};
}

  return createUpdater(current);
}
