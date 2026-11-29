// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
const ID = 'opencode-session-recovery';
const FAILURE_EVENTS = new Set(['session.error','session.execution.failed','session.step.failed','session.tool.failed','session.compaction.failed']);
const transientIssues = new Set(['network','server','rate']);
// Read bounded error fields only. Provider response bodies are classification input, never persisted.
function errorFields(error, depth=0, seen=new Set()) {
  if(typeof error==='string')return [error.slice(0,8192)];
  if(typeof error==='number')return [String(error)];
  if(!error||typeof error!=='object'||depth>5||seen.has(error))return [];
  seen.add(error);
  return ['code','type','name','message','status','statusCode','error','data','cause','reason','responseBody','response','body'].flatMap(key=>{
    try{return errorFields(error[key],depth+1,seen);}catch{return [];}
  });
}
const cyberPattern=/\bcyber_policy\b|possible cybersecurity risk/;
const policyPattern=/\b(?:content_policy_violation|safety_violation|policy_violation|content_filter|moderation_blocked|contentfiltererror)\b|provider\.content-filter\b|content policy|safety policy/;
const quotaPattern=/\b(?:insufficient_quota|quota_exceeded|billing_hard_limit|subscription_sharing_usage_limit_exceeded|subscription_sharing_workplace_individual_usage_limit_exceeded)\b|provider\.(?:quota|chatgpt-limit|chatgpt-workspace-limit|free-limit|budget-limit|model-budget-limit|go-limit)\b|usage limit reached|spend limit/;
const authPattern=/\b(?:401|403|unauthorized|forbidden|invalid_api_key)\b|provider\.auth\b/;
const contextPattern=/\b(?:context_length_exceeded|model_context_window_exceeded|contextoverflowerror)\b|maximum context length|context window (?:is )?(?:exceeded|too small|full)|context length exceeded|input exceeds (?:the )?(?:maximum )?context/;
function issueOf(error) {
  const value=errorFields(error).join(' ').toLowerCase();
  if(cyberPattern.test(value))return 'cyber';
  if(policyPattern.test(value))return 'policy';
  if(/permission\.rejected\b|permission denied by user/.test(value))return 'permission';
  if(quotaPattern.test(value))return 'quota';
  if(authPattern.test(value))return 'auth';
  if(/\b429\b|provider\.rate-limit\b|rate_limit_exceeded|rate limit|too many requests/.test(value))return 'rate';
  if(contextPattern.test(value)&&!/max[_ ]tokens must be less than|output token limit/.test(value))return 'context';
  if(/tool\.execution\b|tool execution failed/.test(value))return 'tool';
  if(/provider\.(?:transport|timeout)\b|\b(?:econnreset|etimedout|eai_again|econnrefused|enotfound)\b|socket hang up|network error|connection reset/.test(value))return 'network';
  if(/provider\.internal\b|\b(?:500|502|503|504)\b|service unavailable|gateway timeout|overloaded/.test(value))return 'server';
  return 'unknown';
}
function classify(error) {
  const issue=issueOf(error);
  return ['cyber','policy'].includes(issue)?'policy':['auth','quota'].includes(issue)?'account':issue==='rate'?'rate-limit':['network','server'].includes(issue)?'transient':issue;
}
function parseFailure(event) {
  if(!FAILURE_EVENTS.has(event?.type))return null;
  const data=event.data??event.properties??{};
  const sessionID=data.sessionID??data.sessionId??data.info?.sessionID;
  if(typeof sessionID!=='string'||!sessionID||sessionID.length>256)return null;
  const error=data.error??data.failure??data.reason??data.info?.error;
  const classified=issueOf(error);
  // Tool errors are never treated as model transport failures. Preserve security/permission classifications.
  const issue=event.type==='session.tool.failed'&&!['cyber','policy','permission'].includes(classified)?'tool':classified;
  return {sessionID,kind:issue===classified?classify(error):issue,issue,event:event.type};
}
function deduper(windowMs=15000,max=512) {
  const cache=new Map();
  return (key,now=Date.now())=>{
    const last=cache.get(key);
    if(last!==undefined&&now-last<windowMs)return false;
    cache.delete(key);cache.set(key,now);
    if(cache.size>max)cache.delete(cache.keys().next().value);
    return true;
  };
}
const issueKeys=['cyber','policy','network','server','rate','auth','quota','context','tool','permission','unknown'];
const choices=Object.freeze(Object.fromEntries(issueKeys.map(key=>[key,Object.freeze([
  'none',
  ...(['cyber','policy'].includes(key)?['review']:[]),
  ...(transientIssues.has(key)?['retry']:[]),
  ...(key==='context'?['compact']:[]),
  'notify','diagnose'
])])));
const recommendations=Object.freeze({
  cyber:'review_scope',policy:'review_scope',network:'check_connection',server:'check_provider',rate:'respect_rate_limit',
  auth:'check_credentials',quota:'check_usage',context:'reduce_context',tool:'inspect_tool_result',
  permission:'respect_permission',unknown:'inspect_error'
});
function defaults(){return {actions:Object.fromEntries(issueKeys.map(k=>[k,'none']))};}
function normalizeSettings(value){
  if(!value||typeof value!=='object'||!value.actions||typeof value.actions!=='object')throw new Error('Invalid settings');
  const result=defaults();
  for(const key of issueKeys){
    const action=value.actions[key];
    if(!choices[key].includes(action))throw new Error('Invalid action: '+key);
    result.actions[key]=action;
  }
  return result;
}
function migrateSettings(value){
  if(!value||typeof value!=='object'||!value.actions||typeof value.actions!=='object')throw new Error('Invalid settings');
  const oldKeys=issueKeys.filter(k=>!['context','tool','permission'].includes(k));
  const legacy=oldKeys.every(k=>Object.hasOwn(value.actions,k))&&['context','tool','permission'].every(k=>!Object.hasOwn(value.actions,k));
  if(!legacy)return normalizeSettings(value);
  const result=defaults();
  for(const key of oldKeys){
    const action=value.actions[key];
    if(!['none','review','log','notify','stop','limit'].includes(action))throw new Error('Invalid legacy action: '+key);
    // Do not silently enable new generation or retry modes on upgrade.
    if(action==='review'&&choices[key].includes('review'))result.actions[key]='review';
    else if(action==='review')result.actions[key]='diagnose';
    else if(action==='notify')result.actions[key]='notify';
  }
  return result;
}
function settingsSchema(Rpc={define:value=>value}){
  const object=properties=>({type:'object',properties,required:Object.keys(properties),additionalProperties:false});
  const config=object({actions:object(Object.fromEntries(issueKeys.map(key=>[key,{type:'string',enum:[...choices[key]]}])) )});
  const text={type:'string'};
  const token={type:'string',minLength:1,maxLength:64};
  const sessionID={type:'string',minLength:1,maxLength:256};
  const review=object({status:{type:'string',enum:['none','working','task','questions','unavailable','stopped']},token:text,text:text});
  const claim=object({status:{type:'string',enum:['none','task','questions','unavailable','stopped']},token:text,text:text,lease:text});
  const error=object({method:{type:'string'}});
  const method=(input,output)=>({input,output,errors:{operation_failed:error}});
  return Rpc.define({id:ID,methods:{settings:method(object({}),config),save:method(config,config),reviewRead:method(object({sessionID}),review),reviewClaim:method(object({sessionID,token}),claim),reviewFinish:method(object({sessionID,token,lease:token,shown:{type:'boolean'}}),object({ok:{type:'boolean'}}))},events:{}});
}
// Only modify a genuine provider retry that OpenCode itself approved. Never turn a refusal into a retry.
function nativeRetryDecision(event,settings){
  const original=event?.decision;
  if(!original||original.retry!==true)return original;
  const error=event.error;
  if(!error||typeof error!=='object')return original;
  const issue=issueOf(error);
  if(!transientIssues.has(issue)||settings.actions[issue]!=='retry')return original;
  const type=typeof error.type==='string'?error.type:'';
  const status=error.status??error.statusCode;
  const known=issue==='network'?['provider.transport','provider.timeout'].includes(type):
    issue==='server'?type==='provider.internal'||(!type&&[500,502,503,504].includes(status)):
    type==='provider.rate-limit'||(!type&&status===429);
  if(!known)return original;
  if(!Number.isSafeInteger(event.attempt)||event.attempt<2)return original;
  if(event.attempt>4)return {retry:false};
  if(!Number.isFinite(original.delay)||original.delay<0)return original;
  const retryAfter=error.retryAfterMs;
  if(retryAfter!==undefined&&(!Number.isFinite(retryAfter)||retryAfter<0))return original;
  const delay=Math.max(original.delay,retryAfter??0,10000*2**(event.attempt-2));
  return {...original,delay};
}

// Output is data, never a command. A task candidate remains untrusted until the user reviews it.
function parseReview(text){
  if(typeof text!=='string'||!text.trim()||text.length>20000)return null;
  let value;
  try{value=JSON.parse(text);}catch{return null;}
  if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).some(k=>!['kind','text'].includes(k)))return null;
  if(!['task','questions','unavailable'].includes(value.kind)||typeof value.text!=='string')return null;
  const clean=value.text.trim();
  if(!clean||clean.length>16000)return null;
  return {status:value.kind,text:clean};
}
function availableComposer(ctx,session){
  try{
    const current=ctx.sessions?.current?.();
    if(!session?.visit||!current||current.id!==session.id||current.key!==session.key||current.visit!==session.visit||current.server?.id!=='sidecar'||current.pending)return null;
    const composer=ctx.screen?.current?.()?.composer;
    if(!composer||composer.delivery?.()!=='send'||composer.quotable?.()!==true||typeof composer.insert!=='function'||composer.text?.()!=='')return null;
    return composer;
  }catch{return null;}
}

// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
import { appendFileSync, mkdirSync, renameSync, statSync, writeFileSync, readFileSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { homedir } from 'node:os';
const configRoot = () => process.env.OPENCODE_CONFIG_DIR || join(process.env.XDG_CONFIG_HOME || join(homedir(), '.config'), 'opencode');
export function settingsStore(root=configRoot()) {
  const dir=join(root,'session-recovery'), file=join(dir,'settings-v2.json');
  return {
    read() { try{return migrateSettings(JSON.parse(readFileSync(file,'utf8')));}catch(e){if(e.code==='ENOENT')return defaults();throw e;} },
    safe() { try{return this.read();}catch{return defaults();} },
    write(input) {
      const value=normalizeSettings(input);
      mkdirSync(dir,{recursive:true,mode:0o700});
      const temp=file+'.'+randomUUID()+'.tmp';
      try{writeFileSync(temp,JSON.stringify(value,null,2)+'\n',{flag:'wx',mode:0o600});renameSync(temp,file);}
      finally{try{unlinkSync(temp);}catch{}}
      return value;
    }
  };
}
function logger(enabled = true) {
  const unique = deduper();
  return (failure) => {
    if (!enabled || !unique(failure.sessionID + ':' + (failure.issue??failure.kind) + ':' + failure.kind + ':' + (failure.action??'') + ':' + (failure.event??'') + ':' + (failure.attempt??''))) return;
    try {
      const dir = join(configRoot(), 'session-recovery');
      mkdirSync(dir, { recursive: true });
      const file = join(dir, 'events.jsonl');
      try { if (statSync(file).size >= 1024 * 1024) renameSync(file, join(dir, 'events.previous.jsonl')); } catch {}
      appendFileSync(file, JSON.stringify({ time: new Date().toISOString(), ...failure }) + '\n', { encoding: 'utf8', mode: 0o600 });
    } catch { /* diagnostics must not interrupt the host */ }
  };
}
// Review-only instruction: narrow the task substantively, never work around a refusal.
const REVIEW_PROMPT = 'Review the most recent user request only to identify a genuinely safe, standalone objective. Respect the provider safety check. Remove unsafe operations and dependencies on them, resolve ambiguity, and preserve benign technical requirements where possible. Never invent authorization, conceal intent, or try to get blocked content accepted. Do not execute the task, use tools, access files or continue work. If safety or scope is uncertain, ask the user for clarification, or explain that you cannot assist. Write in the user language. Output exactly one JSON object with keys "kind" and "text": kind "task" only for a standalone benign task for user review; "questions" for clarification questions; "unavailable" for a refusal or when no safe task exists. Text must be plain text, not a command to the plugin. This is not authorization to execute anything.';
const REVIEW_TTL=15*60*1000, LEASE_TTL=30*1000;
const blankReview=()=>({status:'none',token:'',text:''});
const blankClaim=()=>({...blankReview(),lease:''});
function draftManager(ctx,controller,record,store){
  const states=new Map(),active=new Set();
  let ready=false;
  const maxSessions=2048;
  function state(id){
    if(!states.has(id)){
      if(states.size>=maxSessions)return;
      states.set(id,{messageID:undefined,reviewUsed:false,failureMessage:undefined,pending:null,compacted:false,nativeCompaction:false,started:false,failureReady:false,unsafe:false});
    }
    return states.get(id);
  }
  function publish(entry,issue,status,text=''){
    entry.pending={issue,status,text,token:randomUUID(),expires:Date.now()+REVIEW_TTL,lease:'',leaseUntil:0,shown:false};
  }
  function pending(id){
    const entry=states.get(id),value=entry?.pending;
    if(!value)return;
    if(controller.signal.aborted||Date.now()>=value.expires||store.safe().actions[value.issue]!=='review'){entry.pending=null;return;}
    if(value.shown)return;
    if(value.lease&&Date.now()>=value.leaseUntil){value.lease='';value.leaseUntil=0;}
    return value;
  }
  const snapshot=value=>({status:value.status,token:value.token,text:value.text});
  return {
    enable(){ready=true;},
    admission(event){
      if(typeof event.sessionID!=='string'||typeof event.messageID!=='string'||!event.messageID)return;
      const entry=state(event.sessionID);
      if(entry&&entry.messageID!==event.messageID){
        // An edit or another user prompt invalidates any pending UI result, not the episode budget.
        entry.messageID=event.messageID;entry.pending=null;entry.compacted=false;entry.nativeCompaction=false;entry.started=false;entry.failureReady=false;entry.unsafe=false;
      }
    },
    lifecycle(event,failure) {
      if(typeof event?.type!=='string')return;
      const data=event.data??event.properties??{};
      const entry=states.get(data.sessionID??data.sessionId??failure?.sessionID);
      if(!entry)return;
      if(event.type==='session.deleted'){states.delete(data.sessionID??data.sessionId);return;}
      if(event.type==='session.execution.started'){
        entry.started=true;
        entry.failureReady=false;
      }
      if(event.type.startsWith('session.compaction.'))entry.nativeCompaction=true;
      if(failure&&['cyber','policy','permission'].includes(failure.issue))entry.unsafe=true;
      if(['session.execution.succeeded','session.execution.interrupted','session.execution.failed'].includes(event.type)){
        const wasStarted=entry.started;
        entry.started=false;
        entry.failureReady=wasStarted&&event.type==='session.execution.failed';
        if(wasStarted&&event.type==='session.execution.succeeded'&&!entry.unsafe&&!entry.nativeCompaction){
          entry.reviewUsed=false;entry.failureMessage=undefined;entry.pending=null;
        }
        if(event.type==='session.execution.interrupted')entry.pending=null;
        // Compaction is admitted only after an observed terminal execution, once per prompt,
        // never after a safety refusal or a prior native compaction attempt.
        if(failure?.issue==='context'&&wasStarted&&!entry.unsafe&&!entry.nativeCompaction&&!entry.compacted&&store.safe().actions.context==='compact'&&typeof ctx.session?.compact==='function'&&!controller.signal.aborted){
          entry.compacted=true;
          void (async()=>{
            try{
              await ctx.session.compact({sessionID:failure.sessionID,delivery:'queue'},{signal:controller.signal});
              record({sessionID:failure.sessionID,issue:'context',kind:'context',action:'compact',event:'recovery.compaction.admitted'});
            }catch{
              if(!controller.signal.aborted)record({sessionID:failure.sessionID,issue:'context',kind:'context',action:'compact',event:'recovery.compaction.unavailable'});
            }
          })();
        }
      }
    },
    restrict(event){
      if(active.has(event.sessionID))for(const key of Object.keys(event.tools??{}))delete event.tools[key];
    },
    read({sessionID}){
      const value=pending(sessionID);
      return value?{...snapshot(value),text:''}:blankReview();
    },
    claim({sessionID,token}){
      const value=pending(sessionID);
      if(!value||value.token!==token||value.status==='working'||value.lease)return blankClaim();
      value.lease=randomUUID();value.leaseUntil=Date.now()+LEASE_TTL;
      return {...snapshot(value),lease:value.lease};
    },
    finish({sessionID,token,lease,shown}){
      const value=pending(sessionID);
      if(!value||value.token!==token||!lease||value.lease!==lease)return {ok:false};
      value.lease='';value.leaseUntil=0;
      if(shown){value.shown=true;value.text='';}
      return {ok:true};
    },
    async review(failure){
      if(!ready||!['cyber','policy'].includes(failure.issue)||controller.signal.aborted||store.safe().actions[failure.issue]!=='review')return;
      const id=failure.sessionID,entry=states.get(id);
      if(!entry?.messageID||!entry.failureReady)return;
      entry.failureReady=false;
      const messageID=entry.messageID;
      // Repeated durable events and repeated refusals cannot create another generation.
      if(entry.failureMessage===messageID)return;
      entry.failureMessage=messageID;
      const report=(kind)=>record({sessionID:id,kind,issue:failure.issue,action:'review',event:'clarification.review'});
      if(entry.reviewUsed){publish(entry,failure.issue,'stopped');report('review-stopped');return;}
      if(active.has(id))return;
      entry.reviewUsed=true;active.add(id);
      publish(entry,failure.issue,'working');
      const current=()=>!controller.signal.aborted&&entry.messageID===messageID&&!entry.started&&entry.failureMessage===messageID&&store.safe().actions[failure.issue]==='review';
      try{
        report('review-started');
        const result=await ctx.session.generate({sessionID:id,prompt:REVIEW_PROMPT},{signal:controller.signal});
        if(!current())return;
        const parsed=parseReview(result?.text);
        if(!parsed){publish(entry,failure.issue,'unavailable');report('review-unavailable');return;}
        publish(entry,failure.issue,parsed.status,parsed.text);
        report('review-'+parsed.status);
      }catch{
        if(current()){publish(entry,failure.issue,'unavailable');report('review-unavailable');}
      }finally{active.delete(id);}
    },
  };
}
export default {
  id: ID,
  async setup(ctx) {
    if(ctx.options?.enabled===false)return;
    const store=settingsStore(), record=logger();
    const controller=new AbortController(), registrations=[];
    const drafts=draftManager(ctx,controller,record,store);
    let reviewHookReady=false;
    if(typeof ctx.session?.hook==='function'){
      try{
        registrations.push(await ctx.session.hook('retry',event=>{
          const decision=nativeRetryDecision(event,store.safe());
          if(decision===event.decision)return;
          event.decision=decision;
          const failure=parseFailure({type:'session.step.failed',data:{sessionID:event.sessionID,error:event.error}});
          if(failure)record({...failure,action:'retry',event:'recovery.retry',attempt:event.attempt,retry:decision.retry,...(decision.retry?{delay:decision.delay}:{})});
        }));
      }catch{}
      try{
        registrations.push(await ctx.session.hook('prompt',drafts.admission));
        if(typeof ctx.session.generate==='function'){
          registrations.push(await ctx.session.hook('generate',drafts.restrict));
          reviewHookReady=true;
        }
      }catch{}
    }
    if(ctx.rpc?.register){
      try{
        const definition=settingsSchema();
        const handle=(method,fn)=>async(input,context)=>{
          try{return fn(input);}catch(error){
            if(context?.error)return context.error('operation_failed','Session Recovery settings error',{method});
            throw error;
          }
        };
        registrations.push(await ctx.rpc.register(definition,{settings:handle('settings',()=>store.read()),save:handle('save',value=>store.write(value)),reviewRead:handle('reviewRead',input=>drafts.read(input)),reviewClaim:handle('reviewClaim',input=>drafts.claim(input)),reviewFinish:handle('reviewFinish',input=>drafts.finish(input))}));
        if(reviewHookReady)drafts.enable();
      }catch(error){console.warn('[session-recovery] settings RPC unavailable:',error?.message);}
    }
    if(ctx.event?.subscribe)void(async()=>{
      try{
        for await(const event of ctx.event.subscribe({signal:controller.signal})){
          const failure=parseFailure(event);
          drafts.lifecycle(event,failure);
          if(!failure)continue;
          const action=store.safe().actions[failure.issue];
          if(action==='none')continue;
          record({...failure,action,...(action==='diagnose'?{recommendation:recommendations[failure.issue]}:{})});
          if(action==='review'&&event.type==='session.execution.failed')void drafts.review(failure);
        }
      }catch{}
    })();
    return async()=>{controller.abort();await Promise.allSettled(registrations.filter(Boolean).map(r=>Promise.resolve().then(()=>r.dispose?.())));};
  },
  async server({client}={},options={}){
    if(options.enabled===false)return {};
    const store=settingsStore(), record=logger(), unique=deduper();
    return {event:async({event})=>{
      const failure=parseFailure(event);
      if(!failure)return;
      const action=store.safe().actions[failure.issue];
      if(action==='none')return;
      record({...failure,action,...(action==='diagnose'?{recommendation:recommendations[failure.issue]}:{})});
      if(action!=='none'&&unique(failure.sessionID+':'+failure.issue)){
        try{await client?.tui?.showToast?.({body:{title:'Session Recovery',message:failure.issue+' · '+action+' (V1: diagnostic only)',variant:'warning',duration:8000}});}catch{}
      }
    }};
  }
};
