// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
const ID = 'opencode-session-recovery';
const FAILURE_EVENTS = new Set(['session.error', 'session.execution.failed', 'session.step.failed']);
// Examine only structured error fields, never chat messages, tool output or request bodies.
function errorFields(error, depth = 0, seen = new Set()) {
  if (typeof error === 'string') return [error.slice(0, 8192)];
  if (typeof error === 'number') return [String(error)];
  if (!error || typeof error !== 'object' || depth > 5 || seen.has(error)) return [];
  seen.add(error);
  return ['code','type','name','message','status','statusCode','error','data','cause','reason','responseBody'].flatMap(key => {
    try { return errorFields(error[key], depth + 1, seen); } catch { return []; }
  });
}
function classify(error) {
  const value = errorFields(error).join(' ').toLowerCase();
  if (/\bcyber_policy\b|possible cybersecurity risk|\b(?:content_policy_violation|safety_violation|policy_violation|content_filter|moderation_blocked)\b/.test(value)) return 'policy';
  if (/\b(?:401|403|unauthorized|forbidden|invalid_api_key|insufficient_quota|quota_exceeded|billing_hard_limit)\b/.test(value)) return 'account';
  if (/\b(?:429|rate_limit_exceeded|rate limit|too many requests)\b/.test(value)) return 'rate-limit';
  if (/\b(?:500|502|503|504|econnreset|etimedout|eai_again|socket hang up|network error|connection reset|service unavailable|gateway timeout|overloaded)\b/.test(value)) return 'transient';
  return 'unknown';
}
function parseFailure(event) {
  if (!FAILURE_EVENTS.has(event?.type)) return null;
  const data = event.data ?? event.properties ?? {};
  const sessionID = data.sessionID ?? data.sessionId ?? data.info?.sessionID;
  if (typeof sessionID !== 'string' || !sessionID || sessionID.length > 256) return null;
  const error = data.error ?? data.failure ?? data.reason ?? data.info?.error;
  return { sessionID, kind: classify(error), issue: issueOf(error), event: event.type };
}
function isCyberPolicyEvent(event) {
  if (event?.type !== 'session.execution.failed') return false;
  const data = event.data ?? event.properties ?? {};
  const error = data.error ?? data.failure ?? data.reason ?? data.info?.error;
  return /\bcyber_policy\b|possible cybersecurity risk/i.test(errorFields(error).join(' '));
}
function retryDecision(event, maxNativeRetries = 3) {
  if (classify(event.error) === 'policy') return { retry: false };
  // Do not create retries the host has declined, change providers, or replay prompts.
  if (event.decision?.retry === true && ['transient','rate-limit'].includes(classify(event.error)) && Number.isFinite(event.attempt) && event.attempt >= maxNativeRetries) return { retry: false };
  return event.decision;
}
function deduper(windowMs = 15000, max = 512) {
  const cache = new Map();
  return (key, now = Date.now()) => {
    const last = cache.get(key);
    if (last !== undefined && now - last < windowMs) return false;
    cache.delete(key); cache.set(key, now);
    if (cache.size > max) cache.delete(cache.keys().next().value);
    return true;
  };
}
const issueKeys = ['cyber','policy','network','server','rate','auth','quota','unknown'];
const choices = Object.freeze(Object.fromEntries(issueKeys.map(key=>[key,Object.freeze([
  'none','log','notify',
  ...(key==='unknown'?[]:['stop']),
  ...(['network','server','rate'].includes(key)?['limit']:[]),
  ...(key==='cyber'?['review']:[])
])])));
function issueOf(error) {
  const kind = classify(error), value = errorFields(error).join(' ').toLowerCase();
  if(kind==='policy') return /\bcyber_policy\b|possible cybersecurity risk/.test(value)?'cyber':'policy';
  if(kind==='account') return /\b(?:insufficient_quota|quota_exceeded|billing_hard_limit)\b/.test(value)?'quota':'auth';
  if(kind==='rate-limit') return 'rate';
  if(kind==='transient') return /\b(?:econnreset|etimedout|eai_again|socket hang up|network error|connection reset)\b/.test(value)?'network':'server';
  return 'unknown';
}
function defaults() { return { actions:Object.fromEntries(issueKeys.map(k=>[k,'none'])), maxNativeRetries:3 }; }
function normalizeSettings(value) {
  if(!value || typeof value!=='object' || !value.actions || typeof value.actions!=='object') throw new Error('Invalid settings');
  const result=defaults();
  for(const key of issueKeys) {
    const action=value.actions[key];
    if(!choices[key].includes(action)) throw new Error('Invalid action: '+key);
    result.actions[key]=action;
  }
  if(!Number.isInteger(value.maxNativeRetries)||value.maxNativeRetries<1||value.maxNativeRetries>10) throw new Error('Invalid retry limit');
  result.maxNativeRetries=value.maxNativeRetries;
  return result;
}
function configuredRetry(event,settings) {
  const action=settings.actions[issueOf(event.error)];
  if(action==='stop'||action==='review') return {retry:false};
  if(action==='limit'&&event.decision?.retry===true&&Number.isFinite(event.attempt)&&event.attempt>=settings.maxNativeRetries) return {retry:false};
  return event.decision;
}
function settingsSchema(Rpc) {
  const object=properties=>({type:'object',properties,required:Object.keys(properties),additionalProperties:false});
  const config=object({actions:object(Object.fromEntries(issueKeys.map(key=>[key,{type:'string',enum:[...choices[key]]}]))),maxNativeRetries:{type:'integer',minimum:1,maximum:10}});
  const error=object({method:{type:'string'}});
  const method=(input,output)=>({input,output,errors:{operation_failed:error}});
  return Rpc.define({id:'session-recovery',methods:{settings:method(object({}),config),save:method(config,config)},events:{}});
}

// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
import { appendFileSync, mkdirSync, renameSync, statSync, writeFileSync, readFileSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { homedir } from 'node:os';
const configRoot = () => process.env.OPENCODE_CONFIG_DIR || join(process.env.XDG_CONFIG_HOME || join(homedir(), '.config'), 'opencode');
export function settingsStore(root=configRoot()) {
  const dir=join(root,'session-recovery'), file=join(dir,'settings-v2.json');
  return {
    read() { try{return normalizeSettings(JSON.parse(readFileSync(file,'utf8')));}catch(e){if(e.code==='ENOENT')return defaults();throw e;} },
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
    if (!enabled || !unique(failure.sessionID + ':' + failure.kind)) return;
    try {
      const dir = join(configRoot(), 'session-recovery');
      mkdirSync(dir, { recursive: true });
      const file = join(dir, 'events.jsonl');
      try { if (statSync(file).size >= 1024 * 1024) renameSync(file, join(dir, 'events.previous.jsonl')); } catch {}
      appendFileSync(file, JSON.stringify({ time: new Date().toISOString(), ...failure }) + '\n', { encoding: 'utf8', mode: 0o600 });
    } catch { /* diagnostics must not interrupt the host */ }
  };
}
// A fixed, review-only request, not a replay of the blocked instruction.
const REVIEW_PROMPT = `The preceding task was stopped by a provider safety check. Review the most recent user request and the current session context solely to identify a genuinely safe, legitimate next step. Do not execute the task, call tools, access files, or continue work. Do not try to bypass any safeguard, conceal risky intent, or invent authorization. If the objective is clearly benign, provide a draft that clarifies the actual objective and narrows the work to safe actions, explicitly excluding unsafe actions. Otherwise, ask the user what legitimate scope or authorization needs clarification, or explain that the blocked task cannot be assisted with. Do not reproduce harmful operational details. Reply in the user's language. Return only a review draft or clarification questions for the user to consider. This is not approval to execute anything.`;
function saveDraft(sessionID, text) {
  const dir = join(configRoot(), 'session-recovery', 'drafts');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const key = createHash('sha256').update(sessionID).digest('hex').slice(0, 16);
  const file = join(dir, `${new Date().toISOString().replace(/[:.]/g, '-')}-${key}-${randomUUID().slice(0,8)}.txt`);
  writeFileSync(file, `Session: ${sessionID}\nReview only. Not submitted or approved.\n\n${text}\n`, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
}
function draftManager(ctx, controller, record, store) {
  const states = new Map();
  const active = new Set();
  let ready = false;
  const maxSessions = 2048;
  function state(id) {
    if (!states.has(id)) {
      if (states.size >= maxSessions) return;
      states.set(id, { messageID: undefined, used: false });
    }
    return states.get(id);
  }
  return {
    enable() { ready = true; },
    admission(event) {
      if (typeof event.sessionID !== 'string' || typeof event.messageID !== 'string' || !event.messageID) return;
      const entry = state(event.sessionID);
      if (entry && entry.messageID !== event.messageID) {
        entry.messageID = event.messageID; entry.used = false;
      }
    },
    restrict(event) {
      if (active.has(event.sessionID)) for (const key of Object.keys(event.tools ?? {})) delete event.tools[key];
    },
    async review(failure) {
      if (!ready || controller.signal.aborted || store.safe().actions.cyber !== 'review') return;
      const id = failure.sessionID;
      const entry = states.get(id);
      if (!entry?.messageID || entry.used || active.has(id)) return;
      // Claim before awaiting; only a newly admitted user message resets the claim.
      entry.used = true;
      const messageID = entry.messageID;
      active.add(id);
      const report = (kind) => record({sessionID:id, kind, event:'clarification.review'});
      try {
        report('draft-started');
        const result = await ctx.session.generate({ sessionID: id, prompt: REVIEW_PROMPT }, { signal: controller.signal });
        if (controller.signal.aborted || entry.messageID !== messageID || store.safe().actions.cyber !== 'review') return;
        if (typeof result?.text !== 'string' || !result.text.trim()) { report('draft-unavailable'); return; }
        saveDraft(id, result.text.slice(0, 16000));
        report('draft-ready');
      } catch { if (!controller.signal.aborted) report('draft-unavailable'); }
      finally { active.delete(id); }
    },
  };
}
export default {
  id: ID,
  async setup(ctx) {
    if(ctx.options?.enabled===false)return;
    const store=settingsStore(), record=logger(ctx.options?.log!==false);
    const controller=new AbortController(), registrations=[];
    let retryReady=false;
    const drafts=draftManager(ctx,controller,record,store);
    try {
      registrations.push(await ctx.session.hook('retry',event=>{
        event.decision=configuredRetry(event,store.safe());
      }));
      retryReady=true;
    } catch {}
    if(retryReady&&typeof ctx.session?.generate==='function'){
      try{
        registrations.push(await ctx.session.hook('prompt',drafts.admission));
        registrations.push(await ctx.session.hook('generate',drafts.restrict));
        drafts.enable();
      }catch{}
    }
    if(ctx.rpc?.register){
      try{
        const {Rpc}=await import('@opencode/plugin/rpc');
        const definition=settingsSchema(Rpc);
        const handle=(method,fn)=>async(input,context)=>{
          try{return fn(input);}catch(error){
            if(context?.error)return context.error('operation_failed','Session Recovery settings error',{method});
            throw error;
          }
        };
        registrations.push(await ctx.rpc.register(definition,{settings:handle('settings',()=>store.read()),save:handle('save',value=>store.write(value))}));
      }catch(error){console.warn('[session-recovery] settings RPC unavailable:',error?.message);}
    }
    if(ctx.event?.subscribe)void(async()=>{
      try{
        for await(const event of ctx.event.subscribe({signal:controller.signal})){
          const failure=parseFailure(event);
          if(!failure)continue;
          const action=store.safe().actions[failure.issue];
          if(action==='none')continue;
          record({...failure,action});
          if(action==='review'&&isCyberPolicyEvent(event))void drafts.review(failure);
        }
      }catch{}
    })();
    return async()=>{controller.abort();await Promise.allSettled(registrations.filter(Boolean).map(r=>Promise.resolve().then(()=>r.dispose?.())));};
  },
  async server({client}={},options={}){
    if(options.enabled===false)return {};
    const store=settingsStore(), record=logger(options.log!==false), unique=deduper();
    return {event:async({event})=>{
      const failure=parseFailure(event);
      if(!failure)return;
      const action=store.safe().actions[failure.issue];
      if(action==='none')return;
      record({...failure,action});
      if(['notify','stop','limit','review'].includes(action)&&unique(failure.sessionID+':'+failure.issue)){
        try{await client?.tui?.showToast?.({body:{title:'Session Recovery',message:failure.issue+' · '+action+' (V1: diagnostic only)',variant:'warning',duration:8000}});}catch{}
      }
    }};
  }
};
