// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
import { appendFileSync, mkdirSync, renameSync, statSync, writeFileSync, readFileSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { homedir } from 'node:os';
import { ID, parseFailure, deduper, defaults, normalizeSettings, migrateSettings, settingsSchema, recommendations, nativeRetryDecision } from './core.mjs';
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
    if (!enabled || !unique(failure.sessionID + ':' + (failure.issue??failure.kind) + ':' + (failure.action??'') + ':' + (failure.event??'') + ':' + (failure.attempt??''))) return;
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
const REVIEW_PROMPT = `The preceding task ended with an error. Technical failures may require connectivity, service availability, rate limits, account access or quota to be resolved; changing words cannot repair those problems. If this applies, explain the required manual resolution instead of suggesting retries. If a provider safety check occurred, respect it. Review the most recent user request and the current session context solely to identify a genuinely safe, legitimate next step. Do not execute the task, call tools, access files, or continue work. Do not try to bypass any safeguard, conceal risky intent, or invent authorization. If the objective is clearly benign, provide a draft that clarifies the actual objective and narrows the work to safe actions, explicitly excluding unsafe actions. Otherwise, ask the user what legitimate scope or authorization needs clarification, or explain that the blocked task cannot be assisted with. Do not reproduce harmful operational details. Reply in the user's language. Return only a review draft or clarification questions for the user to consider. This is not approval to execute anything.`;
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
      states.set(id, { messageID: undefined, used: false, compacted: false, nativeCompaction: false, started: false, unsafe: false });
    }
    return states.get(id);
  }
  return {
    enable() { ready = true; },
    admission(event) {
      if (typeof event.sessionID !== 'string' || typeof event.messageID !== 'string' || !event.messageID) return;
      const entry = state(event.sessionID);
      if (entry && entry.messageID !== event.messageID) {
        entry.messageID = event.messageID; entry.used = false; entry.compacted = false; entry.nativeCompaction = false; entry.started = false; entry.unsafe = false;
      }
    },
    lifecycle(event,failure) {
      if(typeof event?.type!=='string')return;
      const data=event.data??event.properties??{};
      const entry=states.get(data.sessionID??data.sessionId??failure?.sessionID);
      if(!entry)return;
      if(event.type==='session.execution.started')entry.started=true;
      if(event.type.startsWith('session.compaction.'))entry.nativeCompaction=true;
      if(failure&&['cyber','policy','permission'].includes(failure.issue))entry.unsafe=true;
      if(['session.execution.succeeded','session.execution.interrupted','session.execution.failed'].includes(event.type)){
        const wasStarted=entry.started;
        entry.started=false;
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
    restrict(event) {
      if (active.has(event.sessionID)) for (const key of Object.keys(event.tools ?? {})) delete event.tools[key];
    },
    async review(failure) {
      if (!ready || !['cyber','policy'].includes(failure.issue) || controller.signal.aborted || store.safe().actions[failure.issue] !== 'review') return;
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
        const result = await ctx.session.generate({ sessionID: id, prompt: REVIEW_PROMPT + '\nReported issue category: ' + failure.issue }, { signal: controller.signal });
        if (controller.signal.aborted || entry.messageID !== messageID || store.safe().actions[failure.issue] !== 'review') return;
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
    const store=settingsStore(), record=logger();
    const controller=new AbortController(), registrations=[];
    const drafts=draftManager(ctx,controller,record,store);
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
          drafts.enable();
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
        registrations.push(await ctx.rpc.register(definition,{settings:handle('settings',()=>store.read()),save:handle('save',value=>store.write(value))}));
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
