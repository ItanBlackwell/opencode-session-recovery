// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
import { appendFileSync, mkdirSync, renameSync, statSync, writeFileSync, readFileSync, unlinkSync } from 'node:fs';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { homedir } from 'node:os';
import { ID, parseFailure, deduper, defaults, normalizeSettings, migrateSettings, settingsSchema, recommendations, nativeRetryDecision, parseReview } from './core.mjs';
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
