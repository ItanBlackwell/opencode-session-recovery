// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,readdirSync,readFileSync,rmSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {setImmediate as tick} from 'node:timers/promises';
import plugin,{settingsStore} from '../dist/server.mjs';
import {defaults} from '../src/core.mjs';
const cyber=(id='s')=>({type:'session.execution.failed',data:{sessionID:id,error:{code:'cyber_policy'}}});
async function fixture(run,options={}){
  const root=mkdtempSync(join(tmpdir(),'recovery-review-')),old=process.env.OPENCODE_CONFIG_DIR;
  process.env.OPENCODE_CONFIG_DIR=root;
  const store=settingsStore(root);if(options.config)store.write(options.config);
  const hooks=new Map(),calls=[],compactions=[],queue=[];let wake;
  const emit=event=>{queue.push(event);wake?.();};
  const ctx={session:{
    hook:async(name,fn)=>{if(options.failHook===name)throw Error('unsupported');hooks.set(name,fn);return {dispose:()=>hooks.delete(name)};},
    generate:async input=>{calls.push(input);const event={sessionID:input.sessionID,tools:{bash:{},write:{}}};hooks.get('generate')(event);assert.deepEqual(event.tools,{});if(options.reject)throw Error('blocked');return {text:'Please clarify the legitimate scope.'};},
    compact:async input=>{compactions.push(input);if(options.rejectCompact)throw Error('unsupported');return {id:'compaction'};},
    prompt:()=>{throw Error('must not submit');},
    switchModel:()=>{throw Error('must not switch models');},
    command:()=>{throw Error('must not execute command');},
  },event:{async *subscribe({signal}){signal.addEventListener('abort',()=>wake?.(),{once:true});while(!signal.aborted){if(queue.length)yield queue.shift();else await new Promise(r=>{wake=r;});}}}};
  const stop=await plugin.setup(ctx);
  const drafts=()=>{try{return readdirSync(join(root,'session-recovery','drafts'));}catch{return [];}};
  const admit=(id='s',messageID='m1')=>hooks.get('prompt')?.({sessionID:id,messageID});
  try{await run({emit,hooks,calls,compactions,drafts,root,admit,store});}
  finally{await stop();await tick();if(old===undefined)delete process.env.OPENCODE_CONFIG_DIR;else process.env.OPENCODE_CONFIG_DIR=old;rmSync(root,{recursive:true,force:true});}
}
function reviewConfig(){const c=defaults();c.actions.cyber='review';return c;}
test('default no-op does not log, generate, or modify native retry',async()=>fixture(async({emit,admit,calls,drafts,root,hooks})=>{
  admit();emit(cyber());await tick();assert.equal(calls.length,0);assert.equal(drafts().length,0);assert.equal(existsSync(join(root,'session-recovery','events.jsonl')),false);
  const decision={retry:true,delay:1},event={sessionID:'s',error:{type:'provider.transport'},attempt:2,decision};hooks.get('retry')(event);assert.equal(event.decision,decision);
}));
test('changing saved settings applies without restart',async()=>fixture(async({emit,admit,calls,store})=>{
  admit();emit(cyber());await tick();assert.equal(calls.length,0);
  store.write(reviewConfig());emit(cyber());await tick();assert.equal(calls.length,1);
}));
test('review needs an admitted user prompt, is tool-free and runs once per prompt',async()=>fixture(async({emit,admit,calls,drafts,root})=>{
  emit(cyber());await tick();assert.equal(calls.length,0);admit();
  emit(cyber());emit(cyber());await tick();assert.equal(calls.length,1);assert.equal(calls[0].sessionID,'s');assert.match(calls[0].prompt,/Do not execute/);
  assert.equal(drafts().length,1);assert.match(readFileSync(join(root,'session-recovery','drafts',drafts()[0]),'utf8'),/Not submitted or approved/);
  admit('s','m1');emit(cyber());await tick();assert.equal(calls.length,1);
  admit('s','m2');emit(cyber());await tick();assert.equal(calls.length,2);
},{config:reviewConfig()}));
test('only terminal failures of selected categories, parallel sessions independent',async()=>fixture(async({emit,admit,calls})=>{
  admit('s');admit('a');admit('b');
  emit({...cyber(),type:'session.step.failed'});
  emit({type:'session.execution.failed',data:{sessionID:'s',error:{code:'content_filter'}}});
  emit(cyber('a'));emit(cyber('b'));await tick();
  assert.deepEqual(calls.map(c=>c.sessionID),['a','b']);
},{config:reviewConfig()}));
test('review failure is not retried',async()=>fixture(async({emit,admit,calls,drafts})=>{
  admit();emit(cyber());await tick();emit(cyber());await tick();assert.equal(calls.length,1);assert.equal(drafts().length,0);
},{config:reviewConfig(),reject:true}));
test('unavailable generate hook fails closed',async()=>fixture(async({emit,admit,calls})=>{
  admit();emit(cyber());await tick();assert.equal(calls.length,0);
},{config:reviewConfig(),failHook:'generate'}));
const failure=(sessionID,error,type='session.execution.failed')=>({type,data:{sessionID,error}});
const lifecycle=(sessionID,type)=>({type,data:{sessionID}});
const configFor=(actions)=>({actions:{...defaults().actions,...actions}});
const contextError={type:'provider.invalid-request',message:'context_length_exceeded'};
test('policy review is opt-in and never submits a prompt or switches provider',async()=>fixture(async({emit,admit,calls})=>{
  admit('p');admit('q');admit('r');
  emit(failure('p',{type:'provider.content-filter',message:'Content policy'}));
  emit(failure('q',{type:'provider.auth',status:401}));
  emit(failure('r',{type:'provider.quota',status:429}));await tick();
  assert.deepEqual(calls.map(x=>x.sessionID),['p']);
},{config:configFor({policy:'review',auth:'diagnose',quota:'notify'})}));
test('retry hook changes only selected native model attempts and logs bounded metadata',async()=>fixture(async({hooks,calls,compactions,root})=>{
  const retry=hooks.get('retry');
  const e={sessionID:'s',error:{type:'provider.rate-limit',status:429,retryAfterMs:50000,response:{body:'private marker'}},attempt:2,decision:{retry:true,delay:10}};
  retry(e);assert.equal(e.decision.delay,50000);
  const no={sessionID:'s',error:{type:'provider.rate-limit',status:429},attempt:3,decision:{retry:false}};retry(no);assert.deepEqual(no.decision,{retry:false});
  const limit={sessionID:'s',error:{type:'provider.rate-limit',status:429},attempt:5,decision:{retry:true,delay:10}};retry(limit);assert.deepEqual(limit.decision,{retry:false});
  const other={sessionID:'other',error:{type:'provider.internal',status:503},attempt:2,decision:{retry:true,delay:10}};retry(other);assert.equal(other.decision.delay,10);
  assert.equal(calls.length,0);assert.equal(compactions.length,0);
  const raw=readFileSync(join(root,'session-recovery','events.jsonl'),'utf8');assert.ok(!raw.includes('private marker'));assert.ok(raw.includes('recovery.retry'));
},{config:configFor({rate:'retry'})}));
test('compaction runs once after an observed terminal overflow, independently for each session',async()=>fixture(async({emit,admit,compactions,calls})=>{
  for(const id of ['a','b']){admit(id);emit(lifecycle(id,'session.execution.started'));emit(failure(id,contextError,'session.step.failed'));emit(failure(id,contextError));emit(failure(id,contextError));}
  await tick();assert.deepEqual(compactions,[{sessionID:'a',delivery:'queue'},{sessionID:'b',delivery:'queue'}]);assert.equal(calls.length,0);
  emit(lifecycle('a','session.execution.started'));emit(failure('a',contextError));await tick();assert.equal(compactions.length,2);
  admit('a','m2');emit(lifecycle('a','session.execution.started'));emit(failure('a',contextError));await tick();assert.equal(compactions.length,3);
},{config:configFor({context:'compact'})}));
test('compaction refuses prior native compaction, policy or permission failures, unobserved execution and user interruption',async()=>fixture(async({emit,admit,compactions})=>{
  for(const id of ['native','policy','permission','idle','interrupt'])admit(id);
  emit(lifecycle('native','session.execution.started'));emit(lifecycle('native','session.compaction.started'));emit(failure('native',contextError));
  emit(lifecycle('policy','session.execution.started'));emit(failure('policy',{type:'provider.content-filter'},'session.step.failed'));emit(failure('policy',contextError));
  emit(lifecycle('permission','session.execution.started'));emit(failure('permission',{type:'permission.rejected'},'session.tool.failed'));emit(failure('permission',contextError));
  emit(failure('idle',contextError));emit(lifecycle('interrupt','session.execution.started'));emit(lifecycle('interrupt','session.execution.interrupted'));emit(failure('interrupt',contextError));
  await tick();assert.equal(compactions.length,0);
},{config:configFor({context:'compact'})}));
test('failed compaction is never repeated for the same prompt',async()=>fixture(async({emit,admit,compactions,root})=>{
  admit();emit(lifecycle('s','session.execution.started'));emit(failure('s',contextError));await tick();
  emit(lifecycle('s','session.execution.started'));emit(failure('s',contextError));await tick();
  assert.equal(compactions.length,1);assert.match(readFileSync(join(root,'session-recovery','events.jsonl'),'utf8'),/recovery.compaction.unavailable/);
},{config:configFor({context:'compact'}),rejectCompact:true}));
test('diagnosis and notification record the correct categories without executing tools or model requests',async()=>fixture(async({emit,calls,compactions,root})=>{
  emit(failure('auth',{type:'provider.auth',status:401}));
  emit(failure('quota',{type:'provider.quota',status:429}));
  emit(failure('tool',{type:'provider.transport',message:'secret-example'},'session.tool.failed'));
  emit(failure('permission',{type:'permission.rejected'},'session.tool.failed'));
  emit(failure('unknown',{type:'unknown'}));await tick();
  const raw=readFileSync(join(root,'session-recovery','events.jsonl'),'utf8');
  const events=raw.trim().split('\n').map(JSON.parse);
  assert.equal(events.length,5);assert.ok(!raw.includes('secret-example'));
  assert.deepEqual(events.map(x=>[x.issue,x.action,x.recommendation]),[['auth','diagnose','check_credentials'],['quota','notify',undefined],['tool','diagnose','inspect_tool_result'],['permission','diagnose','respect_permission'],['unknown','diagnose','inspect_error']]);
  assert.equal(calls.length,0);assert.equal(compactions.length,0);
},{config:configFor({auth:'diagnose',quota:'notify',tool:'diagnose',permission:'diagnose',unknown:'diagnose'})}));
