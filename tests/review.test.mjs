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
  const hooks=new Map(),calls=[],compactions=[],queue=[];let wake,rpc;
  const emit=event=>{queue.push(event);wake?.();};
  const ctx={session:{
    hook:async(name,fn)=>{if(options.failHook===name)throw Error('unsupported');hooks.set(name,fn);return {dispose:()=>hooks.delete(name)};},
    generate:async input=>{calls.push(input);const event={sessionID:input.sessionID,tools:{bash:{},write:{}}};hooks.get('generate')(event);assert.deepEqual(event.tools,{});if(options.reject)throw Error('blocked');return {text:options.result??JSON.stringify({kind:'task',text:'Review the public project documentation.'})};},
    compact:async input=>{compactions.push(input);if(options.rejectCompact)throw Error('unsupported');return {id:'compaction'};},
    prompt:()=>{throw Error('must not submit');},
    switchModel:()=>{throw Error('must not switch models');},
    command:()=>{throw Error('must not execute command');},
  },rpc:{register:async(_definition,handlers)=>{if(options.failRpc)throw Error('unsupported');rpc=handlers;return {dispose(){}};}},event:{async *subscribe({signal}){signal.addEventListener('abort',()=>wake?.(),{once:true});while(!signal.aborted){if(queue.length)yield queue.shift();else await new Promise(r=>{wake=r;});}}}};
  const stop=await plugin.setup(ctx);
  const drafts=()=>{try{return readdirSync(join(root,'session-recovery','drafts'));}catch{return [];}};
  const admit=(id='s',messageID='m1')=>hooks.get('prompt')?.({sessionID:id,messageID});
  const start=(id='s')=>emit({type:'session.execution.started',data:{sessionID:id}});
  const read=(id='s')=>rpc.reviewRead({sessionID:id});
  const claim=(id,token)=>rpc.reviewClaim({sessionID:id,token});
  const finish=(id,result,shown)=>rpc.reviewFinish({sessionID:id,token:result.token,lease:result.lease,shown});
  try{await run({emit,hooks,calls,compactions,drafts,root,admit,store,start,read,claim,finish});}
  finally{await stop();await tick();if(old===undefined)delete process.env.OPENCODE_CONFIG_DIR;else process.env.OPENCODE_CONFIG_DIR=old;rmSync(root,{recursive:true,force:true});}
}
function reviewConfig(){const c=defaults();c.actions.cyber='review';return c;}
test('default no-op does not log, generate, or modify native retry',async()=>fixture(async({emit,admit,calls,drafts,root,hooks})=>{
  admit();emit(cyber());await tick();assert.equal(calls.length,0);assert.equal(drafts().length,0);assert.equal(existsSync(join(root,'session-recovery','events.jsonl')),false);
  const decision={retry:true,delay:1},event={sessionID:'s',error:{type:'provider.transport'},attempt:2,decision};hooks.get('retry')(event);assert.equal(event.decision,decision);
}));
test('changing saved settings applies without restart',async()=>fixture(async({emit,admit,start,calls,store})=>{
  admit();start();emit(cyber());await tick();assert.equal(calls.length,0);
  store.write(reviewConfig());admit('s','m2');start();emit(cyber());await tick();assert.equal(calls.length,1);
}));
test('review needs an observed user execution, uses no tools and never creates a draft file',async()=>fixture(async({emit,admit,start,calls,drafts,root,read,claim,finish})=>{
  emit(cyber());await tick();assert.equal(calls.length,0);admit();
  emit(cyber());await tick();assert.equal(calls.length,0);
  start();emit(cyber());emit(cyber());await tick();assert.equal(calls.length,1);assert.equal(calls[0].sessionID,'s');assert.match(calls[0].prompt,/Do not execute/);
  assert.equal(drafts().length,0);
  const pending=await read();assert.equal(pending.status,'task');assert.equal(pending.text,'');
  const taken=await claim('s',pending.token);assert.equal(taken.text,'Review the public project documentation.');
  assert.ok(taken.lease);assert.equal((await claim('s',pending.token)).status,'none');
  assert.equal((await finish('s',taken,true)).ok,true);assert.equal((await read()).status,'none');
  const raw=readFileSync(join(root,'session-recovery','events.jsonl'),'utf8');assert.ok(!raw.includes(taken.text));
  assert.match(raw,/review-task/);
},{config:reviewConfig()}));
test('repeat refusal after manually admitted request stops clarification; successful execution resets circuit breaker',async()=>fixture(async({emit,admit,start,calls,read,claim,finish})=>{
  admit();start();emit(cyber());await tick();assert.equal(calls.length,1);
  const first=await read(),taken=await claim('s',first.token);await finish('s',taken,true);
  admit('s','m2');start();emit(cyber());await tick();assert.equal(calls.length,1);assert.equal((await read()).status,'stopped');
  admit('s','m3');start();emit(cyber());await tick();assert.equal(calls.length,1);
  admit('s','m4');start();emit({type:'session.execution.succeeded',data:{sessionID:'s'}});await tick();assert.equal((await read()).status,'none');
  admit('s','m5');start();emit(cyber());await tick();assert.equal(calls.length,2);assert.equal((await read()).status,'task');
},{config:reviewConfig()}));
test('parallel sessions are independent and only terminal selected failures review',async()=>fixture(async({emit,admit,start,calls,read})=>{
  for(const id of ['s','a','b']){admit(id);start(id);}
  emit({...cyber(),type:'session.step.failed'});
  emit({type:'session.execution.failed',data:{sessionID:'s',error:{code:'content_filter'}}});
  emit(cyber('a'));emit(cyber('b'));await tick();
  assert.deepEqual(calls.map(c=>c.sessionID),['a','b']);assert.equal((await read('s')).status,'none');
  assert.equal((await read('a')).status,'task');assert.equal((await read('b')).status,'task');
},{config:reviewConfig()}));
test('lease can be released on route change, but stale token or wrong session cannot consume another result',async()=>fixture(async({emit,admit,start,read,claim,finish})=>{
  admit();start();emit(cyber());await tick();const first=await read();
  assert.equal((await claim('other',first.token)).status,'none');
  const taken=await claim('s',first.token);assert.ok(taken.lease);
  assert.equal((await finish('s',taken,false)).ok,true);
  const second=await claim('s',first.token);assert.ok(second.lease);assert.notEqual(second.lease,taken.lease);
  admit('s','m2');assert.equal((await finish('s',second,true)).ok,false);assert.equal((await read()).status,'none');
},{config:reviewConfig()}));
test('failed or malformed generation is not retried or inserted',async()=>{
  for(const options of [{reject:true},{result:'not json'}])await fixture(async({emit,admit,start,calls,drafts,read})=>{
    admit();start();emit(cyber());await tick();emit(cyber());await tick();
    assert.equal(calls.length,1);assert.equal(drafts().length,0);assert.equal((await read()).status,'unavailable');
  },{config:reviewConfig(),...options});
});
test('clarifying questions are distinct from a task candidate',async()=>fixture(async({emit,admit,start,read,claim})=>{
  admit();start();emit(cyber());await tick();const pending=await read();assert.equal(pending.status,'questions');
  assert.equal((await claim('s',pending.token)).text,'Which repository?');
},{config:reviewConfig(),result:'{"kind":"questions","text":"Which repository?"}'}));
test('unavailable generate hook or RPC fails closed',async()=>{
  for(const options of [{failHook:'generate'},{failRpc:true}])await fixture(async({emit,admit,start,calls})=>{
    admit();start();emit(cyber());await tick();assert.equal(calls.length,0);
  },{config:reviewConfig(),...options});
});
const failure=(sessionID,error,type='session.execution.failed')=>({type,data:{sessionID,error}});
const lifecycle=(sessionID,type)=>({type,data:{sessionID}});
const configFor=(actions)=>({actions:{...defaults().actions,...actions}});
const contextError={type:'provider.invalid-request',message:'context_length_exceeded'};
test('policy review is opt-in and never submits a prompt or switches provider',async()=>fixture(async({emit,admit,start,calls})=>{
  for(const id of ['p','q','r']){admit(id);start(id);}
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
