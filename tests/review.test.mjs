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
  const hooks=new Map(),calls=[],queue=[];let wake;
  const emit=event=>{queue.push(event);wake?.();};
  const ctx={session:{
    hook:async(name,fn)=>{if(options.failHook===name)throw Error('unsupported');hooks.set(name,fn);return {dispose:()=>hooks.delete(name)};},
    generate:async input=>{calls.push(input);const event={sessionID:input.sessionID,tools:{bash:{},write:{}}};hooks.get('generate')(event);assert.deepEqual(event.tools,{});if(options.reject)throw Error('blocked');return {text:'Please clarify the legitimate scope.'};},
    prompt:()=>{throw Error('must not submit');},
  },event:{async *subscribe({signal}){signal.addEventListener('abort',()=>wake?.(),{once:true});while(!signal.aborted){if(queue.length)yield queue.shift();else await new Promise(r=>{wake=r;});}}}};
  const stop=await plugin.setup(ctx);
  const drafts=()=>{try{return readdirSync(join(root,'session-recovery','drafts'));}catch{return [];}};
  const admit=(id='s',messageID='m1')=>hooks.get('prompt')?.({sessionID:id,messageID});
  try{await run({emit,hooks,calls,drafts,root,admit,store});}
  finally{await stop();await tick();if(old===undefined)delete process.env.OPENCODE_CONFIG_DIR;else process.env.OPENCODE_CONFIG_DIR=old;rmSync(root,{recursive:true,force:true});}
}
function reviewConfig(){const c=defaults();c.actions.cyber='review';return c;}
test('default no-op does not log, generate, or modify native retry',async()=>fixture(async({emit,admit,calls,drafts,root,hooks})=>{
  admit();emit(cyber());await tick();assert.equal(calls.length,0);assert.equal(drafts().length,0);assert.equal(existsSync(join(root,'session-recovery','events.jsonl')),false);
  assert.equal(hooks.has('retry'),false);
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
test('every selected category requests at most one review; native retries remain untouched',async()=>fixture(async({emit,admit,calls,root,hooks})=>{
  const cases=[['cyber_policy','cyber'],['content_filter','policy'],['ECONNRESET','network'],[{status:503},'server'],[{status:429},'rate'],[{status:401},'auth'],['insufficient_quota','quota'],[{},'unknown']];
  for(const [error,issue] of cases){admit(issue);const event={type:'session.execution.failed',data:{sessionID:issue,error}};emit(event);emit(event);}
  await tick();
  assert.equal(calls.length,cases.length);
  for(const call of calls)assert.ok(call.prompt.includes('Reported issue category: '+call.sessionID));
  assert.equal(hooks.has('retry'),false);
},{config:{actions:Object.fromEntries(Object.keys(defaults().actions).map(key=>[key,'review']))}}));
