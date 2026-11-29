// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { classify, parseFailure, retryDecision, deduper } from '../src/core.mjs';
import plugin from '../dist/server.mjs';
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';

test('policy takes precedence over transient/account signals', () => {
  assert.equal(classify({data:{message:'cyber_policy: This content was flagged for possible cybersecurity risk'},status:503}), 'policy');
  assert.equal(classify({code:'content_policy_violation', status:403}), 'policy');
});
test('classifies ordinary errors', () => {
  for (const [error, kind] of [[{status:429},'rate-limit'],[{statusCode:503},'transient'],[{cause:{code:'ECONNRESET'}},'transient'],[{status:401},'account'],[{code:'insufficient_quota',status:429},'account'],[{},'unknown']]) assert.equal(classify(error),kind);
});
test('does not inspect request/prompt content or unrelated events', () => {
  assert.equal(classify({requestBody:'cyber_policy'}),'unknown');
  assert.equal(parseFailure({type:'message.updated',data:{sessionID:'s',error:'cyber_policy'}}),null);
  assert.equal(parseFailure({type:'session.error',properties:{error:'cyber_policy'}}),null);
});
test('legacy and current failure envelopes', () => {
  for (const event of [{type:'session.error',properties:{sessionID:'s',error:{data:{message:'cyber_policy'}}}},{type:'session.execution.failed',data:{sessionID:'s',error:'cyber_policy'}},{type:'session.step.failed',data:{sessionID:'s',error:'cyber_policy'}}]) assert.equal(parseFailure(event).kind,'policy');
});
test('native retry is never initiated or accelerated', () => {
  const no = {retry:false}, yes = {retry:true,delay:9000};
  assert.equal(retryDecision({error:{status:503},attempt:0,decision:no}),no);
  assert.equal(retryDecision({error:{status:503},attempt:1,decision:yes}),yes);
  assert.deepEqual(retryDecision({error:{status:503},attempt:3,decision:yes}),no);
  assert.deepEqual(retryDecision({error:'cyber_policy',attempt:0,decision:yes}),no);
  assert.equal(retryDecision({error:{status:401},attempt:10,decision:yes}),yes);
});
test('deduplication isolates sessions and expires', () => {
  const allow = deduper(100,2);
  assert.equal(allow('s1:policy',0),true); assert.equal(allow('s1:policy',1),false); assert.equal(allow('s2:policy',2),true); assert.equal(allow('s1:policy',101),true);
});
test('V2 mock registers native retry hook and disposes', async () => {
  let callback, disposed=false;
  const cleanup=await plugin.setup({options:{log:false},session:{hook:async (name,fn)=>{assert.equal(name,'retry');callback=fn;return {dispose:async()=>{disposed=true;}}}}});
  const event={error:'cyber_policy',attempt:0,decision:{retry:true,delay:1}}; callback(event); assert.deepEqual(event.decision,{retry:false}); await cleanup(); assert.equal(disposed,true);
});
test('V1 mock sends one warning and never prompts', async () => {
  let count=0;
  const hooks=await plugin.server({client:{tui:{showToast:async()=>{count++;}}}},{log:false});
  const event={type:'session.error',properties:{sessionID:'s',error:'cyber_policy'}}; await hooks.event({event}); await hooks.event({event}); assert.equal(count,1);
});
test('GUI mock shows persistent notification, opens guidance only on click', () => {
  const handlers=new Map(), toasts=[], dialogs=[]; let cleanup;
  const exports={};
  runInNewContext(readFileSync(new URL('../dist/gui-experimental.cjs',import.meta.url),'utf8'),{exports,require:(id)=>id==='solid-js'?{onCleanup:fn=>{cleanup=fn;}}:{Plugin:{define:x=>x},createKeyed:(get,fn)=>fn(get())}});
  const data={on:(name,fn)=>{handlers.set(name,fn);return ()=>handlers.delete(name);}};
  exports.default.setup({servers:{get:()=>({data})},toast:{show:x=>toasts.push(x)},dialogs:{alert:x=>dialogs.push(x)}});
  const event={type:'session.execution.failed',data:{sessionID:'s',error:'cyber_policy'}}; handlers.get(event.type)(event); handlers.get(event.type)(event);
  assert.equal(toasts.length,1); assert.equal(toasts[0].persistent,true); assert.equal(dialogs.length,0); toasts[0].actions[0].run(); assert.equal(dialogs.length,1); cleanup(); assert.equal(handlers.size,0);
});
