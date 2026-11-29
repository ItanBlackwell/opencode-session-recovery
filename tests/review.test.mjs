// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readdirSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setImmediate as tick } from 'node:timers/promises';
import plugin from '../dist/server.mjs';
const cyber = (id='s') => ({type:'session.execution.failed',data:{sessionID:id,error:{code:'cyber_policy'}}});
async function fixture(run, options={}) {
  const root=mkdtempSync(join(tmpdir(),'recovery-'));
  const old=process.env.OPENCODE_CONFIG_DIR; process.env.OPENCODE_CONFIG_DIR=root;
  const hooks=new Map(), calls=[];
  const queue=[]; let wake;
  const emit=event=>{queue.push(event);wake?.();};
  const ctx={ options:{log:false,...options.config}, session:{
    hook:async(name,fn)=>{if(options.failHook===name)throw Error('unsupported');hooks.set(name,fn);return {dispose:()=>hooks.delete(name)};},
    generate:async(input)=>{calls.push(input);const event={sessionID:input.sessionID,tools:{bash:{},write:{}}};hooks.get('generate')(event);assert.deepEqual(event.tools,{});if(options.reject)throw Error('blocked');return {text:'Please clarify the legitimate scope.'};},
    prompt:()=>{throw Error('must not submit');},
  },event:{async *subscribe({signal}){signal.addEventListener('abort',()=>wake?.(),{once:true});while(!signal.aborted){if(queue.length)yield queue.shift();else await new Promise(r=>{wake=r;});}}}};
  const stop=await plugin.setup(ctx);
  const drafts=()=>{try{return readdirSync(join(root,'session-recovery','drafts'));}catch{return [];}};
  try {await run({emit,hooks,calls,drafts,root});}finally{await stop();await tick();if(old===undefined)delete process.env.OPENCODE_CONFIG_DIR;else process.env.OPENCODE_CONFIG_DIR=old;rmSync(root,{recursive:true,force:true});}
}
test('terminal cyber error generates a single tool-free review in same session; duplicate suppressed',async()=>fixture(async({emit,calls,drafts,root})=>{
  emit(cyber());emit(cyber());await tick();assert.equal(calls.length,1);assert.equal(calls[0].sessionID,'s');assert.match(calls[0].prompt,/Do not execute/);assert.equal(drafts().length,1);assert.match(readFileSync(join(root,'session-recovery','drafts',drafts()[0]),'utf8'),/Not submitted or approved/);
}));
test('only terminal cyber error triggers; different sessions independent',async()=>fixture(async({emit,calls})=>{
  emit({...cyber(),type:'session.step.failed'});emit({type:'session.execution.failed',data:{sessionID:'s',error:{code:'content_filter'}}});emit(cyber('a'));emit(cyber('b'));await tick();assert.deepEqual(calls.map(c=>c.sessionID),['a','b']);
}));
test('only new admitted prompt resets guard',async()=>fixture(async({emit,calls,hooks})=>{
  hooks.get('prompt')({sessionID:'s',messageID:'m1'});emit(cyber());await tick();hooks.get('prompt')({sessionID:'s',messageID:'m1'});emit(cyber());await tick();assert.equal(calls.length,1);hooks.get('prompt')({sessionID:'s',messageID:'m2'});emit(cyber());await tick();assert.equal(calls.length,2);
}));
test('review failure is terminal and no draft is saved',async()=>fixture(async({emit,calls,drafts})=>{emit(cyber());await tick();emit(cyber());await tick();assert.equal(calls.length,1);assert.equal(drafts().length,0);},{reject:true}));
test('unsupported generate hook fails closed',async()=>fixture(async({emit,calls})=>{emit(cyber());await tick();assert.equal(calls.length,0);},{failHook:'generate'}));
test('draft option disables generation',async()=>fixture(async({emit,calls})=>{emit(cyber());await tick();assert.equal(calls.length,0);},{config:{clarificationDraft:false}}));
