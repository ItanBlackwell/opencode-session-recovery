// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,mkdtempSync,rmSync,writeFileSync,mkdirSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runInNewContext} from 'node:vm';
import {classify,parseFailure,issueOf,choices,issueKeys,defaults,normalizeSettings,configuredRetry,settingsSchema,deduper} from '../src/core.mjs';
import plugin,{settingsStore} from '../dist/server.mjs';

test('all categories default to no action',()=>{
  assert.equal(issueKeys.length,8);
  assert.ok(Object.values(defaults().actions).every(action=>action==='none'));
  const decision={retry:true,delay:321};
  for(const error of ['cyber_policy','content_filter','ECONNRESET',{status:503},{status:429},{status:401},{code:'insufficient_quota'},{}])
    assert.equal(configuredRetry({error,attempt:10,decision},defaults()),decision);
});
test('classification preserves policy and quota precedence',()=>{
  for(const [error,issue] of [[{data:{message:'cyber_policy'},status:503},'cyber'],[{code:'content_policy_violation',status:403},'policy'],[{cause:{code:'ECONNRESET'}},'network'],[{status:503},'server'],[{status:429},'rate'],[{status:401},'auth'],[{code:'insufficient_quota',status:429},'quota'],[{},'unknown']])
    assert.equal(issueOf(error),issue);
  assert.equal(classify({requestBody:'cyber_policy'}),'unknown');
  assert.equal(parseFailure({type:'message.updated',data:{sessionID:'s',error:'cyber_policy'}}),null);
  assert.equal(parseFailure({type:'session.error',properties:{sessionID:'s',error:'cyber_policy'}}).issue,'cyber');
});
test('settings validation restricts actions by issue and limits by range',()=>{
  for(const key of issueKeys) for(const value of choices[key]){
    const cfg=defaults();cfg.actions[key]=value;assert.deepEqual(normalizeSettings(cfg),cfg);
  }
  for(const [key,value] of [['network','review'],['unknown','stop'],['policy','limit'],['cyber','replay']]){
    const cfg=defaults();cfg.actions[key]=value;assert.throws(()=>normalizeSettings(cfg));
  }
  for(const value of [0,11,2.5,'3'])assert.throws(()=>normalizeSettings({...defaults(),maxNativeRetries:value}));
});
test('native retry limits never initiate or accelerate a retry',()=>{
  const s=defaults();s.actions.network='limit';s.actions.cyber='review';s.actions.policy='stop';
  const no={retry:false},yes={retry:true,delay:9000};
  assert.equal(configuredRetry({error:'ECONNRESET',attempt:1,decision:no},s),no);
  assert.equal(configuredRetry({error:'ECONNRESET',attempt:2,decision:yes},s),yes);
  assert.deepEqual(configuredRetry({error:'ECONNRESET',attempt:3,decision:yes},s),no);
  assert.deepEqual(configuredRetry({error:'cyber_policy',attempt:0,decision:yes},s),no);
  assert.deepEqual(configuredRetry({error:'content_filter',attempt:0,decision:yes},s),no);
  assert.equal(configuredRetry({error:{status:503},attempt:9,decision:yes},s),yes);
});
test('settings store is non-writing by default; valid writes persist; corrupt file fails closed',()=>{
  const root=mkdtempSync(join(tmpdir(),'recovery-settings-'));
  try{
    const store=settingsStore(root),file=join(root,'session-recovery','settings-v2.json');
    assert.deepEqual(store.read(),defaults());assert.equal(existsSync(file),false);
    const changed=defaults();changed.actions.network='notify';changed.maxNativeRetries=4;
    assert.deepEqual(store.write(changed),changed);assert.deepEqual(settingsStore(root).read(),changed);
    const invalid=defaults();invalid.actions.network='review';assert.throws(()=>store.write(invalid));
    assert.deepEqual(store.read(),changed);
    writeFileSync(file,'{broken');
    assert.throws(()=>store.read());assert.deepEqual(store.safe(),defaults());
  }finally{rmSync(root,{recursive:true,force:true});}
});
test('deduplication isolates sessions and expires',()=>{
  const unique=deduper(100,2);assert.equal(unique('a:cyber',0),true);assert.equal(unique('a:cyber',1),false);assert.equal(unique('b:cyber',2),true);assert.equal(unique('a:cyber',101),true);
});
test('RPC descriptor schema mirrors choices and registers async handlers',async()=>{
  const root=mkdtempSync(join(tmpdir(),'recovery-rpc-')),old=process.env.OPENCODE_CONFIG_DIR;
  process.env.OPENCODE_CONFIG_DIR=root;
  const registered=[];let cleanup;
  try{
    cleanup=await plugin.setup({session:{hook:async()=>({dispose(){}})},rpc:{register:async(def,handlers)=>{registered.push({def,handlers});return {dispose(){}};}}});
    assert.equal(registered.length,1);
    const {def,handlers}=registered[0];assert.deepEqual(def,settingsSchema());
    assert.deepEqual(def.methods.save.input.properties.actions.properties.cyber.enum,choices.cyber);
    assert.deepEqual(await handlers.settings({}),defaults());
    const config=defaults();config.actions.auth='notify';assert.deepEqual(await handlers.save(config),config);
    assert.deepEqual(await handlers.settings({}),config);
    const invalid=defaults();invalid.actions.auth='review';
    await assert.rejects(()=>handlers.save(invalid));
  }finally{await cleanup?.();if(old===undefined)delete process.env.OPENCODE_CONFIG_DIR;else process.env.OPENCODE_CONFIG_DIR=old;rmSync(root,{recursive:true,force:true});}
});
test('all 63 locale rows contain the same nonempty strings',()=>{
  const {locales,i18n}=runInNewContext(readFileSync(new URL('../src/i18n.cjs',import.meta.url),'utf8')+'\n;({locales,i18n})');
  assert.equal(locales.length,63);assert.equal(new Set(locales).size,63);
  const keys=Object.keys(i18n.en).sort();
  for(const id of locales){assert.deepEqual(Object.keys(i18n[id]).sort(),keys);for(const key of keys)assert.ok(i18n[id][key].trim());}
  assert.equal(i18n.en.current,'Up to date');assert.equal(i18n.ru.none,'Ничего не делать');
});
test('updater accepts only newer stable versions and repository-owned release assets',()=>{
  const code=readFileSync(new URL('../src/updater.cjs',import.meta.url),'utf8').replace('return createUpdater(current);','return {selectRelease,newer};');
  const u=runInNewContext(code+"\n;createDesktopUpdater('0.1.2')",{require:()=>({})});
  const v='0.1.3',base='https://github.com/ItanBlackwell/opencode-session-recovery/releases/download/v'+v+'/';
  const release={draft:false,prerelease:false,tag_name:'v'+v,assets:['Session-Recovery-Portable-'+v+'.zip','SHA256SUMS.txt'].map(name=>({name,state:'uploaded',size:100,browser_download_url:base+name}))};
  assert.equal(u.selectRelease(release,'0.1.2'),v);assert.equal(u.selectRelease(release,'0.1.3'),null);assert.equal(u.selectRelease({...release,prerelease:true},'0.1.2'),null);
  release.assets[0].browser_download_url='https://example.com/payload';assert.throws(()=>u.selectRelease(release,'0.1.2'));
});
test('checked-in bundles match sources',()=>{
  const read=path=>readFileSync(new URL('../'+path,import.meta.url),'utf8');
  const c=read('src/core.mjs').replace(/^export /gm,'');
  const p=JSON.parse(read('package.json'));
  assert.equal(read('dist/server.mjs'),c+'\n'+read('src/server.mjs').replace(/^import .*from '\.\/core\.mjs';\n/m,''));
  assert.equal(read('dist/gui-experimental.cjs'),[c,read('src/i18n.cjs'),read('src/updater.cjs'),read('src/gui-body.cjs').replace('__METADATA__',()=>JSON.stringify({version:p.version,copyright:p.copyright}))].join('\n'));
});
