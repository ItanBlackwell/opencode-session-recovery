// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,mkdtempSync,rmSync,writeFileSync,mkdirSync,existsSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {runInNewContext} from 'node:vm';
import {classify,parseFailure,issueOf,choices,issueKeys,defaults,normalizeSettings,migrateSettings,settingsSchema,deduper,nativeRetryDecision,recommendations,parseReview,availableComposer} from '../src/core.mjs';
import plugin,{settingsStore} from '../dist/server.mjs';

test('all categories default to no action',()=>{
  assert.equal(issueKeys.length,11);
  assert.ok(Object.values(defaults().actions).every(action=>action==='none'));
  for(const key of issueKeys)assert.equal(choices[key][0],'none');
});
test('classification preserves policy and quota precedence',()=>{
  for(const [error,issue] of [[{data:{message:'cyber_policy'},status:503},'cyber'],[{code:'content_policy_violation',status:403},'policy'],[{cause:{code:'ECONNRESET'}},'network'],[{status:503},'server'],[{status:429},'rate'],[{status:401},'auth'],[{code:'insufficient_quota',status:429},'quota'],[{},'unknown']])
    assert.equal(issueOf(error),issue);
  assert.equal(classify({requestBody:'cyber_policy'}),'unknown');
  assert.equal(parseFailure({type:'message.updated',data:{sessionID:'s',error:'cyber_policy'}}),null);
  assert.equal(parseFailure({type:'session.error',properties:{sessionID:'s',error:'cyber_policy'}}).issue,'cyber');
});
test('allowed actions are validated per category',()=>{
  for(const key of issueKeys)for(const value of choices[key]){
    const cfg=defaults();cfg.actions[key]=value;assert.deepEqual(normalizeSettings(cfg),cfg);
  }
  for(const [key,value] of [['cyber','retry'],['policy','compact'],['auth','retry'],['quota','retry'],['tool','retry'],['permission','review'],['network','review'],['unknown','replay']]){
    const cfg=defaults();cfg.actions[key]=value;assert.throws(()=>normalizeSettings(cfg));
  }
});
test('legacy settings do not silently enable new generation or retry actions',()=>{
  const old=Object.fromEntries(issueKeys.filter(k=>!['context','tool','permission'].includes(k)).map(k=>[k,'none']));
  const legacy={actions:{...old,cyber:'review',network:'review',server:'notify',rate:'stop',auth:'log'},maxNativeRetries:3};
  assert.deepEqual(migrateSettings(legacy),{actions:{...defaults().actions,cyber:'review',network:'diagnose',server:'notify'}});
  assert.throws(()=>migrateSettings({...legacy,actions:{...legacy.actions,auth:'replay'}}));
});
test('structured V2 errors, quota precedence, context vs output limit, and tool events',()=>{
  const cases=[
    [{type:'provider.content-filter',status:429,response:{body:'cyber_policy'}},'cyber'],
    [{type:'provider.content-filter',status:503},'policy'],
    [{type:'provider.quota',status:429},'quota'],
    [{type:'provider.chatgpt-workspace-limit',status:429},'quota'],
    [{type:'provider.auth',status:401},'auth'],
    [{type:'provider.rate-limit',status:429},'rate'],
    [{type:'provider.transport',message:'unreachable'},'network'],
    [{type:'provider.timeout'},'network'],
    [{type:'provider.internal',status:503},'server'],
    [{type:'provider.invalid-request',message:'context_length_exceeded'},'context'],
    [{type:'provider.invalid-request',message:'max_tokens must be less than output token limit'},'unknown'],
    [{type:'tool.execution'},'tool'],
    [{type:'permission.rejected'},'permission']
  ];
  for(const [error,issue] of cases)assert.equal(issueOf(error),issue);
  assert.equal(parseFailure({type:'session.tool.failed',data:{sessionID:'s',error:{type:'provider.transport'},executed:true}}).issue,'tool');
  assert.equal(parseFailure({type:'session.tool.failed',data:{sessionID:'s',error:{type:'permission.rejected'}}}).issue,'permission');
});
test('native retries use exponential minimum and preserve provider delays',()=>{
  const s=defaults();s.actions.network=s.actions.server=s.actions.rate='retry';
  for(const error of [{type:'provider.transport'},{type:'provider.timeout'},{type:'provider.internal',status:503},{type:'provider.rate-limit',status:429}]){
    for(const [attempt,delay] of [[2,10000],[3,20000],[4,40000]])assert.equal(nativeRetryDecision({error,attempt,decision:{retry:true,delay:1000}},s).delay,delay);
    assert.deepEqual(nativeRetryDecision({error,attempt:5,decision:{retry:true,delay:1000}},s),{retry:false});
    const no={retry:false};assert.equal(nativeRetryDecision({error,attempt:2,decision:no},s),no);
  }
  const event={error:{type:'provider.rate-limit',status:429,retryAfterMs:120000},attempt:2,decision:{retry:true,delay:90000}};
  assert.equal(nativeRetryDecision(event,s).delay,120000);
  assert.equal(nativeRetryDecision({...event,decision:{retry:true,delay:180000}},s).delay,180000);
});
test('retry never enables a rejected request or modifies policy, permission, auth, quota, tool or unknown errors',()=>{
  const s={actions:Object.fromEntries(issueKeys.map(k=>[k,'retry']))};
  for(const error of [{type:'provider.content-filter',status:503},{type:'provider.internal',status:503,response:{body:'cyber_policy'}},{type:'provider.quota',status:429},{type:'provider.auth',status:403},{type:'permission.rejected',status:503},{type:'tool.execution',status:503},{type:'provider.invalid-request',status:503},{type:'provider.unknown',status:429},{type:'provider.invalid-request',message:'context_length_exceeded'}]){
    const decision={retry:true,delay:1};assert.equal(nativeRetryDecision({error,attempt:2,decision},s),decision);
  }
  for(const attempt of [0,1,NaN,2.5]){
    const decision={retry:true,delay:1};assert.equal(nativeRetryDecision({error:{type:'provider.transport'},attempt,decision},s),decision);
  }
  const decision={retry:true,delay:1};assert.equal(nativeRetryDecision({error:{type:'provider.transport',retryAfterMs:NaN},attempt:2,decision},s),decision);
  assert.equal(nativeRetryDecision({error:{type:'provider.transport'},attempt:2,decision},defaults()),decision);
});
test('settings store is non-writing by default; valid writes persist; corrupt file fails closed',()=>{
  const root=mkdtempSync(join(tmpdir(),'recovery-settings-'));
  try{
    const store=settingsStore(root),file=join(root,'session-recovery','settings-v2.json');
    assert.deepEqual(store.read(),defaults());assert.equal(existsSync(file),false);
    const changed=defaults();changed.actions.network='retry';
    assert.deepEqual(store.write(changed),changed);assert.deepEqual(settingsStore(root).read(),changed);
    const invalid=defaults();invalid.actions.network='replay';assert.throws(()=>store.write(invalid));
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
    const {def,handlers}=registered[0];assert.deepEqual(def,settingsSchema());assert.equal(def.id,'opencode-session-recovery');
    assert.deepEqual(def.methods.save.input.properties.actions.properties.cyber.enum,choices.cyber);
    assert.deepEqual(await handlers.settings({}),defaults());
    const config=defaults();config.actions.auth='diagnose';assert.deepEqual(await handlers.save(config),config);
    assert.deepEqual(await handlers.settings({}),config);
    const invalid=defaults();invalid.actions.auth='replay';
    await assert.rejects(()=>handlers.save(invalid));
  }finally{await cleanup?.();if(old===undefined)delete process.env.OPENCODE_CONFIG_DIR;else process.env.OPENCODE_CONFIG_DIR=old;rmSync(root,{recursive:true,force:true});}
});
test('all 63 locale rows contain the same nonempty strings',()=>{
  const {locales,i18n}=runInNewContext(readFileSync(new URL('../src/i18n.cjs',import.meta.url),'utf8')+'\n;({locales,i18n})');
  assert.equal(locales.length,63);assert.equal(new Set(locales).size,63);
  const keys=Object.keys(i18n.en).sort();
  for(const id of locales){assert.deepEqual(Object.keys(i18n[id]).sort(),keys);for(const key of keys)assert.ok(i18n[id][key].trim());}
  assert.equal(i18n.en.current,'Up to date');assert.equal(i18n.ru.none,'Ничего');assert.equal(i18n.ru.review,'Уточнить задачу');for(const id of locales)for(const issue of issueKeys){assert.ok(i18n[id][issue]);assert.ok(i18n[id][recommendations[issue]]);for(const choice of choices[issue])assert.ok(i18n[id][choice]);}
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

test('review output is a bounded strict data object, not a command',()=>{
  assert.deepEqual(parseReview('{"kind":"task","text":"  Review the API docs.  "}'),{status:'task',text:'Review the API docs.'});
  assert.deepEqual(parseReview('{"kind":"questions","text":"Which repository?"}'),{status:'questions',text:'Which repository?'});
  assert.deepEqual(parseReview('{"kind":"unavailable","text":"No safe task."}'),{status:'unavailable',text:'No safe task.'});
  for(const invalid of [null,'plain text','{}','[]','{"kind":"send","text":"x"}','{"kind":"task","text":" "}','{"kind":"task","text":"x","send":true}',JSON.stringify({kind:'task',text:'x'.repeat(16001)})])assert.equal(parseReview(invalid),null);
});
test('composer must be the same idle sidecar visit with empty input and no shell mode',()=>{
  const session={id:'s',key:'sidecar\\ns',visit:{},server:{id:'sidecar'},pending:false};
  let current=session, text='', delivery='send', quotable=true;
  const composer={text:()=>text,delivery:()=>delivery,quotable:()=>quotable,insert(){}};
  const ctx={sessions:{current:()=>current},screen:{current:()=>({composer})}};
  assert.equal(availableComposer(ctx,session),composer);
  text='existing user text';assert.equal(availableComposer(ctx,session),null);text='';
  delivery='queue';assert.equal(availableComposer(ctx,session),null);delivery='send';
  quotable=false;assert.equal(availableComposer(ctx,session),null);quotable=true;
  current={...session,visit:{}};assert.equal(availableComposer(ctx,session),null);
  current={...session,server:{id:'remote'}};assert.equal(availableComposer(ctx,session),null);
  current={...session,pending:true};assert.equal(availableComposer(ctx,session),null);
});
