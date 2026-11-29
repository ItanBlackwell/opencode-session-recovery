// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {defaults} from '../src/core.mjs';
test('Desktop settings registration and opt-in notifications',async()=>{
  const handlers=new Map(),cleanups=[],pages=[],toasts=[];
  const exported={};let config=defaults();
  const SettingsPage=Symbol('settings'),Command=Symbol('command');
  const modules={
    '@opencode/plugin/gui':{Plugin:{define:x=>x},SettingsPage,Command,Ipc:{define:x=>{assert.ok(x.id==='opencode-session-recovery'||x.id.startsWith('opencode-session-recovery.'));return x;}}},
    '@opencode/plugin/rpc':{Rpc:{define:x=>x}},
    effect:{Schema:{Struct:x=>x,String:'string',Number:'number',NullOr:x=>x}},
    'solid-js':{createEffect:fn=>fn(),onCleanup:fn=>cleanups.push(fn)},
  };
  runInNewContext(readFileSync(new URL('../dist/gui-experimental.cjs',import.meta.url),'utf8'),{
    require:id=>{if(!Object.hasOwn(modules,id))throw Error('Unexpected module '+id);return modules[id];},
    exports:exported,setInterval:()=>1,clearInterval:()=>{},
  });
  const plugin=exported.default;
  const data={on:(type,fn)=>{handlers.set(type,fn);return ()=>handlers.delete(type);}};
  const ctx={
    ui:{SettingsLayout(){},SettingsRow(){},Select(){},Button(){}},
    t:key=>plugin.i18n.ru[key]??key,
    servers:{get:()=>({data})},
    client:{rpc:(token)=>{assert.equal(token.id,'opencode-session-recovery');return {settings:async()=>config};}},
    toast:{show:value=>toasts.push(value)},
    main:()=>({get:async()=>({mode:'manual',state:'current'})}),
    add:(token,factory)=>pages.push({token,value:factory()}),
  };
  plugin.setup(ctx);
  const page=pages.find(p=>p.token===SettingsPage).value;
  assert.equal(page.id,'session-recovery');assert.equal(page.title,'Восстановление сессий');assert.equal(page.entries.length,12);assert.equal(page.entries.find(x=>x.id==='network').title,'Проблема с интернет-соединением');
  const event={type:'session.execution.failed',data:{sessionID:'s',error:{code:'cyber_policy'}}};
  await handlers.get(event.type)(event);assert.equal(toasts.length,0);
  config={...config,actions:{...config.actions,cyber:'review'}};
  await handlers.get(event.type)(event);await handlers.get(event.type)(event);
  assert.equal(toasts.length,1);assert.equal(toasts[0].persistent,true);assert.match(toasts[0].description,/Подготовить черновик для ручной проверки/);
  config={...config,actions:{...config.actions,auth:'diagnose',tool:'diagnose',network:'retry',context:'compact'}};
  for(const [error,type] of [[{type:'provider.auth',status:401},'session.execution.failed'],[{type:'tool.execution'},'session.tool.failed'],[{type:'provider.transport'},'session.step.failed'],[{type:'provider.invalid-request',message:'context_length_exceeded'},'session.execution.failed']])
    await handlers.get(type)({type,data:{sessionID:'x',error}});
  assert.equal(toasts.length,5);
  assert.match(toasts[1].description,/Проверьте авторизацию/);
  assert.match(toasts[2].description,/Проверьте результат инструмента/);
  assert.match(toasts[3].description,/штатные повторы/);
  assert.match(toasts[4].description,/штатное сжатие/);
  for(const cleanup of cleanups)cleanup();assert.equal(handlers.size,0);
});

test('Desktop places candidate in empty input only, never sends, preserves occupied field and invalidates old route',async()=>{
  const cleanups=[],toasts=[],timers=new Map(),exports={};
  const input={value:'existing draft',delivery:'send',quotable:true};
  const inserted=[],finished=[];
  const visit={};let current={id:'s',key:'sidecar/s',server:{id:'sidecar'},visit,pending:false};
  let pending={status:'task',token:'token-1',text:''},switchOnClaim=false;
  const composer={text:()=>input.value,delivery:()=>input.delivery,quotable:()=>input.quotable,insert:text=>{inserted.push(text);input.value+=text;},send(){assert.fail('must not send');}};
  const rpc={settings:async()=>defaults(),reviewRead:async({sessionID})=>sessionID==='s'?pending:{status:'none',token:'',text:''},
    reviewClaim:async({sessionID,token})=>{
      assert.equal(sessionID,'s');
      if(switchOnClaim)current={...current,id:'other',key:'sidecar/other',visit:{}};
      return {...pending,token,lease:'lease',text:pending.status==='task'?'Read project documentation.':'Which project?'};
    },
    reviewFinish:async value=>{finished.push(value);if(value.shown)pending={status:'none',token:'',text:''};return {ok:true};}};
  const modules={'@opencode/plugin/gui':{Plugin:{define:x=>x},Ipc:{define:x=>x}},'@opencode/plugin/rpc':{Rpc:{define:x=>x}},effect:{Schema:{Struct:x=>x,String:'string',Number:'number',NullOr:x=>x}},'solid-js':{createEffect:fn=>fn(),onCleanup:fn=>cleanups.push(fn)}};
  runInNewContext(readFileSync(new URL('../dist/gui-experimental.cjs',import.meta.url),'utf8'),{require:id=>modules[id],exports,setInterval:(fn,ms)=>{timers.set(ms,fn);return ms;},clearInterval:ms=>timers.delete(ms)});
  const plugin=exports.default;
  plugin.setup({ui:{},t:key=>plugin.i18n.ru[key]??key,servers:{get:()=>({data:{on:()=>()=>{}}})},client:{rpc:()=>rpc},toast:{show:value=>toasts.push(value)},main:()=>({get:async()=>({mode:'manual',state:'current'})}),sessions:{current:()=>current},screen:{current:()=>({composer})}});
  const tick=()=>new Promise(resolve=>setImmediate(resolve));
  await tick();assert.equal(inserted.length,0);assert.equal(input.value,'existing draft');assert.match(toasts.at(-1).description,/Ожидается пустое/);
  input.value='';input.delivery='queue';timers.get(1500)();await tick();assert.equal(inserted.length,0);
  input.delivery='send';switchOnClaim=true;timers.get(1500)();await tick();assert.equal(inserted.length,0);assert.equal(finished.at(-1).shown,false);
  current={id:'s',key:'sidecar/s',server:{id:'sidecar'},visit:{},pending:false};switchOnClaim=false;
  timers.get(1500)();await tick();assert.deepEqual(inserted,['Read project documentation.']);assert.equal(finished.at(-1).shown,true);
  assert.match(toasts.at(-1).description,/отправьте его самостоятельно/);
  input.value='';pending={status:'questions',token:'token-2',text:''};timers.get(1500)();await tick();
  assert.equal(inserted.length,1);assert.equal(toasts.at(-1).description,'Which project?');
  pending={status:'stopped',token:'token-3',text:''};timers.get(1500)();await tick();assert.match(toasts.at(-1).description,/Автоматическое уточнение остановлено/);
  for(const cleanup of cleanups)cleanup();assert.equal(timers.size,0);
});
