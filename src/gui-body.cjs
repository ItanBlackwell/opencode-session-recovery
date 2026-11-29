// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
const {Plugin,SettingsPage,Ipc,Command}=require('@opencode/plugin/gui');
const {Schema}=require('effect');
const {createSignal,createMemo,createEffect,createComponent,onMount,onCleanup,Show}=require('solid-js');
const metadata=__METADATA__;
const REPO='https://github.com/ItanBlackwell/opencode-session-recovery';
const UpdateStatus=Schema.Struct({mode:Schema.String,state:Schema.String,version:Schema.NullOr(Schema.String),checkedAt:Schema.Number,errorCode:Schema.NullOr(Schema.String)});
const Updates=Ipc.define({id:ID+'.updates.v1',state:UpdateStatus,methods:{
  get:{output:UpdateStatus},check:{output:UpdateStatus},install:{output:UpdateStatus},
  setMode:{input:Schema.Struct({mode:Schema.String}),output:UpdateStatus}
}});
const issueCodes={
  cyber:'cyber_policy',
  policy:'content_policy_violation · content_filter',
  network:'ECONNRESET · ETIMEDOUT · EAI_AGAIN',
  server:'HTTP 5xx',
  rate:'HTTP 429 · rate_limit_exceeded',
  auth:'HTTP 401 / 403 · invalid_api_key',
  quota:'insufficient_quota · quota_exceeded',
  context:'context_length_exceeded',
  tool:'tool.execution',
  permission:'permission.rejected'
};
exports.default=Plugin.define({
  i18n,
  main(ctx){
    const updater=createDesktopUpdater(metadata.version);
    ctx.provide(Updates,{state:updater.status,get:updater.status,check:updater.check,install:updater.install,setMode:({mode})=>updater.setMode(mode)});
    updater.start();
    return ()=>updater.stop();
  },
  setup(ctx){
    if(ctx.options?.enabled===false)return;
    const ui=ctx.ui, t=key=>ctx.t(key);
    const title=key=>t(key);
    const {Rpc}=require('@opencode/plugin/rpc');
    const Settings=settingsSchema(Rpc);
    const client=()=>ctx.client.rpc(Settings);
    const unique=deduper();
    // One renderer claim at a time; the server lease prevents duplicates across windows.
    let reviewAlive=true,reviewPolling=false,reviewTimer;
    const waitingNotices=new Map();
    function notice(token,message){
      if(waitingNotices.has(token))return;
      waitingNotices.set(token,true);
      if(waitingNotices.size>256)waitingNotices.delete(waitingNotices.keys().next().value);
      ctx.toast.show({title:t('review'),description:message,persistent:true,variant:'default'});
    }
    const sameVisit=session=>{
      const current=ctx.sessions?.current?.();
      return !!session.visit&&!!current&&current.key===session.key&&current.id===session.id&&current.visit===session.visit&&current.server?.id==='sidecar'&&!current.pending;
    };
    async function pollReview(){
      if(!reviewAlive||reviewPolling)return;
      const session=ctx.sessions?.current?.();
      if(!session?.visit||session.server?.id!=='sidecar'||session.pending||!session.id)return;
      reviewPolling=true;
      let lease,shown=false,rpc;
      try{
        rpc=client();
        if(typeof rpc.reviewRead!=='function')return;
        const pending=await rpc.reviewRead({sessionID:session.id});
        if(!reviewAlive||!sameVisit(session)||!pending||['none','working'].includes(pending.status)||!pending.token)return;
        if(pending.status==='task'&&!availableComposer(ctx,session)){
          notice(pending.token,t('reviewWait'));
          return;
        }
        lease=await rpc.reviewClaim({sessionID:session.id,token:pending.token});
        if(!lease?.lease||lease.token!==pending.token||!reviewAlive||!sameVisit(session))return;
        if(lease.status==='task'){
          const composer=availableComposer(ctx,session);
          if(!composer||typeof lease.text!=='string'||!lease.text.trim()||lease.text.length>16000){notice(lease.token,t('reviewWait'));return;}
          // Insert, never replace an existing draft or send a message.
          composer.insert(lease.text);
          shown=true;
          ctx.toast.show({title:t('review'),description:t('reviewReady'),variant:'success',duration:8000});
        }else if(lease.status==='questions'||lease.status==='unavailable'){
          // These are not executable requests. Never put them in the input field.
          ctx.toast.show({title:t('review'),description:lease.text||t('reviewStopped'),persistent:true,variant:'default'});
          shown=true;
        }else if(lease.status==='stopped'){
          ctx.toast.show({title:t('review'),description:t('reviewStopped'),persistent:true,variant:'error'});
          shown=true;
        }
      }catch{}
      finally{
        if(lease?.lease&&rpc)try{await rpc.reviewFinish({sessionID:session.id,token:lease.token,lease:lease.lease,shown});}catch{}
        reviewPolling=false;
      }
    }
    if(ctx.sessions?.current&&ctx.screen?.current){
      reviewTimer=setInterval(()=>void pollReview(),1500);
      void pollReview();
      onCleanup(()=>{reviewAlive=false;clearInterval(reviewTimer);});
    }
    // Always consult saved settings. Unavailable RPC means no notification.
    createEffect(()=>{
      const data=ctx.servers.get('sidecar')?.data;
      if(!data)return;
      let active=true;
      const handler=async event=>{
        const failure=parseFailure(event);
        if(!failure)return;
        try{
          const policy=normalizeSettings(await client().settings({}));
          const action=policy.actions[failure.issue];
          if(!active||!action||action==='none'||!unique(failure.sessionID+':'+failure.issue+':'+action))return;
          ctx.toast.show({title:t('title')+': '+title(failure.issue),description:(action==='review'?t('reviewHelp'):action==='diagnose'?t(recommendations[failure.issue]):action==='retry'?t('retryHelp'):action==='compact'?t('compactHelp'):t('notify'))+' · '+failure.sessionID,variant:'error',persistent:['cyber','policy'].includes(failure.issue),duration:8000});
        }catch{}
      };
      const stops=[];
      for(const type of ['session.execution.failed','session.step.failed','session.tool.failed','session.compaction.failed'])try{stops.push(data.on(type,handler));}catch{}
      onCleanup(()=>{active=false;for(const stop of stops)if(typeof stop==='function')stop();});
    });
    let notified=null,alive=true,polling=false;
    async function notifyUpdate(){
      if(!alive||polling)return;
      polling=true;
      try{
        const status=await ctx.main(Updates).get();
        if(alive&&status.mode==='notify'&&status.state==='available'&&status.version&&notified!==status.version){
          notified=status.version;
          ctx.toast.show({title:t('title')+' · '+t('updates'),description:t('available')+': v'+status.version,duration:8000});
        }
      }catch{}finally{polling=false;}
    }
    const globalTimer=setInterval(()=>void notifyUpdate(),30000);
    void notifyUpdate();
    onCleanup(()=>{alive=false;clearInterval(globalTimer);});
    if(!SettingsPage||!ui?.SettingsLayout||!ui?.SettingsRow||!ui?.Select||!ui?.Button)return;
    const make=createComponent;
    function Page(){
      const [config,setConfig]=createSignal(null),[saved,setSaved]=createSignal(null),[busy,setBusy]=createSignal(false),[error,setError]=createSignal(false);
      const [updates,setUpdates]=createSignal(null),[updateBusy,setUpdateBusy]=createSignal(false);
      let active=true,pollTimer;
      const dirty=createMemo(()=>config()&&saved()&&JSON.stringify(config())!==JSON.stringify(saved()));
      onCleanup(()=>{active=false;clearInterval(pollTimer);});
      function installSettings(value){const clean=normalizeSettings(value);setSaved(clean);setConfig(normalizeSettings(clean));}
      async function load(){
        if(busy())return;
        setBusy(true);setError(false);
        try{const result=await client().settings({});if(active)installSettings(result);}
        catch{if(active)setError(true);}finally{if(active)setBusy(false);}
      }
      async function save(){
        if(busy()||!dirty())return;
        setBusy(true);setError(false);
        try{const result=await client().save(normalizeSettings(config()));if(active)installSettings(result);}
        catch{if(active)setError(true);}finally{if(active)setBusy(false);}
      }
      function cancel(){if(saved()&&!busy()){setConfig(normalizeSettings(saved()));setError(false);}}
      async function update(fn){
        if(updateBusy()||!active)return;
        setUpdateBusy(true);
        try{const status=await fn(ctx.main(Updates));if(active)setUpdates(status);}
        catch{if(active)setUpdates(old=>({mode:old?.mode??'notify',state:'error',version:null,checkedAt:old?.checkedAt??0,errorCode:'IPC'}));}
        finally{if(active)setUpdateBusy(false);}
      }
      onMount(()=>{void load();void update(c=>c.get());pollTimer=setInterval(()=>void update(c=>c.get()),3000);});
      const updateDisabled=()=>updateBusy()||!updates()||['unavailable','restart','checking','installing'].includes(updates().state);
      const updateDescription=()=>{
        const s=updates();
        if(!s)return '';
        if(s.state==='restart')return t('restart')+' v'+(s.version??'');
        if(s.state==='available')return t('available')+': v'+s.version;
        if(s.state==='error')return t('common.requestFailed')+(s.errorCode?' · '+s.errorCode:'');
        if(s.state==='unavailable')return t('unavailable')+(s.errorCode?' · '+s.errorCode:'');
        if(s.state==='checking')return t('check')+'…';
        if(s.state==='installing')return t('installUpdate')+'…';
        if(s.state==='noRelease')return t('noRelease');
        if(s.state==='current')return t('current');
        return '';
      };
      const Button=(label,fn,disabled=()=>false,variant)=>make(ui.Button,{size:'small',variant,get disabled(){return disabled();},onClick:fn,get children(){return t(label);}});
      const selectAction=key=>make(ui.SettingsRow,{
        id:key,get title(){return title(key);},
        get description(){const action=config()?.actions[key];const help=action==='review'?t('reviewHelp'):action==='retry'?t('retryHelp'):action==='compact'?t('compactHelp'):action==='diagnose'?t(recommendations[key]):'';return [issueCodes[key],help].filter(Boolean).join(' · ');},
        get children(){return make(ui.Select,{
          get label(){return title(key);},get disabled(){return busy();},
          get value(){return config()?.actions[key]??'none';},
          get options(){return choices[key].map(value=>({value,label:t(value)}));},
          onChange:value=>{if(choices[key].includes(value)&&config()&&!busy())setConfig(old=>({...old,actions:{...old.actions,[key]:value}}));}
        });}
      });
      function footer(){
        const element=document.createElement('footer');
        element.style.cssText='font-size:10px;line-height:1.5;color:var(--text-weak,currentColor);opacity:.8;text-align:center;margin-block:16px 8px;overflow-wrap:anywhere';
        element.append(metadata.copyright+' · MPL 2.0 · ');
        const link=document.createElement('a');link.href=REPO;link.target='_blank';link.rel='noopener noreferrer';link.textContent='GitHub ↗';link.title=REPO;
        link.style.cssText='color:inherit;text-decoration:underline;text-underline-offset:2px;cursor:pointer';
        link.addEventListener('click',event=>{
          if(event.defaultPrevented||event.button!==0||event.ctrlKey||event.metaKey||event.shiftKey||event.altKey||typeof ctx.system?.openExternal!=='function')return;
          try{const result=ctx.system.openExternal(REPO);event.preventDefault();Promise.resolve(result).catch(()=>{});}catch{}
        });
        element.append(link);return element;
      }
      return make(ui.SettingsLayout,{
        get title(){return t('title');},
        get actions(){return make(Show,{get when(){return dirty();},get children(){return [Button('common.cancel',cancel,busy),Button('common.save',()=>void save(),()=>busy()||!dirty(),'contrast')];}});},
        get children(){return [
          make(Show,{get when(){return error();},get children(){return make(ui.SettingsSection,{get children(){return make(ui.SettingsRow,{get title(){return t('common.requestFailed');},get children(){return Button('common.retry',()=>void load(),busy);}});}});}}),
          make(Show,{get when(){return config();},get fallback(){return !error()&&ui.Loader?make(ui.Loader,{}):undefined;},get children(){return make(ui.SettingsSection,{get title(){return t('errorHandling');},get children(){return issueKeys.map(selectAction);}});}}),
          make(ui.SettingsSection,{get title(){return t('updates')+' · v'+metadata.version;},get children(){return [
            make(ui.SettingsRow,{id:'updates',get title(){return t('updates');},get description(){return t('helpUpdate');},get children(){return make(ui.Select,{get label(){return t('updates');},get disabled(){return updateDisabled();},get value(){return updates()?.mode??'notify';},get options(){return [{value:'notify',label:t('notify')},{value:'auto',label:t('automatic')},{value:'manual',label:t('manual')}];},onChange:mode=>void update(c=>c.setMode({mode}))});}}),
            make(ui.SettingsRow,{get title(){return updateDescription()||t('updates');},get children(){return [
              Button('check',()=>void update(c=>c.check()),updateDisabled),
              make(Show,{get when(){return updates()?.version&&['available','error'].includes(updates()?.state);},get children(){return Button('installUpdate',()=>void update(c=>c.install()),updateDisabled,'contrast');}})
            ];}})
          ];}}),
          footer()
        ];}
      });
    }
    ctx.add(SettingsPage,()=>({id:'session-recovery',icon:'server',title:t('title'),entries:[...issueKeys.map(key=>({id:key,title:title(key),keywords:t('title')+' '+title(key)})),{id:'updates',title:t('updates')}],render:()=>make(Page,{})}));
    if(Command)ctx.add(Command,()=>({id:'open-session-recovery-settings',title:t('title'),run:()=>ctx.layout.settings('session-recovery')}));
  }
});
