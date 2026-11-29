// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
export const ID = 'opencode-session-recovery';
const FAILURE_EVENTS = new Set(['session.error','session.execution.failed','session.step.failed','session.tool.failed','session.compaction.failed']);
const transientIssues = new Set(['network','server','rate']);
// Read bounded error fields only. Provider response bodies are classification input, never persisted.
function errorFields(error, depth=0, seen=new Set()) {
  if(typeof error==='string')return [error.slice(0,8192)];
  if(typeof error==='number')return [String(error)];
  if(!error||typeof error!=='object'||depth>5||seen.has(error))return [];
  seen.add(error);
  return ['code','type','name','message','status','statusCode','error','data','cause','reason','responseBody','response','body'].flatMap(key=>{
    try{return errorFields(error[key],depth+1,seen);}catch{return [];}
  });
}
const cyberPattern=/\bcyber_policy\b|possible cybersecurity risk/;
const policyPattern=/\b(?:content_policy_violation|safety_violation|policy_violation|content_filter|moderation_blocked|contentfiltererror)\b|provider\.content-filter\b|content policy|safety policy/;
const quotaPattern=/\b(?:insufficient_quota|quota_exceeded|billing_hard_limit|subscription_sharing_usage_limit_exceeded|subscription_sharing_workplace_individual_usage_limit_exceeded)\b|provider\.(?:quota|chatgpt-limit|chatgpt-workspace-limit|free-limit|budget-limit|model-budget-limit|go-limit)\b|usage limit reached|spend limit/;
const authPattern=/\b(?:401|403|unauthorized|forbidden|invalid_api_key)\b|provider\.auth\b/;
const contextPattern=/\b(?:context_length_exceeded|model_context_window_exceeded|contextoverflowerror)\b|maximum context length|context window (?:is )?(?:exceeded|too small|full)|context length exceeded|input exceeds (?:the )?(?:maximum )?context/;
export function issueOf(error) {
  const value=errorFields(error).join(' ').toLowerCase();
  if(cyberPattern.test(value))return 'cyber';
  if(policyPattern.test(value))return 'policy';
  if(/permission\.rejected\b|permission denied by user/.test(value))return 'permission';
  if(quotaPattern.test(value))return 'quota';
  if(authPattern.test(value))return 'auth';
  if(/\b429\b|provider\.rate-limit\b|rate_limit_exceeded|rate limit|too many requests/.test(value))return 'rate';
  if(contextPattern.test(value)&&!/max[_ ]tokens must be less than|output token limit/.test(value))return 'context';
  if(/tool\.execution\b|tool execution failed/.test(value))return 'tool';
  if(/provider\.(?:transport|timeout)\b|\b(?:econnreset|etimedout|eai_again|econnrefused|enotfound)\b|socket hang up|network error|connection reset/.test(value))return 'network';
  if(/provider\.internal\b|\b(?:500|502|503|504)\b|service unavailable|gateway timeout|overloaded/.test(value))return 'server';
  return 'unknown';
}
export function classify(error) {
  const issue=issueOf(error);
  return ['cyber','policy'].includes(issue)?'policy':['auth','quota'].includes(issue)?'account':issue==='rate'?'rate-limit':['network','server'].includes(issue)?'transient':issue;
}
export function parseFailure(event) {
  if(!FAILURE_EVENTS.has(event?.type))return null;
  const data=event.data??event.properties??{};
  const sessionID=data.sessionID??data.sessionId??data.info?.sessionID;
  if(typeof sessionID!=='string'||!sessionID||sessionID.length>256)return null;
  const error=data.error??data.failure??data.reason??data.info?.error;
  const classified=issueOf(error);
  // Tool errors are never treated as model transport failures. Preserve security/permission classifications.
  const issue=event.type==='session.tool.failed'&&!['cyber','policy','permission'].includes(classified)?'tool':classified;
  return {sessionID,kind:issue===classified?classify(error):issue,issue,event:event.type};
}
export function deduper(windowMs=15000,max=512) {
  const cache=new Map();
  return (key,now=Date.now())=>{
    const last=cache.get(key);
    if(last!==undefined&&now-last<windowMs)return false;
    cache.delete(key);cache.set(key,now);
    if(cache.size>max)cache.delete(cache.keys().next().value);
    return true;
  };
}
export const issueKeys=['cyber','policy','network','server','rate','auth','quota','context','tool','permission','unknown'];
export const choices=Object.freeze(Object.fromEntries(issueKeys.map(key=>[key,Object.freeze([
  'none',
  ...(['cyber','policy'].includes(key)?['review']:[]),
  ...(transientIssues.has(key)?['retry']:[]),
  ...(key==='context'?['compact']:[]),
  'notify','diagnose'
])])));
export const recommendations=Object.freeze({
  cyber:'review_scope',policy:'review_scope',network:'check_connection',server:'check_provider',rate:'respect_rate_limit',
  auth:'check_credentials',quota:'check_usage',context:'reduce_context',tool:'inspect_tool_result',
  permission:'respect_permission',unknown:'inspect_error'
});
export function defaults(){return {actions:Object.fromEntries(issueKeys.map(k=>[k,'none']))};}
export function normalizeSettings(value){
  if(!value||typeof value!=='object'||!value.actions||typeof value.actions!=='object')throw new Error('Invalid settings');
  const result=defaults();
  for(const key of issueKeys){
    const action=value.actions[key];
    if(!choices[key].includes(action))throw new Error('Invalid action: '+key);
    result.actions[key]=action;
  }
  return result;
}
export function migrateSettings(value){
  if(!value||typeof value!=='object'||!value.actions||typeof value.actions!=='object')throw new Error('Invalid settings');
  const oldKeys=issueKeys.filter(k=>!['context','tool','permission'].includes(k));
  const legacy=oldKeys.every(k=>Object.hasOwn(value.actions,k))&&['context','tool','permission'].every(k=>!Object.hasOwn(value.actions,k));
  if(!legacy)return normalizeSettings(value);
  const result=defaults();
  for(const key of oldKeys){
    const action=value.actions[key];
    if(!['none','review','log','notify','stop','limit'].includes(action))throw new Error('Invalid legacy action: '+key);
    // Do not silently enable new generation or retry modes on upgrade.
    if(action==='review'&&choices[key].includes('review'))result.actions[key]='review';
    else if(action==='review')result.actions[key]='diagnose';
    else if(action==='notify')result.actions[key]='notify';
  }
  return result;
}
export function settingsSchema(Rpc={define:value=>value}){
  const object=properties=>({type:'object',properties,required:Object.keys(properties),additionalProperties:false});
  const config=object({actions:object(Object.fromEntries(issueKeys.map(key=>[key,{type:'string',enum:[...choices[key]]}])) )});
  const text={type:'string'};
  const token={type:'string',minLength:1,maxLength:64};
  const sessionID={type:'string',minLength:1,maxLength:256};
  const review=object({status:{type:'string',enum:['none','working','task','questions','unavailable','stopped']},token:text,text:text});
  const claim=object({status:{type:'string',enum:['none','task','questions','unavailable','stopped']},token:text,text:text,lease:text});
  const error=object({method:{type:'string'}});
  const method=(input,output)=>({input,output,errors:{operation_failed:error}});
  return Rpc.define({id:ID,methods:{settings:method(object({}),config),save:method(config,config),reviewRead:method(object({sessionID}),review),reviewClaim:method(object({sessionID,token}),claim),reviewFinish:method(object({sessionID,token,lease:token,shown:{type:'boolean'}}),object({ok:{type:'boolean'}}))},events:{}});
}
// Only modify a genuine provider retry that OpenCode itself approved. Never turn a refusal into a retry.
export function nativeRetryDecision(event,settings){
  const original=event?.decision;
  if(!original||original.retry!==true)return original;
  const error=event.error;
  if(!error||typeof error!=='object')return original;
  const issue=issueOf(error);
  if(!transientIssues.has(issue)||settings.actions[issue]!=='retry')return original;
  const type=typeof error.type==='string'?error.type:'';
  const status=error.status??error.statusCode;
  const known=issue==='network'?['provider.transport','provider.timeout'].includes(type):
    issue==='server'?type==='provider.internal'||(!type&&[500,502,503,504].includes(status)):
    type==='provider.rate-limit'||(!type&&status===429);
  if(!known)return original;
  if(!Number.isSafeInteger(event.attempt)||event.attempt<2)return original;
  if(event.attempt>4)return {retry:false};
  if(!Number.isFinite(original.delay)||original.delay<0)return original;
  const retryAfter=error.retryAfterMs;
  if(retryAfter!==undefined&&(!Number.isFinite(retryAfter)||retryAfter<0))return original;
  const delay=Math.max(original.delay,retryAfter??0,10000*2**(event.attempt-2));
  return {...original,delay};
}

// Output is data, never a command. A task candidate remains untrusted until the user reviews it.
export function parseReview(text){
  if(typeof text!=='string'||!text.trim()||text.length>20000)return null;
  let value;
  try{value=JSON.parse(text);}catch{return null;}
  if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).some(k=>!['kind','text'].includes(k)))return null;
  if(!['task','questions','unavailable'].includes(value.kind)||typeof value.text!=='string')return null;
  const clean=value.text.trim();
  if(!clean||clean.length>16000)return null;
  return {status:value.kind,text:clean};
}
export function availableComposer(ctx,session){
  try{
    const current=ctx.sessions?.current?.();
    if(!session?.visit||!current||current.id!==session.id||current.key!==session.key||current.visit!==session.visit||current.server?.id!=='sidecar'||current.pending)return null;
    const composer=ctx.screen?.current?.()?.composer;
    if(!composer||composer.delivery?.()!=='send'||composer.quotable?.()!==true||typeof composer.insert!=='function'||composer.text?.()!=='')return null;
    return composer;
  }catch{return null;}
}
