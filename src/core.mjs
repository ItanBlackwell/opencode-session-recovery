// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
export const ID = 'opencode-session-recovery';
const FAILURE_EVENTS = new Set(['session.error', 'session.execution.failed', 'session.step.failed']);
// Examine only structured error fields, never chat messages, tool output or request bodies.
function errorFields(error, depth = 0, seen = new Set()) {
  if (typeof error === 'string') return [error.slice(0, 8192)];
  if (typeof error === 'number') return [String(error)];
  if (!error || typeof error !== 'object' || depth > 5 || seen.has(error)) return [];
  seen.add(error);
  return ['code','type','name','message','status','statusCode','error','data','cause','reason','responseBody'].flatMap(key => {
    try { return errorFields(error[key], depth + 1, seen); } catch { return []; }
  });
}
export function classify(error) {
  const value = errorFields(error).join(' ').toLowerCase();
  if (/\bcyber_policy\b|possible cybersecurity risk|\b(?:content_policy_violation|safety_violation|policy_violation|content_filter|moderation_blocked)\b/.test(value)) return 'policy';
  if (/\b(?:401|403|unauthorized|forbidden|invalid_api_key|insufficient_quota|quota_exceeded|billing_hard_limit)\b/.test(value)) return 'account';
  if (/\b(?:429|rate_limit_exceeded|rate limit|too many requests)\b/.test(value)) return 'rate-limit';
  if (/\b(?:500|502|503|504|econnreset|etimedout|eai_again|socket hang up|network error|connection reset|service unavailable|gateway timeout|overloaded)\b/.test(value)) return 'transient';
  return 'unknown';
}
export function parseFailure(event) {
  if (!FAILURE_EVENTS.has(event?.type)) return null;
  const data = event.data ?? event.properties ?? {};
  const sessionID = data.sessionID ?? data.sessionId ?? data.info?.sessionID;
  if (typeof sessionID !== 'string' || !sessionID || sessionID.length > 256) return null;
  const error = data.error ?? data.failure ?? data.reason ?? data.info?.error;
  return { sessionID, kind: classify(error), issue: issueOf(error), event: event.type };
}
export function deduper(windowMs = 15000, max = 512) {
  const cache = new Map();
  return (key, now = Date.now()) => {
    const last = cache.get(key);
    if (last !== undefined && now - last < windowMs) return false;
    cache.delete(key); cache.set(key, now);
    if (cache.size > max) cache.delete(cache.keys().next().value);
    return true;
  };
}
export const issueKeys = ['cyber','policy','network','server','rate','auth','quota','unknown'];
export const choices = Object.freeze(Object.fromEntries(issueKeys.map(key=>[key,Object.freeze(['none','review'])])));
export function issueOf(error) {
  const kind = classify(error), value = errorFields(error).join(' ').toLowerCase();
  if(kind==='policy') return /\bcyber_policy\b|possible cybersecurity risk/.test(value)?'cyber':'policy';
  if(kind==='account') return /\b(?:insufficient_quota|quota_exceeded|billing_hard_limit)\b/.test(value)?'quota':'auth';
  if(kind==='rate-limit') return 'rate';
  if(kind==='transient') return /\b(?:econnreset|etimedout|eai_again|socket hang up|network error|connection reset)\b/.test(value)?'network':'server';
  return 'unknown';
}
export function defaults() { return { actions:Object.fromEntries(issueKeys.map(k=>[k,'none'])) }; }
export function normalizeSettings(value) {
  if(!value || typeof value!=='object' || !value.actions || typeof value.actions!=='object') throw new Error('Invalid settings');
  const result=defaults();
  for(const key of issueKeys) {
    const action=value.actions[key];
    if(!choices[key].includes(action)) throw new Error('Invalid action: '+key);
    result.actions[key]=action;
  }
  return result;
}
// Preserve the previous explicit review opt-in; obsolete actions never turn review on.
export function migrateSettings(value) {
  if(!value || typeof value!=='object' || !value.actions || typeof value.actions!=='object')throw new Error('Invalid settings');
  if(!Object.hasOwn(value,'maxNativeRetries'))return normalizeSettings(value);
  const migrated=defaults();
  for(const key of issueKeys){
    const action=value.actions[key];
    if(!['none','log','notify','stop','limit','review'].includes(action))throw new Error('Invalid legacy action: '+key);
    if(action==='review')migrated.actions[key]='review';
  }
  return migrated;
}
export function settingsSchema(Rpc = {define: value => value}) {
  const object=properties=>({type:'object',properties,required:Object.keys(properties),additionalProperties:false});
  const config=object({actions:object(Object.fromEntries(issueKeys.map(key=>[key,{type:'string',enum:[...choices[key]]}])))});
  const error=object({method:{type:'string'}});
  const method=(input,output)=>({input,output,errors:{operation_failed:error}});
  return Rpc.define({id:ID,methods:{settings:method(object({}),config),save:method(config,config)},events:{}});
}
