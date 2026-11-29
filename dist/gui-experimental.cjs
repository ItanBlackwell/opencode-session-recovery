// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
const ID = 'opencode-session-recovery';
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
function classify(error) {
  const value = errorFields(error).join(' ').toLowerCase();
  if (/\bcyber_policy\b|possible cybersecurity risk|\b(?:content_policy_violation|safety_violation|policy_violation|content_filter|moderation_blocked)\b/.test(value)) return 'policy';
  if (/\b(?:401|403|unauthorized|forbidden|invalid_api_key|insufficient_quota|quota_exceeded|billing_hard_limit)\b/.test(value)) return 'account';
  if (/\b(?:429|rate_limit_exceeded|rate limit|too many requests)\b/.test(value)) return 'rate-limit';
  if (/\b(?:500|502|503|504|econnreset|etimedout|eai_again|socket hang up|network error|connection reset|service unavailable|gateway timeout|overloaded)\b/.test(value)) return 'transient';
  return 'unknown';
}
function parseFailure(event) {
  if (!FAILURE_EVENTS.has(event?.type)) return null;
  const data = event.data ?? event.properties ?? {};
  const sessionID = data.sessionID ?? data.sessionId ?? data.info?.sessionID;
  if (typeof sessionID !== 'string' || !sessionID || sessionID.length > 256) return null;
  const error = data.error ?? data.failure ?? data.reason ?? data.info?.error;
  return { sessionID, kind: classify(error), event: event.type };
}
function isCyberPolicyEvent(event) {
  if (event?.type !== 'session.execution.failed') return false;
  const data = event.data ?? event.properties ?? {};
  const error = data.error ?? data.failure ?? data.reason ?? data.info?.error;
  return /\bcyber_policy\b|possible cybersecurity risk/i.test(errorFields(error).join(' '));
}
function retryDecision(event, maxNativeRetries = 3) {
  if (classify(event.error) === 'policy') return { retry: false };
  // Do not create retries the host has declined, change providers, or replay prompts.
  if (event.decision?.retry === true && ['transient','rate-limit'].includes(classify(event.error)) && Number.isFinite(event.attempt) && event.attempt >= maxNativeRetries) return { retry: false };
  return event.decision;
}
function deduper(windowMs = 15000, max = 512) {
  const cache = new Map();
  return (key, now = Date.now()) => {
    const last = cache.get(key);
    if (last !== undefined && now - last < windowMs) return false;
    cache.delete(key); cache.set(key, now);
    if (cache.size > max) cache.delete(cache.keys().next().value);
    return true;
  };
}
const guidance = Object.freeze({
  policy: ['Request blocked by provider policy', 'Review the original request in its existing session. If it was a false positive, clarify the legitimate objective and actual authorized scope in your own words. Remove any genuinely unsafe action; do not conceal it. For authorized security work requiring different safeguards, use the provider’s official access process. On V2, Session Recovery can request a clarification draft in the existing context after a terminal cyber_policy error. Check the session-recovery/drafts folder in the global OpenCode configuration directory. No task is automatically resubmitted.'],
  account: ['Account or access error', 'Check authentication, account permissions or quota. No request has been replayed.'],
  'rate-limit': ['Provider rate limit', 'OpenCode may retry according to its native retry schedule. Check limits before manually continuing.'],
  transient: ['Temporary provider failure', 'OpenCode manages native retries. Review completed edits and tool actions before manually continuing a stopped session.'],
  unknown: ['Session stopped', 'Review the original error in the session and inspect completed work before continuing.'],
});

// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
const { Plugin, createKeyed } = require('@opencode/plugin/gui');
const { onCleanup } = require('solid-js');
exports.default = Plugin.define({
  setup(ctx) {
    if (ctx.options?.enabled === false) return;
    const unique = deduper();
    createKeyed(() => ctx.servers.get('sidecar')?.data, data => {
      if (!data) return;
      const handler = event => {
        const failure = parseFailure(event);
        if (!failure || !unique(failure.sessionID + ':' + failure.kind)) return;
        const [title, description] = guidance[failure.kind];
        ctx.toast.show({
          title: 'Session Recovery: ' + title,
          description: description + ' Session: ' + failure.sessionID,
          variant: 'error',
          persistent: failure.kind === 'policy',
          duration: 8000,
          actions: [{ label: 'Review guidance', run: () => { void ctx.dialogs.alert({ title, description }); } }],
        });
      };
      const stops = [];
      for (const type of ['session.execution.failed','session.step.failed']) {
        try { stops.push(data.on(type, handler)); } catch {}
      }
      onCleanup(() => { for (const stop of stops) if (typeof stop === 'function') stop(); });
    });
  },
});
