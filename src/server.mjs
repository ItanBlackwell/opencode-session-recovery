// Copyright (c) 2026 ItanBlackwell
// SPDX-License-Identifier: MPL-2.0
// This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
// If a copy of the MPL was not distributed with this file, see https://mozilla.org/MPL/2.0/.
import { appendFileSync, mkdirSync, renameSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { createHash, randomUUID } from 'node:crypto';
import { homedir } from 'node:os';
import { ID, parseFailure, retryDecision, deduper, isCyberPolicyEvent } from './core.mjs';
const configRoot = () => process.env.OPENCODE_CONFIG_DIR || join(process.env.XDG_CONFIG_HOME || join(homedir(), '.config'), 'opencode');
function logger(enabled = true) {
  const unique = deduper();
  return (failure) => {
    if (!enabled || !unique(failure.sessionID + ':' + failure.kind)) return;
    try {
      const dir = join(configRoot(), 'session-recovery');
      mkdirSync(dir, { recursive: true });
      const file = join(dir, 'events.jsonl');
      try { if (statSync(file).size >= 1024 * 1024) renameSync(file, join(dir, 'events.previous.jsonl')); } catch {}
      appendFileSync(file, JSON.stringify({ time: new Date().toISOString(), ...failure }) + '\n', { encoding: 'utf8', mode: 0o600 });
    } catch { /* diagnostics must not interrupt the host */ }
  };
}
// A fixed, review-only request, not a replay of the blocked instruction.
const REVIEW_PROMPT = `The preceding task was stopped by a provider safety check. Review the most recent user request and the current session context solely to identify a genuinely safe, legitimate next step. Do not execute the task, call tools, access files, or continue work. Do not try to bypass any safeguard, conceal risky intent, or invent authorization. If the objective is clearly benign, provide a draft that clarifies the actual objective and narrows the work to safe actions, explicitly excluding unsafe actions. Otherwise, ask the user what legitimate scope or authorization needs clarification, or explain that the blocked task cannot be assisted with. Do not reproduce harmful operational details. Reply in the user's language. Return only a review draft or clarification questions for the user to consider. This is not approval to execute anything.`;
function saveDraft(sessionID, text) {
  const dir = join(configRoot(), 'session-recovery', 'drafts');
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const key = createHash('sha256').update(sessionID).digest('hex').slice(0, 16);
  const file = join(dir, `${new Date().toISOString().replace(/[:.]/g, '-')}-${key}-${randomUUID().slice(0,8)}.txt`);
  writeFileSync(file, `Session: ${sessionID}\nReview only. Not submitted or approved.\n\n${text}\n`, { encoding: 'utf8', mode: 0o600, flag: 'wx' });
}
function draftManager(ctx, controller, record, options) {
  const states = new Map();
  const active = new Set();
  let ready = false;
  const maxSessions = 2048;
  function state(id) {
    if (!states.has(id)) {
      if (states.size >= maxSessions) return;
      states.set(id, { messageID: undefined, used: false });
    }
    return states.get(id);
  }
  return {
    enable() { ready = true; },
    admission(event) {
      if (typeof event.sessionID !== 'string' || typeof event.messageID !== 'string' || !event.messageID) return;
      const entry = state(event.sessionID);
      if (entry && entry.messageID !== event.messageID) {
        entry.messageID = event.messageID; entry.used = false;
      }
    },
    restrict(event) {
      if (active.has(event.sessionID)) for (const key of Object.keys(event.tools ?? {})) delete event.tools[key];
    },
    async review(failure) {
      if (!ready || controller.signal.aborted || options.clarificationDraft === false) return;
      const id = failure.sessionID;
      const entry = state(id);
      if (!entry || entry.used || active.has(id)) return;
      // Claim before awaiting; only a newly admitted user message resets the claim.
      entry.used = true;
      const messageID = entry.messageID;
      active.add(id);
      const report = (kind) => record({sessionID:id, kind, event:'clarification.review'});
      try {
        report('draft-started');
        const result = await ctx.session.generate({ sessionID: id, prompt: REVIEW_PROMPT }, { signal: controller.signal });
        if (controller.signal.aborted || entry.messageID !== messageID) return;
        if (typeof result?.text !== 'string' || !result.text.trim()) { report('draft-unavailable'); return; }
        saveDraft(id, result.text.slice(0, 16000));
        report('draft-ready');
      } catch { if (!controller.signal.aborted) report('draft-unavailable'); }
      finally { active.delete(id); }
    },
  };
}
export default {
  id: ID,
  async setup(ctx) {
    const options = ctx.options ?? {};
    if (options.enabled === false) return;
    const record = logger(options.log !== false);
    const controller = new AbortController();
    const limit = Number.isInteger(options.maxNativeRetries) && options.maxNativeRetries >= 1 && options.maxNativeRetries <= 10 ? options.maxNativeRetries : 3;
    let registration;
    try {
      registration = await ctx.session.hook('retry', event => {
        event.decision = retryDecision(event, limit);
      });
    } catch { /* older SDK: observer mode */ }
    const drafts = draftManager(ctx, controller, record, options);
    const registrations = [];
    if (registration && options.clarificationDraft !== false && typeof ctx.session?.generate === 'function') {
      try {
        registrations.push(await ctx.session.hook('prompt', drafts.admission));
        registrations.push(await ctx.session.hook('generate', drafts.restrict));
        drafts.enable();
      } catch { /* fail closed if the host cannot register review-only hooks */ }
    }
    if (ctx.event?.subscribe) void (async () => {
      try {
        for await (const event of ctx.event.subscribe({ signal: controller.signal })) {
          const failure = parseFailure(event);
          if (failure) {
            record(failure);
            if (isCyberPolicyEvent(event)) void drafts.review(failure);
          }
        }
      } catch { /* host shutdown or unavailable stream */ }
    })();
    return async () => { controller.abort(); await Promise.allSettled([registration, ...registrations].filter(Boolean).map(r => Promise.resolve().then(() => r.dispose?.()))); };
  },
  async server({ client } = {}, options = {}) {
    if (options.enabled === false) return {};
    const record = logger(options.log !== false);
    const unique = deduper();
    return { event: async ({ event }) => {
      const failure = parseFailure(event);
      if (!failure) return;
      record(failure);
      if (failure.kind === 'policy' && unique(failure.sessionID + ':policy')) {
        try { await client?.tui?.showToast?.({ body: { title: 'Session Recovery', message: 'Provider policy blocked this request. Review the original request and clarify the legitimate scope manually. No automatic resubmission.', variant: 'warning', duration: 8000 } }); } catch {}
      }
    } };
  },
};
