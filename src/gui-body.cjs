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
