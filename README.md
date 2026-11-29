# OpenCode Session Recovery 0.1.1

Portable Windows package for session diagnostics, bounded native retry handling and review-only clarification drafts. No npm install, API key, or external LLM is required.

[Repository](https://github.com/ItanBlackwell/opencode-session-recovery) · [Issues](https://github.com/ItanBlackwell/opencode-session-recovery/issues)

**Status:** alpha; live Desktop and Windows installer validation pending.

## Install

1. Extract the entire ZIP to a normal folder. Close OpenCode Desktop (including its background process) to avoid file locks.
2. Double-click `Install.cmd`. Restart OpenCode.
3. Verify the extension under Settings > Extensions > Plugins, on the built-in server. Global discovery uses `%OPENCODE_CONFIG_DIR%\plugins` if set, otherwise `%XDG_CONFIG_HOME%\opencode\plugins` if set, otherwise `%USERPROFILE%\.config\opencode\plugins`.

If the GUI does not appear, add `"./plugins/opencode-session-recovery"` to the existing **plugins** array in the global `opencode.json(c)` (V2). Do not replace the array or other settings. Restart. Example for a new configuration only:

```json
{ "plugins": ["./plugins/opencode-session-recovery"] }
```

The installer deliberately does not rewrite JSON/JSONC. An explicit entry must be removed manually on uninstall if you added one. `Update.cmd` replaces the installed files from this extracted ZIP, verifies each copied file and backs up the old package. `Uninstall.cmd` moves the installed package out of discovery. Backups are under `session-recovery-backups` in the configuration directory. No administrator privileges required for the default per-user directory. The CMD wrappers apply PowerShell ExecutionPolicy Bypass only to their own child process; they do not change machine policy.

## Behavior

- Recognizes structured provider-policy, account/access, rate-limit and temporary errors from session failure events. Unknown errors remain unknown.
- On a terminal V2 `session.execution.failed` event containing `cyber_policy`, automatically requests a review-only clarification from the current session using `session.generate`. The fixed review instruction asks for a genuinely safe, narrower objective or clarification questions; it does not ask the model to defeat the filter or retain unsafe actions. The model can refuse. No additional provider or model is selected. No task is submitted or resumed by the plugin.
- The draft is saved as a UTF-8 text file under `<config>/session-recovery/drafts/` with timestamp and session ID in its contents. The GUI notification points to this directory. Inspect the newest file corresponding to the session, then manually send a clarified legitimate task if appropriate. There is no in-chat approval button in this version. Drafts are not logs and can contain sensitive model output; delete them when no longer needed. They are retained on uninstall. On Windows, access is governed by the directory ACL, not Unix file modes.
- A draft requires the V2 retry, prompt and generate hooks. The generate hook removes exposed tools during the review (also affects concurrent auxiliary generation in the same session during that interval). The server allows one review per session until a new user prompt ID is admitted; the in-memory guard is reset on server restart. A failed review is not retried by the plugin. If the API is unavailable, or the review fails, use manual clarification. Other policy errors remain manual only. V1 does not automatically generate drafts.
- No changes to the original history, no new sessions, and no tool execution or automated replay. The original model/provider safeguards still apply; no guarantee of a draft or subsequent acceptance. For authorized security work, the provider's official access route is https://platform.openai.com/settings/organization/status-and-access .
- V2 server uses the native retry hook. It does not initiate retries the host declined, change the host's delay, submit a new prompt or replay tool calls. For recognized transient or rate-limit errors it caps host-approved retries at attempt index 3 by default (exact number depends on host indexing); provider-policy errors are not retried by this hook. Other errors remain entirely under host control. Other installed plugins can also affect host behavior; this is not an enforcement boundary.
- V1 server uses `session.error` events and attempts a TUI warning. Native V1 retries are not modified. Requires a V1 loader accepting object exports (documented from 1.18.29). V2 desktop GUI uses experimental event and toast APIs; compatibility with older desktop builds is not claimed.
- Logs only UTC timestamp, session ID, failure category and event type (including draft-started, draft-ready, draft-unavailable). Never logs prompt text, raw error payloads or credentials. Local file: `<config>/session-recovery/events.jsonl`; rotates at approximately 1 MiB. Multiple processes may race on rotation; log loss is possible. Logs and backups are retained on uninstall.
- Duplicate notifications/log entries for a session and category are suppressed for 15 seconds in each process. GUI observes the built-in sidecar only. Sessions are not mutated, forked, or deleted.

Optional V2 configuration (use instead of the simple string entry):

```json
{ "plugins": [{ "package": "./plugins/opencode-session-recovery", "options": { "enabled": true, "log": true, "maxNativeRetries": 3, "clarificationDraft": true } }] }
```

`maxNativeRetries`: integer 1–10. `enabled: false` disables plugin handlers. `log: false` disables local log, not draft files. `clarificationDraft: false` disables automatic draft generation. These are configuration-file settings, not an in-app settings page.

## Development and verification

`node build.mjs` generates the dependency-free server bundle and a single CommonJS GUI entry using only host-provided GUI modules. `node --test tests/*.test.mjs` exercises classifiers, retry decisions, notification, V1/V2 adapter behavior and review-only generation with mocked host APIs. Node is only needed for development. Live OpenCode Desktop and Windows PowerShell execution are not validated by these tests; treat this as an alpha build. Error payload shapes vary by release, so report missing detections with a sanitized error event (remove prompts, tokens, paths, credentials). No external telemetry.

API references: https://opencode.ai/docs/plugins/ ; https://opencode.ai/docs/build/plugins/server/ ; https://opencode.ai/docs/build/plugins/gui/ .

## Changelog 0.1.1

- Added V2 review-only clarification generation and local draft output.
- Added per-session one-attempt guard and tool removal for review requests.
- Updated policy guidance and tests. Windows installer and native retry limits retained.

## License

Copyright (c) 2026 ItanBlackwell. Licensed under the [Mozilla Public License 2.0](LICENSE). Prior MIT notices are retained in [LICENSE-MIT-previous.txt](LICENSE-MIT-previous.txt). OpenCode is a separate project; this plugin is unofficial.
