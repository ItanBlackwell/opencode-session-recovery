# OpenCode Session Recovery

Configurable, bounded recovery actions for OpenCode Desktop (V2).

**v0.1.5 (alpha).** Every category defaults to Nothing. Only actions suitable for the category are displayed.

| Category | Optional actions (in addition to Nothing) |
| --- | --- |
| Cybersecurity restriction, other content restriction | Clarify task (manual review), Notify, Diagnose |
| Network, provider server unavailable, request rate limit | Retry with backoff, Notify, Diagnose |
| Authentication, usage quota | Notify, Diagnose |
| Context window full | Compact context, Notify, Diagnose |
| Tool error, permission denied, unknown error | Notify, Diagnose |

**Retry:** adjusts only native retries already allowed by the OpenCode host for identified provider transport, timeout, internal and rate-limit failures. The first three retry attempts have minimum delays of 10, 20 and 40 seconds; longer host/provider delays are preserved, and further attempts are declined. The plugin never restarts a terminal session or submits its prompt again. It does not change providers, bypass policy restrictions, or replay tool operations.

**Compact context:** requests one native queued compaction per observed user prompt, only after a terminal context-overflow failure with a preceding execution-start event. Suppressed after a native compaction attempt or an observed policy/permission failure. Does not explicitly resume the original task. A rejected admission is not retried.

**Diagnose:** classifies structured errors and stores a category-specific recommendation (e.g. check account access, quota, connection, permissions or tool result). The Desktop notification shows the recommendation. No diagnostic network probes, tool execution or LLM calls. **Notify** shows the category/action without diagnostic advice.

**Clarify task:** requests one review-only clarification following an observed terminal content-policy failure. The agent is asked to remove unsafe operations and dependencies, preserve legitimate objectives, and ask questions or decline when appropriate. Tools are disabled through the generate hook. Provider safeguards remain active. The result is delivered via RPC to the original Desktop session, not written to a draft file. A proposed task is inserted only into an empty, idle, non-shell composer in the matching session; the user must review and send it manually. Questions, refusals and unavailable results are shown as notifications. The plugin never submits the proposed task. Pending results expire after 15 minutes or a server restart; opening another session or entering text will not cause that text to be overwritten. New user input invalidates old pending results. A repeated policy failure before a successful observed execution stops further clarification and notifies the user. Failed clarification generation is not retried. Existing drafts from previous versions are left untouched.

## Install

Extract the archive, close OpenCode Desktop and its server, run `Install.cmd`, restart. Select actions under Settings → Session Recovery and save. The Windows portable installer backs up the installed plugin and preserves settings. No npm installation is needed. If global plugin discovery is unavailable, add `"./plugins/opencode-session-recovery"` to the existing `plugins` configuration array without duplicating it.

Settings and metadata logs are stored under `session-recovery/` in the OpenCode config directory (`OPENCODE_CONFIG_DIR`, otherwise `XDG_CONFIG_HOME/opencode`, otherwise `~/.config/opencode`). Raw error bodies, credentials and prompts are not logged. Old review settings for technical failures migrate to Diagnose; existing explicitly selected policy review settings remain selected. Old stop/limit/log settings become Nothing; old explicit Notify remains Notify. New categories default to Nothing. Invalid settings fail closed.

## Compatibility and updates

OpenCode 2.2+ with the experimental V2 GUI/RPC and relevant session hooks is required. V1 is diagnostic-only: no retry, generation or compaction API calls. All 63 locale IDs are included; translations for low-resource languages may need native-speaker review. The canonical IPC/RPC namespace fix is retained.

Updates check stable GitHub releases and validate the archive and SHA-256. No automatic update is available until a stable matching release exists. Windows installation and packaging are checked in CI. The actual Desktop and provider behavior must still be validated in a live installation; synthetic tests use mocked host hooks and events.

## Development

```sh
npm run build
npm test
npm run portable
```

Copyright (c) 2026 ItanBlackwell. [MPL 2.0](LICENSE). Previous MIT and Temp Sanitize MIT notices retained.
