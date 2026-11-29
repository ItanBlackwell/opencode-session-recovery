# OpenCode Session Recovery

**Configurable recovery for interrupted OpenCode Desktop sessions.**

Session Recovery is an OpenCode plugin that recognizes common session and provider failures and applies a user-selected response. It helps manage temporary service outages, rate limits, context overflow, and other errors without blindly replaying agent requests or tool operations.

![Version](https://img.shields.io/badge/version-0.1.5-blue)
![License](https://img.shields.io/badge/license-MPL--2.0-blue)
![Platform](https://img.shields.io/badge/portable-Windows-lightgrey)

[Downloads](https://github.com/ItanBlackwell/opencode-session-recovery/releases) · [Issue tracker](https://github.com/ItanBlackwell/opencode-session-recovery/issues)

> **Development status:** v0.1.5 (alpha). The Windows portable installer and synthetic tests have passed CI. Live OpenCode Desktop compatibility still needs validation.

## Features

- **Native settings:** choose an action independently for each of 11 error categories.
- **Bounded retries:** increase the delay of host-approved retries for transient network, provider, and rate-limit failures.
- **Context recovery:** request native context compaction after an observed terminal context-overflow failure.
- **Task clarification:** prepare a narrowed, review-only task directly in the originating session's composer, with manual submission.
- **Diagnostics and notifications:** show the relevant error category and, optionally, a suggested resolution.
- **Localization:** 63 language identifiers, including English and Russian.
- **Windows distribution:** portable installation, package backups, and a verified GitHub release updater.

All recovery actions are opt-in. Installing the plugin does not enable automatic recovery.

## Quick start

### Requirements

- OpenCode Desktop 2.2.0 or newer with compatible V2 plugin hooks, GUI/RPC and composer APIs.
- Windows for the supplied portable installer and in-app update mechanism.
- A configured model/provider for agent-generated clarification.

The legacy V1 server integration provides diagnostics only. The V2 APIs are experimental; compatibility is not guaranteed for every OpenCode build.

### Installation on Windows

1. Open [GitHub Releases](https://github.com/ItanBlackwell/opencode-session-recovery/releases) and download the desired `Session-Recovery-Portable-<version>.zip` and matching `SHA256SUMS.txt`. If a release has not been published, a portable build may be available in the corresponding successful [Actions run](https://github.com/ItanBlackwell/opencode-session-recovery/actions).
2. Optionally verify the archive with PowerShell and compare the result with the published checksum:

   ```powershell
   Get-FileHash .\Session-Recovery-Portable-0.1.5.zip -Algorithm SHA256
   ```

3. Close OpenCode Desktop **and its background server**.
4. Extract the complete archive and run `Install.cmd` from the extracted `Session-Recovery` directory.
5. Restart OpenCode and open **Settings → Session Recovery**.
6. Select the desired action for each category and save.

No npm installation is needed for the portable build. The installer places the plugin under the OpenCode configuration directory and backs up an existing package.

If your OpenCode installation does not discover the global plugin automatically, add `"./plugins/opencode-session-recovery"` to the existing `plugins` array in its configuration. Preserve other entries and avoid duplicates.

## Recovery actions

The settings page exposes only actions appropriate to each category. **Nothing** is available for every category and is the default.

| Error category | Example error codes | Optional actions |
| --- | --- | --- |
| Cybersecurity restriction | `cyber_policy` | Clarify task, Notify, Diagnose |
| Content restriction | `provider.content-filter`, `content_filter` | Clarify task, Notify, Diagnose |
| Network or timeout | `provider.transport`, `provider.timeout`, `ECONNRESET` | Retry, Notify, Diagnose |
| Provider unavailable | `provider.internal`, HTTP 500/502/503/504 | Retry, Notify, Diagnose |
| Request rate limit | `provider.rate-limit`, HTTP 429 | Retry, Notify, Diagnose |
| Authentication or access | `provider.auth`, HTTP 401/403 | Notify, Diagnose |
| Usage quota or budget | `provider.quota`, `insufficient_quota` | Notify, Diagnose |
| Context overflow | `context_length_exceeded` | Compact context, Notify, Diagnose |
| Tool failure | `tool.execution` | Notify, Diagnose |
| Permission denied | `permission.rejected` | Notify, Diagnose |
| Unknown error | Unrecognized structured failure | Notify, Diagnose |

Only one action may be selected for each category. Policy, permission and quota classifications take precedence over misleading transient status codes. Tool failures are not automatically treated as provider transport failures.

### Nothing

Leaves native OpenCode behavior unchanged.

### Retry with backoff

Uses OpenCode's native retry hook rather than submitting a new prompt. The plugin modifies only retries already approved by the host for recognized transient provider failures.

| Retry | Minimum delay |
| --- | ---: |
| First | 10 seconds |
| Second | 20 seconds |
| Third | 40 seconds |

The longer of the native delay, provider-requested delay, and configured backoff floor is preserved. Additional recognized retry attempts are declined. The host's own retry limits remain authoritative. This action does not restart a terminal execution, switch providers, or replay tools.

### Compact context

Requests one queued native context compaction per observed user prompt after a terminal context-overflow failure. It requires an observed execution start and is suppressed after an earlier native compaction attempt or policy/permission failure. A failed compaction admission is not repeated by the plugin. The plugin does not explicitly resume the original task.

### Clarify task

Introduced as an in-session review flow in v0.1.5, replacing the older file-based draft behavior.

1. Following an observed terminal policy failure, the agent is asked to identify a genuinely benign standalone objective, remove unsafe operations and dependencies, and resolve ambiguity without inventing authorization.
2. The generation hook disables tools for this review request. The result must be a bounded structured task candidate, clarification question, or unavailable result.
3. A task candidate is held temporarily in memory and delivered through the plugin's RPC interface. It is inserted into the original local Desktop session only when its composer is empty, idle and not in shell mode.
4. The user reviews, edits if necessary, and submits the text manually. Questions and refusals appear as notifications instead.
5. A repeated policy failure before a successful observed execution stops further clarification and displays a notification. Failed generation is not retried by this plugin.

The plugin never automatically submits a clarified task or bypasses provider safeguards. Pending results expire after 15 minutes or a server restart. A new user prompt invalidates an old pending result. Existing user input is not replaced, and results are not inserted into another session. This feature uses the built-in Desktop sidecar and requires the relevant composer and RPC APIs.

### Notify and Diagnose

**Notify** reports the error category and selected action. **Diagnose** additionally records a category-specific recommendation, such as checking connectivity, provider availability, credentials, usage limits, context size, permissions, or the tool result.

Neither action invokes an LLM, executes a tool, or performs network probes.

## Updates and removal

The settings page offers three update modes:

| Mode | Behavior |
| --- | --- |
| Notify (default) | Check for stable releases at startup and periodically, normally once per day, and notify when a newer version exists. |
| Automatic | Check for stable releases and install a verified newer package. |
| Manual | Check or install updates only when requested. |

The updater accepts newer non-prerelease GitHub releases with the exact versioned ZIP and `SHA256SUMS.txt` assets. Installation validates package identity, checksums and allowed payload files, and preserves the previous package as a backup. Restart OpenCode Desktop and its server after an update.

You can also extract a newer portable package and run `Update.cmd`. To remove the plugin, close OpenCode and its server, run `Uninstall.cmd`, remove any manually added plugin entry, and restart. Uninstallation preserves settings, logs, older draft files and backups.

## Configuration and local data

The configuration root is resolved in this order:

1. `OPENCODE_CONFIG_DIR`
2. `XDG_CONFIG_HOME/opencode`
3. `~/.config/opencode` (on Windows, normally `%USERPROFILE%\.config\opencode`)

```text
<config-root>/
  plugins/
    opencode-session-recovery/
  session-recovery/
    settings-v2.json
    update-mode.json
    events.jsonl
    events.previous.jsonl
  session-recovery-backups/
```

Files appear as needed. Settings are validated and written atomically. Invalid settings fail closed. Existing explicit policy review settings are retained on migration; older technical review actions become Diagnose, old Notify remains Notify, and obsolete Stop/Limit/Log actions become Nothing. New categories default to Nothing.

The plugin's diagnostic log records structured metadata, not raw error bodies, credentials, prompts or generated clarification text. The clarification response is held in memory until delivered or expired; once inserted, it is part of OpenCode's normal composer state. Older draft files are not deleted automatically. The agent's clarification request uses the configured provider and may consume model tokens.

## Development

Requirements: Node.js 22.12+ and Python 3 for portable packaging.

```sh
git clone https://github.com/ItanBlackwell/opencode-session-recovery.git
cd opencode-session-recovery
npm run build
npm test
npm run portable
```

The portable archive and checksum are generated in `artifacts/`.

| Path | Responsibility |
| --- | --- |
| `src/core.mjs` | Error classification, action validation, retry decisions, clarification output validation |
| `src/server.mjs` | Server hooks, session state, RPC, diagnostics and recovery |
| `src/gui-body.cjs` | Native settings, notifications and composer integration |
| `src/i18n.cjs` | Localized strings for 63 language identifiers |
| `src/updater.cjs` | GitHub release checks and update coordination |
| `dist/` | Generated server and Desktop bundles |
| `installer/` | Windows installer, updater and uninstall scripts |
| `tests/` | Synthetic regression suite and Windows installer smoke tests |

### Verification for v0.1.5

The [v0.1.5 CI run](https://github.com/ItanBlackwell/opencode-session-recovery/actions/runs/46308279348) passed all 32 synthetic tests on Windows and Linux, bundle reproducibility and syntax checks, portable packaging, and the Windows installer smoke test.

Tests cover error classification, settings migration, native retry boundaries, context compaction, clarification result validation, duplicate suppression, session isolation, composer protection, RPC leases and locale coverage. They use mocked host hooks and events; they are not a substitute for end-to-end verification in a live OpenCode Desktop installation. Some low-resource translations may also require native-speaker review.

## License

Copyright © 2026 ItanBlackwell.

Licensed under the [Mozilla Public License 2.0](LICENSE). Previous MIT notices and the [Temp Sanitize MIT notice](LICENSE-Temp-Sanitize.txt) are retained.

[Report an issue](https://github.com/ItanBlackwell/opencode-session-recovery/issues) if you encounter a compatibility problem. Include the OpenCode version, operating system, selected action and sanitized error category; do not include credentials or private prompt content.
