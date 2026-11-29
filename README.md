# OpenCode Session Recovery

Configurable error handling, session diagnostics and bounded native retry control for OpenCode Desktop.

[Releases](https://github.com/ItanBlackwell/opencode-session-recovery/releases) · [Issues](https://github.com/ItanBlackwell/opencode-session-recovery/issues)

**Version 0.1.2 (alpha).** Every error reaction starts at **Do nothing**, including after upgrading from 0.1.1. This plugin never automatically resubmits a blocked task or changes the provider/model. The Desktop GUI and RPC require OpenCode 2.2 or later with its experimental GUI API.

## Windows installation

1. Download `Session-Recovery-Portable-<version>.zip` and `SHA256SUMS.txt` from a stable release or download the source of the desired branch (the repository includes its built bundles).
2. Extract the whole archive. Verify the SHA-256 against the release checksum if using a release asset. Close OpenCode Desktop and its background server.
3. Run `Install.cmd`. It installs to `%OPENCODE_CONFIG_DIR%\plugins\opencode-session-recovery`, or `%XDG_CONFIG_HOME%\opencode\plugins\opencode-session-recovery`, or the default `%USERPROFILE%\.config\opencode\plugins\opencode-session-recovery`. No npm installation or administrator privileges are required for the default portable path.
4. Restart OpenCode. Verify the extension is loaded. If needed, add `"./plugins/opencode-session-recovery"` to the existing `plugins` array in the global `opencode.json(c)` and restart. Do not duplicate an existing entry.
5. Open **Settings → Session Recovery**. Choose actions and click Save. Cancel restores the previously saved choices.

`Install.cmd` also installs an extracted newer or same-version package offline; `Update.cmd` checks the latest stable GitHub release. `Uninstall.cmd` moves the installed package to a backup directory. The installer does not modify your global JSON/JSONC, settings, drafts, or logs. Remove any manually added plugin entry after uninstall. Backups are stored in `session-recovery-backups`. Downgrades are refused. Close OpenCode for manual installation/uninstallation. Restart OpenCode and its server after any update.

## Error handling

| Category | Examples | Selectable actions |
| --- | --- | --- |
| Cyber policy | `cyber_policy` | Nothing, log, notify, stop native retries, prepare review-only draft |
| Other provider policy | `content_policy_violation`, `safety_violation`, `policy_violation`, `content_filter`, `moderation_blocked` | Nothing, log, notify, stop native retries |
| Network | `ECONNRESET`, `ETIMEDOUT`, `EAI_AGAIN`, socket hang up, network error | Nothing, log, notify, stop or limit native retries |
| Server | HTTP 500/502/503/504, overloaded | Nothing, log, notify, stop or limit native retries |
| Rate limit | HTTP 429, `rate_limit_exceeded` | Nothing, log, notify, stop or limit native retries |
| Authorization | HTTP 401/403, `invalid_api_key` | Nothing, log, notify, stop native retries |
| Quota | `insufficient_quota`, `quota_exceeded`, `billing_hard_limit` | Nothing, log, notify, stop native retries |
| Unknown | Unrecognized structured failure | Nothing, log, notify |

- **Do nothing:** leave the host's decision untouched; no log, notification or generation.
- **Log only:** write local diagnostic metadata, no session action.
- **Notify:** write a diagnostic record and show a notification; leave native retry behavior unchanged.
- **Stop native retries:** log and notify on failure, prevent native retry via the V2 hook. Does not interrupt an active session.
- **Limit native retries:** log and notify on failure; cap only retries already approved by OpenCode. The cap is configurable 1–10 (default 3, counted using the host attempt index); the host retains its delay. Never initiate retries, replay tool calls or use a different provider.
- **Prepare draft for manual review:** for a terminal cyber policy failure after an observed user prompt, stop native retries and request one transient, tool-free review from the current agent. The fixed instruction asks for a genuinely safe, narrower objective, clarification questions, or a refusal. No auto-execution or replay; the original provider safeguards still apply. The review is saved separately to `<config>/session-recovery/drafts/` for manual inspection. No in-chat approval button. A failed review is not retried. The guard is in-memory per session and admitted prompt ID; requires V2 retry, prompt and generate hooks. Removing tools during the review can also affect concurrent auxiliary generation in the same session. Authorized security work needing different safeguards should use the provider's official access process.

Each category is independently configurable. All changes apply to subsequent errors without restarting; settings persist to `<config>/session-recovery/settings-v2.json` via validated, atomic writes. A missing or invalid file yields no error actions; a corrupted existing file is reported to the settings UI. Existing 0.1.1 options `clarificationDraft`, `maxNativeRetries` and `log` are not imported, intentionally avoiding automatic actions after upgrade. An explicit `enabled:false` in host configuration still disables the plugin.

Logs contain only UTC time, session ID, issue/category, action and event type; no raw error, prompt or credential data. They rotate at about 1 MiB. Draft files can contain sensitive model output; remove them when no longer needed. Files are local and governed by OS access controls. V1 is limited to diagnostic hooks and an English TUI notification; it cannot modify V1 native retries or produce review drafts, and has no Desktop settings page. Older SDKs or unsupported event envelopes may leave actions unavailable. Other plugins can affect native behavior.

## Updates

The Desktop settings offer manual checking, daily checking with a notification (default), or automatic installation of newer stable versions. This setting is independent of error handling. The main process checks only this repository's GitHub Releases API. It accepts a newer semantic version and the exact versioned portable ZIP plus checksum asset. The trusted installed PowerShell updater verifies the asset sizes, SHA-256 and available GitHub digest, extracts only a fixed payload allowlist, validates package identity/version, then stages the files and creates a backup. No downloaded script is executed during installation. Only Windows portable installations support in-app installation. No release means no update; test artifacts and prereleases are excluded. The app must restart to load the new version. Local installation from a ZIP remains available.

## Localization

The settings UI and Desktop notifications include all 63 locale IDs used by Temp Sanitize's OpenCode Desktop integration, with technical provider error identifiers left unchanged. Shared Save/Cancel/error strings use OpenCode's own translations. Low-resource languages still benefit from review by native speakers.

## Development

```sh
npm run build
npm test
npm run portable
```

Node 22.12+ and Python 3 are needed for development/packaging, not the installed portable plugin. GitHub Actions tests and builds the portable artifact; tags `v<version>` produce release assets after verification. Real Desktop integration, live provider error envelopes and remote update installation require further testing. The server uses a JSON RPC descriptor compatible with OpenCode's documented Rpc.define contract. The GUI is one CommonJS bundle using only host-shared modules.

## License

Copyright (c) 2026 ItanBlackwell. [MPL 2.0](LICENSE).
The prior MIT notice is retained in [LICENSE-MIT-previous.txt](LICENSE-MIT-previous.txt). Generic translations and updater code adapted from Temp Sanitize retain its [MIT notice](LICENSE-Temp-Sanitize.txt). This plugin is unofficial and not affiliated with OpenCode or OpenAI.
