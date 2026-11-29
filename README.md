# OpenCode Session Recovery

Optional review-only clarification drafts for interrupted OpenCode sessions.

[Releases](https://github.com/ItanBlackwell/opencode-session-recovery/releases) · [Issues](https://github.com/ItanBlackwell/opencode-session-recovery/issues)

**Version 0.1.3 (alpha).** Every error category offers two actions: Nothing (default) or Rephrase. Rephrase prepares a draft for manual review only; it does not automatically resubmit a task, bypass provider safeguards, change models, modify native retries or execute tools. Technical errors may require fixing the underlying issue before the agent can respond.

## Windows installation

Extract the entire archive, close OpenCode Desktop and its background server, and run `Install.cmd`. Restart OpenCode. Open Settings → Session Recovery, select actions, and Save. The portable installer preserves settings and backs up the existing package. No npm installation is required. If global discovery is unavailable, add `"./plugins/opencode-session-recovery"` to the existing `plugins` array in your OpenCode configuration, without duplicating entries.

The configuration directory is `OPENCODE_CONFIG_DIR`, otherwise `XDG_CONFIG_HOME/opencode`, otherwise `~/.config/opencode`. Settings are stored in `session-recovery/settings-v2.json` via validated atomic writes. Previous explicit review settings remain enabled; obsolete log, notify, stop and limit settings migrate to Nothing. An invalid settings file fails closed; `enabled:false` in host options disables the plugin.

## Error categories

| Category | Examples |
| --- | --- |
| Cybersecurity restriction | cyber_policy |
| Other content restriction | content_policy_violation, content_filter |
| Connection problem | ECONNRESET, ETIMEDOUT, EAI_AGAIN |
| Provider temporarily unavailable | HTTP 500/502/503/504 |
| Too many requests | HTTP 429, rate_limit_exceeded |
| Authentication or access problem | HTTP 401/403, invalid_api_key |
| Usage limit or quota exhausted | insufficient_quota, quota_exceeded, billing_hard_limit |
| Other error | Unrecognized structured failure |

Nothing leaves the host untouched. Rephrase requests one review-only clarification from the existing agent after a terminal V2 failure, provided a user prompt was observed and required prompt/generate hooks are available. The request asks for a genuinely safe next step, clarification questions, or an explanation of the underlying technical problem. A failed review is not retried. No tool calls are allowed during review. Drafts are saved to `session-recovery/drafts/` for manual inspection; no in-chat approval or automatic execution. The native provider safeguards remain in force. On V1, a selected action only logs a warning; generation is unavailable. Logs and drafts are local, and may be removed manually when no longer needed. Native retries are controlled entirely by OpenCode.

## Settings and updates

The Desktop settings include human-readable error categories, two actions per category, all 63 locale IDs, and a copyright footer. The plugin uses its canonical ID for both settings RPC and Desktop IPC. OpenCode 2.2+ with its experimental GUI/RPC SDK is required. Technical error codes are shown as secondary information. Translations for low-resource languages may need native-speaker review.

Updates use the same verified stable GitHub release mechanism as Temp Sanitize: manual, notify daily (default), or automatic. The Windows updater validates the exact versioned ZIP and SHA-256, extracts only allowlisted files and preserves settings/backups. A restart is required after installation. Updates cannot be installed until a stable release with matching assets exists.

## Development

```sh
npm run build
npm test
npm run portable
```

CI builds and tests the bundles and Windows installer. Real Desktop integration requires a live installation.

## License

Copyright (c) 2026 ItanBlackwell. [MPL 2.0](LICENSE). Previous MIT and Temp Sanitize MIT notices are retained.
