# Project Memory

This file is the working memory for future Codex CLI sessions on this project.
It captures the current architecture, data flow, file responsibilities, and the
rules that must stay stable unless the user asks to change them.

## Scope

- Repository root: `/Users/macintosh/QtoGitHub`
- Main app file: `openclaw_agent_timeline.py`
- Python files in this workspace: `openclaw_agent_timeline.py`

## What This Project Does

- Runs a local HTTP UI for OpenClaw timeline and inventory data.
- Reads events from `audit_events/*.jsonl` plus other OpenClaw logs and config
  sources.
- Builds searchable pages for:
  - Home realtime viewer
  - Agents
  - Sessions
  - Accounts
  - Alerts
  - Configured Agents
  - Configured Accounts
  - Diagnostics
- Exposes JSON APIs and export routes for the same data.

## Data Acquisition Split

The project uses a split ingestion model:

1. File scanning and tailing
   - `FileScanner` tails files from the filesystem.
   - Audit events are scanned from JSONL files.
   - Transcript, gateway log, commands log, and session metadata are scanned
     separately.

2. Normalization and storage
   - Raw files are normalized into `events` rows in SQLite.
   - File state is tracked in `file_state` so tailing is incremental.
   - Configured inventory is stored separately in `configured_agents`,
     `configured_accounts`, and `runtime_account_bindings`.

3. Query and presentation
   - HTTP handlers query SQLite, apply filters, and render HTML/JSON.
   - Most pages are read-only views on the cached SQLite state.

4. Account/message resolution
   - Weixin has special account derivation rules:
     - inbound uses `peer`
     - outbound uses the account suffix from
       `agent:chatbot:openclaw-weixin:direct:<account>`
   - Other channels keep the older account derivation logic.

## Stable User-Facing Rules

- `/accounts` lists final confirmed inbound accounts from `audit_event`
  `message:transcribed`.
- Clicking an account should open the account name, not the raw channel name.
- For `openclaw-weixin`, account links must resolve to:
  - `/account/weixin/<final-account>`
- Detail pages must keep the same message retrieval and filtering behavior as
  the home page.
- History support:
  - Home and account pages accept `audit_file=<filename>.jsonl`
  - The selected JSONL file is the active source for the page
  - The default remains today’s file when no file is selected
- Home page audio:
  - When a refresh reveals new messages, play a 3-beep alert.
  - This is front-end only.
  - The client should treat either `message_count` or the latest `stamp` change
    as a new event, so audio still fires when the audit file is replaced or
    reselected.
  - Browsers may block autoplay; keep the audio unlock fallback tied to the
    first user interaction.

## Main File Map

### `openclaw_agent_timeline.py`

This is the entire app.

Key responsibilities:

- CLI entrypoint and server bootstrap
- Database schema, ingest, query, and merge logic
- File scanning / polling
- HTML page rendering
- JSON API and export handlers
- Route dispatch
- Special-case account and message matching rules

Key classes:

- `EventRecord`
  - Dataclass for canonical event rows.
- `TimelineDB`
  - SQLite wrapper for event storage, inventory storage, and queries.
- `FileScanner`
  - Incremental filesystem tailer for all sources.
- `ConfigScanner`
  - Reads OpenClaw config/status and refreshes configured inventory.
- `ConfigPoller`
  - Background loop for config scanning.
- `Poller`
  - Background loop for file scanning.
- `TimelineHTTPRequestHandler`
  - Serves HTML pages, JSON APIs, and export routes.
- `TimelineHTTPServer`
  - Holds shared server state, scanners, and config scanners.

Key module-level constants:

- `APP_NAME`
- `DB_FILENAME`
- `DEFAULT_HOST`
- `DEFAULT_PORT`
- `POLL_INTERVAL_SECONDS`
- `CONFIG_SCAN_INTERVAL_SECONDS`
- `TRANSCRIPT_ROOT`
- `COMMANDS_LOG`
- `GATEWAY_LOG_GLOB`
- `AUDIT_EVENT_GLOB`
- `AUDIT_EVENTS_ROOT`
- `REALTIME_REFRESH_SECONDS`
- `REALTIME_MESSAGE_EVENT_TYPES`
- `REALTIME_NOISE_TEXTS`
- `REALTIME_CHAT_CHANNELS`
- `OPENCLAW_CONFIG_PATH`
- `DEFAULT_ACTIVE_SESSION_WINDOW_SECONDS`
- `MESSAGE_VIEW_EVENT_TYPES`

Key helper functions:

- Path / time / parsing:
  - `local_date_string`
  - `current_audit_event_path`
  - `list_audit_event_files`
  - `resolve_audit_event_file`
  - `decode_json_payload`
  - `audit_event_object`
  - `audit_raw_context`
  - `audit_raw_event`
  - `audit_session_key_parts`
- Channel/account normalization:
  - `display_channel_name`
  - `normalize_channel_key`
  - `normalize_associated_account_key`
  - `extract_weixin_direct_account_from_session_key`
  - `derive_associated_account_key`
- Rendering / preview:
  - `truncate_preview`
  - `compact_text`
  - `iso_from_ts`
  - `html` rendering helpers inside `TimelineHTTPRequestHandler`
- Scanner / ingest:
  - `parse_openclaw_provider_start_line`
  - `parse_openclaw_status_all`
  - `parse_openclaw_plugins_list`
  - `FileScanner._tail_file`
  - `FileScanner.scan_audit_events`
  - `FileScanner.scan_audit_event_file`
  - `FileScanner.scan_transcripts`
  - `FileScanner.scan_gateway_logs`
  - `FileScanner.scan_commands_log`
  - `FileScanner.scan_sessions_metadata`

## HTTP Routes

Important routes currently used:

- `/`
- `/accounts`
- `/account/<channel>/<account>`
- `/agents`
- `/session/<session>`
- `/alerts`
- `/configured-agents`
- `/configured-accounts`
- `/diagnostics`
- `/api/accounts`
- `/api/alerts`
- `/api/diagnostics`
- `/api/agent/<id>`
- `/api/session/<id>`
- `/export/accounts.json`
- `/export/agent/<id>.json`
- `/export/session/<id>.json`
- `/export/account/<channel>/<account>.json`

## Current UI Behavior

- Home page:
  - auto refreshes
  - supports a selected `audit_file`
  - plays a 3-beep sound when refresh detects more messages than the previous
    load
- Accounts page:
  - has an `audit_file` selector
  - links to the real account target, especially for Weixin
  - shows recent text snippets for each account
- Account detail page:
  - uses the selected audit file
  - retains the same message retrieval/filtering behavior as the home page

## Launch / Autostart

- Autostart is still enabled through LaunchAgent.
- `launchd/com.openclaw.agenttimeline.plist`
  - `RunAtLoad = true`
  - uses `scripts/openclaw_timeline_launchd.sh`
- `scripts/openclaw_timeline_launchd.sh`
  - sleeps for `OPENCLAW_TIMELINE_START_DELAY`
  - default delay is `60` seconds
  - then execs `openclaw_agent_timeline.py`

## Working Rules For Future Changes

- Do not change the homepage and account page retrieval rules unless the user
  explicitly asks.
- Keep Weixin account derivation special-cased.
- Keep account click targets on the account id, not the raw channel name.
- If adding new file-driven behavior, preserve the `audit_file` query param so
  page state remains stable across navigation.
- When editing UI, keep the current compact layout and avoid expanding vertical
  density unless requested.

## Practical Startup Advice

When you start a future session on this repo:

1. Read this file first.
2. Inspect `openclaw_agent_timeline.py` for the current implementation.
3. Use `rg -n` to locate the exact handlers or helpers before editing.
4. Preserve the stable rules above unless the user asks otherwise.
