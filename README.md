# QtoGitHub

OpenClaw timeline viewer and audit recorder workspace.

## What It Includes

- `openclaw_agent_timeline.py`: local HTTP viewer for timeline, sessions, accounts, alerts, and diagnostics
- `openclaw-audit-recorder/`: OpenClaw plugin that writes normalized audit events to JSONL
- `scripts/`: launchd helper scripts for starting and stopping the viewer
- `launchd/`: sample LaunchAgent plist
- `audit_events/`: local JSONL drop directory for audit event ingestion

## Main Capabilities

- ingest OpenClaw audit events, transcripts, gateway logs, commands logs, and config state
- cache normalized events in SQLite for fast querying
- render HTML and JSON views for accounts, sessions, agents, alerts, and diagnostics
- record OpenClaw hook events into daily JSONL files

## Local Run

Run the timeline viewer from the repository root:

```bash
python3 openclaw_agent_timeline.py
```

To point the viewer at the local audit event directory explicitly:

```bash
python3 openclaw_agent_timeline.py --audit-event-glob './audit_events/*.jsonl'
```

## Plugin

The audit recorder plugin lives in `openclaw-audit-recorder/`.

It writes normalized events to:

```text
./audit_events/YYYY-MM-DD.jsonl
```

## Repository Baseline

This repository also includes:

- community health files
- issue and pull request templates
- repository automation and markdown linting
- Dependabot for GitHub Actions updates
