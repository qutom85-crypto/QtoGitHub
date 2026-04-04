#!/usr/bin/env python3
from __future__ import annotations

import argparse
from collections import defaultdict
import glob
import hashlib
import html
import json
import os
import signal
import re
import sqlite3
import subprocess
import threading
import time
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple
from urllib.parse import parse_qs, quote, unquote, urlsplit, urlencode


APP_NAME = "openclaw_agent_timeline"
DB_FILENAME = "openclaw_timeline.db"
REPO_ROOT = Path(__file__).resolve().parent
DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765
POLL_INTERVAL_SECONDS = 5.0
CONFIG_SCAN_INTERVAL_SECONDS = 60.0
TRANSCRIPT_ROOT = Path.home() / ".openclaw" / "agents"
COMMANDS_LOG = Path.home() / ".openclaw" / "logs" / "commands.log"
GATEWAY_LOG_GLOB = "/tmp/openclaw/openclaw-*.log"
AUDIT_EVENT_GLOB = "./audit_events/*.jsonl"
AUDIT_EVENTS_ROOT = REPO_ROOT / "audit_events"
REALTIME_REFRESH_SECONDS = 5
REALTIME_MESSAGE_EVENT_TYPES = ("message:transcribed", "message:sent")
REALTIME_NOISE_TEXTS = {"HEARTBEAT_OK"}
REALTIME_CHAT_CHANNELS = {"telegram", "discord", "weixin"}
OPENCLAW_CONFIG_PATH = Path.home() / ".openclaw" / "openclaw.json"
DEFAULT_ACTIVE_SESSION_WINDOW_SECONDS = 24 * 60 * 60
MESSAGE_VIEW_EVENT_TYPES = ("message:transcribed", "message:preprocessed", "message:sent")
LOG_TIME_PATTERNS = (
    re.compile(
        r"^\[?(?P<ts>\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:\.\d+)?)"
        r"(?P<tz>Z|[+-]\d\d:?\d\d)?\]?(?:\s+(?P<level>[A-Z]+))?\s*(?P<msg>.*)$"
    ),
    re.compile(
        r"^(?P<ts>\d{4}-\d\d-\d\d[ T]\d\d:\d\d:\d\d(?:\.\d+)?)"
        r"(?P<tz>Z|[+-]\d\d:?\d\d)?(?:\s+(?P<level>[A-Z]+))?\s*(?P<msg>.*)$"
    ),
)

CORE_EVENT_KEYS = {
    "id",
    "ts",
    "source",
    "agent_id",
    "session_id",
    "session_file",
    "channel_id",
    "account_id",
    "conversation_id",
    "provider_message_id",
    "peer",
    "session_key",
    "direction",
    "status",
    "level",
    "event_type",
    "role",
    "preview",
    "raw_json",
    "path",
    "extra_json",
    "line_no",
    "offset",
}

KNOWN_JSON_TEXT_KEYS = (
    "preview",
    "message",
    "content",
    "text",
    "body",
    "summary",
    "detail",
    "details",
    "prompt",
    "response",
    "output",
    "result",
    "value",
)

KNOWN_ROLE_KEYS = ("role", "speaker", "author", "actor")
KNOWN_TS_KEYS = (
    "ts",
    "timestamp",
    "time",
    "time_ms",
    "timestamp_ms",
    "created",
    "created_at",
    "createdAt",
    "datetime",
    "date",
)
KNOWN_AGENT_KEYS = ("agent_id", "agentId", "agent", "agentName")
KNOWN_SESSION_KEYS = ("session_id", "sessionId", "session", "sessionName")
KNOWN_EVENT_TYPE_KEYS = ("type", "event_type", "eventType", "kind")
KNOWN_ID_KEYS = ("id", "_id", "event_id", "eventId", "message_id", "messageId")
KNOWN_AUDIT_KEYS = (
    "channel_id",
    "channelId",
    "account_id",
    "accountId",
    "conversation_id",
    "conversationId",
    "provider_message_id",
    "providerMessageId",
    "peer",
    "session_key",
    "sessionKey",
    "direction",
    "status",
    "level",
)
SENSITIVE_CONFIG_KEYS = {
    "token",
    "botToken",
    "access_token",
    "accessToken",
    "secret",
    "password",
    "api_key",
    "apiKey",
}


def expand_path(value: Any) -> Path:
    return Path(os.path.expanduser(str(value))).resolve()


def normalize_path(value: Any) -> Path:
    return expand_path(value)


def now_ts() -> float:
    return time.time()


def canonical_source(raw: str) -> str:
    value = (raw or "").strip()
    if value in {"gateway", "gateway_log"}:
        return "gateway_log"
    if value in {"commands", "commands_log"}:
        return "commands_log"
    if value == "audit_event":
        return "audit_event"
    if value in {"transcript", "session_meta"}:
        return value
    if not value:
        return ""
    return value


def source_aliases(value: Optional[str]) -> List[str]:
    if not value:
        return []
    source = canonical_source(value)
    if source == "gateway_log":
        return ["gateway_log", "gateway"]
    if source == "commands_log":
        return ["commands_log", "commands"]
    if source == "transcript":
        return ["transcript"]
    if source == "session_meta":
        return ["session_meta"]
    if source == "audit_event":
        return ["audit_event"]
    return [source]


def iso_from_ts(ts: Optional[float]) -> str:
    if not ts:
        return ""
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ts)))
    except Exception:
        return ""


def safe_float(value: Any) -> Optional[float]:
    if value is None:
        return None
    if isinstance(value, (int, float)):
        try:
            return float(value)
        except Exception:
            return None
    if isinstance(value, str):
        s = value.strip()
        if not s:
            return None
        # Prefer epoch seconds, but allow ISO-like strings to fall through.
        try:
            numeric = float(s)
            if numeric > 1e12:
                numeric /= 1000.0
            return numeric
        except Exception:
            pass
        try:
            # YYYY-MM-DDTHH:MM:SS(.ffffff)(Z|±HH:MM)
            cleaned = s.replace("Z", "+00:00")
            dt = datetime.fromisoformat(cleaned)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt.timestamp()
        except Exception:
            return None
    return None


def stable_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def compact_text(value: Any, limit: int = 240) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        text = value
    elif isinstance(value, (int, float, bool)):
        text = str(value)
    elif isinstance(value, dict):
        # Prefer obvious text fields first.
        for key in KNOWN_JSON_TEXT_KEYS:
            if key in value:
                text = compact_text(value.get(key), limit)
                if text:
                    return text[:limit]
        # Some transcript payloads store message content under nested fields.
        if "parts" in value and isinstance(value["parts"], list):
            parts = [compact_text(item, limit) for item in value["parts"]]
            text = " ".join(part for part in parts if part)
        elif "content" in value and isinstance(value["content"], list):
            parts = [compact_text(item, limit) for item in value["content"]]
            text = " ".join(part for part in parts if part)
        else:
            text = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    elif isinstance(value, list):
        parts = [compact_text(item, limit) for item in value]
        text = " ".join(part for part in parts if part)
    else:
        text = str(value)

    text = " ".join(text.split())
    return text[:limit]


def local_date_string(ts: Optional[float] = None) -> str:
    if ts is None:
        return time.strftime("%Y-%m-%d", time.localtime())
    return time.strftime("%Y-%m-%d", time.localtime(float(ts)))


def current_audit_event_path(ts: Optional[float] = None) -> Path:
    return AUDIT_EVENTS_ROOT / f"{local_date_string(ts)}.jsonl"


def list_audit_event_files() -> List[Path]:
    if not AUDIT_EVENTS_ROOT.exists():
        return []
    try:
        return sorted(
            AUDIT_EVENTS_ROOT.glob("*.jsonl"),
            key=lambda path: (path.stat().st_mtime if path.exists() else 0.0, path.name),
            reverse=True,
        )
    except Exception:
        return []


def latest_audit_event_file() -> Optional[Path]:
    files = list_audit_event_files()
    return files[0] if files else None


def resolve_audit_event_file(value: Any) -> Optional[Path]:
    text = first_nonempty(value)
    if not text:
        return None
    name = Path(unquote(str(text))).name
    if not name:
        return None
    if name.endswith(".jsonl") is False and re.fullmatch(r"\d{4}-\d{2}-\d{2}", name):
        name = f"{name}.jsonl"
    if not name.endswith(".jsonl"):
        return None
    candidate = AUDIT_EVENTS_ROOT / name
    try:
        resolved_root = AUDIT_EVENTS_ROOT.resolve()
        resolved_candidate = candidate.resolve()
    except Exception:
        return None
    if resolved_root not in resolved_candidate.parents and resolved_candidate != resolved_root:
        return None
    return candidate


def decode_json_payload(value: Any) -> Any:
    if isinstance(value, (dict, list)):
        return value
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    try:
        return json.loads(text)
    except Exception:
        return None


def audit_event_object(value: Any) -> Dict[str, Any]:
    decoded = decode_json_payload(value)
    if not isinstance(decoded, dict):
        return {}
    inner = decode_json_payload(decoded.get("raw_json"))
    if isinstance(inner, dict):
        return inner
    return decoded


def audit_raw_context(raw_json: Any) -> Dict[str, Any]:
    obj = audit_event_object(raw_json)
    ctx = obj.get("ctx")
    return ctx if isinstance(ctx, dict) else {}


def audit_raw_event(raw_json: Any) -> Dict[str, Any]:
    obj = audit_event_object(raw_json)
    event = obj.get("event")
    return event if isinstance(event, dict) else {}


def audit_session_key_parts(session_key: str) -> List[str]:
    text = (session_key or "").strip()
    if not text:
        return []
    return [part for part in text.split(":") if part]


def display_channel_name(channel_id: str) -> str:
    value = (channel_id or "").strip().lower()
    if value == "telegram":
        return "Telegram"
    if value in {"wechat", "weixin", "wx"}:
        return "微信"
    if value == "discord":
        return "Discord"
    if not value:
        return "unknown"
    return value[:1].upper() + value[1:]


def normalize_channel_key(value: Any) -> str:
    text = normalize_identifier(value)
    if not text:
        return ""
    if "telegram" in text:
        return "telegram"
    if "wechat" in text or "weixin" in text or text.endswith("wx") or text == "wx" or "openclaw-weixin" in text:
        return "weixin"
    if "discord" in text:
        return "discord"
    return text


def normalize_openclaw_agent_label(value: Any) -> str:
    text = normalize_identifier(value)
    if not text:
        return ""
    if text.startswith("@"):
        text = text[1:]
    lowered = text.lower()
    if lowered.startswith("qt"):
        lowered = lowered[2:]
    if lowered.endswith("bot"):
        lowered = lowered[:-3]
    lowered = lowered.strip("_- ")
    if lowered in {"", "bot", "qtbot", "tomqclawbot", "clawbot"}:
        return "main"
    return lowered or text.lower()


def parse_openclaw_provider_start_line(line: str) -> Tuple[str, str, str]:
    text = (line or "").strip()
    if "starting provider" not in text:
        return "", "", ""
    account_match = re.search(r"\[(?P<account>[^\]]+)\]\s+starting provider", text)
    agent_match = re.search(r"\(@(?P<label>[^)]+)\)", text)
    if not account_match or not agent_match:
        return "", "", ""
    account_id = normalize_identifier(account_match.group("account"))
    agent_id = normalize_openclaw_agent_label(agent_match.group("label"))
    if not account_id or not agent_id:
        return "", "", ""
    channel_match = re.search(r"gateway/channels/(?P<channel>telegram|discord|weixin|wechat|wx)", text, re.IGNORECASE)
    channel_id = normalize_channel_key(channel_match.group("channel") if channel_match else "")
    if account_id in {"default", "bot1"}:
        agent_id = "main"
    if account_id == "default" and not channel_id:
        channel_id = "telegram"
    if account_id == "default" and channel_id == "discord":
        agent_id = "main"
    if account_id == "default" and channel_id == "telegram":
        agent_id = "main"
    return channel_id, account_id, agent_id


def session_key_agent_id(session_key: str) -> str:
    parts = audit_session_key_parts(session_key)
    if len(parts) >= 2 and parts[0] == "agent":
        return normalize_identifier(parts[1])
    return ""


def session_key_agent_prefix(session_key: str) -> str:
    parts = audit_session_key_parts(session_key)
    if len(parts) >= 3 and parts[0] == "agent":
        return f"agent:{normalize_identifier(parts[1])}:{normalize_channel_key(parts[2])}"
    return ""


def looks_like_noise_text(text: str) -> bool:
    normalized = " ".join((text or "").split()).strip()
    if not normalized:
        return True
    if normalized in REALTIME_NOISE_TEXTS:
        return True
    upper = normalized.upper()
    return upper.startswith("HEARTBEAT") or upper.startswith("SYSTEM ") or upper == "SYSTEM"


def extract_text_from_audit_payload(raw_json: Any) -> str:
    obj = audit_event_object(raw_json)
    if not obj:
        return ""
    event = obj.get("event")
    if isinstance(event, dict):
        for key in ("preview", "text", "content", "message", "body", "summary", "result", "output"):
            value = event.get(key)
            if isinstance(value, list):
                parts = [compact_text(item) for item in value]
                text = " ".join(part for part in parts if part)
            else:
                text = compact_text(value)
            if text:
                return text
        text = compact_text(event)
        if text:
            return text
    for key in ("preview", "text", "content", "message", "body", "summary", "result", "output"):
        text = compact_text(obj.get(key))
        if text:
            return text
    return compact_text(obj)


def infer_agent_from_payload(raw_json: Any, session_key: str = "") -> str:
    obj = audit_event_object(raw_json)
    ctx = audit_raw_context(raw_json)
    agent = first_nonempty(
        obj.get("agent_id"),
        obj.get("agentId"),
        ctx.get("agentId"),
        ctx.get("agent_id"),
    )
    if agent:
        return str(agent).strip()
    parts = audit_session_key_parts(first_nonempty(session_key, ctx.get("sessionKey"), ctx.get("session_key"), obj.get("session_key"), obj.get("sessionKey")))
    if len(parts) >= 2 and parts[0] == "agent":
        return parts[1]
    return ""


def infer_channel_from_payload(raw_json: Any, fallback: str = "") -> str:
    obj = audit_event_object(raw_json)
    ctx = audit_raw_context(raw_json)
    channel = first_nonempty(
        obj.get("channel_id"),
        obj.get("channelId"),
        ctx.get("channelId"),
        ctx.get("channel_id"),
        ctx.get("surface"),
    )
    if channel:
        lowered = str(channel).strip().lower()
        if "telegram" in lowered:
            return "telegram"
        if "wechat" in lowered or "weixin" in lowered or "wx" in lowered:
            return "weixin"
        if "discord" in lowered:
            return "discord"
        return lowered
    session_key = first_nonempty(ctx.get("sessionKey"), ctx.get("session_key"), obj.get("session_key"), obj.get("sessionKey"), fallback)
    parts = audit_session_key_parts(session_key)
    for token in parts:
        lowered = token.lower()
        if "telegram" in lowered:
            return "telegram"
        if "wechat" in lowered or "weixin" in lowered or "wx" in lowered:
            return "weixin"
        if "discord" in lowered:
            return "discord"
    return ""


def is_realtime_chat_channel(channel_id: Any) -> bool:
    return normalize_channel_key(channel_id) in REALTIME_CHAT_CHANNELS


def infer_peer_from_payload(raw_json: Any, fallback: str = "") -> str:
    obj = audit_event_object(raw_json)
    ctx = audit_raw_context(raw_json)
    event = audit_raw_event(raw_json)
    peer = first_nonempty(
        obj.get("peer"),
        ctx.get("conversationId"),
        ctx.get("conversation_id"),
        event.get("from"),
        event.get("to"),
    )
    if peer:
        return str(peer).strip()
    session_key = first_nonempty(ctx.get("sessionKey"), ctx.get("session_key"), obj.get("session_key"), obj.get("sessionKey"), fallback)
    parts = audit_session_key_parts(session_key)
    if parts:
        tail = parts[-1]
        channel = infer_channel_from_payload(raw_json, fallback=session_key)
        if channel and tail:
            return f"{channel}:{tail}"
        return tail
    return ""


def infer_account_from_payload(raw_json: Any, fallback: str = "") -> str:
    obj = audit_event_object(raw_json)
    ctx = audit_raw_context(raw_json)
    account = first_nonempty(
        obj.get("account_id"),
        obj.get("accountId"),
        ctx.get("accountId"),
        ctx.get("account_id"),
    )
    if account:
        return str(account).strip()
    return (fallback or "").strip()


def normalize_associated_account_key(value: Any) -> str:
    text = first_nonempty(value)
    if not text:
        return ""
    lowered = text.strip()
    if ":" in lowered:
        lowered = lowered.split(":")[-1]
    return lowered.strip().lower()


def extract_weixin_direct_account_from_session_key(session_key: Any) -> str:
    text = first_nonempty(session_key)
    if not text:
        return ""
    prefix = "agent:chatbot:openclaw-weixin:direct:"
    if text.startswith(prefix):
        return normalize_associated_account_key(text[len(prefix) :])
    parts = audit_session_key_parts(text)
    if len(parts) >= 5 and parts[0] == "agent" and normalize_channel_key(parts[2]) == "weixin" and parts[3] == "direct":
        return normalize_associated_account_key(":".join(parts[4:]))
    return ""


def derive_associated_account_key(raw_json: Any, fallback: str = "") -> str:
    obj = audit_event_object(raw_json)
    ctx = audit_raw_context(raw_json)
    event = audit_raw_event(raw_json)
    channel_id = normalize_channel_key(
        first_nonempty(
            ctx.get("channelId"),
            ctx.get("channel_id"),
            obj.get("channel_id"),
            obj.get("channelId"),
        )
    )
    session_key = first_nonempty(
        ctx.get("sessionKey"),
        ctx.get("session_key"),
        obj.get("session_key"),
        obj.get("sessionKey"),
        fallback,
    )
    conversation_id = first_nonempty(
        ctx.get("conversationId"),
        ctx.get("conversation_id"),
        obj.get("conversation_id"),
        obj.get("conversationId"),
    )
    account_id = first_nonempty(
        ctx.get("accountId"),
        ctx.get("account_id"),
        obj.get("account_id"),
        obj.get("accountId"),
    )
    peer = first_nonempty(
        obj.get("peer"),
        event.get("from"),
        event.get("to"),
    )
    direction = first_nonempty(
        obj.get("direction"),
        ctx.get("direction"),
    ).strip().lower()
    weixin_direct_account = extract_weixin_direct_account_from_session_key(session_key)
    if channel_id == "weixin":
        if direction == "in":
            candidates = (peer, account_id, weixin_direct_account, conversation_id, session_key, fallback)
        elif direction == "out":
            candidates = (weixin_direct_account, peer, account_id, conversation_id, session_key, fallback)
        else:
            candidates = (weixin_direct_account, peer, account_id, conversation_id, session_key, fallback)
    elif channel_id == "telegram":
        candidates = (account_id, conversation_id, session_key, fallback)
    elif channel_id == "discord":
        candidates = (account_id, conversation_id, session_key, fallback)
    else:
        candidates = (conversation_id, account_id, session_key, fallback)
    for candidate in candidates:
        key = normalize_associated_account_key(candidate)
        if key:
            return key
    return ""


def truncate_preview(text: str, limit: int = 360) -> str:
    value = " ".join((text or "").split())
    if len(value) <= limit:
        return value
    return value[: limit - 1].rstrip() + "…"


def pick_first(d: Dict[str, Any], keys: Iterable[str]) -> Any:
    for key in keys:
        if key in d and d.get(key) not in (None, ""):
            return d.get(key)
    return None


def deep_find_first_value(value: Any, keys: Iterable[str], depth: int = 2) -> Any:
    if depth < 0:
        return None
    if isinstance(value, dict):
        found = pick_first(value, keys)
        if found not in (None, ""):
            return found
        for item in value.values():
            found = deep_find_first_value(item, keys, depth - 1)
            if found not in (None, ""):
                return found
    elif isinstance(value, list):
        for item in value:
            found = deep_find_first_value(item, keys, depth - 1)
            if found not in (None, ""):
                return found
    return None


def parse_text_log_line(line: str) -> Tuple[Optional[float], str, str]:
    text = line.strip()
    for pattern in LOG_TIME_PATTERNS:
        match = pattern.match(text)
        if not match:
            continue
        ts_text = (match.group("ts") or "") + (match.group("tz") or "")
        ts = safe_float(ts_text) or safe_float(match.group("ts"))
        level = (match.group("level") or "").lower()
        message = (match.group("msg") or "").strip()
        return ts, level, message
    return None, "", text


def first_nonempty(*values: Any) -> str:
    for value in values:
        if value is None:
            continue
        text = str(value).strip()
        if text:
            return text
    return ""


def boolish(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if value is None:
        return False
    if isinstance(value, (int, float)):
        return value != 0
    text = str(value).strip().lower()
    return text in {"1", "true", "yes", "y", "on", "ok", "loaded", "running", "enabled", "present", "active"}


def json_compact(value: Any) -> str:
    try:
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    except Exception:
        return json.dumps(str(value), ensure_ascii=False, separators=(",", ":"))


def redact_sensitive_config(value: Any) -> Any:
    if isinstance(value, dict):
        redacted: Dict[str, Any] = {}
        for key, item in value.items():
            if key in SENSITIVE_CONFIG_KEYS:
                redacted[key] = "[redacted]"
            else:
                redacted[key] = redact_sensitive_config(item)
        return redacted
    if isinstance(value, list):
        return [redact_sensitive_config(item) for item in value]
    if isinstance(value, str):
        if re.match(r"^\d{6,}:[A-Za-z0-9_\-]{20,}$", value):
            return "[redacted]"
    return value


def parse_table_cells(line: str) -> List[str]:
    parts = [part.strip() for part in line.split("│")]
    if len(parts) < 3:
        return []
    # Rows are rendered as "│ col1 │ col2 │ ... │". Continuation lines often
    # have empty leading cells; ignore those to avoid treating wrapped text as
    # a fresh record.
    if len(parts) > 1 and not parts[1]:
        return []
    cells = [part for part in parts[1:-1] if part is not None]
    return cells


def parse_label_name_pair(value: str) -> Tuple[str, str]:
    text = (value or "").strip()
    if not text:
        return "", ""
    match = re.match(r"^(?P<id>[^()]+?)(?:\s*\((?P<name>[^)]+)\))?$", text)
    if not match:
        return text, ""
    return (match.group("id") or "").strip(), (match.group("name") or "").strip()


def normalize_identifier(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def parse_status_enabled(value: Any) -> bool:
    text = str(value or "").strip().upper()
    return text in {"ON", "OK", "YES", "TRUE", "ENABLED", "LOADED", "RUNNING"}


STATUS_FILTER_CHOICES = {"active", "inactive", "orphan", "disabled", "not_loaded", "not_running"}
STATUS_FILTER_ORDER = ("", "active", "inactive", "orphan", "disabled", "not_loaded", "not_running")
STATUS_FILTER_LABELS = {
    "": "any",
    "active": "configured and active",
    "inactive": "configured but inactive",
    "orphan": "active but not found in config",
    "disabled": "disabled",
    "not_loaded": "not loaded",
    "not_running": "not running",
}


def inventory_status_tags(item: Dict[str, Any]) -> List[str]:
    configured = boolish(item.get("configured"))
    enabled = boolish(item.get("enabled"))
    loaded = boolish(item.get("loaded"))
    running = boolish(item.get("running"))
    active = int(item.get("event_count") or 0) > 0
    tags: List[str] = []
    if configured:
        tags.append("configured")
    if active:
        tags.append("active")
    else:
        tags.append("inactive")
    if enabled:
        tags.append("enabled")
    else:
        tags.append("disabled")
    if loaded:
        tags.append("loaded")
    else:
        tags.append("not_loaded")
    if running:
        tags.append("running")
    else:
        tags.append("not_running")
    if not configured and active:
        tags.append("orphan")
    return tags


def inventory_display_status(item: Dict[str, Any]) -> str:
    configured = boolish(item.get("configured"))
    enabled = boolish(item.get("enabled"))
    loaded = boolish(item.get("loaded"))
    running = boolish(item.get("running"))
    active = int(item.get("event_count") or 0) > 0

    if configured and not enabled:
        return "disabled"
    if configured and not loaded:
        return "not loaded"
    if configured and not running:
        return "not running"
    if configured and active:
        return "configured and active"
    if configured and not active:
        return "configured but inactive"
    if not configured and active:
        return "active but not found in config"
    return "unknown"


def inventory_summary_bucket(item: Dict[str, Any]) -> str:
    status = inventory_display_status(item)
    if status in {"configured and active", "configured but inactive", "active but not found in config", "disabled"}:
        return status
    return status


def inventory_status_matches(item: Dict[str, Any], wanted: Optional[str]) -> bool:
    needle = (wanted or "").strip().lower()
    if not needle:
        return True
    display = inventory_display_status(item).lower()
    tags = {tag.lower() for tag in inventory_status_tags(item)}
    aliases = {
        "active": {"configured and active", "active"},
        "inactive": {"configured but inactive", "inactive"},
        "orphan": {"active but not found in config", "orphan"},
        "disabled": {"disabled"},
        "not_loaded": {"not loaded", "not_loaded"},
        "not_running": {"not running", "not_running"},
    }
    if needle in aliases:
        return display in aliases[needle] or needle in tags
    return needle in display or needle in tags


def inventory_status_info(item: Dict[str, Any]) -> Tuple[str, List[str], str]:
    display = inventory_display_status(item)
    tags = inventory_status_tags(item)
    slug = re.sub(r"[^a-z0-9]+", "-", display.lower()).strip("-") or "unknown"
    return display, tags, slug


def command_output_text(args: List[str], timeout: float = 20.0) -> str:
    try:
        completed = subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)
    except Exception:
        return ""
    return (completed.stdout or "") + ("\n" + completed.stderr if completed.stderr else "")


def parse_openclaw_plugins_list(text: str) -> Dict[str, Dict[str, Any]]:
    plugins: Dict[str, Dict[str, Any]] = {}
    recorder_line = ""
    for line in text.splitlines():
        if "openclaw-audit-recorder" in line:
            recorder_line = line.strip()
    if recorder_line or "openclaw-audit-recorder" in text:
        plugins["openclaw-audit-recorder"] = {
            "loaded": "openclaw-audit-recorder" in text and "loaded" in text.lower(),
            "line": recorder_line or text.strip().splitlines()[0] if text.strip() else "",
        }
    return plugins


def parse_openclaw_status_all(text: str) -> Dict[str, Any]:
    sections: Dict[str, Any] = {
        "channels": {},
        "agents": {},
        "accounts": {},
        "plugins": {},
        "overview": {},
    }
    lines = text.splitlines()
    current = ""
    table_mode = ""
    for raw_line in lines:
        line = raw_line.rstrip("\n\r")
        stripped = line.strip()
        if not stripped:
            continue
        if stripped in {"Overview", "Channels", "Telegram accounts", "Discord accounts", "openclaw-weixin accounts", "Agents"}:
            current = stripped
            table_mode = stripped
            continue
        if current == "Overview" and "│" in line:
            cells = parse_table_cells(line)
            if len(cells) >= 2 and cells[0] not in {"Item", "Gateway", "Channel", "Config", "Dashboard"}:
                sections["overview"][cells[0]] = cells[1]
            continue
        if current == "Channels" and "│" in line:
            cells = parse_table_cells(line)
            if len(cells) >= 4 and cells[0] != "Channel":
                channel_id = cells[0].strip().lower().replace(" ", "-")
                sections["channels"][channel_id] = {
                    "channel_id": channel_id,
                    "enabled": parse_status_enabled(cells[1]),
                    "state": cells[2].strip(),
                    "detail": cells[3].strip(),
                }
            continue
        if current in {"Telegram accounts", "Discord accounts", "openclaw-weixin accounts"} and "│" in line:
            cells = parse_table_cells(line)
            if len(cells) >= 3 and cells[0] not in {"Account", "Status", "Notes"}:
                account_id, account_name = parse_label_name_pair(cells[0])
                channel_id = (
                    "telegram"
                    if current == "Telegram accounts"
                    else "discord"
                    if current == "Discord accounts"
                    else "openclaw-weixin"
                )
                channel_accounts = sections["accounts"].setdefault(channel_id, {})
                channel_accounts[account_id] = {
                    "channel_id": channel_id,
                    "account_id": account_id,
                    "account_name": account_name or account_id,
                    "status": cells[1].strip(),
                    "notes": cells[2].strip(),
                    "enabled": parse_status_enabled(cells[1]),
                }
            continue
        if current == "Agents" and "│" in line:
            cells = parse_table_cells(line)
            if len(cells) >= 5 and cells[0] not in {"Agent", "Bootstrap file", "Sessions", "Active", "Store"}:
                label_id, label_name = parse_label_name_pair(cells[0])
                agent_id = label_id or label_name
                sections["agents"][agent_id] = {
                    "agent_id": agent_id,
                    "agent_name": label_name or agent_id,
                    "bootstrap_file": cells[1].strip(),
                    "sessions": cells[2].strip(),
                    "active": cells[3].strip(),
                    "store": cells[4].strip(),
                    "loaded": cells[1].strip().upper() == "PRESENT",
                    "running": cells[3].strip() not in {"", "-", "ABSENT"},
                }
            continue
    # Best-effort top-level notes from overview if present.
    if "Config" in sections["overview"]:
        sections["config_path"] = sections["overview"].get("Config", "")
    if "Gateway" in sections["overview"]:
        sections["gateway_target"] = sections["overview"].get("Gateway", "")
    if "Gateway service" in sections["overview"]:
        sections["gateway_service"] = sections["overview"].get("Gateway service", "")
    return sections


def extract_audit_fields(obj: Dict[str, Any]) -> Dict[str, str]:
    return {
        "channel_id": first_nonempty(
            obj.get("channel_id"),
            obj.get("channelId"),
            deep_find_first_value(obj, ("channel_id", "channelId"), depth=3),
        ),
        "account_id": first_nonempty(
            obj.get("account_id"),
            obj.get("accountId"),
            deep_find_first_value(obj, ("account_id", "accountId"), depth=3),
        ),
        "conversation_id": first_nonempty(
            obj.get("conversation_id"),
            obj.get("conversationId"),
            deep_find_first_value(obj, ("conversation_id", "conversationId"), depth=3),
        ),
        "provider_message_id": first_nonempty(
            obj.get("provider_message_id"),
            obj.get("providerMessageId"),
            deep_find_first_value(obj, ("provider_message_id", "providerMessageId"), depth=3),
        ),
        "peer": first_nonempty(obj.get("peer"), deep_find_first_value(obj, ("peer",), depth=3)),
        "session_key": first_nonempty(
            obj.get("session_key"),
            obj.get("sessionKey"),
            deep_find_first_value(obj, ("session_key", "sessionKey"), depth=3),
        ),
        "direction": first_nonempty(
            obj.get("direction"),
            deep_find_first_value(obj, ("direction",), depth=3),
        ),
        "status": first_nonempty(obj.get("status"), deep_find_first_value(obj, ("status",), depth=3)),
        "level": first_nonempty(obj.get("level"), obj.get("severity"), obj.get("log_level"), deep_find_first_value(obj, ("level",), depth=3)),
    }


def normalize_agent_id(raw: Any) -> str:
    if raw is None:
        return ""
    text = str(raw).strip()
    return text


def normalize_session_id(raw: Any, fallback: str = "") -> str:
    if raw is None:
        return fallback
    text = str(raw).strip()
    return text or fallback


def decode_possible_json_line(line: str) -> Tuple[Optional[Any], bool]:
    text = line.strip()
    if not text:
        return None, False
    try:
        return json.loads(text), True
    except Exception:
        return None, False


def split_preview_from_obj(obj: Any) -> Tuple[str, Dict[str, Any]]:
    if not isinstance(obj, dict):
        return compact_text(obj), {}
    preview = compact_text(obj)
    for key in KNOWN_JSON_TEXT_KEYS:
        if key in obj:
            preview = compact_text(obj.get(key))
            if preview:
                break
    extras = {k: v for k, v in obj.items() if k not in CORE_EVENT_KEYS}
    return preview, extras


def extract_text_from_transcript_obj(obj: Dict[str, Any]) -> Tuple[str, str, str, str, str, Dict[str, Any]]:
    event_type = str(pick_first(obj, KNOWN_EVENT_TYPE_KEYS) or "unknown")
    role = str(pick_first(obj, KNOWN_ROLE_KEYS) or "")
    event_id = str(pick_first(obj, KNOWN_ID_KEYS) or "")
    parent_id = str(obj.get("parentId") or obj.get("parent_id") or obj.get("parent") or "")
    ts = deep_find_first_value(obj, KNOWN_TS_KEYS, depth=3)
    ts_text = ""
    ts_float = safe_float(ts)
    if ts_float is not None:
        ts_text = iso_from_ts(ts_float)
    elif isinstance(ts, str):
        ts_text = ts

    preview = ""
    extras = {k: v for k, v in obj.items()}

    if event_type in {"message", "custom_message", "custom", "compaction", "branch_summary"}:
        for key in KNOWN_JSON_TEXT_KEYS:
            if key in obj:
                preview = truncate_preview(compact_text(obj.get(key)))
                if preview:
                    break
        if not preview and "message" in obj and isinstance(obj["message"], dict):
            preview = truncate_preview(compact_text(obj["message"]))
        if not preview and "content" in obj:
            preview = truncate_preview(compact_text(obj["content"]))
        if not preview and "summary" in obj:
            preview = truncate_preview(compact_text(obj["summary"]))
    else:
        preview = truncate_preview(compact_text(obj))

    extras["parent_id"] = parent_id
    return event_type, role, event_id, parent_id, preview, extras, ts_text


def extract_text_from_log_obj(obj: Dict[str, Any]) -> Tuple[str, str, str, Dict[str, Any]]:
    event_type = str(pick_first(obj, KNOWN_EVENT_TYPE_KEYS) or "log")
    message = ""
    for key in ("message", "msg", "text", "content", "body", "event", "line"):
        if key in obj:
            message = compact_text(obj.get(key))
            if message:
                break
    if not message:
        message = compact_text(obj)
    level = str(obj.get("level") or obj.get("severity") or obj.get("log_level") or "")
    extras = {k: v for k, v in obj.items() if k not in {"message", "msg", "text", "content", "body"}}
    return event_type, level, message, extras


@dataclass
class EventRecord:
    id: str
    ts: float
    source: str
    agent_id: str = ""
    session_id: str = ""
    session_file: str = ""
    channel_id: str = ""
    account_id: str = ""
    conversation_id: str = ""
    provider_message_id: str = ""
    peer: str = ""
    session_key: str = ""
    direction: str = ""
    status: str = ""
    level: str = ""
    event_type: str = "unknown"
    role: str = ""
    preview: str = ""
    raw_json: str = ""
    path: str = ""
    extra_json: str = ""
    line_no: int = 0
    offset: int = 0

    def to_row(self) -> Dict[str, Any]:
        return asdict(self)


class TimelineDB:
    def __init__(self, db_path: Path):
        self.db_path = db_path
        self.lock = threading.Lock()
        self.conn = sqlite3.connect(str(db_path), check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.conn.execute("PRAGMA temp_store=MEMORY")
        self._init_schema()

    def _init_schema(self) -> None:
        with self.lock:
            self.conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id TEXT PRIMARY KEY,
                    dedupe_key TEXT UNIQUE,
                    ts REAL,
                    source TEXT,
                    agent_id TEXT,
                    session_id TEXT,
                    session_file TEXT,
                    channel_id TEXT,
                    account_id TEXT,
                    conversation_id TEXT,
                    provider_message_id TEXT,
                    peer TEXT,
                    session_key TEXT,
                    direction TEXT,
                    status TEXT,
                    level TEXT,
                    event_type TEXT,
                    role TEXT,
                    preview TEXT,
                    raw_json TEXT,
                    path TEXT,
                    extra_json TEXT,
                    line_no INTEGER,
                    offset INTEGER,
                    created_at REAL DEFAULT (strftime('%s','now'))
                );

                CREATE TABLE IF NOT EXISTS file_state (
                    path TEXT PRIMARY KEY,
                    kind TEXT,
                    offset INTEGER NOT NULL DEFAULT 0,
                    line_no INTEGER NOT NULL DEFAULT 0,
                    inode INTEGER NOT NULL DEFAULT 0,
                    size INTEGER NOT NULL DEFAULT 0,
                    mtime REAL NOT NULL DEFAULT 0,
                    updated_at REAL NOT NULL DEFAULT 0
                );
                CREATE INDEX IF NOT EXISTS idx_file_state_kind ON file_state(kind);

                CREATE TABLE IF NOT EXISTS configured_agents (
                    agent_id TEXT PRIMARY KEY,
                    agent_name TEXT,
                    configured INTEGER NOT NULL DEFAULT 0,
                    enabled INTEGER NOT NULL DEFAULT 0,
                    loaded INTEGER NOT NULL DEFAULT 0,
                    running INTEGER NOT NULL DEFAULT 0,
                    source_config TEXT,
                    last_config_scan_at REAL NOT NULL DEFAULT 0
                );

                CREATE TABLE IF NOT EXISTS configured_accounts (
                    channel_id TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    account_name TEXT,
                    bound_agent_id TEXT,
                    configured INTEGER NOT NULL DEFAULT 0,
                    enabled INTEGER NOT NULL DEFAULT 0,
                    loaded INTEGER NOT NULL DEFAULT 0,
                    running INTEGER NOT NULL DEFAULT 0,
                    source_config TEXT,
                    last_config_scan_at REAL NOT NULL DEFAULT 0,
                    PRIMARY KEY (channel_id, account_id)
                );
                CREATE INDEX IF NOT EXISTS idx_configured_accounts_agent ON configured_accounts(bound_agent_id);
                CREATE INDEX IF NOT EXISTS idx_configured_accounts_channel ON configured_accounts(channel_id, account_id);
                CREATE INDEX IF NOT EXISTS idx_configured_agents_state ON configured_agents(configured, enabled, loaded, running);

                CREATE TABLE IF NOT EXISTS runtime_account_bindings (
                    channel_id TEXT NOT NULL,
                    account_id TEXT NOT NULL,
                    account_name TEXT,
                    bound_agent_id TEXT,
                    source TEXT,
                    updated_at REAL NOT NULL DEFAULT 0,
                    PRIMARY KEY (channel_id, account_id)
                );
                CREATE INDEX IF NOT EXISTS idx_runtime_account_bindings_agent ON runtime_account_bindings(bound_agent_id);
                CREATE INDEX IF NOT EXISTS idx_runtime_account_bindings_updated ON runtime_account_bindings(updated_at);
                """
            )
            self._migrate_event_columns()
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_agent_ts ON events(agent_id, ts DESC)")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_session_ts ON events(session_id, ts DESC)")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_source_ts ON events(source, ts DESC)")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC)")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_account_ts ON events(account_id, ts DESC)")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_channel_ts ON events(channel_id, ts DESC)")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_conversation ON events(conversation_id)")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_configured_accounts_agent ON configured_accounts(bound_agent_id)")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_configured_accounts_channel ON configured_accounts(channel_id, account_id)")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_configured_agents_state ON configured_agents(configured, enabled, loaded, running)")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_runtime_account_bindings_agent ON runtime_account_bindings(bound_agent_id)")
            self.conn.execute("CREATE INDEX IF NOT EXISTS idx_runtime_account_bindings_updated ON runtime_account_bindings(updated_at)")
            self.conn.commit()

    def _migrate_event_columns(self) -> None:
        existing = set()
        cur = self.conn.execute("PRAGMA table_info(events)")
        for row in cur.fetchall():
            existing.add(row[1])
        desired = [
            ("channel_id", "TEXT"),
            ("account_id", "TEXT"),
            ("conversation_id", "TEXT"),
            ("provider_message_id", "TEXT"),
            ("peer", "TEXT"),
            ("session_key", "TEXT"),
            ("direction", "TEXT"),
            ("status", "TEXT"),
            ("level", "TEXT"),
        ]
        for column, typ in desired:
            if column not in existing:
                self.conn.execute(f"ALTER TABLE events ADD COLUMN {column} {typ}")
        # Best-effort index refresh for old databases.
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_agent_ts ON events(agent_id, ts DESC)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_session_ts ON events(session_id, ts DESC)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_source_ts ON events(source, ts DESC)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts DESC)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_account_ts ON events(account_id, ts DESC)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_channel_ts ON events(channel_id, ts DESC)")
        self.conn.execute("CREATE INDEX IF NOT EXISTS idx_events_conversation ON events(conversation_id)")

    def clear(self) -> None:
        with self.lock:
            self.conn.execute("DELETE FROM events")
            self.conn.execute("DELETE FROM file_state")
            self.conn.execute("DELETE FROM configured_agents")
            self.conn.execute("DELETE FROM configured_accounts")
            self.conn.execute("DELETE FROM runtime_account_bindings")
            self.conn.commit()

    def vacuum(self) -> None:
        with self.lock:
            self.conn.execute("VACUUM")
            self.conn.commit()

    def event_source_counts(self) -> Dict[str, int]:
        with self.lock:
            row = self.conn.execute(
                """
                SELECT
                    COUNT(*) AS total_events,
                    SUM(CASE WHEN source = 'transcript' THEN 1 ELSE 0 END) AS transcript_events,
                    SUM(CASE WHEN source IN ('gateway', 'gateway_log') THEN 1 ELSE 0 END) AS gateway_events,
                    SUM(CASE WHEN source IN ('commands', 'commands_log') THEN 1 ELSE 0 END) AS commands_events,
                    SUM(CASE WHEN source = 'audit_event' THEN 1 ELSE 0 END) AS audit_events,
                    SUM(CASE WHEN source NOT IN ('transcript', 'gateway', 'gateway_log', 'commands', 'commands_log', 'audit_event') THEN 1 ELSE 0 END) AS other_events,
                    SUM(CASE WHEN NOT (source = 'audit_event' AND event_type IN ('message:transcribed', 'message:preprocessed', 'message:sent')) THEN 1 ELSE 0 END) AS non_message_events
                FROM events
                """
            ).fetchone()
        return dict(row) if row else {}

    def delete_events_by_sources(self, sources: Iterable[str]) -> int:
        aliases = sorted({alias for source in sources for alias in source_aliases(source)})
        if not aliases:
            return 0
        placeholders = ",".join("?" for _ in aliases)
        with self.lock:
            row = self.conn.execute(f"SELECT COUNT(*) AS n FROM events WHERE source IN ({placeholders})", aliases).fetchone()
            deleted = int(row["n"] if row else 0)
            self.conn.execute(f"DELETE FROM events WHERE source IN ({placeholders})", aliases)
            self.conn.commit()
        return deleted

    def delete_events_not_audit(self) -> int:
        with self.lock:
            row = self.conn.execute("SELECT COUNT(*) AS n FROM events WHERE source != 'audit_event'").fetchone()
            deleted = int(row["n"] if row else 0)
            self.conn.execute("DELETE FROM events WHERE source != 'audit_event'")
            self.conn.commit()
        return deleted

    def delete_all_events(self) -> int:
        with self.lock:
            row = self.conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()
            deleted = int(row["n"] if row else 0)
            self.conn.execute("DELETE FROM events")
            self.conn.commit()
        return deleted

    def delete_file_state_kinds(self, kinds: Iterable[str]) -> int:
        kinds = [str(kind) for kind in kinds if str(kind).strip()]
        if not kinds:
            return 0
        placeholders = ",".join("?" for _ in kinds)
        with self.lock:
            row = self.conn.execute(f"SELECT COUNT(*) AS n FROM file_state WHERE kind IN ({placeholders})", kinds).fetchone()
            deleted = int(row["n"] if row else 0)
            self.conn.execute(f"DELETE FROM file_state WHERE kind IN ({placeholders})", kinds)
            self.conn.commit()
        return deleted

    def close(self) -> None:
        with self.lock:
            self.conn.close()

    def upsert_event(self, event: EventRecord) -> bool:
        row = event.to_row()
        dedupe_key = row["id"]
        with self.lock:
            cur = self.conn.execute(
                """
                INSERT OR IGNORE INTO events
                (id, dedupe_key, ts, source, agent_id, session_id, session_file,
                 channel_id, account_id, conversation_id, provider_message_id, peer,
                 session_key, direction, status, level,
                 event_type, role, preview, raw_json, path, extra_json, line_no, offset)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    row["id"],
                    dedupe_key,
                    row["ts"],
                    row["source"],
                    row["agent_id"],
                    row["session_id"],
                    row["session_file"],
                    row["channel_id"],
                    row["account_id"],
                    row["conversation_id"],
                    row["provider_message_id"],
                    row["peer"],
                    row["session_key"],
                    row["direction"],
                    row["status"],
                    row["level"],
                    row["event_type"],
                    row["role"],
                    row["preview"],
                    row["raw_json"],
                    row["path"],
                    row["extra_json"],
                    row["line_no"],
                    row["offset"],
                ),
            )
            self.conn.commit()
            return cur.rowcount > 0

    def replace_runtime_account_bindings(self, bindings: List[Dict[str, Any]]) -> None:
        with self.lock:
            self.conn.execute("DELETE FROM runtime_account_bindings")
            if bindings:
                self.conn.executemany(
                    """
                    INSERT INTO runtime_account_bindings
                    (channel_id, account_id, account_name, bound_agent_id, source, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            row.get("channel_id", ""),
                            row.get("account_id", ""),
                            row.get("account_name", ""),
                            row.get("bound_agent_id", ""),
                            row.get("source", ""),
                            float(row.get("updated_at") or 0.0),
                        )
                        for row in bindings
                    ],
                )
            self.conn.commit()

    def get_runtime_account_binding_map(self) -> Dict[Tuple[str, str], str]:
        with self.lock:
            rows = self.conn.execute(
                """
                SELECT channel_id, account_id, bound_agent_id
                FROM runtime_account_bindings
                WHERE NULLIF(bound_agent_id, '') IS NOT NULL
                """
            ).fetchall()
        out: Dict[Tuple[str, str], str] = {}
        for row in rows:
            channel_id = normalize_channel_key(row["channel_id"] or "")
            account_id = normalize_associated_account_key(row["account_id"] or "")
            bound_agent_id = normalize_identifier(row["bound_agent_id"] or "")
            if channel_id and account_id and bound_agent_id:
                out[(channel_id, account_id)] = bound_agent_id
        return out

    def update_file_state(self, path: str, kind: str, offset: int, line_no: int, stat_obj: os.stat_result) -> None:
        with self.lock:
            self.conn.execute(
                """
                INSERT INTO file_state(path, kind, offset, line_no, inode, size, mtime, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(path) DO UPDATE SET
                    kind=excluded.kind,
                    offset=excluded.offset,
                    line_no=excluded.line_no,
                    inode=excluded.inode,
                    size=excluded.size,
                    mtime=excluded.mtime,
                    updated_at=excluded.updated_at
                """,
                (
                    path,
                    kind,
                    offset,
                    line_no,
                    getattr(stat_obj, "st_ino", 0) or 0,
                    stat_obj.st_size,
                    stat_obj.st_mtime,
                    now_ts(),
                ),
            )
            self.conn.commit()

    def state_count(self) -> int:
        with self.lock:
            row = self.conn.execute("SELECT COUNT(*) AS n FROM file_state").fetchone()
        return int(row["n"] if row else 0)

    def tracked_path_count(self) -> int:
        with self.lock:
            row = self.conn.execute("SELECT COUNT(DISTINCT path) AS n FROM file_state").fetchone()
        return int(row["n"] if row else 0)

    def get_file_state(self, path: str) -> Optional[sqlite3.Row]:
        with self.lock:
            cur = self.conn.execute("SELECT * FROM file_state WHERE path = ?", (path,))
            row = cur.fetchone()
            return row

    def replace_configured_inventory(self, agents: List[Dict[str, Any]], accounts: List[Dict[str, Any]]) -> None:
        with self.lock:
            self.conn.execute("DELETE FROM configured_agents")
            self.conn.execute("DELETE FROM configured_accounts")
            if agents:
                self.conn.executemany(
                    """
                    INSERT INTO configured_agents
                    (agent_id, agent_name, configured, enabled, loaded, running, source_config, last_config_scan_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            row.get("agent_id", ""),
                            row.get("agent_name", ""),
                            int(boolish(row.get("configured"))),
                            int(boolish(row.get("enabled"))),
                            int(boolish(row.get("loaded"))),
                            int(boolish(row.get("running"))),
                            row.get("source_config", ""),
                            float(row.get("last_config_scan_at") or 0.0),
                        )
                        for row in agents
                    ],
                )
            if accounts:
                self.conn.executemany(
                    """
                    INSERT INTO configured_accounts
                    (channel_id, account_id, account_name, bound_agent_id,
                     configured, enabled, loaded, running, source_config, last_config_scan_at)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            row.get("channel_id", ""),
                            row.get("account_id", ""),
                            row.get("account_name", ""),
                            row.get("bound_agent_id", ""),
                            int(boolish(row.get("configured"))),
                            int(boolish(row.get("enabled"))),
                            int(boolish(row.get("loaded"))),
                            int(boolish(row.get("running"))),
                            row.get("source_config", ""),
                            float(row.get("last_config_scan_at") or 0.0),
                        )
                        for row in accounts
                    ],
                )
            self.conn.commit()

    def get_configured_agents_rows(self, q: Optional[str] = None) -> List[Dict[str, Any]]:
        clauses = []
        params: List[Any] = []
        if q:
            needle = f"%{str(q).lower()}%"
            clauses.append("(LOWER(COALESCE(agent_id, '')) LIKE ? OR LOWER(COALESCE(agent_name, '')) LIKE ? OR LOWER(COALESCE(source_config, '')) LIKE ?)")
            params.extend([needle, needle, needle])
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"""
            SELECT agent_id, agent_name, configured, enabled, loaded, running, source_config, last_config_scan_at
            FROM configured_agents
            {where}
            ORDER BY configured DESC, enabled DESC, loaded DESC, running DESC, agent_id
        """
        with self.lock:
            rows = self.conn.execute(sql, params).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            active = boolish(item.get("running")) or boolish(item.get("loaded"))
            item["inventory_state"] = (
                "configured and active"
                if boolish(item.get("configured")) and active
                else "configured but inactive"
                if boolish(item.get("configured"))
                else "active but not found in config"
                if active
                else "unknown"
            )
            out.append(item)
        return out

    def get_configured_accounts_rows(
        self,
        *,
        q: Optional[str] = None,
        channel_id: Optional[str] = None,
        account_id: Optional[str] = None,
        account_name: Optional[str] = None,
        bound_agent_id: Optional[str] = None,
    ) -> List[Dict[str, Any]]:
        clauses = []
        params: List[Any] = []
        if q:
            needle = f"%{str(q).lower()}%"
            clauses.append(
                "(LOWER(COALESCE(channel_id, '')) LIKE ? OR LOWER(COALESCE(account_id, '')) LIKE ? "
                "OR LOWER(COALESCE(account_name, '')) LIKE ? OR LOWER(COALESCE(bound_agent_id, '')) LIKE ? "
                "OR LOWER(COALESCE(source_config, '')) LIKE ?)"
            )
            params.extend([needle, needle, needle, needle, needle])
        for key, value in (
            ("channel_id", channel_id),
            ("account_id", account_id),
            ("account_name", account_name),
            ("bound_agent_id", bound_agent_id),
        ):
            if value is not None:
                clauses.append(f"{key} = ?")
                params.append(value)
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        sql = f"""
            SELECT channel_id, account_id, account_name, bound_agent_id, configured, enabled, loaded, running, source_config, last_config_scan_at
            FROM configured_accounts
            {where}
            ORDER BY configured DESC, enabled DESC, loaded DESC, running DESC, channel_id, account_id
        """
        with self.lock:
            rows = self.conn.execute(sql, params).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            active = boolish(item.get("running")) or boolish(item.get("loaded"))
            item["inventory_state"] = (
                "configured and active"
                if boolish(item.get("configured")) and active
                else "configured but inactive"
                if boolish(item.get("configured"))
                else "active but not found in config"
                if active
                else "unknown"
            )
            out.append(item)
        return out

    def get_account_binding_map(self) -> Dict[Tuple[str, str], str]:
        bindings = self.get_configured_account_binding_map()
        runtime_bindings = self.get_runtime_account_binding_map()
        bindings.update(runtime_bindings)
        return bindings

    def get_configured_account_binding_map(self) -> Dict[Tuple[str, str], str]:
        with self.lock:
            rows = self.conn.execute(
                """
                SELECT channel_id, account_id, bound_agent_id
                FROM configured_accounts
                WHERE NULLIF(bound_agent_id, '') IS NOT NULL
                """
            ).fetchall()
        bindings: Dict[Tuple[str, str], str] = {}
        for row in rows:
            channel_id = normalize_channel_key(row["channel_id"] or "")
            account_id = normalize_identifier(row["account_id"] or "")
            bound_agent_id = normalize_identifier(row["bound_agent_id"] or "")
            if channel_id and account_id and bound_agent_id:
                bindings[(channel_id, account_id)] = bound_agent_id
        return bindings

    def count_configured_agents(self) -> int:
        with self.lock:
            row = self.conn.execute("SELECT COUNT(*) AS n FROM configured_agents").fetchone()
        return int(row["n"] if row else 0)

    def count_configured_accounts(self) -> int:
        with self.lock:
            row = self.conn.execute("SELECT COUNT(*) AS n FROM configured_accounts").fetchone()
        return int(row["n"] if row else 0)

    def _event_where_sql(self, filters: Dict[str, Any]) -> Tuple[str, List[Any]]:
        clauses: List[str] = []
        params: List[Any] = []
        for key in ("agent_id", "session_id", "source", "event_type", "role", "channel_id", "account_id", "conversation_id", "direction", "status", "path"):
            value = filters.get(key)
            if value is None:
                continue
            if key == "source":
                aliases = source_aliases(value)
                if aliases:
                    clauses.append("(" + " OR ".join("source = ?" for _ in aliases) + ")")
                    params.extend(aliases)
                else:
                    clauses.append("source = ?")
                    params.append(value)
            elif key in {"event_type", "conversation_id"} and isinstance(value, (list, tuple, set)):
                values = [str(item) for item in value if str(item).strip()]
                if not values:
                    continue
                clauses.append("(" + " OR ".join(f"{key} = ?" for _ in values) + ")")
                params.extend(values)
            else:
                clauses.append(f"{key} = ?")
                params.append(value)
        since = filters.get("since")
        until = filters.get("until")
        q = filters.get("q")
        if since is not None:
            clauses.append("ts >= ?")
            params.append(since)
        if until is not None:
            clauses.append("ts <= ?")
            params.append(until)
        if q:
            needle = f"%{str(q).lower()}%"
            clauses.append(
                "(LOWER(COALESCE(preview, '')) LIKE ? OR LOWER(COALESCE(raw_json, '')) LIKE ? OR LOWER(COALESCE(extra_json, '')) LIKE ?)"
            )
            params.extend([needle, needle, needle])
        return ("WHERE " + " AND ".join(clauses)) if clauses else "", params

    def _event_agent_summary_rows(self, **filters: Any) -> List[Dict[str, Any]]:
        event_filters = dict(filters)
        event_filters.pop("agent_q", None)
        event_filters.pop("q", None)
        limit = event_filters.pop("limit", None)
        offset = max(0, int(event_filters.pop("offset", 0) or 0))
        where_sql, params = self._event_where_sql(event_filters)
        params = [now_ts() - DEFAULT_ACTIVE_SESSION_WINDOW_SECONDS] + params
        sql = f"""
            SELECT
                COALESCE(NULLIF(agent_id, ''), '__unknown__') AS agent_key,
                MAX(ts) AS last_ts,
                MIN(ts) AS first_ts,
                COUNT(*) AS event_count,
                COUNT(DISTINCT NULLIF(session_id, '')) AS session_count,
                COUNT(DISTINCT CASE WHEN ts >= ? AND NULLIF(session_id, '') IS NOT NULL THEN session_id END) AS recent_session_count,
                COUNT(DISTINCT NULLIF(account_id, '')) AS account_count,
                COUNT(DISTINCT NULLIF(channel_id, '')) AS channel_count,
                COUNT(DISTINCT NULLIF(conversation_id, '')) AS conversation_count,
                SUM(CASE WHEN source IN ('transcript') THEN 1 ELSE 0 END) AS transcript_count,
                SUM(CASE WHEN source IN ('gateway', 'gateway_log') THEN 1 ELSE 0 END) AS gateway_log_count,
                SUM(CASE WHEN source IN ('commands', 'commands_log') THEN 1 ELSE 0 END) AS commands_log_count,
                SUM(CASE WHEN source = 'audit_event' THEN 1 ELSE 0 END) AS audit_event_count,
                SUM(CASE WHEN source NOT IN ('transcript', 'gateway', 'gateway_log', 'commands', 'commands_log', 'audit_event') THEN 1 ELSE 0 END) AS other_count
            FROM events
            {where_sql}
            GROUP BY agent_key
            ORDER BY last_ts DESC
        """
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            params.extend([max(1, int(limit)), offset])
        with self.lock:
            rows = self.conn.execute(sql, params).fetchall()
        out: List[Dict[str, Any]] = []
        for row in rows:
            out.append(dict(row))
        return out

    def _event_account_summary_rows(self, **filters: Any) -> List[Dict[str, Any]]:
        limit = filters.pop("limit", None)
        offset = max(0, int(filters.pop("offset", 0) or 0))
        where_sql, params = self._event_where_sql(filters)
        if where_sql:
            where_sql += " AND channel_id != '' AND account_id != ''"
        else:
            where_sql = "WHERE channel_id != '' AND account_id != ''"
        sql = f"""
            SELECT
                channel_id,
                account_id,
                MAX(ts) AS last_seen,
                MIN(ts) AS first_seen,
                COUNT(*) AS event_count,
                COUNT(DISTINCT COALESCE(NULLIF(agent_id, ''), '__unknown__')) AS distinct_agents,
                COUNT(DISTINCT NULLIF(session_id, '')) AS distinct_sessions,
                COUNT(DISTINCT NULLIF(conversation_id, '')) AS distinct_conversations,
                SUM(CASE WHEN source IN ('transcript') THEN 1 ELSE 0 END) AS transcript_count,
                SUM(CASE WHEN source IN ('gateway', 'gateway_log') THEN 1 ELSE 0 END) AS gateway_log_count,
                SUM(CASE WHEN source IN ('commands', 'commands_log') THEN 1 ELSE 0 END) AS commands_log_count,
                SUM(CASE WHEN source = 'audit_event' THEN 1 ELSE 0 END) AS audit_event_count
            FROM events
            {where_sql}
            GROUP BY channel_id, account_id
            ORDER BY last_seen DESC
        """
        if limit is not None:
            sql += " LIMIT ? OFFSET ?"
            params.extend([max(1, int(limit)), offset])
        with self.lock:
            rows = self.conn.execute(sql, params).fetchall()
        out = []
        for row in rows:
            item = dict(row)
            item["sources"] = {
                "transcript": item.pop("transcript_count", 0),
                "gateway_log": item.pop("gateway_log_count", 0),
                "commands_log": item.pop("commands_log_count", 0),
                "audit_event": item.pop("audit_event_count", 0),
            }
            out.append(item)
        return out

    def _agent_state_rank(self, configured: bool, active: bool) -> int:
        if configured and active:
            return 0
        if active and not configured:
            return 1
        if configured and not active:
            return 2
        return 3

    def _account_state_rank(self, configured: bool, active: bool) -> int:
        if configured and active:
            return 0
        if active and not configured:
            return 1
        if configured and not active:
            return 2
        return 3

    def _merge_agent_summary_rows(self, event_rows: List[Dict[str, Any]], config_rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        merged: Dict[str, Dict[str, Any]] = {}
        for row in config_rows:
            agent_id = normalize_identifier(row.get("agent_id") or "")
            if not agent_id:
                continue
            merged[agent_id] = {
                "agent_key": agent_id,
                "agent_id": agent_id,
                "agent_name": row.get("agent_name") or agent_id,
                "configured": int(boolish(row.get("configured"))),
                "enabled": int(boolish(row.get("enabled"))),
                "loaded": int(boolish(row.get("loaded"))),
                "running": int(boolish(row.get("running"))),
                "bound_agent_id": "",
                "account_name": "",
                "source_config": row.get("source_config", ""),
                "last_config_scan_at": row.get("last_config_scan_at") or 0.0,
                "first_seen": 0.0,
                "event_count": 0,
                "session_count": 0,
                "recent_session_count": 0,
                "account_count": 0,
                "channel_count": 0,
                "conversation_count": 0,
                "transcript_count": 0,
                "gateway_log_count": 0,
                "commands_log_count": 0,
                "audit_event_count": 0,
                "other_count": 0,
                "last_ts": 0.0,
            }
        for row in event_rows:
            agent_key = normalize_identifier(row.get("agent_key") or "__unknown__") or "__unknown__"
            item = merged.setdefault(
                agent_key,
                {
                    "agent_key": agent_key,
                    "agent_id": agent_key,
                    "agent_name": agent_key,
                    "configured": 0,
                    "enabled": 0,
                    "loaded": 0,
                    "running": 0,
                    "bound_agent_id": "",
                    "account_name": "",
                    "source_config": "",
                    "last_config_scan_at": 0.0,
                    "first_seen": 0.0,
                    "event_count": 0,
                    "session_count": 0,
                    "recent_session_count": 0,
                    "account_count": 0,
                    "channel_count": 0,
                    "conversation_count": 0,
                    "transcript_count": 0,
                    "gateway_log_count": 0,
                    "commands_log_count": 0,
                    "audit_event_count": 0,
                    "other_count": 0,
                    "last_ts": 0.0,
                },
            )
            for key in ("event_count", "session_count", "recent_session_count", "account_count", "channel_count", "conversation_count", "transcript_count", "gateway_log_count", "commands_log_count", "audit_event_count", "other_count"):
                item[key] = int(item.get(key) or 0) + int(row.get(key) or 0)
            item["last_ts"] = max(float(item.get("last_ts") or 0.0), float(row.get("last_ts") or 0.0))
            first_ts = float(row.get("first_ts") or 0.0)
            if first_ts > 0.0:
                current_first = float(item.get("first_seen") or 0.0)
                if current_first <= 0.0 or first_ts < current_first:
                    item["first_seen"] = first_ts
        rows = list(merged.values())
        for row in rows:
            active = bool(row.get("running")) or int(row.get("event_count") or 0) > 0
            row["inventory_state"] = inventory_display_status(row)
            row["display_status"] = row["inventory_state"]
            row["status_tags"] = inventory_status_tags(row)
            row["state_rank"] = self._agent_state_rank(bool(row.get("configured")), active)
        rows.sort(key=lambda item: (item["state_rank"], -float(item.get("last_ts") or 0.0), item.get("agent_key") or ""))
        return rows

    def _merge_account_summary_rows(self, event_rows: List[Dict[str, Any]], config_rows: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        merged: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for row in config_rows:
            channel_id = normalize_identifier(row.get("channel_id") or "")
            account_id = normalize_identifier(row.get("account_id") or "")
            if not channel_id or not account_id:
                continue
            key = (channel_id, account_id)
            merged[key] = {
                "channel_id": channel_id,
                "account_id": account_id,
                "account_name": row.get("account_name") or account_id,
                "bound_agent_id": row.get("bound_agent_id") or "",
                "configured": int(boolish(row.get("configured"))),
                "enabled": int(boolish(row.get("enabled"))),
                "loaded": int(boolish(row.get("loaded"))),
                "running": int(boolish(row.get("running"))),
                "source_config": row.get("source_config", ""),
                "last_config_scan_at": row.get("last_config_scan_at") or 0.0,
                "last_seen": 0.0,
                "first_seen": 0.0,
                "event_count": 0,
                "distinct_agents": 0,
                "distinct_sessions": 0,
                "distinct_conversations": 0,
                "sources": {"transcript": 0, "gateway_log": 0, "commands_log": 0, "audit_event": 0},
            }
        for row in event_rows:
            channel_id = normalize_identifier(row.get("channel_id") or "")
            account_id = normalize_identifier(row.get("account_id") or "")
            if not channel_id or not account_id:
                continue
            key = (channel_id, account_id)
            item = merged.setdefault(
                key,
                {
                    "channel_id": channel_id,
                    "account_id": account_id,
                    "account_name": account_id,
                    "bound_agent_id": "",
                    "configured": 0,
                    "enabled": 0,
                    "loaded": 0,
                    "running": 0,
                    "source_config": "",
                    "last_config_scan_at": 0.0,
                    "last_seen": 0.0,
                    "first_seen": 0.0,
                    "event_count": 0,
                    "distinct_agents": 0,
                    "distinct_sessions": 0,
                    "distinct_conversations": 0,
                    "sources": {"transcript": 0, "gateway_log": 0, "commands_log": 0, "audit_event": 0},
                },
            )
            item["last_seen"] = max(float(item.get("last_seen") or 0.0), float(row.get("last_seen") or row.get("ts") or 0.0))
            first_seen = float(row.get("first_seen") or 0.0)
            if first_seen > 0.0:
                current_first = float(item.get("first_seen") or 0.0)
                if current_first <= 0.0 or first_seen < current_first:
                    item["first_seen"] = first_seen
            item["event_count"] = int(item.get("event_count") or 0) + int(row.get("event_count") or 0)
            item["distinct_agents"] = max(int(item.get("distinct_agents") or 0), int(row.get("distinct_agents") or 0))
            item["distinct_sessions"] = max(int(item.get("distinct_sessions") or 0), int(row.get("distinct_sessions") or 0))
            item["distinct_conversations"] = max(int(item.get("distinct_conversations") or 0), int(row.get("distinct_conversations") or 0))
            sources = item.setdefault("sources", {"transcript": 0, "gateway_log": 0, "commands_log": 0, "audit_event": 0})
            row_sources = row.get("sources") or {}
            sources["transcript"] = int(sources.get("transcript") or 0) + int(row_sources.get("transcript") or 0)
            sources["gateway_log"] = int(sources.get("gateway_log") or 0) + int(row_sources.get("gateway_log") or 0)
            sources["commands_log"] = int(sources.get("commands_log") or 0) + int(row_sources.get("commands_log") or 0)
            sources["audit_event"] = int(sources.get("audit_event") or 0) + int(row_sources.get("audit_event") or 0)
        rows = list(merged.values())
        for row in rows:
            active = bool(row.get("running")) or int(row.get("event_count") or 0) > 0
            row["inventory_state"] = inventory_display_status(row)
            row["display_status"] = row["inventory_state"]
            row["status_tags"] = inventory_status_tags(row)
            row["state_rank"] = self._account_state_rank(bool(row.get("configured")), active)
        rows.sort(key=lambda item: (item["state_rank"], -float(item.get("last_seen") or 0.0), item.get("channel_id") or "", item.get("account_id") or ""))
        return rows

    def query_events(
        self,
        *,
        agent_id: Optional[str] = None,
        session_id: Optional[str] = None,
        source: Optional[str] = None,
        event_type: Optional[str] = None,
        role: Optional[str] = None,
        channel_id: Optional[str] = None,
        account_id: Optional[str] = None,
        conversation_id: Optional[str] = None,
        direction: Optional[str] = None,
        status: Optional[str] = None,
        path: Optional[str] = None,
        q: Optional[str] = None,
        since: Optional[float] = None,
        until: Optional[float] = None,
        limit: Optional[int] = 200,
        offset: int = 0,
        order_desc: bool = True,
    ) -> List[Dict[str, Any]]:
        clauses = []
        params: List[Any] = []
        if agent_id is not None:
            clauses.append("agent_id = ?")
            params.append(agent_id)
        if session_id is not None:
            clauses.append("session_id = ?")
            params.append(session_id)
        if source is not None:
            aliases = source_aliases(source)
            if aliases:
                clauses.append("(" + " OR ".join("source = ?" for _ in aliases) + ")")
                params.extend(aliases)
            else:
                clauses.append("source = ?")
                params.append(source)
        if event_type is not None:
            if isinstance(event_type, (list, tuple, set)):
                values = [str(item) for item in event_type if str(item).strip()]
                if values:
                    clauses.append("(" + " OR ".join("event_type = ?" for _ in values) + ")")
                    params.extend(values)
            else:
                clauses.append("event_type = ?")
                params.append(event_type)
        if role is not None:
            clauses.append("role = ?")
            params.append(role)
        if channel_id is not None:
            clauses.append("channel_id = ?")
            params.append(channel_id)
        if account_id is not None:
            clauses.append("account_id = ?")
            params.append(account_id)
        if conversation_id is not None:
            if isinstance(conversation_id, (list, tuple, set)):
                values = [str(item) for item in conversation_id if str(item).strip()]
                if values:
                    clauses.append("(" + " OR ".join("conversation_id = ?" for _ in values) + ")")
                    params.extend(values)
            else:
                clauses.append("conversation_id = ?")
                params.append(conversation_id)
        if direction is not None:
            clauses.append("direction = ?")
            params.append(direction)
        if status is not None:
            clauses.append("status = ?")
            params.append(status)
        if path is not None:
            clauses.append("path = ?")
            params.append(path)
        if since is not None:
            clauses.append("ts >= ?")
            params.append(since)
        if until is not None:
            clauses.append("ts <= ?")
            params.append(until)
        if q:
            needle = f"%{q.lower()}%"
            clauses.append("(LOWER(COALESCE(preview, '')) LIKE ? OR LOWER(COALESCE(raw_json, '')) LIKE ?)")
            params.extend([needle, needle])
        where = ("WHERE " + " AND ".join(clauses)) if clauses else ""
        order = "DESC" if order_desc else "ASC"
        if limit is None:
            limit_sql = "LIMIT -1"
            params.append(max(0, offset))
            limit_sql += " OFFSET ?"
        else:
            limit_sql = "LIMIT ? OFFSET ?"
            params.append(max(1, int(limit)))
            params.append(max(0, offset))
        sql = f"""
            SELECT id, ts, source, agent_id, session_id, session_file,
                   channel_id, account_id, conversation_id, provider_message_id, peer,
                   session_key, direction, status, level,
                   event_type, role, preview, raw_json, path, extra_json, line_no, offset
            FROM events
            {where}
            ORDER BY ts {order}, offset {order}
            {limit_sql}
        """
        with self.lock:
            rows = self.conn.execute(sql, params).fetchall()
        return [dict(row) for row in rows]

    def get_agents_summary(self, **filters: Any) -> List[Dict[str, Any]]:
        event_filters = dict(filters)
        status_filter = event_filters.pop("status", None)
        event_rows = self._event_agent_summary_rows(**event_filters)
        agent_q = filters.get("agent_q") or filters.get("q")
        config_rows = self.get_configured_agents_rows(q=agent_q)
        merged = self._merge_agent_summary_rows(event_rows, config_rows)
        if status_filter and str(status_filter).strip().lower() in STATUS_FILTER_CHOICES:
            merged = [row for row in merged if inventory_status_matches(row, status_filter)]
        account_rows = self.get_account_summary_rows()
        agent_rollup: Dict[str, Dict[str, int]] = defaultdict(lambda: {"bound_accounts_count": 0, "active_accounts_count": 0})
        for account_row in account_rows:
            bound_agent_id = normalize_identifier(account_row.get("bound_agent_id") or "")
            if not bound_agent_id:
                continue
            item = agent_rollup[bound_agent_id]
            item["bound_accounts_count"] += 1
            if inventory_status_matches(account_row, "active"):
                item["active_accounts_count"] += 1
        for row in merged:
            rollup = agent_rollup.get(normalize_identifier(row.get("agent_key") or row.get("agent_id") or ""))
            row["bound_accounts_count"] = int(rollup.get("bound_accounts_count") if rollup else 0)
            row["active_accounts_count"] = int(rollup.get("active_accounts_count") if rollup else 0)
        needle = (agent_q or "").strip().lower()
        if needle:
            merged = [
                row
                for row in merged
                if needle in str(row.get("agent_key", "")).lower()
                or needle in str(row.get("agent_name", "")).lower()
                or needle in str(row.get("source_config", "")).lower()
            ]
        limit = filters.get("limit")
        offset = max(0, int(filters.get("offset", 0) or 0))
        if limit is not None:
            limit_i = max(1, int(limit))
            merged = merged[offset : offset + limit_i]
        elif offset:
            merged = merged[offset:]
        return merged

    def count_agents_summary(self, **filters: Any) -> int:
        event_rows = self._event_agent_summary_rows(**filters)
        agent_q = filters.get("agent_q") or filters.get("q")
        config_rows = self.get_configured_agents_rows(q=agent_q)
        merged = self._merge_agent_summary_rows(event_rows, config_rows)
        needle = (agent_q or "").strip().lower()
        if needle:
            merged = [
                row
                for row in merged
                if needle in str(row.get("agent_key", "")).lower()
                or needle in str(row.get("agent_name", "")).lower()
                or needle in str(row.get("source_config", "")).lower()
            ]
        return len(merged)

    def get_agent_details(self, agent_id: str) -> Dict[str, Any]:
        with self.lock:
            row = self.conn.execute(
                """
                SELECT
                    COALESCE(NULLIF(agent_id, ''), '__unknown__') AS agent_key,
                    MAX(ts) AS last_ts,
                    MIN(ts) AS first_ts,
                    COUNT(*) AS event_count,
                    COUNT(DISTINCT NULLIF(session_id, '')) AS session_count,
                    COUNT(DISTINCT source) AS source_count,
                    COUNT(DISTINCT NULLIF(account_id, '')) AS account_count,
                    COUNT(DISTINCT NULLIF(channel_id, '')) AS channel_count,
                    COUNT(DISTINCT NULLIF(conversation_id, '')) AS conversation_count,
                    SUM(CASE WHEN source IN ('transcript') THEN 1 ELSE 0 END) AS transcript_count,
                    SUM(CASE WHEN source IN ('gateway', 'gateway_log') THEN 1 ELSE 0 END) AS gateway_log_count,
                    SUM(CASE WHEN source IN ('commands', 'commands_log') THEN 1 ELSE 0 END) AS commands_log_count,
                    SUM(CASE WHEN source = 'audit_event' THEN 1 ELSE 0 END) AS audit_event_count,
                    SUM(CASE WHEN source NOT IN ('transcript', 'gateway', 'gateway_log', 'commands', 'commands_log') THEN 1 ELSE 0 END) AS other_count
                FROM events
                WHERE COALESCE(NULLIF(agent_id, ''), '__unknown__') = ?
                """,
                (agent_id or "__unknown__",),
            ).fetchone()
        return dict(row) if row else {}

    def get_session_details(self, session_id: str) -> Dict[str, Any]:
        with self.lock:
            row = self.conn.execute(
                """
                SELECT
                    session_id,
                    MAX(ts) AS last_ts,
                    MIN(ts) AS first_ts,
                    COUNT(*) AS event_count,
                    COUNT(DISTINCT source) AS source_count,
                    COUNT(DISTINCT COALESCE(NULLIF(agent_id, ''), '__unknown__')) AS agent_count,
                    MAX(NULLIF(channel_id, '')) AS channel_id,
                    MAX(NULLIF(account_id, '')) AS account_id,
                    MAX(NULLIF(conversation_id, '')) AS conversation_id,
                    MAX(NULLIF(session_key, '')) AS session_key
                FROM events
                WHERE session_id = ?
                """,
                (session_id,),
            ).fetchone()
        return dict(row) if row else {}

    def get_account_summary_rows(self, **filters: Any) -> List[Dict[str, Any]]:
        event_filters = dict(filters)
        status_filter = event_filters.pop("status", None)
        event_rows = self._event_account_summary_rows(**event_filters)
        config_rows = self.get_configured_accounts_rows(
            q=filters.get("q"),
            channel_id=filters.get("channel_id"),
            account_id=filters.get("account_id"),
            account_name=filters.get("account_name"),
            bound_agent_id=filters.get("agent_id") or filters.get("bound_agent_id"),
        )
        merged = self._merge_account_summary_rows(event_rows, config_rows)
        if status_filter and str(status_filter).strip().lower() in STATUS_FILTER_CHOICES:
            merged = [row for row in merged if inventory_status_matches(row, status_filter)]
        limit = filters.get("limit")
        offset = max(0, int(filters.get("offset", 0) or 0))
        if limit is not None:
            limit_i = max(1, int(limit))
            merged = merged[offset : offset + limit_i]
        elif offset:
            merged = merged[offset:]
        return merged

    def get_message_account_summary_rows(self, **filters: Any) -> List[Dict[str, Any]]:
        event_filters = dict(filters)
        status_filter = event_filters.pop("status", None)
        event_filters["source"] = "audit_event"
        event_filters["event_type"] = "message:transcribed"
        event_filters["direction"] = "in"
        event_rows = self._event_account_summary_rows(**event_filters)
        config_rows = self.get_configured_accounts_rows(
            q=filters.get("q"),
            channel_id=filters.get("channel_id"),
            account_id=filters.get("account_id"),
            account_name=filters.get("account_name"),
            bound_agent_id=filters.get("agent_id") or filters.get("bound_agent_id"),
        )
        config_map: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for row in config_rows:
            channel_id = normalize_identifier(row.get("channel_id") or "")
            account_id = normalize_identifier(row.get("account_id") or "")
            if channel_id and account_id:
                config_map[(channel_id, account_id)] = row
        merged: List[Dict[str, Any]] = []
        for row in event_rows:
            item = dict(row)
            key = (normalize_identifier(item.get("channel_id") or ""), normalize_identifier(item.get("account_id") or ""))
            config = config_map.get(key)
            if config:
                item["account_name"] = config.get("account_name") or item.get("account_id") or ""
                item["bound_agent_id"] = config.get("bound_agent_id") or ""
                item["configured"] = int(boolish(config.get("configured")))
                item["enabled"] = int(boolish(config.get("enabled")))
                item["loaded"] = int(boolish(config.get("loaded")))
                item["running"] = int(boolish(config.get("running")))
                item["source_config"] = config.get("source_config", "")
                item["last_config_scan_at"] = config.get("last_config_scan_at") or 0.0
            else:
                item["account_name"] = item.get("account_id") or ""
                item["bound_agent_id"] = ""
                item["configured"] = 0
                item["enabled"] = 0
                item["loaded"] = 0
                item["running"] = 0
                item["source_config"] = ""
                item["last_config_scan_at"] = 0.0
            item["inventory_state"] = inventory_display_status(item)
            item["display_status"] = item["inventory_state"]
            item["status_tags"] = inventory_status_tags(item)
            item["state_rank"] = self._account_state_rank(bool(item.get("configured")), bool(item.get("running")) or int(item.get("event_count") or 0) > 0)
            merged.append(item)
        if status_filter and str(status_filter).strip().lower() in STATUS_FILTER_CHOICES:
            merged = [row for row in merged if inventory_status_matches(row, status_filter)]
        return merged

    def count_account_summary_rows(self, **filters: Any) -> int:
        event_rows = self._event_account_summary_rows(**filters)
        config_rows = self.get_configured_accounts_rows(
            q=filters.get("q"),
            channel_id=filters.get("channel_id"),
            account_id=filters.get("account_id"),
            account_name=filters.get("account_name"),
            bound_agent_id=filters.get("agent_id") or filters.get("bound_agent_id"),
        )
        merged = self._merge_account_summary_rows(event_rows, config_rows)
        return len(merged)

    def get_account_details(self, channel_id: str, account_id: str) -> Dict[str, Any]:
        with self.lock:
            row = self.conn.execute(
                """
                SELECT
                    channel_id,
                    account_id,
                    MAX(ts) AS last_seen,
                    MIN(ts) AS first_seen,
                    COUNT(*) AS event_count,
                    COUNT(DISTINCT COALESCE(NULLIF(agent_id, ''), '__unknown__')) AS distinct_agents,
                    COUNT(DISTINCT NULLIF(session_id, '')) AS distinct_sessions,
                    COUNT(DISTINCT NULLIF(conversation_id, '')) AS distinct_conversations,
                    COUNT(DISTINCT NULLIF(source, '')) AS source_count,
                    SUM(CASE WHEN source IN ('transcript') THEN 1 ELSE 0 END) AS transcript_count,
                    SUM(CASE WHEN source IN ('gateway', 'gateway_log') THEN 1 ELSE 0 END) AS gateway_log_count,
                    SUM(CASE WHEN source IN ('commands', 'commands_log') THEN 1 ELSE 0 END) AS commands_log_count,
                    SUM(CASE WHEN source = 'audit_event' THEN 1 ELSE 0 END) AS audit_event_count
                FROM events
                WHERE channel_id = ? AND account_id = ?
                """,
                (channel_id, account_id),
            ).fetchone()
        return dict(row) if row else {}

    def list_session_ids_for_agent(self, agent_id: str) -> List[str]:
        with self.lock:
            rows = self.conn.execute(
                """
                SELECT DISTINCT session_id
                FROM events
                WHERE COALESCE(NULLIF(agent_id, ''), '__unknown__') = ?
                  AND session_id != ''
                ORDER BY session_id
                """,
                (agent_id or "__unknown__",),
            ).fetchall()
        return [row["session_id"] for row in rows]

    def list_conversation_ids_for_agent(self, agent_id: str) -> List[str]:
        with self.lock:
            rows = self.conn.execute(
                """
                SELECT DISTINCT conversation_id
                FROM events
                WHERE COALESCE(NULLIF(agent_id, ''), '__unknown__') = ?
                  AND NULLIF(conversation_id, '') IS NOT NULL
                ORDER BY conversation_id
                """,
                (agent_id or "__unknown__",),
            ).fetchall()
        return [row["conversation_id"] for row in rows]

    def list_bound_account_pairs_for_agent(self, agent_id: str) -> List[Tuple[str, str]]:
        with self.lock:
            rows = self.conn.execute(
                """
                SELECT DISTINCT channel_id, account_id
                FROM configured_accounts
                WHERE bound_agent_id = ?
                ORDER BY channel_id, account_id
                """,
                (agent_id or "__unknown__",),
            ).fetchall()
        return [(row["channel_id"], row["account_id"]) for row in rows]

    def list_conversation_ids_for_account_pairs(self, pairs: Iterable[Tuple[str, str]]) -> List[str]:
        pairs = [(normalize_identifier(channel_id), normalize_identifier(account_id)) for channel_id, account_id in pairs if normalize_identifier(channel_id) and normalize_identifier(account_id)]
        if not pairs:
            return []
        clauses = []
        params: List[Any] = []
        for channel_id, account_id in pairs:
            clauses.append("(channel_id = ? AND account_id = ?)")
            params.extend([channel_id, account_id])
        pair_sql = " OR ".join(clauses)
        sql = f"""
            SELECT DISTINCT conversation_id
            FROM events
            WHERE source = 'audit_event'
              AND event_type IN ('message:transcribed', 'message:preprocessed', 'message:sent')
              AND NULLIF(conversation_id, '') IS NOT NULL
              AND ({pair_sql})
            ORDER BY conversation_id
        """
        with self.lock:
            rows = self.conn.execute(sql, params).fetchall()
        return [row["conversation_id"] for row in rows]

    def list_agent_ids_for_session(self, session_id: str) -> List[str]:
        with self.lock:
            rows = self.conn.execute(
                """
                SELECT DISTINCT COALESCE(NULLIF(agent_id, ''), '__unknown__') AS agent_key
                FROM events
                WHERE session_id = ?
                  AND NULLIF(agent_id, '') IS NOT NULL
                ORDER BY agent_key
                """,
                (session_id,),
            ).fetchall()
        return [row["agent_key"] for row in rows if row["agent_key"] and row["agent_key"] != "__unknown__"]

    def list_event_types(self) -> List[str]:
        with self.lock:
            rows = self.conn.execute("SELECT DISTINCT event_type FROM events ORDER BY event_type").fetchall()
        return [row["event_type"] for row in rows]

    def count_events(self, **filters: Any) -> int:
        where_sql, params = self._event_where_sql(filters)
        sql = f"SELECT COUNT(*) AS n FROM events {where_sql}"
        with self.lock:
            row = self.conn.execute(sql, params).fetchone()
        return int(row["n"] if row else 0)


class FileScanner:
    def __init__(self, db: TimelineDB):
        self.db = db
        self._state_lock = threading.Lock()
        self.last_scan_started_at = 0.0
        self.last_scan_finished_at = 0.0
        self.last_cycle_started_at = 0.0
        self.last_cycle_finished_at = 0.0
        self.last_cycle_duration = 0.0
        self.last_cycle_paths = 0
        self.last_counts = {
            "transcript": 0,
            "gateway_log": 0,
            "commands_log": 0,
            "session_meta": 0,
            "audit_event": 0,
        }
        self.last_audit_scan_started_at = 0.0
        self.last_audit_scan_finished_at = 0.0
        self.last_audit_cycle_started_at = 0.0
        self.last_audit_cycle_finished_at = 0.0
        self.last_audit_event_ts = 0.0
        self.last_audit_glob = str(AUDIT_EVENTS_ROOT / "*.jsonl")
        self.last_audit_path = ""
        self.last_audit_exists = False
        self.last_audit_date = ""

    def scan_all(self) -> Dict[str, int]:
        started_at = now_ts()
        self._mark_scan(started_at, 0.0, started_at)
        counts = {"transcript": 0, "gateway_log": 0, "commands_log": 0, "session_meta": 0, "audit_event": 0}
        counts["audit_event"] += self.scan_audit_events()
        finished_at = now_ts()
        self._mark_scan(started_at, finished_at, finished_at)
        with self._state_lock:
            self.last_counts = counts
        return counts

    def _mark_scan(self, started_at: float, finished_at: float, cycle_end: float) -> None:
        with self._state_lock:
            self.last_scan_started_at = started_at
            self.last_scan_finished_at = finished_at
            if finished_at:
                self.last_cycle_started_at = started_at
                self.last_cycle_finished_at = cycle_end
                self.last_cycle_duration = max(0.0, cycle_end - started_at)
                self.last_cycle_paths = self.db.tracked_path_count()

    def _mark_cycle(self, finished_at: float, started_at: float, tracked_paths: int) -> None:
        with self._state_lock:
            self.last_cycle_started_at = started_at
            self.last_cycle_finished_at = finished_at
            self.last_cycle_duration = max(0.0, finished_at - started_at)
            self.last_cycle_paths = tracked_paths

    def _tracked_paths_snapshot(self) -> int:
        return self.db.tracked_path_count()

    def snapshot(self) -> Dict[str, Any]:
        with self._state_lock:
            return {
                "last_scan_started_at": self.last_scan_started_at,
                "last_scan_finished_at": self.last_scan_finished_at,
                "last_cycle_started_at": self.last_cycle_started_at,
                "last_cycle_finished_at": self.last_cycle_finished_at,
                "last_cycle_duration": self.last_cycle_duration,
                "last_cycle_paths": self.last_cycle_paths,
                "last_counts": dict(self.last_counts),
                "last_audit_scan_started_at": self.last_audit_scan_started_at,
                "last_audit_scan_finished_at": self.last_audit_scan_finished_at,
                "last_audit_cycle_started_at": self.last_audit_cycle_started_at,
                "last_audit_cycle_finished_at": self.last_audit_cycle_finished_at,
                "last_audit_event_ts": self.last_audit_event_ts,
                "audit_event_glob": self.last_audit_glob,
                "last_audit_path": self.last_audit_path,
                "last_audit_exists": self.last_audit_exists,
                "last_audit_date": self.last_audit_date,
            }

    def _tail_file(self, path: Path, kind: str, source: str) -> int:
        try:
            stat_obj = path.stat()
        except FileNotFoundError:
            return 0
        except Exception:
            return 0

        state = self.db.get_file_state(str(path))
        start_offset = int(state["offset"]) if state else 0
        start_line_no = int(state["line_no"]) if state else 0
        if state:
            old_inode = int(state["inode"] or 0)
            if (
                stat_obj.st_size < start_offset
                or (getattr(stat_obj, "st_ino", 0) or 0) != old_inode
            ):
                start_offset = 0
                start_line_no = 0

        new_count = 0
        offset = start_offset
        line_no = start_line_no
        started_at = now_ts()
        try:
            with path.open("rb") as fh:
                fh.seek(start_offset)
                while True:
                    line_start = fh.tell()
                    raw = fh.readline()
                    if not raw:
                        break
                    line_no += 1
                    offset = fh.tell()
                    if self._process_line(path, kind, source, raw, line_no, line_start, offset, stat_obj):
                        new_count += 1
        except Exception:
            return 0

        self.db.update_file_state(str(path), kind, offset, line_no, stat_obj)
        self._mark_cycle(now_ts(), started_at, self._tracked_paths_snapshot())
        return new_count

    def _process_line(
        self,
        path: Path,
        kind: str,
        source: str,
        raw: bytes,
        line_no: int,
        line_start_offset: int,
        line_end_offset: int,
        stat_obj: os.stat_result,
    ) -> bool:
        line = raw.decode("utf-8", "replace").rstrip("\n\r")
        if not line.strip():
            return False
        raw_hash = stable_hash(line)
        ts = float(stat_obj.st_mtime or now_ts())
        agent_id = ""
        session_id = ""
        session_file = ""
        event_type = "unknown"
        role = ""
        level = ""
        preview = truncate_preview(compact_text(line))
        extra: Dict[str, Any] = {}
        raw_json = line
        source = canonical_source(source)
        audit_fields: Dict[str, str] = {
            "channel_id": "",
            "account_id": "",
            "conversation_id": "",
            "provider_message_id": "",
            "peer": "",
            "session_key": "",
            "direction": "",
            "status": "",
            "level": "",
        }

        obj, is_json = decode_possible_json_line(line)
        if is_json and isinstance(obj, dict):
            raw_json = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
            if source == "transcript":
                event_type, role, event_id, parent_id, preview, extras, ts_text = extract_text_from_transcript_obj(obj)
                extra = extras
                session_id = normalize_session_id(
                    pick_first(obj, KNOWN_SESSION_KEYS),
                    fallback=path.stem,
                )
                agent_id = normalize_agent_id(
                    pick_first(obj, KNOWN_AGENT_KEYS)
                    or self._agent_id_from_transcript_path(path)
                    or obj.get("agent_id", "")
                )
                session_file = path.name
                ts_candidate = safe_float(deep_find_first_value(obj, KNOWN_TS_KEYS, depth=3))
                if ts_candidate is None and ts_text:
                    ts_candidate = safe_float(ts_text)
                if ts_candidate is not None:
                    ts = ts_candidate
                elif preview:
                    ts = float(stat_obj.st_mtime or now_ts())
                extra["event_id"] = event_id
                extra["parent_id"] = parent_id
                extra["line_kind"] = kind
            elif source == "audit_event":
                event_type = str(pick_first(obj, KNOWN_EVENT_TYPE_KEYS) or obj.get("event_type") or obj.get("eventType") or "unknown")
                raw_ctx = audit_raw_context(obj)
                raw_event = audit_raw_event(obj)
                preview = truncate_preview(
                    first_nonempty(
                        obj.get("preview"),
                        raw_event.get("preview"),
                        raw_event.get("text"),
                        raw_event.get("message"),
                        raw_event.get("content"),
                        obj.get("message"),
                        obj.get("content"),
                        obj.get("text"),
                        obj.get("body"),
                        compact_text(obj),
                    )
                )
                ts_candidate = safe_float(deep_find_first_value(obj, KNOWN_TS_KEYS, depth=3))
                if ts_candidate is not None:
                    ts = ts_candidate
                audit_fields = extract_audit_fields(obj)
                audit_fields["channel_id"] = first_nonempty(audit_fields.get("channel_id"), raw_ctx.get("channelId"), raw_ctx.get("channel_id"))
                audit_fields["account_id"] = first_nonempty(audit_fields.get("account_id"), raw_ctx.get("accountId"), raw_ctx.get("account_id"))
                audit_fields["conversation_id"] = first_nonempty(audit_fields.get("conversation_id"), raw_ctx.get("conversationId"), raw_ctx.get("conversation_id"))
                audit_fields["session_key"] = first_nonempty(audit_fields.get("session_key"), raw_ctx.get("sessionKey"), raw_ctx.get("session_key"))
                audit_fields["peer"] = first_nonempty(audit_fields.get("peer"), raw_event.get("from"), raw_event.get("to"))
                if not audit_fields["peer"] and audit_fields["session_key"]:
                    parts = audit_session_key_parts(audit_fields["session_key"])
                    if parts:
                        audit_fields["peer"] = parts[-1]
                level = audit_fields.get("level", "")
                role = first_nonempty(obj.get("role"), obj.get("speaker"), obj.get("actor"))
                agent_id = normalize_agent_id(
                    first_nonempty(
                        obj.get("agent_id"),
                        obj.get("agentId"),
                        raw_ctx.get("agentId"),
                        raw_ctx.get("agent_id"),
                        obj.get("agent"),
                        deep_find_first_value(obj, KNOWN_AGENT_KEYS, depth=3),
                    )
                )
                session_id = normalize_session_id(
                    first_nonempty(
                        obj.get("session_id"),
                        obj.get("sessionId"),
                        obj.get("session"),
                        raw_ctx.get("sessionKey"),
                        raw_ctx.get("session_key"),
                        obj.get("session_key"),
                        obj.get("sessionKey"),
                        deep_find_first_value(obj, KNOWN_SESSION_KEYS, depth=3),
                    )
                )
                session_file = path.name
                extra = {k: v for k, v in obj.items() if k not in CORE_EVENT_KEYS}
                extra.update(audit_fields)
                if event_type not in REALTIME_MESSAGE_EVENT_TYPES:
                    return False
                if looks_like_noise_text(preview):
                    preview = truncate_preview(extract_text_from_audit_payload(raw_json))
                if looks_like_noise_text(preview):
                    return False
            else:
                event_type, level, preview, extras = extract_text_from_log_obj(obj)
                extra = extras
                role = level
                agent_id = normalize_agent_id(
                    deep_find_first_value(obj, KNOWN_AGENT_KEYS, depth=3)
                    or ""
                )
                session_id = normalize_session_id(deep_find_first_value(obj, KNOWN_SESSION_KEYS, depth=3))
                session_file = path.name
                ts_candidate = safe_float(deep_find_first_value(obj, KNOWN_TS_KEYS, depth=3))
                if ts_candidate is not None:
                    ts = ts_candidate
                else:
                    ts, detected_level, detected_message = parse_text_log_line(line)
                    if detected_level and not role:
                        role = detected_level
                    if detected_message and not preview:
                        preview = truncate_preview(detected_message)
                extra["line_kind"] = kind
        else:
            if source == "transcript":
                session_id = path.stem
                session_file = path.name
                agent_id = self._agent_id_from_transcript_path(path)
                event_type = "unknown"
                extra = {"line_kind": kind, "text": line}
                preview = truncate_preview(line)
            elif source in {"gateway_log", "commands_log"}:
                event_type = "log"
                extra = {"line_kind": kind, "text": line}
                ts_candidate, level, message = parse_text_log_line(line)
                if ts_candidate is not None:
                    ts = ts_candidate
                if level:
                    role = level
                preview = truncate_preview(message or line)

        if source == "transcript":
            dedupe_seed = f"{path}::{line_no}::{raw_hash}"
        elif source in {"gateway_log", "commands_log"}:
            dedupe_seed = f"{path}::{line_start_offset}::{raw_hash}"
        elif source == "audit_event":
            dedupe_seed = f"{path}::{line_no}::{raw_hash}"
        else:
            dedupe_seed = f"{path}::{line_no}::{raw_hash}"
        event_id = stable_hash(dedupe_seed)
        event = EventRecord(
            id=event_id,
            ts=float(ts or now_ts()),
            source=canonical_source(source),
            agent_id=agent_id,
            session_id=session_id,
            session_file=session_file,
            channel_id=audit_fields.get("channel_id", ""),
            account_id=audit_fields.get("account_id", ""),
            conversation_id=audit_fields.get("conversation_id", ""),
            provider_message_id=audit_fields.get("provider_message_id", ""),
            peer=audit_fields.get("peer", ""),
            session_key=audit_fields.get("session_key", ""),
            direction=audit_fields.get("direction", ""),
            status=audit_fields.get("status", ""),
            level=first_nonempty(level, audit_fields.get("level", "")),
            event_type=event_type or "unknown",
            role=role,
            preview=preview,
            raw_json=raw_json,
            path=str(path),
            extra_json=json.dumps(extra, ensure_ascii=False, separators=(",", ":")),
            line_no=line_no,
            offset=line_start_offset,
        )
        inserted = self.db.upsert_event(event)
        if inserted and canonical_source(source) == "audit_event":
            with self._state_lock:
                if event.ts > self.last_audit_event_ts:
                    self.last_audit_event_ts = event.ts
        return inserted

    def _agent_id_from_transcript_path(self, path: Path) -> str:
        # ~/.openclaw/agents/<agentId>/sessions/*.jsonl
        try:
            if path.parent.name == "sessions" and path.parent.parent.name:
                return path.parent.parent.name
        except Exception:
            pass
        return ""

    def scan_transcripts(self) -> int:
        count = 0
        if not TRANSCRIPT_ROOT.exists():
            return 0
        for path in sorted(TRANSCRIPT_ROOT.glob("*/sessions/*.jsonl")):
            count += self._tail_file(path, "transcript", "transcript")
        return count

    def scan_gateway_logs(self) -> int:
        count = 0
        for file_path in sorted(glob.glob(GATEWAY_LOG_GLOB)):
            count += self._tail_file(Path(file_path), "gateway", "gateway_log")
        return count

    def scan_commands_log(self) -> int:
        if not COMMANDS_LOG.exists():
            return 0
        return self._tail_file(COMMANDS_LOG, "commands", "commands_log")

    def scan_audit_events(self) -> int:
        started_at = now_ts()
        current_path = current_audit_event_path(started_at)
        audit_files = list_audit_event_files()
        with self._state_lock:
            self.last_audit_scan_started_at = started_at
            self.last_audit_glob = str(AUDIT_EVENTS_ROOT / "*.jsonl")
            self.last_audit_path = str(current_path)
            self.last_audit_exists = current_path.exists()
            self.last_audit_date = local_date_string(started_at)
        count = 0
        for path in ([current_path] + [item for item in audit_files if item != current_path]):
            if path.exists():
                count += self._tail_file(path, "audit_event", "audit_event")
        finished_at = now_ts()
        with self._state_lock:
            self.last_audit_scan_finished_at = finished_at
            self.last_audit_cycle_started_at = started_at
            self.last_audit_cycle_finished_at = finished_at
        return count

    def scan_audit_event_file(self, path: Path) -> int:
        started_at = now_ts()
        with self._state_lock:
            self.last_audit_scan_started_at = started_at
            self.last_audit_glob = str(AUDIT_EVENTS_ROOT / "*.jsonl")
            self.last_audit_path = str(path)
            self.last_audit_exists = path.exists()
            self.last_audit_date = path.stem
        count = 0
        if path.exists():
            count += self._tail_file(path, "audit_event", "audit_event")
        finished_at = now_ts()
        with self._state_lock:
            self.last_audit_scan_finished_at = finished_at
            self.last_audit_cycle_started_at = started_at
            self.last_audit_cycle_finished_at = finished_at
        return count

    def scan_sessions_metadata(self) -> int:
        if not TRANSCRIPT_ROOT.exists():
            return 0
        count = 0
        for meta_path in sorted(TRANSCRIPT_ROOT.glob("*/sessions/sessions.json")):
            count += self._process_sessions_meta(meta_path)
        return count

    def _process_sessions_meta(self, path: Path) -> int:
        try:
            stat_obj = path.stat()
        except FileNotFoundError:
            return 0
        except Exception:
            return 0

        state = self.db.get_file_state(str(path))
        if state and float(state["mtime"] or 0) >= stat_obj.st_mtime and int(state["size"] or 0) == stat_obj.st_size:
            return 0

        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            obj, is_json = decode_possible_json_line(text)
        except Exception:
            obj, is_json = None, False
        if not is_json:
            return 0

        items: List[Dict[str, Any]] = []
        if isinstance(obj, list):
            items = [item for item in obj if isinstance(item, dict)]
        elif isinstance(obj, dict):
            sessions = obj.get("sessions")
            if isinstance(sessions, list):
                items = [item for item in sessions if isinstance(item, dict)]
            elif any(key in obj for key in ("session_id", "sessionId", "id")):
                items = [obj]
            else:
                items = [{"preview": compact_text(obj)}]

        inserted = 0
        agent_id = self._agent_id_from_transcript_path(path)
        for idx, item in enumerate(items, start=1):
            session_id = normalize_session_id(
                pick_first(item, KNOWN_SESSION_KEYS) or item.get("id") or item.get("name"),
                fallback=path.parent.parent.name or path.stem,
            )
            preview = compact_text(item.get("title") or item.get("name") or item.get("summary") or item.get("preview") or item)
            payload = json.dumps(item, ensure_ascii=False, separators=(",", ":"))
            event = EventRecord(
                id=stable_hash(f"{path}::{idx}::{payload}"),
                ts=float(stat_obj.st_mtime),
                source="session_meta",
                agent_id=agent_id,
                session_id=session_id,
                session_file="sessions.json",
                event_type="session_meta",
                role="",
                preview=preview,
                raw_json=payload,
                path=str(path),
                extra_json=json.dumps({"source": "sessions.json", "index": idx}, ensure_ascii=False, separators=(",", ":")),
                line_no=idx,
                offset=0,
            )
            if self.db.upsert_event(event):
                inserted += 1

        self.db.update_file_state(str(path), "session_meta", stat_obj.st_size, len(items), stat_obj)
        return inserted


class ConfigScanner:
    def __init__(
        self,
        db: TimelineDB,
        *,
        config_path: Path = OPENCLAW_CONFIG_PATH,
        status_timeout: float = 20.0,
        plugins_timeout: float = 20.0,
    ):
        self.db = db
        self.config_path = config_path
        self.status_timeout = status_timeout
        self.plugins_timeout = plugins_timeout
        self._state_lock = threading.Lock()
        self.last_config_scan_started_at = 0.0
        self.last_config_scan_finished_at = 0.0
        self.last_config_cycle_started_at = 0.0
        self.last_config_cycle_finished_at = 0.0
        self.last_config_error = ""
        self.last_config_counts = {
            "configured_agents": 0,
            "configured_accounts": 0,
            "status_agents": 0,
            "status_accounts": 0,
            "status_channels": 0,
            "plugins_loaded": 0,
        }
        self.last_config_plugin_state: Dict[str, Any] = {}
        self.last_config_status: Dict[str, Any] = {}
        self.last_config_source = str(self.config_path)
        self.last_config_status_cmd = ""
        self.last_config_plugins_cmd = ""

    def snapshot(self) -> Dict[str, Any]:
        with self._state_lock:
            return {
                "last_config_scan_started_at": self.last_config_scan_started_at,
                "last_config_scan_finished_at": self.last_config_scan_finished_at,
                "last_config_cycle_started_at": self.last_config_cycle_started_at,
                "last_config_cycle_finished_at": self.last_config_cycle_finished_at,
                "last_config_error": self.last_config_error,
                "last_config_counts": dict(self.last_config_counts),
                "last_config_plugin_state": dict(self.last_config_plugin_state),
                "last_config_status": dict(self.last_config_status),
                "last_config_source": self.last_config_source,
                "last_config_status_cmd": self.last_config_status_cmd,
                "last_config_plugins_cmd": self.last_config_plugins_cmd,
            }

    def _load_config(self) -> Dict[str, Any]:
        try:
            if not self.config_path.exists():
                return {}
            return json.loads(self.config_path.read_text(encoding="utf-8", errors="replace"))
        except Exception:
            return {}

    def _binding_map(self, config: Dict[str, Any]) -> Dict[Tuple[str, str], str]:
        bindings: Dict[Tuple[str, str], str] = {}
        for item in config.get("bindings", []) or []:
            if not isinstance(item, dict):
                continue
            agent_id = normalize_identifier(item.get("agentId") or item.get("agent_id") or "")
            match = item.get("match") or {}
            if not isinstance(match, dict):
                continue
            channel_id = normalize_identifier(match.get("channel") or match.get("channel_id") or "")
            account_id = normalize_identifier(match.get("accountId") or match.get("account_id") or "")
            if channel_id and account_id and agent_id:
                bindings[(channel_id, account_id)] = agent_id
        return bindings

    def _channel_account_defaults(self, channel_id: str, account_id: str) -> str:
        if channel_id == "discord" and account_id == "default":
            return "main"
        return ""

    def _channel_enabled(self, config: Dict[str, Any], channel_id: str) -> bool:
        channels = config.get("channels") or {}
        channel = channels.get(channel_id) or {}
        if isinstance(channel, dict):
            return boolish(channel.get("enabled", True))
        return True

    def _runtime_account_bindings_from_gateway_logs(self) -> List[Dict[str, Any]]:
        bindings: Dict[Tuple[str, str], Dict[str, Any]] = {}
        for file_path in sorted(glob.glob(GATEWAY_LOG_GLOB)):
            path = Path(file_path)
            try:
                stat_obj = path.stat()
                text = path.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue
            updated_at = float(stat_obj.st_mtime or now_ts())
            for line in text.splitlines():
                channel_id, account_id, agent_id = parse_openclaw_provider_start_line(line)
                if not channel_id or not account_id or not agent_id:
                    continue
                account_name = account_id
                if account_id == "default" and agent_id == "main":
                    account_name = "main"
                bindings[(channel_id, account_id)] = {
                    "channel_id": channel_id,
                    "account_id": account_id,
                    "account_name": account_name,
                    "bound_agent_id": agent_id,
                    "source": str(path),
                    "updated_at": updated_at,
                }
        return list(bindings.values())

    def _build_agent_rows(self, config: Dict[str, Any], status: Dict[str, Any], plugins: Dict[str, Any], scanned_at: float) -> List[Dict[str, Any]]:
        config_agents = {}
        agents_section = config.get("agents") or {}
        for item in agents_section.get("list", []) or []:
            if not isinstance(item, dict):
                continue
            agent_id = normalize_identifier(item.get("id") or item.get("name") or "")
            if not agent_id:
                continue
            agent_name = normalize_identifier(
                (item.get("identity") or {}).get("name") if isinstance(item.get("identity"), dict) else ""
            ) or normalize_identifier(item.get("name") or agent_id)
            config_agents[agent_id] = {
                "agent_id": agent_id,
                "agent_name": agent_name or agent_id,
                "configured": 1,
                "enabled": 1,
                "loaded": 1,
                "running": 1,
                "source_config": json_compact({"config": redact_sensitive_config(item), "status": status.get("agents", {}).get(agent_id, {}), "plugins": plugins}),
                "last_config_scan_at": scanned_at,
            }
        rows: Dict[str, Dict[str, Any]] = dict(config_agents)
        for agent_id, item in (status.get("agents") or {}).items():
            agent_id = normalize_identifier(agent_id)
            if not agent_id:
                continue
            existing = rows.get(agent_id)
            active = boolish(item.get("running")) or normalize_identifier(item.get("active")) not in {"", "-", "ABSENT"}
            loaded = boolish(item.get("loaded")) or normalize_identifier(item.get("bootstrap_file")) not in {"", "-", "ABSENT"}
            if existing:
                existing["loaded"] = int(bool(existing["loaded"]) or loaded)
                existing["running"] = int(bool(existing["running"]) or active)
                existing["source_config"] = json_compact({"config": redact_sensitive_config(config_agents.get(agent_id, {})), "status": item, "plugins": plugins})
                existing["last_config_scan_at"] = scanned_at
                if not existing.get("agent_name"):
                    existing["agent_name"] = normalize_identifier(item.get("agent_name") or agent_id)
            else:
                rows[agent_id] = {
                    "agent_id": agent_id,
                    "agent_name": normalize_identifier(item.get("agent_name") or agent_id),
                    "configured": 0,
                    "enabled": 0,
                    "loaded": int(loaded),
                    "running": int(active),
                    "source_config": json_compact({"status": item, "plugins": plugins}),
                    "last_config_scan_at": scanned_at,
                }
        return list(rows.values())

    def _build_account_rows(self, config: Dict[str, Any], status: Dict[str, Any], scanned_at: float) -> List[Dict[str, Any]]:
        bindings = self._binding_map(config)
        channel_config = config.get("channels") or {}
        rows: Dict[Tuple[str, str], Dict[str, Any]] = {}

        def ensure_row(channel_id: str, account_id: str) -> Dict[str, Any]:
            key = (channel_id, account_id)
            row = rows.get(key)
            if row is None:
                row = {
                    "channel_id": channel_id,
                    "account_id": account_id,
                    "account_name": account_id,
                    "bound_agent_id": bindings.get(key) or self._channel_account_defaults(channel_id, account_id),
                    "configured": 0,
                    "enabled": 0,
                    "loaded": 0,
                    "running": 0,
                    "source_config": "",
                    "last_config_scan_at": scanned_at,
                }
                rows[key] = row
            return row

        # Explicitly configured accounts from openclaw.json.
        for channel_id, channel_item in channel_config.items():
            if not isinstance(channel_item, dict):
                continue
            channel_id = normalize_identifier(channel_id)
            channel_enabled = boolish(channel_item.get("enabled", True))
            accounts = channel_item.get("accounts") or {}
            if isinstance(accounts, dict) and accounts:
                for account_id, account_item in accounts.items():
                    if not isinstance(account_item, dict):
                        continue
                    account_id = normalize_identifier(account_id)
                    if not account_id:
                        continue
                    row = ensure_row(channel_id, account_id)
                    row["account_name"] = normalize_identifier(account_item.get("name") or account_id)
                    row["bound_agent_id"] = bindings.get((channel_id, account_id)) or row["bound_agent_id"] or self._channel_account_defaults(channel_id, account_id)
                    row["configured"] = 1
                    row["enabled"] = int(channel_enabled and boolish(account_item.get("enabled", True)))
                    row["loaded"] = int(channel_enabled)
                    row["running"] = int(channel_enabled and boolish(account_item.get("enabled", True)))
                    row["source_config"] = json_compact({"config": redact_sensitive_config(account_item), "channel": redact_sensitive_config(channel_item), "binding": row["bound_agent_id"]})
                    row["last_config_scan_at"] = scanned_at
            elif channel_id == "discord":
                # Discord keeps a default account even if it is not explicitly listed.
                account_id = "default"
                row = ensure_row(channel_id, account_id)
                row["account_name"] = normalize_identifier("default")
                row["bound_agent_id"] = bindings.get((channel_id, account_id)) or row["bound_agent_id"] or self._channel_account_defaults(channel_id, account_id)
                row["configured"] = 1
                row["enabled"] = int(channel_enabled)
                row["loaded"] = int(channel_enabled)
                row["running"] = int(channel_enabled)
                row["source_config"] = json_compact({"channel": redact_sensitive_config(channel_item), "binding": row["bound_agent_id"]})
                row["last_config_scan_at"] = scanned_at

        # Accounts discovered from live status output.
        for channel_id, accounts in (status.get("accounts") or {}).items():
            if not isinstance(accounts, dict):
                continue
            channel_id = normalize_identifier(channel_id)
            channel_status = (status.get("channels") or {}).get(channel_id, {})
            channel_enabled = boolish(channel_status.get("enabled", True))
            for account_id, account_item in accounts.items():
                account_id = normalize_identifier(account_id)
                if not account_id:
                    continue
                row = ensure_row(channel_id, account_id)
                row["account_name"] = row.get("account_name") or normalize_identifier(account_item.get("account_name") or account_id)
                row["bound_agent_id"] = row.get("bound_agent_id") or bindings.get((channel_id, account_id)) or self._channel_account_defaults(channel_id, account_id)
                row["configured"] = 1
                row["enabled"] = int(bool(row.get("enabled")) or channel_enabled or boolish(account_item.get("enabled")) or normalize_identifier(account_item.get("status")) == "OK")
                row["loaded"] = int(channel_enabled)
                row["running"] = int(normalize_identifier(account_item.get("status")) == "OK" or boolish(account_item.get("running")))
                row["source_config"] = json_compact({"config": redact_sensitive_config(account_item), "channel_status": channel_status, "binding": row["bound_agent_id"]})
                row["last_config_scan_at"] = scanned_at

        # Normalize rows and ensure every known status account has a sensible bound agent.
        for row in rows.values():
            if not row.get("bound_agent_id"):
                row["bound_agent_id"] = self._channel_account_defaults(row["channel_id"], row["account_id"])
            row["configured"] = int(boolish(row.get("configured")))
            row["enabled"] = int(boolish(row.get("enabled")))
            row["loaded"] = int(boolish(row.get("loaded")))
            row["running"] = int(boolish(row.get("running")))
        return list(rows.values())

    def scan_all(self) -> Dict[str, int]:
        started_at = now_ts()
        with self._state_lock:
            self.last_config_scan_started_at = started_at
            self.last_config_cycle_started_at = started_at
            self.last_config_error = ""

        config = self._load_config()
        status_text = command_output_text(["openclaw", "status", "--all"], timeout=self.status_timeout)
        plugins_text = command_output_text(["openclaw", "plugins", "list"], timeout=self.plugins_timeout)
        status = parse_openclaw_status_all(status_text)
        plugins = parse_openclaw_plugins_list(plugins_text)
        runtime_bindings = self._runtime_account_bindings_from_gateway_logs()
        scanned_at = now_ts()
        agent_rows = self._build_agent_rows(config, status, plugins, scanned_at)
        account_rows = self._build_account_rows(config, status, scanned_at)

        # Preserve existing rows if every source failed, otherwise replace with the latest snapshot.
        if config or status_text or plugins_text or agent_rows or account_rows:
            self.db.replace_configured_inventory(agent_rows, account_rows)
        self.db.replace_runtime_account_bindings(runtime_bindings)

        finished_at = now_ts()
        with self._state_lock:
            self.last_config_scan_finished_at = finished_at
            self.last_config_cycle_finished_at = finished_at
            self.last_config_counts = {
                "configured_agents": len([row for row in agent_rows if boolish(row.get("configured"))]),
                "configured_accounts": len([row for row in account_rows if boolish(row.get("configured"))]),
                "status_agents": len((status.get("agents") or {}).keys()),
                "status_accounts": len((status.get("accounts") or {}).keys()),
                "status_channels": len((status.get("channels") or {}).keys()),
                "plugins_loaded": len([name for name, item in plugins.items() if item.get("loaded")]),
                "runtime_bindings": len(runtime_bindings),
            }
            self.last_config_plugin_state = plugins
            self.last_config_status = status
            self.last_config_source = str(self.config_path)
            self.last_config_status_cmd = status_text[:12000]
            self.last_config_plugins_cmd = plugins_text[:12000]
        return dict(self.last_config_counts)


class ConfigPoller(threading.Thread):
    def __init__(self, scanner: ConfigScanner, interval: float = CONFIG_SCAN_INTERVAL_SECONDS):
        super().__init__(daemon=True)
        self.scanner = scanner
        self.interval = interval
        self.stop_event = threading.Event()

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                self.scanner.scan_all()
            except Exception:
                pass
            self.stop_event.wait(self.interval)

    def stop(self) -> None:
        self.stop_event.set()


class Poller(threading.Thread):
    def __init__(self, scanner: FileScanner, interval: float = POLL_INTERVAL_SECONDS):
        super().__init__(daemon=True)
        self.scanner = scanner
        self.interval = interval
        self.stop_event = threading.Event()

    def run(self) -> None:
        while not self.stop_event.is_set():
            try:
                self.scanner.scan_all()
            except Exception:
                pass
            self.stop_event.wait(self.interval)

    def stop(self) -> None:
        self.stop_event.set()


class TimelineHTTPRequestHandler(BaseHTTPRequestHandler):
    server_version = "OpenClawTimeline/1.0"

    def do_GET(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)
        try:
            if path == "/":
                self._handle_root(query)
            elif path == "/health":
                self._write_text("ok", content_type="text/plain; charset=utf-8")
            elif path == "/agents":
                self._handle_agents(query)
            elif path == "/accounts":
                self._handle_accounts(query)
            elif path == "/alerts":
                self._handle_alerts(query)
            elif path == "/diagnostics":
                self._handle_diagnostics()
            elif path == "/maintenance/cleanup":
                self._handle_cleanup(query)
            elif path == "/api/diagnostics":
                self._handle_api_diagnostics()
            elif path == "/configured-agents":
                self._handle_configured_agents(query)
            elif path == "/configured-accounts":
                self._handle_configured_accounts(query)
            elif path == "/api/configured-agents":
                self._handle_api_configured_agents(query)
            elif path == "/api/configured-accounts":
                self._handle_api_configured_accounts(query)
            elif path.startswith("/agent/"):
                self._handle_agent(path.split("/agent/", 1)[1], query)
            elif path.startswith("/session/"):
                self._handle_session(path.split("/session/", 1)[1], query)
            elif path == "/api/agents":
                self._handle_api_agents(query)
            elif path == "/api/accounts":
                self._handle_api_accounts(query)
            elif path == "/api/alerts":
                self._handle_api_alerts(query)
            elif path == "/export/agents.json":
                self._handle_export_agents(query)
            elif path == "/export/accounts.json":
                self._handle_export_accounts(query)
            elif path.startswith("/api/agent/"):
                self._handle_api_agent(path.split("/api/agent/", 1)[1], query)
            elif path.startswith("/api/session/"):
                self._handle_api_session(path.split("/api/session/", 1)[1], query)
            elif path.startswith("/export/agent/") and path.endswith(".json"):
                self._handle_export_agent(path.split("/export/agent/", 1)[1][:-5], query)
            elif path.startswith("/export/session/") and path.endswith(".json"):
                self._handle_export_session(path.split("/export/session/", 1)[1][:-5], query)
            elif path.startswith("/export/account/") and path.endswith(".json"):
                self._handle_export_account(path.split("/export/account/", 1)[1][:-5], query)
            elif path.startswith("/account/"):
                self._handle_account(path.split("/account/", 1)[1], query)
            elif path.startswith("/api/account/"):
                self._handle_api_account(path.split("/api/account/", 1)[1], query)
            else:
                self._send_error_text(HTTPStatus.NOT_FOUND, "Not Found")
        except Exception as exc:
            self._send_error_text(HTTPStatus.INTERNAL_SERVER_ERROR, "Internal Server Error")

    def do_POST(self) -> None:
        parsed = urlsplit(self.path)
        path = parsed.path
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except Exception:
            length = 0
        body = self.rfile.read(max(0, length)) if length else b""
        form = parse_qs(body.decode("utf-8", "replace"))
        try:
            if path == "/maintenance/cleanup":
                self._handle_cleanup_post(form)
            else:
                self._send_error_text(HTTPStatus.NOT_FOUND, "Not Found")
        except Exception:
            self._send_error_text(HTTPStatus.INTERNAL_SERVER_ERROR, "Internal Server Error")

    def log_message(self, format: str, *args: Any) -> None:
        # Keep the server quiet by default.
        return

    @property
    def db(self) -> TimelineDB:
        return self.server.db  # type: ignore[attr-defined]

    def _redirect(self, target: str) -> None:
        self.send_response(HTTPStatus.SEE_OTHER)
        self.send_header("Location", target)
        self.end_headers()

    def _send_json(self, payload: Any, status: int = 200) -> None:
        data = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _write_text(self, text: str, content_type: str = "text/html; charset=utf-8", status: int = 200) -> None:
        data = text.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _send_error_text(self, status: int, message: str) -> None:
        self._write_text(message, content_type="text/plain; charset=utf-8", status=status)

    def _html_page(self, title: str, body: str, refresh_seconds: int = 0, page_attrs: str = "") -> str:
        refresh_meta = ""
        if refresh_seconds and refresh_seconds > 0:
            refresh_meta = f'<meta http-equiv="refresh" content="{int(refresh_seconds)}">'
        page_attrs = page_attrs.strip()
        page_attr_html = f" {page_attrs}" if page_attrs else ""
        return f"""<!doctype html>
<html lang="zh-CN">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{html.escape(title)}</title>
  {refresh_meta}
  <style>
    :root {{
      color-scheme: light;
      --bg: #f6f7fb;
      --panel: #ffffff;
      --text: #1f2937;
      --muted: #6b7280;
      --line: #d9dee8;
      --accent: #0f766e;
      --accent-soft: #e6fffb;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      background: linear-gradient(180deg, #f8fafc 0%, var(--bg) 100%);
      color: var(--text);
      font: 14px/1.5 -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC",
        "Hiragino Sans GB", "Microsoft YaHei", sans-serif;
    }}
    a {{ color: var(--accent); text-decoration: none; }}
    a:hover {{ text-decoration: underline; }}
    .wrap {{ max-width: 1720px; margin: 0 auto; padding: 14px 12px 20px; }}
    .topbar {{
      display: flex;
      gap: 12px;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 8px;
    }}
    .brand {{
      display: flex;
      align-items: baseline;
      gap: 10px;
      min-width: 0;
    }}
    h1 {{ margin: 0; font-size: 20px; letter-spacing: -0.02em; }}
    .sub {{ color: var(--muted); }}
    .chip {{
      display: inline-flex;
      align-items: center;
      gap: 4px;
      padding: 3px 9px;
      border: 1px solid var(--line);
      border-radius: 999px;
      background: #fff;
      color: var(--muted);
      white-space: nowrap;
    }}
    .badge {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border: 1px solid var(--line);
      border-radius: 999px;
      white-space: nowrap;
      font-size: 12px;
      font-weight: 600;
    }}
    .badge-stack {{
      display: grid;
      gap: 6px;
      align-content: start;
    }}
    .badge-row {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
    }}
    .badge.status-configured-and-active {{
      background: #ecfdf5;
      border-color: #86efac;
      color: #166534;
    }}
    .badge.status-configured-but-inactive {{
      background: #eff6ff;
      border-color: #93c5fd;
      color: #1d4ed8;
    }}
    .badge.status-active-but-not-found-in-config {{
      background: #fff7ed;
      border-color: #fdba74;
      color: #c2410c;
    }}
    .badge.status-disabled {{
      background: #fef2f2;
      border-color: #fca5a5;
      color: #b91c1c;
    }}
    .badge.status-not-loaded {{
      background: #eef2ff;
      border-color: #c7d2fe;
      color: #4338ca;
    }}
    .badge.status-not-running {{
      background: #f5f3ff;
      border-color: #d8b4fe;
      color: #7c3aed;
    }}
    .badge.status-unknown {{
      background: #f8fafc;
      border-color: #cbd5e1;
      color: #475569;
    }}
    .badge.tag-configured,
    .badge.tag-active,
    .badge.tag-inactive,
    .badge.tag-enabled,
    .badge.tag-disabled,
    .badge.tag-loaded,
    .badge.tag-not_loaded,
    .badge.tag-running,
    .badge.tag-not_running,
    .badge.tag-orphan {{
      font-weight: 500;
      padding: 3px 8px;
    }}
    .badge.tag-configured {{ background: #f8fafc; color: #334155; }}
    .badge.tag-active {{ background: #ecfdf5; color: #166534; }}
    .badge.tag-inactive {{ background: #eff6ff; color: #1d4ed8; }}
    .badge.tag-enabled {{ background: #f1f5f9; color: #334155; }}
    .badge.tag-disabled {{ background: #fef2f2; color: #b91c1c; }}
    .badge.tag-loaded {{ background: #eef2ff; color: #4338ca; }}
    .badge.tag-not_loaded {{ background: #e2e8f0; color: #475569; }}
    .badge.tag-running {{ background: #f5f3ff; color: #7c3aed; }}
    .badge.tag-not_running {{ background: #f3e8ff; color: #6d28d9; }}
    .badge.tag-orphan {{ background: #fff7ed; color: #c2410c; }}
    .alert-badge {{
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 4px 10px;
      border-radius: 999px;
      border: 1px solid var(--line);
      font-size: 12px;
      font-weight: 600;
      white-space: nowrap;
    }}
    .alert-severity-critical {{ background: #fef2f2; border-color: #fca5a5; color: #b91c1c; }}
    .alert-severity-warning {{ background: #fffbeb; border-color: #fcd34d; color: #b45309; }}
    .alert-severity-info {{ background: #eff6ff; border-color: #93c5fd; color: #1d4ed8; }}
    details.alert-group {{
      border: 1px solid var(--line);
      border-radius: 14px;
      background: #fff;
      padding: 0;
      overflow: hidden;
    }}
    details.alert-group > summary {{
      cursor: pointer;
      list-style: none;
      padding: 8px 12px;
      background: #fafafa;
      font-weight: 700;
      border-bottom: 1px solid #eef2f7;
    }}
    details.alert-group > summary::-webkit-details-marker {{ display: none; }}
    .alert-summary-meta {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-top: 8px;
    }}
    .alert-row {{
      display: grid;
      gap: 6px;
    }}
    .alert-row .summary-item {{
      background: #fff;
    }}
    .channel-group {{
      display: grid;
      gap: 8px;
    }}
    .channel-group h3 {{
      margin: 0;
      font-size: 15px;
    }}
    .channel-title {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px;
      align-items: center;
    }}
    .entity-title {{
      display: block;
      font-weight: 700;
      margin-bottom: 2px;
    }}
    .entity-meta {{
      display: block;
      color: var(--muted);
      font-size: 12px;
      line-height: 1.35;
    }}
    .grid {{
      display: grid;
      gap: 12px;
    }}
    .card {{
      background: var(--panel);
      border: 1px solid var(--line);
      border-radius: 14px;
      padding: 12px 14px;
      box-shadow: 0 1px 0 rgba(15, 23, 42, 0.02);
    }}
    .card h2, .card h3 {{
      margin: 0 0 8px;
      font-size: 16px;
    }}
    .row {{
      display: flex;
      flex-wrap: wrap;
      gap: 8px 14px;
      align-items: center;
      margin-bottom: 10px;
    }}
    .filters {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 8px;
      margin-bottom: 10px;
    }}
    label {{
      display: grid;
      gap: 4px;
      color: var(--muted);
      font-size: 12px;
    }}
    input {{
      width: 100%;
      padding: 7px 9px;
      border-radius: 10px;
      border: 1px solid var(--line);
      background: #fff;
      color: var(--text);
    }}
    .btn {{
      display: inline-block;
      padding: 7px 10px;
      border-radius: 10px;
      border: 1px solid var(--line);
      background: #fff;
      cursor: pointer;
    }}
    .btn.primary {{
      background: var(--accent);
      color: white;
      border-color: var(--accent);
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      background: #fff;
      border: 1px solid var(--line);
      border-radius: 14px;
      overflow: hidden;
    }}
    .realtime-table {{
      table-layout: fixed;
    }}
    .realtime-table col.time {{ width: 162px; }}
    .realtime-table col.direction {{ width: 58px; }}
    .realtime-table col.channel {{ width: 98px; }}
    .realtime-table col.account {{ width: 110px; }}
    .realtime-table col.peer {{ width: 180px; }}
    .realtime-table col.agent {{ width: 96px; }}
    th, td {{
      text-align: left;
      padding: 8px 10px;
      border-bottom: 1px solid #eef2f7;
      vertical-align: top;
    }}
    th {{
      font-size: 12px;
      color: var(--muted);
      background: #fafafa;
    }}
    .realtime-table th {{
      position: sticky;
      top: 0;
      z-index: 1;
    }}
    .realtime-table .mono {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
      font-size: 12px;
      white-space: nowrap;
    }}
    .realtime-table .text-cell {{
      white-space: pre-wrap;
      word-break: break-word;
      font-size: 15px;
      line-height: 1.6;
      cursor: pointer;
    }}
    .realtime-table .text-cell:hover {{
      background: rgba(15, 118, 110, 0.06);
    }}
    .realtime-table .meta-cell {{
      font-size: 12px;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
      color: var(--text);
    }}
    .accounts-table {{
      table-layout: fixed;
    }}
    .accounts-table th,
    .accounts-table td {{
      padding: 6px 8px;
      font-size: 12px;
    }}
    .accounts-table .entity-title {{
      margin-bottom: 0;
      font-size: 12px;
      line-height: 1.2;
    }}
    .accounts-table .entity-meta {{
      font-size: 11px;
      line-height: 1.2;
    }}
    .realtime-table tr.dir-in td.text-cell {{
      background: linear-gradient(90deg, rgba(15, 118, 110, 0.045), transparent 34%);
    }}
    .realtime-table tr.dir-out td.text-cell {{
      background: linear-gradient(90deg, rgba(37, 99, 235, 0.045), transparent 34%);
    }}
    .realtime-table tr.dir-in td,
    .realtime-table tr.dir-in .chip {{
      border-color: rgba(15, 118, 110, 0.22);
    }}
    .realtime-table tr.dir-in .chip {{
      background: rgba(15, 118, 110, 0.08);
      color: #0f766e;
    }}
    .realtime-table tr.dir-out td,
    .realtime-table tr.dir-out .chip {{
      border-color: rgba(37, 99, 235, 0.22);
    }}
    .realtime-table tr.dir-out .chip {{
      background: rgba(37, 99, 235, 0.08);
      color: #1d4ed8;
    }}
    tr:hover td {{ background: #fcfcfd; }}
    .event {{
      border-left: 3px solid var(--accent);
      padding-left: 12px;
    }}
    .meta {{
      color: var(--muted);
      font-size: 12px;
      margin-bottom: 4px;
    }}
    .preview {{
      white-space: pre-wrap;
      word-break: break-word;
      margin: 6px 0 8px;
    }}
    .message-snippets {{
      display: grid;
      gap: 4px;
      max-width: 420px;
    }}
    .message-snippet {{
      border: 1px solid var(--line);
      border-radius: 12px;
      background: #fbfdff;
      padding: 6px 8px;
    }}
    .message-snippet .snippet-meta {{
      display: flex;
      flex-wrap: wrap;
      gap: 6px;
      margin-bottom: 4px;
    }}
    .message-snippet .snippet-preview {{
      font-size: 12px;
      white-space: pre-wrap;
      word-break: break-word;
    }}
    .summary {{
      display: grid;
      gap: 6px;
    }}
    .summary-grid {{
      display: grid;
      gap: 6px;
      grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
    }}
    .summary-grid.tight {{
      grid-template-columns: repeat(auto-fit, minmax(120px, 1fr));
    }}
    .summary-item {{
      padding: 6px 8px;
      border: 1px solid var(--line);
      border-radius: 12px;
      background: #fafafa;
    }}
    .summary-item .label {{
      color: var(--muted);
      font-size: 12px;
      margin-bottom: 3px;
    }}
    .summary-item .value {{
      font-size: 13px;
      word-break: break-word;
    }}
    pre {{
      margin: 0;
      padding: 12px;
      background: #0b1020;
      color: #d4e1ff;
      border-radius: 12px;
      overflow: auto;
      white-space: pre-wrap;
      word-break: break-word;
    }}
    .footer {{
      color: var(--muted);
      font-size: 12px;
      margin-top: 18px;
    }}
    .stack {{ display: grid; gap: 12px; }}
    .muted {{ color: var(--muted); }}
    .pager {{ display: flex; flex-wrap: wrap; gap: 6px; align-items: center; }}
    .notice {{
      padding: 6px 8px;
      border-radius: 12px;
      background: var(--accent-soft);
      border: 1px solid #c8f0ea;
      font-size: 12px;
    }}
    .notice.warning {{
      background: #fff7ed;
      border-color: #fdba74;
      color: #9a3412;
    }}
    .text-modal {{
      position: fixed;
      inset: 0;
      display: none;
      align-items: center;
      justify-content: center;
      padding: 24px;
      background: rgba(15, 23, 42, 0.55);
      z-index: 9999;
    }}
    .text-modal.open {{
      display: flex;
    }}
    .text-modal-panel {{
      width: min(1100px, 100%);
      max-height: min(86vh, 900px);
      display: grid;
      gap: 12px;
      background: #fff;
      border: 1px solid var(--line);
      border-radius: 18px;
      box-shadow: 0 24px 80px rgba(15, 23, 42, 0.24);
      overflow: hidden;
    }}
    .text-modal-head {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      padding: 14px 18px;
      border-bottom: 1px solid #eef2f7;
      background: #fafafa;
    }}
    .text-modal-title {{
      font-weight: 700;
      min-width: 0;
    }}
    .text-modal-close {{
      border: 1px solid var(--line);
      background: #fff;
      color: var(--text);
      border-radius: 10px;
      padding: 6px 10px;
      cursor: pointer;
      font: inherit;
    }}
    .text-modal-close:hover {{
      background: #f8fafc;
    }}
    .text-modal-body {{
      padding: 18px;
      overflow: auto;
      white-space: pre-wrap;
      word-break: break-word;
      font-size: 15px;
      line-height: 1.7;
      background: #fff;
    }}
  </style>
</head>
<body>
  <div class="wrap"{page_attr_html}>
    {body}
  </div>
  <div class="text-modal" id="text-modal" aria-hidden="true">
    <div class="text-modal-panel" role="dialog" aria-modal="true" aria-labelledby="text-modal-title">
      <div class="text-modal-head">
        <div class="text-modal-title" id="text-modal-title">完整文本</div>
        <button class="text-modal-close" type="button" id="text-modal-close">关闭</button>
      </div>
      <div class="text-modal-body" id="text-modal-body"></div>
    </div>
  </div>
  <script>
    (() => {{
      const nodes = Array.from(document.querySelectorAll("[data-refresh-countdown]"));
      if (!nodes.length) {{
        // keep going; the text modal still needs to work
      }}
      const initial = Number(nodes[0].dataset.refreshCountdown || 0);
      if (!Number.isFinite(initial) || initial <= 0) {{
        // no countdown chip on this page
      }}
      if (Number.isFinite(initial) && initial > 0) {{
        let remaining = initial;
        const render = () => {{
          const text = `${{Math.max(remaining, 0)}}s`;
          nodes.forEach((node) => {{
            node.textContent = text;
          }});
        }};
        render();
        const timer = window.setInterval(() => {{
          remaining -= 1;
          render();
          if (remaining <= 0) {{
            window.clearInterval(timer);
          }}
        }}, 1000);
      }}

      const wrap = document.querySelector(".wrap");
      if (wrap && wrap.dataset && wrap.dataset.pageKind === "home" && wrap.dataset.audioKey) {{
        const storageKey = `openclaw:home-audio:${{wrap.dataset.audioKey}}`;
        const armKey = "openclaw:home-audio-armed";
        const currentCount = Number(wrap.dataset.audioCount || 0);
        const currentStamp = wrap.dataset.audioStamp || "";
        const raw = window.localStorage ? window.localStorage.getItem(storageKey) : "";
        let previous = null;
        if (raw) {{
          try {{
            previous = JSON.parse(raw);
          }} catch (_err) {{
            previous = null;
          }}
        }}
        const audioArmed = window.localStorage ? window.localStorage.getItem(armKey) === "1" : false;
        const shouldPlay = previous && (
          Number(previous.count || 0) < currentCount ||
          (!!currentStamp && currentStamp !== String(previous.stamp || ""))
        );
        if (shouldPlay) {{
          try {{
            const AudioContextClass = window.AudioContext || window.webkitAudioContext;
            if (AudioContextClass) {{
              const audioCtx = new AudioContextClass();
              const playTripleBeep = () => {{
                const startAt = audioCtx.currentTime;
                const beep = (delaySeconds) => {{
                  const osc = audioCtx.createOscillator();
                  const gain = audioCtx.createGain();
                  osc.type = "sine";
                  osc.frequency.value = 880;
                  gain.gain.value = 0.0001;
                  osc.connect(gain);
                  gain.connect(audioCtx.destination);
                  const at = startAt + delaySeconds;
                  gain.gain.exponentialRampToValueAtTime(0.18, at + 0.01);
                  gain.gain.exponentialRampToValueAtTime(0.0001, at + 0.28);
                  osc.start(at);
                  osc.stop(at + 0.3);
                }};
                beep(0.0);
                beep(0.18);
                beep(0.36);
              }};
              const maybePlay = () => {{
                try {{
                  playTripleBeep();
                  window.setTimeout(() => {{
                    try {{
                      audioCtx.close();
                    }} catch (_err) {{}}
                  }}, 900);
                }} catch (_err) {{
                  try {{
                    audioCtx.close();
                  }} catch (_closeErr) {{}}
                }}
              }};
              const onUserGesture = () => {{
                if (window.localStorage) {{
                  try {{
                    window.localStorage.setItem(armKey, "1");
                  }} catch (_err) {{}}
                }}
                if (audioCtx.state === "suspended") {{
                  audioCtx.resume().then(maybePlay).catch(maybePlay);
                }} else {{
                  maybePlay();
                }}
              }};
              if (audioArmed) {{
                if (audioCtx.state === "suspended") {{
                  audioCtx.resume().then(maybePlay).catch(maybePlay);
                }} else {{
                  maybePlay();
                }}
              }} else {{
                const gestureOptions = {{once: true, passive: true}};
                window.addEventListener("pointerdown", onUserGesture, gestureOptions);
                window.addEventListener("keydown", onUserGesture, gestureOptions);
                window.addEventListener("touchstart", onUserGesture, gestureOptions);
                if (audioCtx.state === "suspended") {{
                  audioCtx.resume().catch(() => {{}});
                }}
                maybePlay();
              }}
            }}
          }} catch (_err) {{
            // Browsers may block autoplay until the user interacts with the page.
          }}
        }}
        if (window.localStorage) {{
          try {{
            window.localStorage.setItem(storageKey, JSON.stringify({{count: currentCount, stamp: currentStamp}}));
          }} catch (_err) {{}}
        }}
      }}

      const modal = document.getElementById("text-modal");
      const modalBody = document.getElementById("text-modal-body");
      const modalTitle = document.getElementById("text-modal-title");
      const modalClose = document.getElementById("text-modal-close");
      const openModal = (title, text) => {{
        if (!modal || !modalBody || !modalTitle) {{
          return;
        }}
        modalTitle.textContent = title || "完整文本";
        modalBody.textContent = text || "";
        modal.classList.add("open");
        modal.setAttribute("aria-hidden", "false");
      }};
      const closeModal = () => {{
        if (!modal) {{
          return;
        }}
        modal.classList.remove("open");
        modal.setAttribute("aria-hidden", "true");
      }};
      document.querySelectorAll("[data-full-text]").forEach((cell) => {{
        cell.addEventListener("click", () => {{
          const title = cell.getAttribute("data-full-title") || "完整文本";
          const text = cell.getAttribute("data-full-text") || cell.textContent || "";
          openModal(title, text);
        }});
      }});
      if (modalClose) {{
        modalClose.addEventListener("click", closeModal);
      }}
      if (modal) {{
        modal.addEventListener("click", (event) => {{
          if (event.target === modal) {{
            closeModal();
          }}
        }});
      }}
      document.addEventListener("keydown", (event) => {{
        if (event.key === "Escape") {{
          closeModal();
        }}
      }});
    }})();
  </script>
</body>
</html>"""

    def _nav(self) -> str:
        return """
        <div class="row" style="margin-bottom:16px;">
          <a class="btn" href="/">Home</a>
          <a class="btn" href="/agents">Agents</a>
          <a class="btn" href="/accounts">Accounts</a>
          <a class="btn" href="/alerts">Alerts</a>
          <a class="btn" href="/configured-agents">Configured Agents</a>
          <a class="btn" href="/configured-accounts">Configured Accounts</a>
          <a class="btn" href="/health">Health</a>
          <a class="btn" href="/diagnostics">Diagnostics</a>
        </div>
        """

    def _refresh_value(self, query: Dict[str, List[str]], default: int = 0) -> int:
        raw = self._first(query, "refresh", default)
        try:
            value = int(float(str(raw).strip()))
        except Exception:
            return default
        return value if value in {0, 5, 10, 30} else default

    def _page_range_text(self, total: int, offset: int, shown: int) -> str:
        if total <= 0 or shown <= 0:
            return "0 / 0"
        start = min(total, offset + 1)
        end = min(total, offset + shown)
        return f"{start}-{end} / {total}"

    def _filter_chip(self, label: str, value: Any) -> str:
        if value in (None, ""):
            return ""
        return f'<span class="chip">{html.escape(label)}={html.escape(str(value))}</span>'

    def _filter_summary(self, state: Dict[str, Any], keys: Iterable[str]) -> str:
        chips = []
        for key in keys:
            if key in state and state.get(key) not in (None, ""):
                chips.append(self._filter_chip(key, state.get(key)))
        if not chips:
            chips.append('<span class="chip">no filters</span>')
        return "".join(chips)

    def _refresh_select(self, value: int) -> str:
        options = []
        for choice in (0, 5, 10, 30):
            selected = " selected" if int(value or 0) == choice else ""
            label = "off" if choice == 0 else f"{choice}s"
            options.append(f'<option value="{choice}"{selected}>{label}</option>')
        return f'<select name="refresh">{"".join(options)}</select>'

    def _view_select(self, value: Any) -> str:
        current = (str(value or "messages").strip().lower())
        if current not in {"messages", "all"}:
            current = "messages"
        options = []
        for choice, label in (("messages", "messages"), ("all", "all")):
            selected = " selected" if current == choice else ""
            options.append(f'<option value="{choice}"{selected}>{label}</option>')
        return f'<select name="view">{"".join(options)}</select>'

    def _is_messages_view(self, state: Dict[str, Any]) -> bool:
        return str(state.get("view") or "messages").strip().lower() == "messages"

    def _effective_event_filters(self, state: Dict[str, Any]) -> Dict[str, Any]:
        filters = dict(state)
        if self._is_messages_view(state):
            filters["source"] = "audit_event"
            filters["event_type"] = list(MESSAGE_VIEW_EVENT_TYPES)
        return filters

    def _page_shell(
        self,
        *,
        title: str,
        subtitle: str,
        state: Dict[str, Any],
        total: int,
        shown: int,
        offset: int,
        back_href: str,
        back_label: str = "Back",
        extra_links: str = "",
        summary_keys: Optional[Iterable[str]] = None,
        stats: Optional[List[Tuple[str, Any]]] = None,
        refresh_seconds: int = 0,
    ) -> str:
        summary_keys = list(summary_keys or [])
        stats = stats or []
        refresh_chip = (
            '<span class="chip">refresh '
            f'<span data-refresh-countdown="{int(refresh_seconds)}">{int(refresh_seconds)}s</span>'
            '</span>'
            if refresh_seconds > 0
            else '<span class="chip">refresh off</span>'
        )
        stat_html = "".join(
            f'<div class="summary-item"><div class="label">{html.escape(str(label))}</div><div class="value">{html.escape(str(value))}</div></div>'
            for label, value in stats
        )
        summary_html = self._filter_summary(state, summary_keys)
        return f"""
        <div class="topbar">
          <div class="brand">
            <h1>{html.escape(title)}</h1>
            <span class="sub">{html.escape(subtitle)}</span>
          </div>
          <div class="row">
            <a class="btn" href="{html.escape(back_href)}">{html.escape(back_label)}</a>
            {extra_links}
          </div>
        </div>
        {self._nav()}
        <div class="card summary">
          <div class="row">
            <span class="chip">total {int(total)}</span>
            <span class="chip">showing {html.escape(self._page_range_text(total, offset, shown))}</span>
            {refresh_chip}
          </div>
          <div class="row">
            {summary_html}
          </div>
          <div class="summary-grid">
            {stat_html}
          </div>
        </div>
        """

    def _status_select(self, value: Any) -> str:
        current = (str(value or "").strip().lower())
        options = []
        for choice in STATUS_FILTER_ORDER:
            selected = " selected" if current == choice else ""
            label = STATUS_FILTER_LABELS.get(choice, choice or "any")
            options.append(f'<option value="{html.escape(choice)}"{selected}>{html.escape(label)}</option>')
        return f'<select name="status">{"".join(options)}</select>'

    def _severity_select(self, value: Any) -> str:
        current = (str(value or "").strip().lower())
        options = ['<option value="">any</option>']
        for choice in ("critical", "warning", "info"):
            selected = " selected" if current == choice else ""
            options.append(f'<option value="{choice}"{selected}>{choice}</option>')
        return f'<select name="severity">{"".join(options)}</select>'

    def _status_badge_html(self, row: Dict[str, Any]) -> str:
        display, tags, slug = inventory_status_info(row)
        main = html.escape(display)
        chips = "".join(
            f'<span class="badge tag-{html.escape(tag)}">{html.escape(tag)}</span>' for tag in tags
        )
        return f'<div class="badge-stack"><span class="badge status-{html.escape(slug)}">{main}</span><div class="badge-row">{chips}</div></div>'

    def _inventory_status_counts(self, rows: List[Dict[str, Any]]) -> Dict[str, int]:
        counts = {
            "configured_and_active": 0,
            "configured_but_inactive": 0,
            "orphan": 0,
            "disabled": 0,
            "not_loaded": 0,
            "not_running": 0,
            "unknown": 0,
        }
        for row in rows:
            status = inventory_display_status(row)
            if status == "configured and active":
                counts["configured_and_active"] += 1
            elif status == "configured but inactive":
                counts["configured_but_inactive"] += 1
            elif status == "active but not found in config":
                counts["orphan"] += 1
            elif status == "disabled":
                counts["disabled"] += 1
            elif status == "not loaded":
                counts["not_loaded"] += 1
            elif status == "not running":
                counts["not_running"] += 1
            else:
                counts["unknown"] += 1
        return counts

    def _severity_rank(self, severity: Optional[str]) -> int:
        return {"critical": 3, "warning": 2, "info": 1}.get((severity or "").strip().lower(), 0)

    def _highest_severity(self, severities: Iterable[str]) -> str:
        best = ""
        best_rank = 0
        for severity in severities:
            rank = self._severity_rank(severity)
            if rank > best_rank:
                best = (severity or "").strip().lower()
                best_rank = rank
        return best

    def _alert_type_label(self, alert_type: str) -> str:
        return (alert_type or "").strip().lower()

    def _channel_group_label(self, channel_id: Optional[str]) -> str:
        text = (channel_id or "").strip().lower()
        if text in {"telegram", "tg"} or text.startswith("telegram"):
            return "Telegram"
        if text in {"weixin", "wechat", "wx"} or "weixin" in text or "wechat" in text or text.startswith("openclaw-weixin"):
            return "Weixin"
        if text in {"discord", "dc"} or text.startswith("discord"):
            return "Discord"
        return "Other / Unknown"

    def _channel_group_order(self, label: str) -> int:
        order = {"Telegram": 0, "Weixin": 1, "Discord": 2, "Other / Unknown": 3}
        return order.get(label, 99)

    def _alert_key(self, alert: Dict[str, Any]) -> Tuple[str, str, str, str, str]:
        return (
            str(alert.get("entity_kind") or ""),
            str(alert.get("alert_type") or ""),
            str(alert.get("channel_id") or ""),
            str(alert.get("account_id") or ""),
            str(alert.get("agent_id") or ""),
        )

    def _make_alert(
        self,
        *,
        entity_kind: str,
        alert_type: str,
        severity: str,
        agent_id: str = "",
        channel_id: str = "",
        account_id: str = "",
        bound_agent_id: str = "",
        display_status: str = "",
        summary: str = "",
        entity_state: str = "",
    ) -> Dict[str, Any]:
        return {
            "entity_kind": entity_kind,
            "alert_type": alert_type,
            "severity": severity,
            "agent_id": agent_id,
            "channel_id": channel_id,
            "account_id": account_id,
            "bound_agent_id": bound_agent_id,
            "display_status": display_status,
            "summary": summary,
            "entity_state": entity_state,
        }

    def _filter_alerts(self, alerts: List[Dict[str, Any]], state: Dict[str, Any]) -> List[Dict[str, Any]]:
        severity = (state.get("severity") or "").strip().lower()
        alert_type = (state.get("alert_type") or "").strip().lower()
        channel_id = (state.get("channel_id") or "").strip().lower()
        agent_id = (state.get("agent_id") or "").strip().lower()
        filtered: List[Dict[str, Any]] = []
        for alert in alerts:
            if severity and str(alert.get("severity") or "").strip().lower() != severity:
                continue
            if alert_type and str(alert.get("alert_type") or "").strip().lower() != alert_type:
                continue
            if channel_id and str(alert.get("channel_id") or "").strip().lower() != channel_id:
                continue
            if agent_id:
                alert_agent = str(alert.get("agent_id") or "").strip().lower()
                bound_agent = str(alert.get("bound_agent_id") or "").strip().lower()
                if alert_agent != agent_id and bound_agent != agent_id:
                    continue
            filtered.append(alert)
        return filtered

    def _alert_summary(self, alerts: List[Dict[str, Any]]) -> Dict[str, Any]:
        severity_counts = {"critical": 0, "warning": 0, "info": 0}
        type_counts: Dict[str, int] = defaultdict(int)
        for alert in alerts:
            severity = (alert.get("severity") or "").strip().lower()
            alert_type = (alert.get("alert_type") or "").strip().lower()
            if severity in severity_counts:
                severity_counts[severity] += 1
            if alert_type:
                type_counts[alert_type] += 1
        return {
            "total": len(alerts),
            "critical": severity_counts["critical"],
            "warning": severity_counts["warning"],
            "info": severity_counts["info"],
            "by_severity": severity_counts,
            "by_type": dict(sorted(type_counts.items())),
        }

    def _build_alert_bundle(self) -> Dict[str, Any]:
        server = getattr(self.server, "inactive_threshold_minutes", 10.0)
        try:
            threshold_minutes = float(server)
        except Exception:
            threshold_minutes = 10.0
        threshold_seconds = max(0.0, threshold_minutes * 60.0)
        now = now_ts()
        agents = self.db.get_agents_summary()
        accounts = self.db.get_account_summary_rows()
        configured_agents = {
            str(row.get("agent_key") or row.get("agent_id") or "").strip()
            for row in agents
            if boolish(row.get("configured"))
        }
        configured_agents.discard("")
        agent_alerts: List[Dict[str, Any]] = []
        account_alerts: List[Dict[str, Any]] = []

        def add_alert(target: List[Dict[str, Any]], alert: Dict[str, Any]) -> None:
            target.append(alert)

        for row in accounts:
            channel_id = str(row.get("channel_id") or "")
            account_id = str(row.get("account_id") or "")
            bound_agent_id = str(row.get("bound_agent_id") or "")
            display_status = str(row.get("display_status") or row.get("inventory_state") or inventory_display_status(row))
            if boolish(row.get("configured")) and int(row.get("event_count") or 0) == 0:
                first_seen = float(row.get("first_seen") or 0.0)
                last_config_scan_at = float(row.get("last_config_scan_at") or 0.0)
                reference_at = max(first_seen, last_config_scan_at)
                if reference_at <= 0.0 or now - reference_at >= threshold_seconds:
                    add_alert(
                        account_alerts,
                        self._make_alert(
                            entity_kind="account",
                            alert_type="configured_but_inactive_too_long",
                            severity="warning",
                            agent_id=bound_agent_id,
                            channel_id=channel_id,
                            account_id=account_id,
                            bound_agent_id=bound_agent_id,
                            display_status=display_status,
                            summary=f"configured account has no events for at least {int(threshold_minutes)} minutes",
                            entity_state="configured inactive",
                        ),
                    )
            if not boolish(row.get("configured")) and int(row.get("event_count") or 0) > 0:
                add_alert(
                    account_alerts,
                    self._make_alert(
                        entity_kind="account",
                        alert_type="active_but_not_found_in_config",
                        severity="critical",
                        agent_id=bound_agent_id,
                        channel_id=channel_id,
                        account_id=account_id,
                        bound_agent_id=bound_agent_id,
                        display_status=display_status,
                        summary="account has events but is missing from configured inventory",
                        entity_state="event-only",
                    ),
                )
            if boolish(row.get("configured")) and not boolish(row.get("loaded")):
                add_alert(
                    account_alerts,
                    self._make_alert(
                        entity_kind="account",
                        alert_type="configured_but_not_loaded",
                        severity="warning",
                        agent_id=bound_agent_id,
                        channel_id=channel_id,
                        account_id=account_id,
                        bound_agent_id=bound_agent_id,
                        display_status=display_status,
                        summary="configured account is not loaded",
                        entity_state="configured not loaded",
                    ),
                )
            if boolish(row.get("configured")) and not boolish(row.get("running")):
                add_alert(
                    account_alerts,
                    self._make_alert(
                        entity_kind="account",
                        alert_type="configured_but_not_running",
                        severity="warning",
                        agent_id=bound_agent_id,
                        channel_id=channel_id,
                        account_id=account_id,
                        bound_agent_id=bound_agent_id,
                        display_status=display_status,
                        summary="configured account is not running",
                        entity_state="configured not running",
                    ),
                )
            if boolish(row.get("configured")) and bound_agent_id and bound_agent_id not in configured_agents:
                add_alert(
                    account_alerts,
                    self._make_alert(
                        entity_kind="account",
                        alert_type="account_bound_to_missing_agent",
                        severity="critical",
                        agent_id=bound_agent_id,
                        channel_id=channel_id,
                        account_id=account_id,
                        bound_agent_id=bound_agent_id,
                        display_status=display_status,
                        summary="bound_agent_id is not present in configured_agents",
                        entity_state="missing bound agent",
                    ),
                )

        for row in agents:
            agent_id = str(row.get("agent_key") or row.get("agent_id") or "")
            display_status = str(row.get("display_status") or row.get("inventory_state") or inventory_display_status(row))
            if boolish(row.get("configured")) and int(row.get("event_count") or 0) == 0:
                first_seen = float(row.get("first_seen") or 0.0)
                last_config_scan_at = float(row.get("last_config_scan_at") or 0.0)
                reference_at = max(first_seen, last_config_scan_at)
                if reference_at <= 0.0 or now - reference_at >= threshold_seconds:
                    add_alert(
                        agent_alerts,
                        self._make_alert(
                            entity_kind="agent",
                            alert_type="configured_but_inactive_too_long",
                            severity="warning",
                            agent_id=agent_id,
                            display_status=display_status,
                            summary=f"configured agent has no events for at least {int(threshold_minutes)} minutes",
                            entity_state="configured inactive",
                        ),
                    )
            if not boolish(row.get("configured")) and int(row.get("event_count") or 0) > 0:
                add_alert(
                    agent_alerts,
                    self._make_alert(
                        entity_kind="agent",
                        alert_type="active_but_not_found_in_config",
                        severity="critical",
                        agent_id=agent_id,
                        display_status=display_status,
                        summary="agent has events but is missing from configured inventory",
                        entity_state="event-only",
                    ),
                )
            if boolish(row.get("configured")) and not boolish(row.get("loaded")):
                add_alert(
                    agent_alerts,
                    self._make_alert(
                        entity_kind="agent",
                        alert_type="configured_but_not_loaded",
                        severity="warning",
                        agent_id=agent_id,
                        display_status=display_status,
                        summary="configured agent is not loaded",
                        entity_state="configured not loaded",
                    ),
                )
            if boolish(row.get("configured")) and not boolish(row.get("running")):
                add_alert(
                    agent_alerts,
                    self._make_alert(
                        entity_kind="agent",
                        alert_type="configured_but_not_running",
                        severity="warning",
                        agent_id=agent_id,
                        display_status=display_status,
                        summary="configured agent is not running",
                        entity_state="configured not running",
                    ),
                )
            if boolish(row.get("configured")) and int(row.get("bound_accounts_count") or 0) == 0:
                add_alert(
                    agent_alerts,
                    self._make_alert(
                        entity_kind="agent",
                        alert_type="agent_with_zero_bound_accounts",
                        severity="info",
                        agent_id=agent_id,
                        display_status=display_status,
                        summary="configured agent has no bound accounts",
                        entity_state="no bound accounts",
                    ),
                )

        account_alerts.sort(key=lambda item: (-self._severity_rank(item.get("severity")), str(item.get("alert_type") or ""), str(item.get("channel_id") or ""), str(item.get("account_id") or "")))
        agent_alerts.sort(key=lambda item: (-self._severity_rank(item.get("severity")), str(item.get("alert_type") or ""), str(item.get("agent_id") or "")))

        account_index: Dict[Tuple[str, str], List[Dict[str, Any]]] = defaultdict(list)
        for alert in account_alerts:
            account_index[(str(alert.get("channel_id") or ""), str(alert.get("account_id") or ""))].append(alert)
        agent_index: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        for alert in agent_alerts:
            agent_index[str(alert.get("agent_id") or "")].append(alert)

        summary = self._alert_summary(account_alerts + agent_alerts)
        summary["accounts_total"] = len(account_alerts)
        summary["agents_total"] = len(agent_alerts)

        return {
            "accounts_alerts": account_alerts,
            "agents_alerts": agent_alerts,
            "summary": summary,
            "account_index": account_index,
            "agent_index": agent_index,
        }

    def _recent_count(self, filters: Dict[str, Any], seconds: int) -> int:
        query = dict(filters)
        now = now_ts()
        query["since"] = max(0.0, now - float(seconds))
        return self.db.count_events(**query)

    def _realtime_audit_scope(self) -> Tuple[Path, bool, float, float]:
        today_start = time.mktime(time.strptime(local_date_string(), "%Y-%m-%d"))
        today_end = today_start + 24 * 60 * 60
        path = latest_audit_event_file() or current_audit_event_path()
        return path, path.exists(), today_start, today_end

    def _build_realtime_message_rows(
        self,
        events: List[Dict[str, Any]],
        *,
        event_types: Tuple[str, ...] = REALTIME_MESSAGE_EVENT_TYPES,
        configured_bindings: Optional[Dict[Tuple[str, str], str]] = None,
    ) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        configured_bindings = configured_bindings or {}
        ordered = sorted(events, key=lambda row: (float(row.get("ts") or 0.0), str(row.get("id") or "")))
        session_account: Dict[str, str] = {}
        conversation_account: Dict[str, str] = {}
        peer_account: Dict[str, str] = {}
        channel_account: Dict[Tuple[str, str], str] = {}
        session_agent: Dict[str, str] = {}
        conversation_agent: Dict[str, str] = {}
        peer_agent: Dict[str, str] = {}
        agent_account: Dict[Tuple[str, str], str] = {}
        account_agent: Dict[Tuple[str, str], str] = {}

        def remember(mapping: Dict[str, str], key: str, value: str) -> None:
            key = (key or "").strip()
            value = (value or "").strip()
            if key and value and key not in mapping:
                mapping[key] = value

        def configured_agent_for(channel_id: str, *candidates: str) -> str:
            channel_key = normalize_channel_key(channel_id)
            for candidate in candidates:
                account_key = normalize_associated_account_key(candidate)
                if not channel_key or not account_key:
                    continue
                bound = configured_bindings.get((channel_key, account_key))
                if bound:
                    return bound
            return ""

        def remember_pair(channel_id: str, account_id: str, agent_id: str) -> None:
            channel_key = normalize_channel_key(channel_id)
            account_key = normalize_associated_account_key(account_id)
            agent_key = normalize_identifier(agent_id)
            if not channel_key or not account_key or not agent_key:
                return
            if (channel_key, account_key) not in account_agent:
                account_agent[(channel_key, account_key)] = agent_key
            if (channel_key, agent_key) not in agent_account:
                agent_account[(channel_key, agent_key)] = account_key

        for event in ordered:
            raw = audit_event_object(event.get("raw_json"))
            ctx = audit_raw_context(event.get("raw_json"))
            event_obj = audit_raw_event(event.get("raw_json"))
            session_key = first_nonempty(event.get("session_key"), ctx.get("sessionKey"), ctx.get("session_key"), event.get("session_id"))
            conversation_id = first_nonempty(event.get("conversation_id"), ctx.get("conversationId"), ctx.get("conversation_id"), event_obj.get("from"), event_obj.get("to"))
            assoc_account_key = derive_associated_account_key(event.get("raw_json"), fallback=first_nonempty(conversation_id, session_key, event.get("account_id"), ctx.get("accountId")))
            peer = first_nonempty(event.get("peer"), event_obj.get("from"), event_obj.get("to"), conversation_id)
            if not peer:
                peer = infer_peer_from_payload(event.get("raw_json"), fallback=session_key)
            account_id = first_nonempty(event.get("account_id"), ctx.get("accountId"), ctx.get("account_id"))
            agent_id = first_nonempty(event.get("agent_id"), ctx.get("agentId"), ctx.get("agent_id"))
            direct_account = infer_account_from_payload(event.get("raw_json"), fallback=account_id)
            direct_agent = infer_agent_from_payload(event.get("raw_json"), session_key=session_key)
            direct_channel = infer_channel_from_payload(event.get("raw_json"), fallback=session_key)
            if not is_realtime_chat_channel(first_nonempty(direct_channel, event.get("channel_id"), ctx.get("channelId"), ctx.get("channel_id"))):
                continue
            direct_peer = infer_peer_from_payload(event.get("raw_json"), fallback=session_key)
            bound_agent = configured_agent_for(direct_channel, account_id, direct_account, assoc_account_key, conversation_id, session_key)
            if not agent_id:
                agent_id = direct_agent or bound_agent
            if not account_id:
                account_id = direct_account
            if not peer:
                peer = direct_peer
            remember(session_account, session_key, assoc_account_key)
            remember(conversation_account, conversation_id, assoc_account_key)
            remember(peer_account, peer, assoc_account_key)
            remember(session_agent, session_key, agent_id or bound_agent)
            remember(conversation_agent, conversation_id, agent_id or bound_agent)
            remember(peer_agent, peer, agent_id or bound_agent)
            channel_id = first_nonempty(
                direct_channel,
                event.get("channel_id"),
                ctx.get("channelId"),
                ctx.get("channel_id"),
            )
            if channel_id and assoc_account_key:
                remember(session_account, f"{channel_id}:{session_key}", assoc_account_key)
                if (channel_id, assoc_account_key) not in channel_account:
                    channel_account[(channel_id, assoc_account_key)] = assoc_account_key
            remember_pair(channel_id, account_id or assoc_account_key, agent_id or bound_agent or direct_agent)

        rows: List[Dict[str, Any]] = []
        account_set = set()
        agent_set = set()
        for event in reversed(ordered):
            if str(event.get("event_type") or "") not in event_types:
                continue
            raw_json = event.get("raw_json")
            raw = audit_event_object(raw_json)
            ctx = audit_raw_context(raw_json)
            event_obj = audit_raw_event(raw_json)
            text = first_nonempty(
                event.get("preview"),
                raw.get("preview"),
                event_obj.get("preview"),
                extract_text_from_audit_payload(raw_json),
            )
            text = truncate_preview(text, 500)
            if looks_like_noise_text(text):
                continue

            session_key = first_nonempty(event.get("session_key"), ctx.get("sessionKey"), ctx.get("session_key"), event.get("session_id"))
            conversation_id = first_nonempty(event.get("conversation_id"), ctx.get("conversationId"), ctx.get("conversation_id"), event_obj.get("from"), event_obj.get("to"))
            peer = first_nonempty(event.get("peer"), event_obj.get("from"), event_obj.get("to"), conversation_id)
            if not peer:
                peer = infer_peer_from_payload(raw_json, fallback=session_key)
            channel_id = first_nonempty(
                infer_channel_from_payload(raw_json, fallback=event.get("channel_id") or session_key),
                event.get("channel_id"),
                ctx.get("channelId"),
                ctx.get("channel_id"),
            )
            if not is_realtime_chat_channel(channel_id):
                continue
            direct_account = infer_account_from_payload(raw_json)
            direct_agent = infer_agent_from_payload(raw_json, session_key=session_key)
            direct_peer = infer_peer_from_payload(raw_json, fallback=session_key)
            assoc_account_key = derive_associated_account_key(raw_json, fallback=first_nonempty(conversation_id, session_key, direct_account))
            account_from_agent = agent_account.get((normalize_channel_key(channel_id), normalize_identifier(direct_agent or ""))) or agent_account.get((normalize_channel_key(channel_id), normalize_identifier(event.get("agent_id") or ctx.get("agentId") or "")))
            account_id = first_nonempty(
                event.get("account_id"),
                ctx.get("accountId"),
                ctx.get("account_id"),
                direct_account,
                conversation_account.get(conversation_id),
                session_account.get(session_key),
                peer_account.get(peer),
                account_from_agent,
                assoc_account_key,
            )
            bound_agent = configured_agent_for(channel_id, direct_account, account_id, assoc_account_key, conversation_id, session_key)
            agent_id = first_nonempty(
                event.get("agent_id"),
                ctx.get("agentId"),
                ctx.get("agent_id"),
                direct_agent,
                bound_agent,
                account_agent.get((normalize_channel_key(channel_id), normalize_associated_account_key(account_id or assoc_account_key or direct_account))),
                session_agent.get(session_key),
                conversation_agent.get(conversation_id),
                peer_agent.get(peer),
            )
            if not peer:
                peer = direct_peer
            if not account_id:
                account_id = "unknown"
            if not agent_id:
                agent_id = bound_agent or "unknown"
            if assoc_account_key and assoc_account_key != "unknown":
                account_id = assoc_account_key
            display_peer = peer or "unknown"
            if display_peer != "unknown" and ":" not in display_peer and channel_id:
                display_peer = f"{channel_id}:{display_peer}"
            channel_key = normalize_channel_key(channel_id)
            row_direction = str(event.get("direction") or "").strip().lower()
            if channel_key == "weixin":
                if row_direction == "in":
                    final_account = first_nonempty(
                        peer_account.get(peer),
                        conversation_account.get(conversation_id),
                        session_account.get(session_key),
                        assoc_account_key,
                        direct_account,
                        account_id,
                        "unknown",
                    )
                elif row_direction == "out":
                    final_account = first_nonempty(
                        session_account.get(session_key),
                        conversation_account.get(conversation_id),
                        peer_account.get(peer),
                        assoc_account_key,
                        direct_account,
                        account_id,
                        "unknown",
                    )
                else:
                    final_account = first_nonempty(
                        assoc_account_key,
                        session_account.get(session_key),
                        peer_account.get(peer),
                        conversation_account.get(conversation_id),
                        direct_account,
                        account_id,
                        "unknown",
                    )
            else:
                final_account = first_nonempty(
                    assoc_account_key,
                    account_id,
                    direct_account,
                    "unknown",
                )
            rows.append(
                {
                    "ts": float(event.get("ts") or 0.0),
                    "time": iso_from_ts(float(event.get("ts") or 0.0)),
                    "direction": "in" if str(event.get("event_type") or "") == "message:transcribed" else "out",
                    "direct_channel_id": channel_id,
                    "direct_account_id": account_id,
                    "direct_peer": display_peer,
                    "direct_agent_id": agent_id,
                    "channel_id": channel_id,
                    "channel": display_channel_name(channel_id),
                    "account": final_account or account_id,
                    "peer": display_peer,
                    "agent": agent_id,
                    "bound_agent": bound_agent,
                    "session_key": session_key,
                    "conversation_id": conversation_id,
                    "text": text,
                    "event_type": str(event.get("event_type") or ""),
                }
            )

        # Backfill account/channel/agent association from the full day's stream.
        for row in rows:
            key = (str(row.get("direct_channel_id") or "").strip().lower(), str(row.get("direct_account_id") or "").strip())
            session_key = str(row.get("session_key") or "").strip()
            conversation_id = str(row.get("conversation_id") or "").strip()
            peer = str(row.get("direct_peer") or row.get("peer") or "").strip()
            direct_account = str(row.get("direct_account_id") or "").strip()
            direct_channel = str(row.get("direct_channel_id") or "").strip()
            display_account = str(row.get("account") or "").strip()
            inferred_account = first_nonempty(
                display_account,
                direct_account,
                conversation_account.get(conversation_id),
                session_account.get(session_key),
                peer_account.get(peer),
            )
            inferred_agent = first_nonempty(
                str(row.get("direct_agent_id") or ""),
                str(row.get("bound_agent") or ""),
                conversation_agent.get(conversation_id),
                session_agent.get(session_key),
                peer_agent.get(peer),
            )
            inferred_channel = first_nonempty(
                direct_channel,
                channel_account.get((direct_channel, inferred_account)) if inferred_account else "",
            )
            row["associated_channel_id"] = inferred_channel or direct_channel
            if normalize_channel_key(row["associated_channel_id"] or direct_channel) == "weixin":
                row_direction = str(row.get("direction") or "").strip().lower()
                if row_direction == "in":
                    row["associated_account_id"] = first_nonempty(
                        peer_account.get(peer),
                        conversation_account.get(conversation_id),
                        session_account.get(session_key),
                        inferred_account,
                        direct_account,
                        display_account,
                        "unknown",
                    )
                elif row_direction == "out":
                    row["associated_account_id"] = first_nonempty(
                        session_account.get(session_key),
                        conversation_account.get(conversation_id),
                        peer_account.get(peer),
                        inferred_account,
                        direct_account,
                        display_account,
                        "unknown",
                    )
                else:
                    row["associated_account_id"] = first_nonempty(
                        inferred_account,
                        session_account.get(session_key),
                        peer_account.get(peer),
                        conversation_account.get(conversation_id),
                        direct_account,
                        display_account,
                        "unknown",
                    )
            else:
                row["associated_account_id"] = display_account or inferred_account or direct_account or "unknown"
            row["associated_agent_id"] = inferred_agent or str(row.get("agent") or "unknown")
            row["account"] = row["associated_account_id"]
            row["agent"] = row["associated_agent_id"]
            row["channel_id"] = row["associated_channel_id"] or direct_channel
            row["channel"] = display_channel_name(row["channel_id"])
            remember_pair(row["channel_id"], row["associated_account_id"], row["associated_agent_id"])
            if row["associated_account_id"] != "unknown":
                account_set.add(row["associated_account_id"])
            if row["associated_agent_id"] != "unknown":
                agent_set.add(row["associated_agent_id"])

        rows.sort(key=lambda item: (float(item["ts"] or 0.0), str(item.get("associated_channel_id") or ""), str(item.get("associated_account_id") or ""), str(item.get("peer") or ""), str(item.get("event_type") or "")))
        summary = {
            "message_count": len(rows),
            "account_count": len(account_set),
            "agent_count": len(agent_set),
            "latest_time": iso_from_ts(rows[-1]["ts"]) if rows else "",
        }
        return rows, summary

    def _attach_alert_summary_to_agents(self, rows: List[Dict[str, Any]], agent_index: Dict[str, List[Dict[str, Any]]]) -> None:
        for row in rows:
            key = str(row.get("agent_key") or row.get("agent_id") or "")
            alerts = agent_index.get(key, [])
            row["alerts_count"] = len(alerts)
            row["highest_severity"] = self._highest_severity(alert.get("severity", "") for alert in alerts)
            row["alert_types"] = sorted({str(alert.get("alert_type") or "") for alert in alerts if alert.get("alert_type")})

    def _attach_alert_summary_to_accounts(self, rows: List[Dict[str, Any]], account_index: Dict[Tuple[str, str], List[Dict[str, Any]]]) -> None:
        for row in rows:
            key = (str(row.get("channel_id") or ""), str(row.get("account_id") or ""))
            alerts = account_index.get(key, [])
            row["alerts_count"] = len(alerts)
            row["highest_severity"] = self._highest_severity(alert.get("severity", "") for alert in alerts)
            row["alert_types"] = sorted({str(alert.get("alert_type") or "") for alert in alerts if alert.get("alert_type")})

    def _group_accounts_by_channel(self, rows: List[Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
        grouped: Dict[str, Dict[str, Any]] = {}
        for label in ("Telegram", "Weixin", "Discord", "Other / Unknown"):
            grouped[label] = {
                "label": label,
                "rows": [],
                "total": 0,
                "configured_and_active": 0,
                "configured_but_inactive": 0,
                "orphan": 0,
                "disabled": 0,
                "not_loaded": 0,
                "not_running": 0,
            }
        for row in rows:
            label = self._channel_group_label(row.get("channel_id"))
            item = grouped.setdefault(
                label,
                {
                    "label": label,
                    "rows": [],
                    "total": 0,
                    "configured_and_active": 0,
                    "configured_but_inactive": 0,
                    "orphan": 0,
                    "disabled": 0,
                    "not_loaded": 0,
                    "not_running": 0,
                },
            )
            item["rows"].append(row)
            item["total"] += 1
            status = inventory_display_status(row)
            if status == "configured and active":
                item["configured_and_active"] += 1
            elif status == "configured but inactive":
                item["configured_but_inactive"] += 1
            elif status == "active but not found in config":
                item["orphan"] += 1
            elif status == "disabled":
                item["disabled"] += 1
            elif status == "not loaded":
                item["not_loaded"] += 1
            elif status == "not running":
                item["not_running"] += 1
        for item in grouped.values():
            item["rows"].sort(key=lambda row: (-self._severity_rank(row.get("highest_severity")), -float(row.get("last_seen") or 0.0), str(row.get("account_id") or "")))
        return grouped

    def _recent_message_events_for_account(self, channel_id: str, account_id: str, limit: int = 3, path: Optional[str] = None) -> List[Dict[str, Any]]:
        channel_key = normalize_channel_key(channel_id)
        account_key = normalize_associated_account_key(account_id)
        if channel_key == "weixin":
            events = self.db.query_events(
                source="audit_event",
                event_type=list(MESSAGE_VIEW_EVENT_TYPES),
                channel_id=channel_id,
                path=path,
                limit=max(1, limit * 16),
                offset=0,
                order_desc=True,
            )
            matched: List[Dict[str, Any]] = []
            seen: set = set()
            for event in events:
                parsed = self._parse_message_context(event)
                ctx = parsed.get("ctx") if isinstance(parsed.get("ctx"), dict) else {}
                raw_json = event.get("raw_json") or ""
                raw = audit_event_object(raw_json)
                event_obj = audit_raw_event(raw_json)
                session_key = first_nonempty(
                    event.get("session_key"),
                    ctx.get("sessionKey"),
                    ctx.get("session_key"),
                    event.get("session_id"),
                    raw.get("session_key"),
                    raw.get("sessionKey"),
                )
                direction = str(event.get("direction") or raw.get("direction") or "").strip().lower()
                peer = first_nonempty(
                    event.get("peer"),
                    raw.get("peer"),
                    event_obj.get("from"),
                    event_obj.get("to"),
                    ctx.get("conversationId"),
                    ctx.get("conversation_id"),
                )
                direct_account = extract_weixin_direct_account_from_session_key(session_key)
                row_account = ""
                if direction == "in":
                    # For Weixin, inbound audit rows are keyed by the bot/account id,
                    # while peer is the remote conversation id. Prefer the account id
                    # so inbox-style snippets keep inbound messages attached to the
                    # actual account instead of dropping them onto the peer key.
                    row_account = normalize_associated_account_key(
                        first_nonempty(
                            event.get("account_id"),
                            ctx.get("accountId"),
                            ctx.get("account_id"),
                            direct_account,
                            peer,
                        )
                    )
                elif direction == "out":
                    row_account = normalize_associated_account_key(
                        first_nonempty(
                            direct_account,
                            event.get("account_id"),
                            ctx.get("accountId"),
                            ctx.get("account_id"),
                            peer,
                        )
                    )
                else:
                    row_account = normalize_associated_account_key(
                        first_nonempty(
                            event.get("account_id"),
                            ctx.get("accountId"),
                            ctx.get("account_id"),
                            direct_account,
                            peer,
                        )
                    )
                if row_account != account_key:
                    continue
                event_id = str(event.get("id") or "")
                if event_id and event_id in seen:
                    continue
                if event_id:
                    seen.add(event_id)
                matched.append(event)
            return matched[: max(1, limit)]
        events = self.db.query_events(
            source="audit_event",
            event_type=list(MESSAGE_VIEW_EVENT_TYPES),
            channel_id=channel_id,
            account_id=account_id,
            path=path,
            limit=max(1, limit * 8),
            offset=0,
            order_desc=True,
        )
        return events[: max(1, limit)]

    def _account_row_matches(self, row: Dict[str, Any], channel_key: str, account_key: str, bound_session_key_prefix: str = "") -> bool:
        row_channel = normalize_channel_key(row.get("associated_channel_id") or row.get("channel_id") or "")
        if row_channel != channel_key:
            return False
        row_account = normalize_associated_account_key(row.get("associated_account_id") or row.get("account") or "")
        if row_account == account_key:
            return True
        if channel_key == "weixin":
            direction = str(row.get("direction") or "").strip().lower()
            peer_key = normalize_associated_account_key(row.get("peer") or "")
            session_key = str(row.get("session_key") or "").strip()
            if direction == "in" and peer_key == account_key:
                return True
            if direction == "out" and extract_weixin_direct_account_from_session_key(session_key) == account_key:
                return True
        if bound_session_key_prefix and str(row.get("direction") or "").strip().lower() == "out":
            return session_key_agent_prefix(str(row.get("session_key") or "")) == bound_session_key_prefix
        return False

    def _resolve_account_page_target(self, row: Dict[str, Any]) -> Tuple[str, str, str, str]:
        channel_id = str(row.get("channel_id") or "").strip()
        account_id = str(row.get("account_id") or "").strip()
        channel_key = normalize_channel_key(channel_id)
        if channel_key != "weixin":
            return channel_id, account_id, channel_id, account_id

        resolved_account = ""
        events = self.db.query_events(
            source="audit_event",
            event_type=list(MESSAGE_VIEW_EVENT_TYPES),
            channel_id=channel_id,
            account_id=account_id,
            limit=20,
            offset=0,
            order_desc=True,
        )
        for event in events:
            raw_json = event.get("raw_json")
            raw = audit_event_object(raw_json)
            ctx = audit_raw_context(raw_json)
            event_obj = audit_raw_event(raw_json)
            session_key = first_nonempty(
                event.get("session_key"),
                ctx.get("sessionKey"),
                ctx.get("session_key"),
                event.get("session_id"),
                raw.get("session_key"),
                raw.get("sessionKey"),
            )
            direction = str(event.get("direction") or raw.get("direction") or "").strip().lower()
            peer = first_nonempty(
                event.get("peer"),
                raw.get("peer"),
                event_obj.get("from"),
                event_obj.get("to"),
                ctx.get("conversationId"),
                ctx.get("conversation_id"),
            )
            direct_account = extract_weixin_direct_account_from_session_key(session_key)
            if direction == "out":
                resolved_account = normalize_associated_account_key(direct_account or peer or "")
            else:
                resolved_account = normalize_associated_account_key(peer or direct_account or "")
            if resolved_account:
                break
        if not resolved_account:
            resolved_account = normalize_associated_account_key(account_id) or account_id
        return channel_id, account_id, "weixin", resolved_account

    def _recent_message_events_for_agent(self, agent_id: str, limit: int = 3) -> List[Dict[str, Any]]:
        merged: List[Dict[str, Any]] = []
        seen: set = set()
        bound_pairs = {
            (normalize_identifier(channel_id), normalize_identifier(account_id))
            for channel_id, account_id in self.db.list_bound_account_pairs_for_agent(agent_id)
            if normalize_identifier(channel_id) and normalize_identifier(account_id)
        }
        bound_conversations = set(self.db.list_conversation_ids_for_account_pairs(bound_pairs))
        recent_events = self.db.query_events(
            source="audit_event",
            event_type=list(MESSAGE_VIEW_EVENT_TYPES),
            limit=max(1, limit * 16),
            offset=0,
            order_desc=True,
        )
        for event in recent_events:
            parsed = self._parse_message_context(event)
            ctx = parsed.get("ctx") if isinstance(parsed.get("ctx"), dict) else {}
            ctx_agent = normalize_identifier(ctx.get("agentId") or ctx.get("agent_id") or event.get("agent_id") or "")
            ctx_channel = normalize_identifier(ctx.get("channelId") or ctx.get("channel_id") or event.get("channel_id") or "")
            ctx_account = normalize_identifier(ctx.get("accountId") or ctx.get("account_id") or event.get("account_id") or "")
            ctx_conversation = normalize_identifier(ctx.get("conversationId") or ctx.get("conversation_id") or event.get("conversation_id") or "")
            if ctx_agent != agent_id:
                if ctx_conversation and ctx_conversation in bound_conversations:
                    pass
                elif ctx_channel and ctx_account and (ctx_channel, ctx_account) in bound_pairs:
                    pass
                else:
                    continue
            event_id = str(event.get("id") or "")
            if event_id and event_id in seen:
                continue
            if event_id:
                seen.add(event_id)
            merged.append(event)
        if agent_id == "main":
            for event in recent_events:
                if str(event.get("role") or "").strip().lower() != "assistant":
                    continue
                if str(event.get("direction") or "").strip().lower() != "out":
                    continue
                event_id = str(event.get("id") or "")
                if event_id and event_id in seen:
                    continue
                if event_id:
                    seen.add(event_id)
                merged.append(event)
        def _role_rank(item: Dict[str, Any]) -> int:
            role = str(item.get("role") or "").strip().lower()
            if role == "assistant":
                return 0
            if role == "user":
                return 1
            return 2

        merged.sort(key=lambda item: (_role_rank(item), -float(item.get("ts") or 0.0), -float(item.get("offset") or 0.0)))
        return merged[:limit]

    def _parse_message_context(self, event: Dict[str, Any]) -> Dict[str, Any]:
        raw_json = event.get("raw_json") or ""
        if not raw_json:
            return {}
        try:
            obj = json.loads(str(raw_json))
        except Exception:
            return {}
        if not isinstance(obj, dict):
            return {}
        ctx = obj.get("ctx")
        event_obj = obj.get("event")
        out: Dict[str, Any] = {"ctx": ctx if isinstance(ctx, dict) else {}}
        if isinstance(event_obj, dict):
            out["event"] = event_obj
        else:
            out["event"] = obj
        return out

    def _render_message_snippets(self, events: List[Dict[str, Any]]) -> str:
        if not events:
            return '<div class="muted">No recent text messages.</div>'
        items = []
        for event in events:
            parsed = self._parse_message_context(event)
            ctx = parsed.get("ctx") if isinstance(parsed.get("ctx"), dict) else {}
            role = str(event.get("role") or parsed.get("event", {}).get("role") or "").strip()
            if not role and ctx:
                role = str(ctx.get("role") or "").strip()
            ts = html.escape(iso_from_ts(event.get("ts")))
            direction = html.escape(str(event.get("direction") or ""))
            channel_id = html.escape(str(event.get("channel_id") or ""))
            account_id = html.escape(str(event.get("account_id") or ""))
            conversation_id = html.escape(str(event.get("conversation_id") or ""))
            event_type = html.escape(str(event.get("event_type") or ""))
            preview_raw = str(event.get("preview") or "")
            preview = html.escape(truncate_preview(preview_raw))
            items.append(
                f"""
                <div class="message-snippet">
                  <div class="snippet-meta">
                    <span class="chip">{ts}</span>
                    <span class="chip">role {html.escape(role or '-')}</span>
                    <span class="chip">direction {direction or '-'}</span>
                    <span class="chip">channel {channel_id or '-'}</span>
                    <span class="chip">account {account_id or '-'}</span>
                    <span class="chip">conversation {conversation_id or '-'}</span>
                    <span class="chip">{event_type or '-'}</span>
                  </div>
                  <div class="snippet-preview" title="{html.escape(preview_raw)}">{preview or '<span class="muted">(empty)</span>'}</div>
                </div>
                """
            )
        return '<div class="message-snippets">' + "".join(items) + "</div>"

    def _render_alert_row(self, alert: Dict[str, Any]) -> str:
        severity = (alert.get("severity") or "").strip().lower()
        alert_type = html.escape(str(alert.get("alert_type") or ""))
        severity_html = f'<span class="alert-badge alert-severity-{html.escape(severity or "info")}">{html.escape(severity or "info")}</span>'
        kind = str(alert.get("entity_kind") or "")
        channel_id = str(alert.get("channel_id") or "")
        account_id = str(alert.get("account_id") or "")
        agent_id = str(alert.get("agent_id") or "")
        bound_agent_id = str(alert.get("bound_agent_id") or "")
        display_status = html.escape(str(alert.get("display_status") or ""))
        summary = html.escape(str(alert.get("summary") or ""))
        subject = ""
        if kind == "account":
            subject = f"{channel_id}/{account_id}"
        else:
            subject = agent_id or ""
        bound_text = html.escape(bound_agent_id or "-")
        return f"""
        <tr>
          <td>{alert_type}</td>
          <td>{severity_html}</td>
          <td>{html.escape(subject)}</td>
          <td>{bound_text}</td>
          <td>{display_status}</td>
          <td>{summary}</td>
        </tr>
        """

    def _render_alert_table(self, alerts: List[Dict[str, Any]], title: str) -> str:
        rows = "".join(self._render_alert_row(alert) for alert in alerts)
        if not rows:
            rows = '<tr><td colspan="6" class="muted">No alerts.</td></tr>'
        return f"""
        <details class="alert-group" open>
          <summary>{html.escape(title)} <span class="chip">{len(alerts)}</span></summary>
          <div class="card" style="border:0; border-radius:0; box-shadow:none;">
            <table>
              <thead>
                <tr><th>alert_type</th><th>severity</th><th>entity</th><th>bound_agent_id</th><th>display_status</th><th>summary</th></tr>
              </thead>
              <tbody>{rows}</tbody>
            </table>
          </div>
        </details>
        """

    def _diagnostics_payload(self, scanner_state: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        scanner_state = scanner_state or {}
        config_scanner = getattr(self.server, "config_scanner", None)
        config_state = config_scanner.snapshot() if config_scanner else {}
        counts = self.db.event_source_counts()
        total_events = int(counts.get("total_events") or 0)
        with self.db.lock:
            row = self.db.conn.execute(
                """
                SELECT
                    SUM(CASE WHEN COALESCE(NULLIF(agent_id, ''), '__unknown__') = '__unknown__' THEN 1 ELSE 0 END) AS unknown_agent_events,
                    SUM(CASE WHEN NULLIF(channel_id, '') IS NOT NULL THEN 1 ELSE 0 END) AS channel_keyed_events,
                    SUM(CASE WHEN NULLIF(account_id, '') IS NOT NULL THEN 1 ELSE 0 END) AS account_keyed_events,
                    SUM(CASE WHEN NULLIF(conversation_id, '') IS NOT NULL THEN 1 ELSE 0 END) AS conversation_keyed_events
                FROM events
                """
            ).fetchone()
        keyed_counts = dict(row) if row else {}
        now = now_ts()
        db_size_bytes = 0
        try:
            db_size_bytes = os.path.getsize(self.db.db_path)
        except Exception:
            db_size_bytes = 0
        return {
            "transcript_root": str(TRANSCRIPT_ROOT),
            "gateway_log_glob": GATEWAY_LOG_GLOB,
            "commands_log": str(COMMANDS_LOG),
            "audit_event_glob": AUDIT_EVENT_GLOB,
            "db_path": str(self.db.db_path),
            "db_size_bytes": db_size_bytes,
            "transcript_files": len(list(TRANSCRIPT_ROOT.glob("*/sessions/*.jsonl"))) if TRANSCRIPT_ROOT.exists() else 0,
            "gateway_files": len(glob.glob(GATEWAY_LOG_GLOB)),
            "audit_event_files": len(glob.glob(os.path.expanduser(AUDIT_EVENT_GLOB))),
            "tracked_files": self.db.tracked_path_count(),
            "configured_agents": self.db.count_configured_agents(),
            "configured_accounts": self.db.count_configured_accounts(),
            "last_scan_at": scanner_state.get("last_scan_finished_at") or scanner_state.get("last_scan_started_at") or 0.0,
            "last_tail_at": scanner_state.get("last_cycle_finished_at") or scanner_state.get("last_cycle_started_at") or 0.0,
            "last_config_scan_at": config_state.get("last_config_scan_finished_at") or config_state.get("last_config_scan_started_at") or 0.0,
            "last_config_tail_at": config_state.get("last_config_cycle_finished_at") or config_state.get("last_config_cycle_started_at") or 0.0,
            "total_events": total_events,
            "transcript_events": int(counts.get("transcript_events") or 0),
            "gateway_events": int(counts.get("gateway_events") or 0),
            "commands_events": int(counts.get("commands_events") or 0),
            "audit_events": int(counts.get("audit_events") or 0),
            "other_events": int(counts.get("other_events") or 0),
            "non_message_events": int(counts.get("non_message_events") or 0),
            "unknown_agent_events": int(keyed_counts.get("unknown_agent_events") or 0),
            "channel_keyed_events": int(keyed_counts.get("channel_keyed_events") or 0),
            "account_keyed_events": int(keyed_counts.get("account_keyed_events") or 0),
            "conversation_keyed_events": int(keyed_counts.get("conversation_keyed_events") or 0),
            "recent_5m_events": self._recent_count({}, 300),
            "recent_1h_events": self._recent_count({}, 3600),
            "generated_at": now,
            "scanner": scanner_state,
            "config_scanner": config_state,
        }

    def _handle_root(self, query: Dict[str, List[str]]) -> None:
        scanner = getattr(self.server, "scanner", None)
        scanner_state = scanner.snapshot() if scanner else {}
        state = self._query_state(query, {"refresh": 0})
        selected_audit_path = self._ensure_audit_file_scanned(state["audit_file"])
        audit_exists = selected_audit_path.exists()
        audit_file_value = self._audit_file_value(state["audit_file"])
        refresh_seconds = REALTIME_REFRESH_SECONDS
        if not audit_exists:
            body = f"""
            <div class="topbar">
              <div class="brand">
                <h1>Audit Realtime Viewer</h1>
                <span class="sub">正文优先</span>
              </div>
              <div class="row">
                <a class="btn" href="/accounts">Accounts</a>
                <a class="btn" href="/health">Health</a>
                <a class="btn" href="/diagnostics">Diagnostics</a>
              </div>
            </div>
            <div class="card hero">
              <div class="notice warning">今天的 audit 文件尚未生成</div>
              <div class="summary-grid">
                <div class="summary-item"><div class="label">selected file</div><div class="value">{html.escape(str(selected_audit_path))}</div></div>
                <div class="summary-item"><div class="label">refresh</div><div class="value"><span data-refresh-countdown="{refresh_seconds}">{refresh_seconds}s</span></div></div>
                <div class="summary-item"><div class="label">last scan</div><div class="value">{html.escape(iso_from_ts(scanner_state.get("last_audit_scan_finished_at")))}</div></div>
                <div class="summary-item"><div class="label">scanner date</div><div class="value">{html.escape(str(scanner_state.get("last_audit_date") or selected_audit_path.stem))}</div></div>
              </div>
            </div>
            """
            self._write_text(
                self._html_page(
                    "Audit Realtime Viewer",
                    body,
                    refresh_seconds=refresh_seconds,
                    page_attrs='data-page-kind="home" data-audio-key="%s" data-audio-count="0" data-audio-stamp=""' % html.escape(selected_audit_path.name),
                )
            )
            return

        events = self.db.query_events(
            source="audit_event",
            event_type=list(REALTIME_MESSAGE_EVENT_TYPES),
            path=str(selected_audit_path),
            limit=2000,
            offset=0,
            order_desc=True,
        )
        configured_bindings = self.db.get_account_binding_map()
        rows, summary = self._build_realtime_message_rows(events, configured_bindings=configured_bindings)
        latest_scan = iso_from_ts(scanner_state.get("last_audit_scan_finished_at")) or "-"
        last_audit_path = scanner_state.get("last_audit_path") or str(selected_audit_path)
        display_rows = list(reversed(rows))
        if not display_rows:
            message_html = '<div class="notice">今天还没有可显示的真实文本消息。页面会每 5 秒继续检查。</div>'
            table_html = ""
        else:
            row_html = []
            for row in display_rows[:300]:
                account_href = f"/account/{quote(str(row.get('associated_channel_id') or row.get('channel_id') or ''), safe='')}/{quote(str(row.get('associated_account_id') or row['account']), safe='')}"
                if audit_file_value:
                    account_href += f"?{self._query_string({'refresh': refresh_seconds, 'audit_file': audit_file_value})}"
                else:
                    account_href += f"?{self._query_string({'refresh': refresh_seconds})}"
                full_title = f"{row['time']} | {row['channel']} | {row['account']} | {row['direction']}"
                full_text = html.escape(row['text'])
                row_html.append(
                    f"<tr class='dir-{html.escape(row['direction'])}'>"
                    f"<td class='mono'>{html.escape(row['time'] or '-')}</td>"
                    f"<td><span class='chip'>{html.escape(row['direction'])}</span></td>"
                    f"<td class='meta-cell'>{html.escape(row['channel'])}</td>"
                    f"<td class='meta-cell'><a href='{html.escape(account_href)}'>{html.escape(row['account'])}</a></td>"
                    f"<td class='meta-cell'>{html.escape(row['peer'])}</td>"
                    f"<td class='meta-cell'>{html.escape(row['agent'])}</td>"
                    f"<td class='text-cell' data-full-title='{html.escape(full_title)}' data-full-text='{html.escape(row['text'])}'>{full_text}</td>"
                    "</tr>"
                )
            message_html = ""
            table_html = f"""
            <table class="realtime-table">
              <colgroup>
                <col class="time">
                <col class="direction">
                <col class="channel">
                <col class="account">
                <col class="peer">
                <col class="agent">
                <col>
              </colgroup>
              <thead>
                <tr>
                  <th>时间</th>
                  <th>方向</th>
                  <th>渠道</th>
                  <th>account</th>
                  <th>peer</th>
                  <th>agent</th>
                  <th>文本</th>
                </tr>
              </thead>
              <tbody>
                {''.join(row_html)}
              </tbody>
            </table>
            """

        body = f"""
        <div class="topbar">
          <div class="brand">
            <h1>Audit Realtime Viewer</h1>
            <span class="sub">正文优先</span>
          </div>
          <div class="row">
            <a class="btn" href="/accounts">Accounts</a>
            <a class="btn" href="/health">Health</a>
            <a class="btn" href="/diagnostics">Diagnostics</a>
          </div>
        </div>
        <div class="card hero">
          <div class="summary-grid">
            <div class="summary-item"><div class="label">selected file</div><div class="value">{html.escape(str(selected_audit_path))}</div></div>
            <div class="summary-item"><div class="label">refresh</div><div class="value"><span data-refresh-countdown="{refresh_seconds}">{refresh_seconds}s</span></div></div>
            <div class="summary-item"><div class="label">messages</div><div class="value">{summary['message_count']}</div></div>
            <div class="summary-item"><div class="label">accounts</div><div class="value">{summary['account_count']}</div></div>
            <div class="summary-item"><div class="label">agents</div><div class="value">{summary['agent_count']}</div></div>
            <div class="summary-item"><div class="label">latest</div><div class="value">{html.escape(summary['latest_time'] or '-')}</div></div>
          </div>
          <div class="notice">读取文件：{html.escape(str(selected_audit_path))}，每 5 秒刷新。扫描：{html.escape(latest_scan)}；文件：{html.escape('exists' if audit_exists else 'missing')}</div>
        </div>
        <div class="card"><h2>Audit File</h2><form method="get" class="filters">
          <label>audit_file{self._audit_file_select(state["audit_file"])}</label>
          <label>refresh{self._refresh_select(refresh_seconds)}</label>
          <div style="align-self:end;"><button class="btn primary" type="submit">Apply</button></div>
        </form></div>
        {table_html}
        {message_html}
        """
        self._write_text(
            self._html_page(
                "Audit Realtime Viewer",
                body,
                refresh_seconds=refresh_seconds,
                page_attrs='data-page-kind="home" data-audio-key="%s" data-audio-count="%s" data-audio-stamp="%s"'
                % (
                    html.escape(selected_audit_path.name),
                    html.escape(str(summary["message_count"])),
                    html.escape(summary["latest_time"] or ""),
                ),
            )
        )

    def _handle_api_diagnostics(self) -> None:
        scanner = getattr(self.server, "scanner", None)
        scanner_state = scanner.snapshot() if scanner else {}
        self._send_json(self._diagnostics_payload(scanner_state))

    def _export_events_payload(self, *, agent_id: Optional[str] = None, session_id: Optional[str] = None, filters: Dict[str, Any]) -> Dict[str, Any]:
        query_filters = dict(filters)
        query_filters["limit"] = None
        query_filters["offset"] = 0
        events = self.db.query_events(
            agent_id=agent_id,
            session_id=session_id,
            source=query_filters.get("source"),
            event_type=query_filters.get("event_type"),
            role=query_filters.get("role"),
            channel_id=query_filters.get("channel_id"),
            account_id=query_filters.get("account_id"),
            conversation_id=query_filters.get("conversation_id"),
            direction=query_filters.get("direction"),
            status=query_filters.get("status"),
            q=query_filters.get("q"),
            since=query_filters.get("since"),
            until=query_filters.get("until"),
            limit=None,
            offset=0,
            order_desc=(self._sort_value(query_filters.get("sort", "desc")) != "asc"),
        )
        return {
            "filters": filters,
            "count": len(events),
            "events": events,
        }

    def _handle_export_agents(self, query: Dict[str, List[str]]) -> None:
        state = self._query_state(query, {"source": "", "q": "", "limit": 50, "offset": 0, "sort": "desc"})
        agent_q = state["agent_q"] or state["q"]
        rows = self.db.get_agents_summary(
            agent_q=agent_q,
            source=state["source"],
            channel_id=state["channel_id"],
            account_id=state["account_id"],
            conversation_id=state["conversation_id"],
            direction=state["direction"],
            status=state["status"],
        )
        payload = {
            "filters": state,
            "count": len(rows),
            "agents": rows,
        }
        self._send_json(payload)

    def _handle_export_accounts(self, query: Dict[str, List[str]]) -> None:
        state = self._query_state(query, {"limit": 50, "offset": 0, "sort": "desc"})
        rows = self.db.get_message_account_summary_rows(
            agent_id=state["agent_id"],
            channel_id=state["channel_id"],
            account_id=state["account_id"],
            conversation_id=state["conversation_id"],
            since=state["since"],
            until=state["until"],
            q=state["q"],
        )
        payload = {
            "filters": state,
            "count": len(rows),
            "accounts": rows,
        }
        self._send_json(payload)

    def _handle_export_agent(self, agent_slug: str, query: Dict[str, List[str]]) -> None:
        agent_id = "" if agent_slug == "__unknown__" else unquote(agent_slug)
        state = self._query_state(query, {"limit": 0, "offset": 0, "sort": "desc"})
        payload = {
            "agent_id": agent_id,
            "agent": self.db.get_agent_details(agent_id),
            "filters": state,
            "events": self.db.query_events(
                agent_id=agent_id,
                source=state["source"],
                event_type=state["event_type"],
                role=state["role"],
                channel_id=state["channel_id"],
                account_id=state["account_id"],
                conversation_id=state["conversation_id"],
                direction=state["direction"],
                status=state["status"],
                q=state["q"],
                since=state["since"],
                until=state["until"],
                limit=None,
                offset=0,
                order_desc=(state["sort"] != "asc"),
            ),
        }
        self._send_json(payload)

    def _handle_export_session(self, session_slug: str, query: Dict[str, List[str]]) -> None:
        session_id = unquote(session_slug)
        state = self._query_state(query, {"limit": 0, "offset": 0, "sort": "desc"})
        payload = {
            "session_id": session_id,
            "session": self.db.get_session_details(session_id),
            "filters": state,
            "events": self.db.query_events(
                session_id=session_id,
                source=state["source"],
                event_type=state["event_type"],
                role=state["role"],
                channel_id=state["channel_id"],
                account_id=state["account_id"],
                conversation_id=state["conversation_id"],
                direction=state["direction"],
                status=state["status"],
                q=state["q"],
                since=state["since"],
                until=state["until"],
                limit=None,
                offset=0,
                order_desc=(state["sort"] != "asc"),
            ),
        }
        self._send_json(payload)

    def _handle_export_account(self, account_slug: str, query: Dict[str, List[str]]) -> None:
        parts = account_slug.split("/", 1)
        if len(parts) != 2:
            self._send_error_text(HTTPStatus.NOT_FOUND, "Not Found")
            return
        channel_id = unquote(parts[0])
        account_id = unquote(parts[1])
        state = self._query_state(query, {"limit": 0, "offset": 0, "sort": "desc", "channel_id": channel_id, "account_id": account_id})
        state["channel_id"] = channel_id
        state["account_id"] = account_id
        payload = {
            "account": self.db.get_account_details(channel_id, account_id),
            "filters": state,
            "events": self.db.query_events(
                channel_id=channel_id,
                account_id=account_id,
                source=state["source"],
                event_type=state["event_type"],
                role=state["role"],
                conversation_id=state["conversation_id"],
                direction=state["direction"],
                status=state["status"],
                q=state["q"],
                since=state["since"],
                until=state["until"],
                limit=None,
                offset=0,
                order_desc=(state["sort"] != "asc"),
            ),
        }
        self._send_json(payload)

    def _render_event_card(self, event: Dict[str, Any], compact: bool = False) -> str:
        ts = iso_from_ts(event.get("ts"))
        preview_raw = event.get("preview") or ""
        preview = html.escape(truncate_preview(preview_raw))
        agent_id = html.escape(event.get("agent_id") or "")
        channel_id = html.escape(event.get("channel_id") or "")
        account_id = html.escape(event.get("account_id") or "")
        conversation_id = html.escape(event.get("conversation_id") or "")
        direction = html.escape(event.get("direction") or "")
        session_key = html.escape(event.get("session_key") or "")
        path = html.escape(event.get("path") or "")
        raw_json = html.escape(event.get("raw_json") or "")
        extra_json = html.escape(event.get("extra_json") or "")
        event_id = html.escape(event.get("id") or "")
        if compact:
            chips = []
            for label, value in (
                ("direction", direction),
                ("channel", channel_id),
                ("account", account_id),
                ("conversation", conversation_id),
            ):
                if value:
                    chips.append(f'<span class="chip">{html.escape(label)} {value}</span>')
            return f"""
            <div class="card event">
              <div class="meta">{html.escape(ts)}</div>
              <div class="row">
                {''.join(chips)}
              </div>
              <div class="preview" title="{html.escape(preview_raw)}">{preview or '<span class="muted">(empty)</span>'}</div>
              <div class="row">
                <span class="chip">id {event_id[:12]}</span>
                <span class="chip">{html.escape(path)}</span>
              </div>
              <details>
                <summary>raw_json / extra_json</summary>
                <pre>{raw_json}\n\n---\n\n{extra_json}</pre>
              </details>
            </div>
            """
        role = html.escape(event.get("role") or "")
        source = html.escape(event.get("source") or "")
        event_type = html.escape(event.get("event_type") or "")
        session_id = html.escape(event.get("session_id") or "")
        status = html.escape(event.get("status") or "")
        meta = f"{ts} | source={source} | type={event_type}"
        if agent_id:
            meta += f" | agent={agent_id}"
        if session_id:
            meta += f" | session={session_id}"
        if role:
            meta += f" | role={role}"
        meta += f" | line={event.get('line_no', 0)}"
        raw_block = f"<details><summary>raw_json / extra_json</summary><pre>{raw_json}\n\n---\n\n{extra_json}</pre></details>"
        chips = []
        for label, value in (
            ("channel", channel_id),
            ("account", account_id),
            ("conversation", conversation_id),
            ("direction", direction),
            ("status", status),
            ("session_key", session_key),
        ):
            if value:
                chips.append(f'<span class="chip">{html.escape(label)} {value}</span>')
        return f"""
        <div class="card event">
          <div class="meta">{html.escape(meta)}</div>
          <div class="preview" title="{html.escape(preview_raw)}">{preview or '<span class="muted">(empty)</span>'}</div>
          <div class="row">
            <span class="chip">id {event_id[:12]}</span>
            <span class="chip">{html.escape(path)}</span>
            {''.join(chips)}
          </div>
          {raw_block}
        </div>
        """

    def _handle_agents(self, query: Dict[str, List[str]]) -> None:
        state = self._query_state(query, {"source": "", "q": "", "limit": 50, "offset": 0, "refresh": 0})
        agent_q = state["agent_q"] or state["q"]
        all_agents = self.db.get_agents_summary(
            agent_q=agent_q,
            source=state["source"],
            channel_id=state["channel_id"],
            account_id=state["account_id"],
            conversation_id=state["conversation_id"],
            direction=state["direction"],
            status=state["status"],
        )
        alert_bundle = self._build_alert_bundle()
        self._attach_alert_summary_to_agents(all_agents, alert_bundle["agent_index"])
        status_counts = self._inventory_status_counts(all_agents)
        agent_view_alerts: List[Dict[str, Any]] = []
        for row in all_agents:
            agent_view_alerts.extend(alert_bundle["agent_index"].get(str(row.get("agent_key") or row.get("agent_id") or ""), []))
        alert_summary = self._alert_summary(agent_view_alerts)
        source_totals = {
            "transcript": sum(int(row.get("transcript_count") or 0) for row in all_agents),
            "gateway_log": sum(int(row.get("gateway_log_count") or 0) for row in all_agents),
            "commands_log": sum(int(row.get("commands_log_count") or 0) for row in all_agents),
            "audit_event": sum(int(row.get("audit_event_count") or 0) for row in all_agents),
        }
        total_agents = len(all_agents)
        limit = max(1, min(int(state["limit"] or 50), 500))
        offset = min(max(0, int(state["offset"] or 0)), total_agents if total_agents else 0)
        agents = all_agents[offset : offset + limit]
        total_events = sum(int(row.get("event_count") or 0) for row in all_agents)
        total_sessions = sum(int(row.get("session_count") or 0) for row in all_agents)
        configured_agents = sum(1 for row in all_agents if boolish(row.get("configured")))
        active_agents = sum(1 for row in all_agents if boolish(row.get("running")) or int(row.get("event_count") or 0) > 0)
        recent_1h = self._recent_count(
            {
                "source": state["source"],
                "channel_id": state["channel_id"],
                "account_id": state["account_id"],
                "conversation_id": state["conversation_id"],
                "direction": state["direction"],
                "status": state["status"],
            },
            3600,
        )
        recent_24h = self._recent_count(
            {
                "source": state["source"],
                "channel_id": state["channel_id"],
                "account_id": state["account_id"],
                "conversation_id": state["conversation_id"],
                "direction": state["direction"],
                "status": state["status"],
            },
            24 * 3600,
        )
        body = [
            self._page_shell(
                title="Agents",
                subtitle="按 agent 聚合的轨迹总览",
                state=state,
                total=total_agents,
                shown=len(agents),
                offset=offset,
                back_href="/",
                back_label="Home",
                extra_links=' <a class="btn" href="/alerts">Alerts</a> <a class="btn" href="/configured-agents">Configured</a> <a class="btn" href="/api/agents">API</a> <a class="btn" href="/api/alerts">API Alerts</a> <a class="btn" href="/diagnostics">Diagnostics</a>',
                summary_keys=("agent_q", "q", "source", "channel_id", "account_id", "conversation_id", "direction", "status"),
                stats=[
                    ("configured and active", status_counts["configured_and_active"]),
                    ("configured but inactive", status_counts["configured_but_inactive"]),
                    ("orphan", status_counts["orphan"]),
                    ("disabled", status_counts["disabled"]),
                    ("not loaded", status_counts["not_loaded"]),
                    ("not running", status_counts["not_running"]),
                    ("agent alerts", alert_summary["total"]),
                    ("critical alerts", alert_summary["critical"]),
                    ("warning alerts", alert_summary["warning"]),
                    ("info alerts", alert_summary["info"]),
                    ("event count", total_events),
                    ("configured", configured_agents),
                    ("active", active_agents),
                    ("session count", total_sessions),
                    ("bound accounts", sum(int(row.get("bound_accounts_count") or 0) for row in all_agents)),
                    ("active accounts", sum(int(row.get("active_accounts_count") or 0) for row in all_agents)),
                    ("recent 1h events", recent_1h),
                    ("recent 24h events", recent_24h),
                    ("transcript", source_totals["transcript"]),
                    ("gateway_log", source_totals["gateway_log"]),
                    ("commands_log", source_totals["commands_log"]),
                    ("audit_event", source_totals["audit_event"]),
                ],
                refresh_seconds=state["refresh"],
            ),
            '<div class="card"><h2>Filters</h2><form method="get" class="filters">'
            f'<label>agent keyword<input name="agent_q" value="{html.escape(agent_q or "")}" placeholder="agent id keyword"></label>'
            f'<label>q<input name="q" value="{html.escape(state["q"] or "")}" placeholder="preview/raw_json keyword"></label>'
            f'<label>source<input name="source" value="{html.escape(state["source"] or "")}" placeholder="transcript/gateway_log/commands_log"></label>'
            f'<label>channel_id<input name="channel_id" value="{html.escape(state["channel_id"] or "")}"></label>'
            f'<label>account_id<input name="account_id" value="{html.escape(state["account_id"] or "")}"></label>'
            f'<label>conversation_id<input name="conversation_id" value="{html.escape(state["conversation_id"] or "")}"></label>'
            f'<label>direction<input name="direction" value="{html.escape(state["direction"] or "")}"></label>'
            f'<label>status{self._status_select(state["status"])}</label>'
            f'<label>limit<input name="limit" value="{html.escape(str(limit))}"></label>'
            f'<label>offset<input name="offset" value="{html.escape(str(offset))}"></label>'
            f'<label>refresh{self._refresh_select(state["refresh"])}</label>'
            '<div style="align-self:end;"><button class="btn primary" type="submit">Apply</button></div>'
            '</form></div>',
            '<div class="card"><div class="pager">'
            + self._pager_links("/agents", {**state, "agent_q": agent_q, "limit": limit}, offset, len(agents), total_agents)
            + "</div></div>",
            '<div class="card"><h2>Agents</h2><table><thead><tr><th>Agent</th><th>Status</th><th>Agent Name / Identity</th><th>Bound Accounts</th><th>Active Accounts</th><th>Configured</th><th>Enabled</th><th>Loaded</th><th>Running</th><th>最近活跃</th><th>最近活跃 session</th><th>事件数</th><th>Session 数</th><th>Accounts</th><th>Channels</th><th>Conversations</th><th>Recent text</th><th>transcript</th><th>gateway_log</th><th>commands_log</th><th>audit_event</th></tr></thead><tbody>',
        ]
        for row in agents:
            agent_key = row["agent_key"]
            label = "__unknown__" if agent_key == "__unknown__" else agent_key
            href_key = "__unknown__" if agent_key == "__unknown__" else agent_key
            recent_messages_html = self._render_message_snippets(self._recent_message_events_for_agent(agent_key, limit=3))
            body.append(
                f"""
                <tr>
                  <td><a href="/agent/{quote(href_key)}">{html.escape(label)}</a></td>
                  <td>{self._status_badge_html(row)}</td>
                  <td>
                    <div class="entity-title">{html.escape(str(row.get('agent_name') or ''))}</div>
                    <div class="entity-meta">inventory_state: {html.escape(str(row.get('inventory_state') or ''))}</div>
                    <div class="entity-meta">last_config_scan_at: {html.escape(iso_from_ts(row.get('last_config_scan_at')))}</div>
                  </td>
                  <td>{int(row.get('bound_accounts_count') or 0)}</td>
                  <td>{int(row.get('active_accounts_count') or 0)}</td>
                  <td>{int(boolish(row.get('configured')))}</td>
                  <td>{int(boolish(row.get('enabled')))}</td>
                  <td>{int(boolish(row.get('loaded')))}</td>
                  <td>{int(boolish(row.get('running')))}</td>
                  <td>{html.escape(iso_from_ts(row.get("last_ts")) or "")}</td>
                  <td>{int(row.get("recent_session_count") or 0)}</td>
                  <td>{int(row.get("event_count") or 0)}</td>
                  <td>{int(row.get("session_count") or 0)}</td>
                  <td>{int(row.get("account_count") or 0)}</td>
                  <td>{int(row.get("channel_count") or 0)}</td>
                  <td>{int(row.get("conversation_count") or 0)}</td>
                  <td>{recent_messages_html}</td>
                  <td>{int(row.get("transcript_count") or 0)}</td>
                  <td>{int(row.get("gateway_log_count") or 0)}</td>
                  <td>{int(row.get("commands_log_count") or 0)}</td>
                  <td>{int(row.get("audit_event_count") or 0)}</td>
                </tr>
                """
            )
        body.append("</tbody></table></div>")
        body.append(
            f'<div class="footer">数据源: {html.escape(str(TRANSCRIPT_ROOT))}, {html.escape(str(GATEWAY_LOG_GLOB))}, {html.escape(str(COMMANDS_LOG))}</div>'
        )
        self._write_text(self._html_page("OpenClaw Timeline - Agents", "".join(body), refresh_seconds=state["refresh"]))

    def _handle_agent(self, agent_slug: str, query: Dict[str, List[str]]) -> None:
        agent_id = "" if agent_slug == "__unknown__" else unquote(agent_slug)
        state = self._query_state(query, {"limit": 100, "offset": 0, "sort": "desc", "refresh": 0, "view": "messages"})
        message_view = self._is_messages_view(state)
        effective_filters = self._effective_event_filters(state)
        event_filters = dict(state)
        message_conversation_ids: List[str] = []
        query_agent_id: Optional[str] = agent_id
        if message_view:
            bound_pairs = self.db.list_bound_account_pairs_for_agent(agent_id)
            message_conversation_ids = self.db.list_conversation_ids_for_account_pairs(bound_pairs)
            if message_conversation_ids:
                event_filters["conversation_id"] = message_conversation_ids
                query_agent_id = None
        events, normalized = self._event_query(agent_id=query_agent_id, filters=event_filters)
        details = self.db.get_agent_details(agent_id)
        total_filters = dict(effective_filters)
        if message_view and message_conversation_ids:
            total_filters["conversation_id"] = message_conversation_ids
            total_filters["agent_id"] = None
        total_events = self.db.count_events(
            agent_id=total_filters.get("agent_id", agent_id),
            source=total_filters["source"],
            event_type=total_filters["event_type"],
            role=total_filters["role"],
            channel_id=total_filters["channel_id"],
            account_id=total_filters["account_id"],
            conversation_id=total_filters["conversation_id"],
            direction=total_filters["direction"],
            status=total_filters["status"],
            q=total_filters["q"],
            since=total_filters["since"],
            until=total_filters["until"],
        )
        summary = (
            f"{details.get('event_count', 0)} events | "
            f"{details.get('session_count', 0)} sessions | "
            f"{details.get('account_count', 0)} accounts | "
            f"{details.get('channel_count', 0)} channels | "
            f"{details.get('conversation_count', 0)} conversations | "
            f"first {iso_from_ts(details.get('first_ts'))} | "
            f"last {iso_from_ts(details.get('last_ts'))}"
        )
        sessions = self.db.list_session_ids_for_agent(agent_id)
        base_params = {
            "limit": normalized["limit"],
            "offset": state["offset"],
            "view": state["view"],
            "source": state["source"],
            "event_type": state["event_type"],
            "role": state["role"],
            "q": state["q"],
            "since": state["since"],
            "until": state["until"],
            "sort": normalized["sort"],
            "channel_id": state["channel_id"],
            "account_id": state["account_id"],
            "conversation_id": state["conversation_id"],
            "direction": state["direction"],
            "status": state["status"],
            "refresh": state["refresh"],
        }
        back_href = f"/agents?{self._query_string({'agent_q': state['agent_q'] or agent_id, 'view': state['view'], 'source': state['source'], 'channel_id': state['channel_id'], 'account_id': state['account_id'], 'conversation_id': state['conversation_id'], 'direction': state['direction'], 'status': state['status'], 'refresh': state['refresh']})}"
        session_query = {
            "agent_id": agent_id,
            "view": state["view"],
            "source": state["source"],
            "event_type": state["event_type"],
            "role": state["role"],
            "q": state["q"],
            "since": state["since"],
            "until": state["until"],
            "channel_id": state["channel_id"],
            "account_id": state["account_id"],
            "conversation_id": state["conversation_id"],
            "direction": state["direction"],
            "status": state["status"],
            "sort": normalized["sort"],
            "refresh": state["refresh"],
        }
        body = [
            self._page_shell(
                title=f"Agent {agent_id or '(unknown)'}",
                subtitle=summary,
                state=state,
                total=total_events,
                shown=len(events),
                offset=state["offset"],
                back_href=back_href,
                back_label="Agents",
                extra_links=' <a class="btn" href="/accounts">Accounts</a> <a class="btn" href="/api/agent/{0}">API</a> <a class="btn" href="/diagnostics">Diagnostics</a>'.format(quote(agent_slug)),
                summary_keys=("view", "source", "event_type", "role", "q", "channel_id", "account_id", "conversation_id", "direction", "status", "refresh"),
                stats=[
                    ("sessions", details.get("session_count", 0)),
                    ("accounts", details.get("account_count", 0)),
                    ("channels", details.get("channel_count", 0)),
                    ("conversations", details.get("conversation_count", 0)),
                    ("first seen", iso_from_ts(details.get("first_ts"))),
                    ("last seen", iso_from_ts(details.get("last_ts"))),
                ],
                refresh_seconds=state["refresh"],
            ),
            '<div class="card"><h2>Filters</h2><form method="get" class="filters">'
            f'<label>limit<input name="limit" value="{html.escape(str(normalized["limit"]))}"></label>'
            f'<label>offset<input name="offset" value="{html.escape(str(state["offset"]))}"></label>'
            f'<label>view{self._view_select(state["view"])}</label>'
            f'<label>role<input name="role" value="{html.escape(state["role"] or "")}"></label>'
            f'<label>q<input name="q" value="{html.escape(state["q"] or "")}" placeholder="preview/raw_json keyword"></label>'
            f'<label>channel_id<input name="channel_id" value="{html.escape(state["channel_id"] or "")}"></label>'
            f'<label>account_id<input name="account_id" value="{html.escape(state["account_id"] or "")}"></label>'
            f'<label>conversation_id<input name="conversation_id" value="{html.escape(state["conversation_id"] or "")}"></label>'
            f'<label>direction<input name="direction" value="{html.escape(state["direction"] or "")}"></label>'
            f'<label>status{self._status_select(state["status"])}</label>'
            + (
                f'<label>source<input name="source" value="{html.escape(state["source"] or "")}" placeholder="transcript/gateway_log/commands_log"></label>'
                f'<label>event_type<input name="event_type" value="{html.escape(state["event_type"] or "")}"></label>'
                if not message_view
                else '<div class="notice" style="grid-column:1/-1;">messages view limits this page to audit_event + message:transcribed / message:preprocessed / message:sent.</div>'
            )
            + f'<label>since<input name="since" value="{html.escape(str(state["since"] or ""))}" placeholder="epoch or ISO"></label>'
            + f'<label>until<input name="until" value="{html.escape(str(state["until"] or ""))}" placeholder="epoch or ISO"></label>'
            + f'<label>sort<input name="sort" value="{html.escape(normalized["sort"])}" placeholder="asc|desc"></label>'
            + f'<label>refresh{self._refresh_select(state["refresh"])}</label>'
            + '<div style="align-self:end;"><button class="btn primary" type="submit">Apply</button></div>'
            + '</form></div>',
            '<div class="card"><div class="pager">'
            + self._pager_links(f"/agent/{quote(agent_slug)}", {**base_params}, state["offset"], len(events), total_events)
            + "</div><div class=\"row\">"
            + "".join(
                self._page_link(
                    "/session/" + quote(s),
                    {**session_query},
                    s[:32],
                    cls="chip",
                )
                for s in sessions[:12]
            )
            + "</div></div>",
        ]
        if not events:
            body.append('<div class="card"><div class="muted">没有事件。</div></div>')
        else:
            body.append('<div class="stack">')
            for event in events:
                body.append(self._render_event_card(event, compact=message_view))
            body.append("</div>")
        self._write_text(self._html_page(f"OpenClaw Timeline - Agent {agent_id or '(unknown)'}", "".join(body), refresh_seconds=state["refresh"]))

    def _handle_session(self, session_slug: str, query: Dict[str, List[str]]) -> None:
        session_id = unquote(session_slug)
        state = self._query_state(query, {"limit": 200, "offset": 0, "sort": "desc", "refresh": 0, "view": "messages"})
        message_view = self._is_messages_view(state)
        effective_filters = self._effective_event_filters(state)
        details = self.db.get_session_details(session_id)
        event_filters = dict(state)
        total_filters = dict(effective_filters)
        query_session_id: Optional[str] = session_id
        if message_view:
            session_since = float(details.get("first_ts") or 0.0)
            session_until = float(details.get("last_ts") or 0.0)
            event_filters["agent_id"] = None
            total_filters["agent_id"] = None
            if session_since > 0.0:
                event_filters["since"] = session_since
                total_filters["since"] = session_since
            if session_until > 0.0:
                event_filters["until"] = session_until
                total_filters["until"] = session_until
            conversation_scope = str(details.get("conversation_id") or "").strip()
            if conversation_scope:
                total_filters["conversation_id"] = conversation_scope
                event_filters["conversation_id"] = conversation_scope
            session_agents = []
            state_agent = str(state.get("agent_id") or "").strip()
            if state_agent:
                session_agents = [state_agent]
            else:
                session_agents = self.db.list_agent_ids_for_session(session_id)
            if session_agents:
                conversation_ids: List[str] = []
                for agent_id in session_agents:
                    bound_pairs = self.db.list_bound_account_pairs_for_agent(agent_id)
                    conversation_ids.extend(self.db.list_conversation_ids_for_account_pairs(bound_pairs))
                conversation_ids = sorted({cid for cid in conversation_ids if cid})
                if conversation_ids:
                    event_filters["conversation_id"] = conversation_ids
                    total_filters["conversation_id"] = conversation_ids
            query_session_id = None
        events, normalized = self._event_query(session_id=query_session_id, filters=event_filters)
        total_events = self.db.count_events(
            session_id=query_session_id,
            source=total_filters["source"],
            event_type=total_filters["event_type"],
            role=total_filters["role"],
            channel_id=total_filters["channel_id"],
            account_id=total_filters["account_id"],
            conversation_id=total_filters["conversation_id"],
            direction=total_filters["direction"],
            status=total_filters["status"],
            q=total_filters["q"],
            since=total_filters["since"],
            until=total_filters["until"],
        )
        base_params = {
            "limit": normalized["limit"],
            "offset": state["offset"],
            "view": state["view"],
            "source": state["source"],
            "event_type": state["event_type"],
            "q": state["q"],
            "channel_id": state["channel_id"],
            "account_id": state["account_id"],
            "conversation_id": state["conversation_id"],
            "direction": state["direction"],
            "status": state["status"],
            "sort": normalized["sort"],
            "refresh": state["refresh"],
        }
        back_href = "/agents"
        if state["channel_id"] and state["account_id"]:
            back_href = f"/account/{quote(state['channel_id'], safe='')}/{quote(state['account_id'], safe='')}?{self._query_string({'view': state['view'], 'source': state['source'], 'event_type': state['event_type'], 'role': state['role'], 'q': state['q'], 'since': state['since'], 'until': state['until'], 'sort': state['sort'], 'agent_id': state['agent_id'], 'conversation_id': state['conversation_id'], 'direction': state['direction'], 'status': state['status'], 'refresh': state['refresh']})}"
        elif state["agent_id"]:
            back_href = f"/agent/{quote(state['agent_id'])}?{self._query_string({'view': state['view'], 'source': state['source'], 'event_type': state['event_type'], 'role': state['role'], 'q': state['q'], 'since': state['since'], 'until': state['until'], 'sort': state['sort'], 'channel_id': state['channel_id'], 'account_id': state['account_id'], 'conversation_id': state['conversation_id'], 'direction': state['direction'], 'status': state['status'], 'refresh': state['refresh']})}"
        body = [
            self._page_shell(
                title=f"Session {session_id}",
                subtitle=(
                    f"{details.get('event_count', 0)} events | first {iso_from_ts(details.get('first_ts'))} | "
                    f"last {iso_from_ts(details.get('last_ts'))} | channel {details.get('channel_id') or ''} | "
                    f"account {details.get('account_id') or ''} | conversation {details.get('conversation_id') or ''} | "
                    f"session_key {details.get('session_key') or ''}"
                ),
                state=state,
                total=total_events,
                shown=len(events),
                offset=state["offset"],
                back_href=back_href,
                back_label="Back",
                extra_links=' <a class="btn" href="/agents">Agents</a> <a class="btn" href="/accounts">Accounts</a> <a class="btn" href="/diagnostics">Diagnostics</a> <a class="btn" href="/api/session/{0}">API</a>'.format(quote(session_id)),
                summary_keys=("view", "source", "event_type", "q", "channel_id", "account_id", "conversation_id", "direction", "status", "refresh"),
                stats=[
                    ("agent", details.get("agent_count", 0)),
                    ("sources", details.get("source_count", 0)),
                    ("channel_id", details.get("channel_id", "")),
                    ("account_id", details.get("account_id", "")),
                    ("conversation_id", details.get("conversation_id", "")),
                    ("session_key", details.get("session_key", "")),
                ],
                refresh_seconds=state["refresh"],
            ),
            '<div class="card"><h2>Filters</h2><form method="get" class="filters">'
            f'<label>limit<input name="limit" value="{html.escape(str(normalized["limit"]))}"></label>'
            f'<label>offset<input name="offset" value="{html.escape(str(state["offset"]))}"></label>'
            f'<label>view{self._view_select(state["view"])}</label>'
            f'<label>q<input name="q" value="{html.escape(state["q"] or "")}" placeholder="preview/raw_json keyword"></label>'
            f'<label>channel_id<input name="channel_id" value="{html.escape(state["channel_id"] or "")}"></label>'
            f'<label>account_id<input name="account_id" value="{html.escape(state["account_id"] or "")}"></label>'
            f'<label>conversation_id<input name="conversation_id" value="{html.escape(state["conversation_id"] or "")}"></label>'
            f'<label>direction<input name="direction" value="{html.escape(state["direction"] or "")}"></label>'
            f'<label>status<input name="status" value="{html.escape(state["status"] or "")}"></label>'
            + (
                f'<label>source<input name="source" value="{html.escape(state["source"] or "")}"></label>'
                f'<label>event_type<input name="event_type" value="{html.escape(state["event_type"] or "")}"></label>'
                if not message_view
                else '<div class="notice" style="grid-column:1/-1;">messages view limits this page to audit_event + message:transcribed / message:preprocessed / message:sent.</div>'
            )
            + f'<label>sort<input name="sort" value="{html.escape(normalized["sort"])}" placeholder="asc|desc"></label>'
            + f'<label>refresh{self._refresh_select(state["refresh"])}</label>'
            + '<div style="align-self:end;"><button class="btn primary" type="submit">Apply</button></div>'
            + '</form></div>',
            '<div class="card"><div class="pager">'
            + self._pager_links(f"/session/{quote(session_id)}", {**base_params}, state["offset"], len(events), total_events)
            + "</div></div>",
        ]
        if not events:
            body.append('<div class="card"><div class="muted">没有事件。</div></div>')
        else:
            body.append('<div class="stack">')
            for event in events:
                body.append(self._render_event_card(event, compact=message_view))
            body.append("</div>")
        self._write_text(self._html_page(f"OpenClaw Timeline - Session {session_id}", "".join(body), refresh_seconds=state["refresh"]))

    def _handle_accounts(self, query: Dict[str, List[str]]) -> None:
        state = self._query_state(query, {"limit": 50, "offset": 0, "sort": "desc", "refresh": 0})
        selected_audit_path = self._ensure_audit_file_scanned(state["audit_file"])
        audit_file_value = self._audit_file_value(state["audit_file"])
        all_rows = self.db.get_message_account_summary_rows(
            agent_id=state["agent_id"],
            channel_id=state["channel_id"],
            account_id=state["account_id"],
            conversation_id=state["conversation_id"],
            since=state["since"],
            until=state["until"],
            q=state["q"],
            path=str(selected_audit_path),
        )
        alert_bundle = self._build_alert_bundle()
        self._attach_alert_summary_to_accounts(all_rows, alert_bundle["account_index"])
        status_counts = self._inventory_status_counts(all_rows)
        account_view_alerts: List[Dict[str, Any]] = []
        for row in all_rows:
            account_view_alerts.extend(
                alert_bundle["account_index"].get((str(row.get("channel_id") or ""), str(row.get("account_id") or "")), [])
            )
        alert_summary = self._alert_summary(account_view_alerts)
        total_accounts = len(all_rows)
        limit = max(1, min(int(state["limit"] or 50), 500))
        offset = min(max(0, int(state["offset"] or 0)), total_accounts if total_accounts else 0)
        rows = all_rows[offset : offset + limit]
        configured_accounts = sum(1 for row in all_rows if boolish(row.get("configured")))
        active_accounts = sum(1 for row in all_rows if boolish(row.get("running")) or int(row.get("event_count") or 0) > 0)
        recent_1h = self._recent_count(
            {
                "agent_id": state["agent_id"],
                "source": "audit_event",
                "event_type": "message:transcribed",
                "direction": "in",
                "channel_id": state["channel_id"],
                "account_id": state["account_id"],
                "conversation_id": state["conversation_id"],
                "q": state["q"],
                "path": str(selected_audit_path),
            },
            3600,
        )
        recent_24h = self._recent_count(
            {
                "agent_id": state["agent_id"],
                "source": "audit_event",
                "event_type": "message:transcribed",
                "direction": "in",
                "channel_id": state["channel_id"],
                "account_id": state["account_id"],
                "conversation_id": state["conversation_id"],
                "q": state["q"],
                "path": str(selected_audit_path),
            },
            24 * 3600,
        )
        total_events = sum(int(row.get("event_count") or 0) for row in all_rows)
        grouped_rows = self._group_accounts_by_channel(rows)
        group_cards: List[str] = []
        for label in sorted(grouped_rows.keys(), key=self._channel_group_order):
            item = grouped_rows[label]
            chips = " ".join(
                [
                    f'<span class="chip">total {item["total"]}</span>',
                    f'<span class="chip">configured and active {item["configured_and_active"]}</span>',
                    f'<span class="chip">configured but inactive {item["configured_but_inactive"]}</span>',
                    f'<span class="chip">orphan {item["orphan"]}</span>',
                    f'<span class="chip">disabled {item["disabled"]}</span>',
                    f'<span class="chip">not loaded {item["not_loaded"]}</span>',
                    f'<span class="chip">not running {item["not_running"]}</span>',
                ]
            )
            table_rows = []
            for row in item["rows"]:
                stored_channel_id, stored_account_id, link_channel_id, link_account_id = self._resolve_account_page_target(row)
                recent_events = [
                    event
                    for event in self._recent_message_events_for_account(stored_channel_id, stored_account_id, limit=1, path=str(selected_audit_path))
                    if str(event.get("direction") or "").strip().lower() == "in"
                ]
                recent_messages_html = self._render_message_snippets(recent_events[:1])
                account_href = f"/account/{quote(link_channel_id or stored_channel_id, safe='')}/{quote(link_account_id or stored_account_id, safe='')}"
                query_params = {"refresh": state["refresh"] or 0}
                if audit_file_value:
                    query_params["audit_file"] = audit_file_value
                account_href = f"{account_href}?{self._query_string(query_params)}"
                table_rows.append(
                    f"""
                    <tr>
                      <td>{self._status_badge_html(row)}</td>
                      <td>{html.escape(link_channel_id or stored_channel_id)}</td>
                      <td>
                        <a href="{html.escape(account_href)}">{html.escape(link_account_id or stored_account_id)}</a>
                      </td>
                      <td>
                        <div class="entity-title">{html.escape(str(row.get('account_name') or ''))}</div>
                        <div class="entity-meta">bound_agent_id: {html.escape(str(row.get('bound_agent_id') or ''))}</div>
                      </td>
                      <td>{int(boolish(row.get('configured')))}</td>
                      <td>{int(boolish(row.get('enabled')))}</td>
                      <td>{int(boolish(row.get('loaded')))}</td>
                      <td>{int(boolish(row.get('running')))}</td>
                      <td>{html.escape(iso_from_ts(row.get('last_seen')))}</td>
                      <td>{int(row.get('event_count') or 0)}</td>
                      <td>{int(row.get('distinct_agents') or 0)}</td>
                      <td>{int(row.get('distinct_sessions') or 0)}</td>
                      <td>{int(row.get('distinct_conversations') or 0)}</td>
                      <td>{recent_messages_html}</td>
                      <td>{html.escape(json.dumps(row.get('sources', {}), ensure_ascii=False))}</td>
                    </tr>
                    """
                )
            if not table_rows:
                table_rows = ['<tr><td colspan="15" class="muted">No accounts in this channel.</td></tr>']
            group_cards.append(
                f"""
                <details class="alert-group" open>
                  <summary><span class="channel-title"><span>{html.escape(label)}</span><span class="chip">{item['total']} accounts</span></span></summary>
                  <div class="card" style="border:0; border-radius:0; box-shadow:none;">
                    <div class="alert-summary-meta">{chips}</div>
                    <table class="accounts-table">
                      <colgroup>
                        <col style="width: 148px;">
                        <col style="width: 92px;">
                        <col style="width: 96px;">
                        <col style="width: 170px;">
                        <col style="width: 56px;">
                        <col style="width: 56px;">
                        <col style="width: 56px;">
                        <col style="width: 56px;">
                        <col style="width: 108px;">
                        <col style="width: 74px;">
                        <col style="width: 74px;">
                        <col style="width: 74px;">
                        <col style="width: 90px;">
                        <col style="width: 240px;">
                        <col style="width: 160px;">
                      </colgroup>
                      <thead><tr><th>Status</th><th>Channel</th><th>Account</th><th>Identity</th><th>Configured</th><th>Enabled</th><th>Loaded</th><th>Running</th><th>last_seen</th><th>event_count</th><th>distinct_agents</th><th>distinct_sessions</th><th>distinct_conversations</th><th>Recent text</th><th>sources</th></tr></thead>
                      <tbody>{''.join(table_rows)}</tbody>
                    </table>
                  </div>
                </details>
                """
            )
        body = [
            self._page_shell(
                title="Accounts",
                subtitle="从 audit_events/*.jsonl 汇总的入站最终账户",
                state=state,
                total=total_accounts,
                shown=len(rows),
                offset=offset,
                back_href="/",
                back_label="Home",
                extra_links=' <a class="btn" href="/alerts">Alerts</a> <a class="btn" href="/configured-accounts">Configured</a> <a class="btn" href="/api/accounts">API</a> <a class="btn" href="/api/alerts">API Alerts</a> <a class="btn" href="/diagnostics">Diagnostics</a>',
                summary_keys=("q", "agent_id", "channel_id", "account_id", "conversation_id"),
                stats=[
                    ("configured and active", status_counts["configured_and_active"]),
                    ("configured but inactive", status_counts["configured_but_inactive"]),
                    ("orphan", status_counts["orphan"]),
                    ("disabled", status_counts["disabled"]),
                    ("not loaded", status_counts["not_loaded"]),
                    ("not running", status_counts["not_running"]),
                    ("account alerts", alert_summary["total"]),
                    ("critical alerts", alert_summary["critical"]),
                    ("warning alerts", alert_summary["warning"]),
                    ("info alerts", alert_summary["info"]),
                    ("event count", total_events),
                    ("configured", configured_accounts),
                    ("active", active_accounts),
                    ("recent 1h events", recent_1h),
                    ("recent 24h events", recent_24h),
                ],
                refresh_seconds=state["refresh"],
            ),
            '<div class="card"><h2>Audit File</h2><form method="get" class="filters">'
            f'<label>audit_file{self._audit_file_select(state["audit_file"])}</label>'
            f'<label>refresh{self._refresh_select(state["refresh"])}</label>'
            '<div style="align-self:end;"><button class="btn primary" type="submit">Apply</button></div>'
            '</form></div>',
            '<div class="card"><h2>Filters</h2><form method="get" class="filters">'
            f'<label>q<input name="q" value="{html.escape(state["q"] or "")}" placeholder="preview/raw_json keyword"></label>'
            f'<label>agent_id<input name="agent_id" value="{html.escape(state["agent_id"] or "")}"></label>'
            f'<label>channel_id<input name="channel_id" value="{html.escape(state["channel_id"] or "")}"></label>'
            f'<label>account_id<input name="account_id" value="{html.escape(state["account_id"] or "")}"></label>'
            f'<label>conversation_id<input name="conversation_id" value="{html.escape(state["conversation_id"] or "")}"></label>'
            f'<label>since<input name="since" value="{html.escape(str(state["since"] or ""))}"></label>'
            f'<label>until<input name="until" value="{html.escape(str(state["until"] or ""))}"></label>'
            f'<label>limit<input name="limit" value="{html.escape(str(limit))}"></label>'
            f'<label>offset<input name="offset" value="{html.escape(str(offset))}"></label>'
            f'<label>audit_file{self._audit_file_select(state["audit_file"])}</label>'
            f'<label>refresh{self._refresh_select(state["refresh"])}</label>'
            '<div style="align-self:end;"><button class="btn primary" type="submit">Apply</button></div>'
            '</form></div>',
            '<div class="card"><div class="pager">'
            + self._pager_links("/accounts", {**state, "limit": limit}, offset, len(rows), total_accounts)
            + "</div></div>",
            f'<div class="card"><div class="notice">这个页面只统计 `audit_event` 里的 `message:transcribed`，当前读取文件是 `{html.escape(str(selected_audit_path.name))}`；点账户名进入详情页，详情页仍按原来的消息规则取同一个文件里的文本消息。</div></div>',
            '<div class="card"><h2>Account Groups</h2><div class="channel-group">' + "".join(group_cards) + "</div></div>",
        ]
        self._write_text(self._html_page("OpenClaw Timeline - Accounts", "".join(body), refresh_seconds=state["refresh"]))

    def _handle_alerts(self, query: Dict[str, List[str]]) -> None:
        state = self._query_state(query, {"refresh": 0})
        state["severity"] = self._clean_value(self._first(query, "severity", ""))
        state["alert_type"] = self._clean_value(self._first(query, "alert_type", ""))
        bundle = self._build_alert_bundle()
        account_alerts = self._filter_alerts(bundle["accounts_alerts"], state)
        agent_alerts = self._filter_alerts(bundle["agents_alerts"], state)
        summary = self._alert_summary(account_alerts + agent_alerts)
        summary["accounts_total"] = len(account_alerts)
        summary["agents_total"] = len(agent_alerts)
        body = [
            self._page_shell(
                title="Alerts",
                subtitle="账户与 agent 的只读异常提醒",
                state=state,
                total=summary["total"],
                shown=summary["total"],
                offset=0,
                back_href="/",
                back_label="Home",
                extra_links=' <a class="btn" href="/accounts">Accounts</a> <a class="btn" href="/agents">Agents</a> <a class="btn" href="/api/alerts">API</a> <a class="btn" href="/diagnostics">Diagnostics</a>',
                summary_keys=("severity", "alert_type", "channel_id", "agent_id"),
                stats=[
                    ("accounts alerts", len(account_alerts)),
                    ("agents alerts", len(agent_alerts)),
                    ("critical", summary["critical"]),
                    ("warning", summary["warning"]),
                    ("info", summary["info"]),
                ],
                refresh_seconds=state["refresh"],
            ),
            '<div class="card"><h2>Filters</h2><form method="get" class="filters">'
            f'<label>severity{self._severity_select(state.get("severity"))}</label>'
            f'<label>alert_type<input name="alert_type" value="{html.escape(state.get("alert_type") or "")}" placeholder="configured_but_not_running"></label>'
            f'<label>channel_id<input name="channel_id" value="{html.escape(state.get("channel_id") or "")}" placeholder="telegram/weixin/discord"></label>'
            f'<label>agent_id<input name="agent_id" value="{html.escape(state.get("agent_id") or "")}" placeholder="agent id"></label>'
            f'<label>refresh{self._refresh_select(state["refresh"])}</label>'
            '<div style="align-self:end;"><button class="btn primary" type="submit">Apply</button></div>'
            '</form></div>',
            '<div class="grid">',
            self._render_alert_table(account_alerts, "Accounts alerts"),
            self._render_alert_table(agent_alerts, "Agents alerts"),
            '</div>',
        ]
        self._write_text(self._html_page("OpenClaw Timeline - Alerts", "".join(body), refresh_seconds=state["refresh"]))

    def _handle_configured_agents(self, query: Dict[str, List[str]]) -> None:
        state = self._query_state(query, {"limit": 50, "offset": 0, "refresh": 0})
        rows_all = self.db.get_configured_agents_rows(q=state["q"] or state["agent_q"])
        total = len(rows_all)
        limit = max(1, min(int(state["limit"] or 50), 500))
        offset = min(max(0, int(state["offset"] or 0)), total if total else 0)
        rows = rows_all[offset : offset + limit]
        configured_count = sum(1 for row in rows_all if boolish(row.get("configured")))
        active_count = sum(1 for row in rows_all if boolish(row.get("running")) or boolish(row.get("loaded")))
        body = [
            self._page_shell(
                title="Configured Agents",
                subtitle="仅配置层的 agent 清单",
                state=state,
                total=total,
                shown=len(rows),
                offset=offset,
                back_href="/agents",
                back_label="Agents",
                extra_links=' <a class="btn" href="/api/configured-agents">API</a> <a class="btn" href="/configured-accounts">Configured Accounts</a> <a class="btn" href="/diagnostics">Diagnostics</a>',
                summary_keys=("q",),
                stats=[
                    ("configured", configured_count),
                    ("active", active_count),
                ],
                refresh_seconds=state["refresh"],
            ),
            '<div class="card"><h2>Filters</h2><form method="get" class="filters">'
            f'<label>q<input name="q" value="{html.escape(state["q"] or "")}" placeholder="agent id / name keyword"></label>'
            f'<label>limit<input name="limit" value="{html.escape(str(limit))}"></label>'
            f'<label>offset<input name="offset" value="{html.escape(str(offset))}"></label>'
            f'<label>refresh{self._refresh_select(state["refresh"])}</label>'
            '<div style="align-self:end;"><button class="btn primary" type="submit">Apply</button></div>'
            '</form></div>',
            '<div class="card"><div class="pager">' + self._pager_links("/configured-agents", {**state, "limit": limit}, offset, len(rows), total) + "</div></div>",
            '<div class="card"><h2>Configured Agents</h2><table><thead><tr><th>agent_id</th><th>agent_name</th><th>configured</th><th>enabled</th><th>loaded</th><th>running</th><th>last_config_scan_at</th><th>inventory_state</th></tr></thead><tbody>',
        ]
        for row in rows:
            body.append(
                f"""
                <tr>
                  <td>{html.escape(str(row.get('agent_id') or ''))}</td>
                  <td>{html.escape(str(row.get('agent_name') or ''))}</td>
                  <td>{int(boolish(row.get('configured')))}</td>
                  <td>{int(boolish(row.get('enabled')))}</td>
                  <td>{int(boolish(row.get('loaded')))}</td>
                  <td>{int(boolish(row.get('running')))}</td>
                  <td>{html.escape(iso_from_ts(row.get('last_config_scan_at')))}</td>
                  <td>{html.escape(str(row.get('inventory_state') or ''))}</td>
                </tr>
                """
            )
        body.append("</tbody></table></div>")
        self._write_text(self._html_page("OpenClaw Timeline - Configured Agents", "".join(body), refresh_seconds=state["refresh"]))

    def _handle_configured_accounts(self, query: Dict[str, List[str]]) -> None:
        state = self._query_state(query, {"limit": 50, "offset": 0, "refresh": 0})
        rows_all = self.db.get_configured_accounts_rows(
            q=state["q"],
            channel_id=state["channel_id"],
            account_id=state["account_id"],
            bound_agent_id=state["agent_id"] or None,
        )
        total = len(rows_all)
        limit = max(1, min(int(state["limit"] or 50), 500))
        offset = min(max(0, int(state["offset"] or 0)), total if total else 0)
        rows = rows_all[offset : offset + limit]
        configured_count = sum(1 for row in rows_all if boolish(row.get("configured")))
        active_count = sum(1 for row in rows_all if boolish(row.get("running")) or boolish(row.get("loaded")))
        body = [
            self._page_shell(
                title="Configured Accounts",
                subtitle="仅配置层的账户清单",
                state=state,
                total=total,
                shown=len(rows),
                offset=offset,
                back_href="/accounts",
                back_label="Accounts",
                extra_links=' <a class="btn" href="/api/configured-accounts">API</a> <a class="btn" href="/configured-agents">Configured Agents</a> <a class="btn" href="/diagnostics">Diagnostics</a>',
                summary_keys=("q", "channel_id", "account_id", "agent_id"),
                stats=[
                    ("configured", configured_count),
                    ("active", active_count),
                ],
                refresh_seconds=state["refresh"],
            ),
            '<div class="card"><h2>Filters</h2><form method="get" class="filters">'
            f'<label>q<input name="q" value="{html.escape(state["q"] or "")}" placeholder="channel/account/name keyword"></label>'
            f'<label>agent_id<input name="agent_id" value="{html.escape(state["agent_id"] or "")}"></label>'
            f'<label>channel_id<input name="channel_id" value="{html.escape(state["channel_id"] or "")}"></label>'
            f'<label>account_id<input name="account_id" value="{html.escape(state["account_id"] or "")}"></label>'
            f'<label>limit<input name="limit" value="{html.escape(str(limit))}"></label>'
            f'<label>offset<input name="offset" value="{html.escape(str(offset))}"></label>'
            f'<label>refresh{self._refresh_select(state["refresh"])}</label>'
            '<div style="align-self:end;"><button class="btn primary" type="submit">Apply</button></div>'
            '</form></div>',
            '<div class="card"><div class="pager">' + self._pager_links("/configured-accounts", {**state, "limit": limit}, offset, len(rows), total) + "</div></div>",
            '<div class="card"><h2>Configured Accounts</h2><table><thead><tr><th>channel_id</th><th>account_id</th><th>account_name</th><th>bound_agent_id</th><th>configured</th><th>enabled</th><th>loaded</th><th>running</th><th>last_config_scan_at</th><th>inventory_state</th></tr></thead><tbody>',
        ]
        for row in rows:
            body.append(
                f"""
                <tr>
                  <td>{html.escape(str(row.get('channel_id') or ''))}</td>
                  <td>{html.escape(str(row.get('account_id') or ''))}</td>
                  <td>{html.escape(str(row.get('account_name') or ''))}</td>
                  <td>{html.escape(str(row.get('bound_agent_id') or ''))}</td>
                  <td>{int(boolish(row.get('configured')))}</td>
                  <td>{int(boolish(row.get('enabled')))}</td>
                  <td>{int(boolish(row.get('loaded')))}</td>
                  <td>{int(boolish(row.get('running')))}</td>
                  <td>{html.escape(iso_from_ts(row.get('last_config_scan_at')))}</td>
                  <td>{html.escape(str(row.get('inventory_state') or ''))}</td>
                </tr>
                """
            )
        body.append("</tbody></table></div>")
        self._write_text(self._html_page("OpenClaw Timeline - Configured Accounts", "".join(body), refresh_seconds=state["refresh"]))

    def _handle_account(self, account_slug: str, query: Dict[str, List[str]]) -> None:
        parts = account_slug.split("/", 1)
        if len(parts) != 2:
            self._send_error_text(HTTPStatus.NOT_FOUND, "Not Found")
            return
        channel_id = unquote(parts[0])
        account_id = unquote(parts[1])
        channel_key = normalize_channel_key(channel_id)
        account_key = normalize_associated_account_key(account_id)
        refresh_seconds = REALTIME_REFRESH_SECONDS
        state = self._query_state(query, {"limit": 5000, "offset": 0, "sort": "asc", "refresh": refresh_seconds, "view": "messages"})
        state["channel_id"] = channel_id
        state["account_id"] = account_id
        selected_audit_path = self._ensure_audit_file_scanned(state["audit_file"])
        audit_file_value = self._audit_file_value(state["audit_file"])
        events = self.db.query_events(
            source="audit_event",
            event_type=list(MESSAGE_VIEW_EVENT_TYPES),
            path=str(selected_audit_path),
            limit=5000,
            offset=0,
            order_desc=False,
        )
        configured_bindings = self.db.get_account_binding_map()
        rows, summary = self._build_realtime_message_rows(
            events,
            event_types=tuple(MESSAGE_VIEW_EVENT_TYPES),
            configured_bindings=configured_bindings,
        )
        channel_label = display_channel_name(channel_id)
        bound_agent_id = configured_bindings.get((channel_key, account_key)) or ""
        bound_session_key_prefix = ""
        if channel_key == "weixin":
            bound_session_key_prefix = f"agent:chatbot:openclaw-weixin:direct:{account_key}"
        elif bound_agent_id and channel_key in {"telegram", "discord"}:
            bound_session_key_prefix = f"agent:{bound_agent_id}:{channel_key}"
        filtered_rows = [
            row
            for row in rows
            if self._account_row_matches(row, channel_key, account_key, bound_session_key_prefix)
        ]
        filtered_rows.sort(
            key=lambda item: (
                float(item.get("ts") or 0.0),
                str(item.get("peer") or ""),
                str(item.get("text") or ""),
            ),
            reverse=True,
        )
        total_events = len(filtered_rows)
        last_seen = filtered_rows[0]["time"] if filtered_rows else "-"
        back_query = {"refresh": refresh_seconds}
        if audit_file_value:
            back_query["audit_file"] = audit_file_value
        back_href = f"/?{self._query_string(back_query)}"
        if filtered_rows:
            row_html = []
            for row in filtered_rows:
                full_title = f"{row['time']} | {channel_label} | {row['account']} | {row['direction']}"
                row_html.append(
                    f"<tr class='dir-{html.escape(row['direction'])}'>"
                    f"<td class='mono'>{html.escape(row['time'] or '-')}</td>"
                    f"<td><span class='chip'>{html.escape(row['direction'])}</span></td>"
                    f"<td class='meta-cell'>{html.escape(row['peer'])}</td>"
                    f"<td class='meta-cell'>{html.escape(row['agent'])}</td>"
                    f"<td class='text-cell' data-full-title='{html.escape(full_title)}' data-full-text='{html.escape(row['text'])}'>{html.escape(row['text'])}</td>"
                    "</tr>"
                )
            table_html = f"""
            <table class="realtime-table">
              <colgroup>
                <col class="time">
                <col class="direction">
                <col class="peer">
                <col class="agent">
                <col>
              </colgroup>
              <thead>
                <tr>
                  <th>时间</th>
                  <th>方向</th>
                  <th>peer</th>
                  <th>agent</th>
                  <th>文本</th>
                </tr>
              </thead>
              <tbody>{''.join(row_html)}</tbody>
            </table>
            """
            empty_html = ""
        else:
            table_html = ""
            empty_html = '<div class="notice">这个账号今天还没有可显示的真实文本消息。</div>'

        body = f"""
        <div class="topbar">
          <div class="brand">
            <h1>Account {html.escape(channel_label)}/{html.escape(account_id)}</h1>
            <span class="sub">in / out 按时间排列，5 秒刷新{f" · agent {html.escape(bound_agent_id)}" if bound_agent_id else ""}</span>
          </div>
          <div class="row">
            <a class="btn" href="{html.escape(back_href)}">Home</a>
            <a class="btn" href="/health">Health</a>
            <a class="btn" href="/diagnostics">Diagnostics</a>
          </div>
        </div>
        <div class="card hero">
          <div class="summary-grid">
            <div class="summary-item"><div class="label">channel</div><div class="value">{html.escape(channel_id)}</div></div>
            <div class="summary-item"><div class="label">account</div><div class="value">{html.escape(account_id)}</div></div>
            <div class="summary-item"><div class="label">bound agent</div><div class="value">{html.escape(bound_agent_id or '-')}</div></div>
            <div class="summary-item"><div class="label">out prefix</div><div class="value">{html.escape(bound_session_key_prefix or '-')}</div></div>
            <div class="summary-item"><div class="label">messages</div><div class="value">{total_events}</div></div>
            <div class="summary-item"><div class="label">agents</div><div class="value">{summary['agent_count']}</div></div>
            <div class="summary-item"><div class="label">latest</div><div class="value">{html.escape(last_seen)}</div></div>
            <div class="summary-item"><div class="label">file</div><div class="value">{html.escape(selected_audit_path.name)}</div></div>
            <div class="summary-item"><div class="label">refresh</div><div class="value"><span data-refresh-countdown="{refresh_seconds}">{refresh_seconds}s</span></div></div>
          </div>
          <div class="notice">只显示这个账号在 `{html.escape(selected_audit_path.name)}` 里的真实文本消息，每 5 秒刷新。</div>
        </div>
        <div class="card"><h2>Audit File</h2><form method="get" class="filters">
          <label>audit_file{self._audit_file_select(state["audit_file"])}</label>
          <label>refresh{self._refresh_select(refresh_seconds)}</label>
          <div style="align-self:end;"><button class="btn primary" type="submit">Apply</button></div>
        </form></div>
        {empty_html}
        {table_html}
        """
        self._write_text(self._html_page(f"Account {channel_id}/{account_id}", body, refresh_seconds=refresh_seconds))

    def _handle_api_agents(self, query: Dict[str, List[str]]) -> None:
        state = self._query_state(query, {"source": "", "q": ""})
        agents = self.db.get_agents_summary(
            agent_q=state["agent_q"] or state["q"],
            source=state["source"],
            channel_id=state["channel_id"],
            account_id=state["account_id"],
            conversation_id=state["conversation_id"],
            direction=state["direction"],
            status=state["status"],
        )
        alert_bundle = self._build_alert_bundle()
        self._attach_alert_summary_to_agents(agents, alert_bundle["agent_index"])
        payload = []
        for row in agents:
            payload.append(
                {
                    "agent_id": row.get("agent_key"),
                    "agent_name": row.get("agent_name", ""),
                    "configured": int(boolish(row.get("configured"))),
                    "enabled": int(boolish(row.get("enabled"))),
                    "loaded": int(boolish(row.get("loaded"))),
                    "running": int(boolish(row.get("running"))),
                    "inventory_state": row.get("inventory_state", ""),
                    "display_status": row.get("display_status", row.get("inventory_state", "")),
                    "status_tags": row.get("status_tags", []),
                    "last_config_scan_at": row.get("last_config_scan_at", 0.0),
                    "event_count": row.get("event_count", 0),
                    "session_count": row.get("session_count", 0),
                    "recent_session_count": row.get("recent_session_count", 0),
                    "last_seen": row.get("last_ts"),
                    "bound_agent_id": row.get("bound_agent_id", ""),
                    "account_name": row.get("account_name", ""),
                    "source_config": row.get("source_config", ""),
                    "sources": {
                        "transcript": row.get("transcript_count", 0),
                        "gateway_log": row.get("gateway_log_count", 0),
                        "commands_log": row.get("commands_log_count", 0),
                        "audit_event": row.get("audit_event_count", 0),
                        "other": row.get("other_count", 0),
                    },
                    "account_count": row.get("account_count", 0),
                    "channel_count": row.get("channel_count", 0),
                    "conversation_count": row.get("conversation_count", 0),
                    "bound_accounts_count": row.get("bound_accounts_count", 0),
                    "active_accounts_count": row.get("active_accounts_count", 0),
                    "alerts_count": row.get("alerts_count", 0),
                    "highest_severity": row.get("highest_severity", ""),
                    "alert_types": row.get("alert_types", []),
                }
            )
        self._send_json(
            {
                "filters": {
                    "q": state["q"],
                    "agent_q": state["agent_q"],
                    "source": state["source"],
                    "channel_id": state["channel_id"],
                    "account_id": state["account_id"],
                    "conversation_id": state["conversation_id"],
                    "direction": state["direction"],
                    "status": state["status"],
                },
                "agents": payload,
                "count": len(payload),
                "total": len(agents),
            }
        )

    def _handle_api_agent(self, agent_slug: str, query: Dict[str, List[str]]) -> None:
        agent_id = "" if agent_slug == "__unknown__" else unquote(agent_slug)
        state = self._query_state(query, {"limit": 200, "offset": 0, "sort": "desc"})
        events, normalized = self._event_query(agent_id=agent_id, filters=state)
        overview = self.db.get_agent_details(agent_id)
        self._send_json(
            {
                "agent_id": agent_id,
                "agent": overview,
                "overview": {
                    "agent_id": overview.get("agent_key", agent_id),
                    "event_count": overview.get("event_count", 0),
                    "session_count": overview.get("session_count", 0),
                    "account_count": overview.get("account_count", 0),
                    "channel_count": overview.get("channel_count", 0),
                    "conversation_count": overview.get("conversation_count", 0),
                    "seen_channels": overview.get("channel_count", 0),
                    "seen_accounts": overview.get("account_count", 0),
                    "seen_conversations": overview.get("conversation_count", 0),
                    "last_seen": overview.get("last_ts"),
                },
                "filters": {
                    "limit": normalized["limit"],
                    "offset": state["offset"],
                    "source": state["source"],
                    "event_type": state["event_type"],
                    "role": state["role"],
                    "channel_id": state["channel_id"],
                    "account_id": state["account_id"],
                    "conversation_id": state["conversation_id"],
                    "direction": state["direction"],
                    "status": state["status"],
                    "q": state["q"],
                    "since": state["since"],
                    "until": state["until"],
                    "sort": normalized["sort"],
                },
                "events": events,
                "count": len(events),
                "sessions": self.db.list_session_ids_for_agent(agent_id),
            }
        )

    def _handle_api_session(self, session_slug: str, query: Dict[str, List[str]]) -> None:
        session_id = unquote(session_slug)
        state = self._query_state(query, {"limit": 1000, "offset": 0, "sort": "desc", "view": "messages"})
        overview = self.db.get_session_details(session_id)
        message_view = self._is_messages_view(state)
        effective_filters = self._effective_event_filters(state)
        event_filters = dict(state)
        total_filters = dict(effective_filters)
        query_session_id: Optional[str] = session_id
        if message_view:
            session_since = float(overview.get("first_ts") or 0.0)
            session_until = float(overview.get("last_ts") or 0.0)
            event_filters["agent_id"] = None
            total_filters["agent_id"] = None
            if session_since > 0.0:
                event_filters["since"] = session_since
                total_filters["since"] = session_since
            if session_until > 0.0:
                event_filters["until"] = session_until
                total_filters["until"] = session_until
            conversation_scope = str(overview.get("conversation_id") or "").strip()
            if conversation_scope:
                event_filters["conversation_id"] = conversation_scope
                total_filters["conversation_id"] = conversation_scope
            session_agents = []
            state_agent = str(state.get("agent_id") or "").strip()
            if state_agent:
                session_agents = [state_agent]
            else:
                session_agents = self.db.list_agent_ids_for_session(session_id)
            if session_agents:
                conversation_ids: List[str] = []
                for agent_id in session_agents:
                    bound_pairs = self.db.list_bound_account_pairs_for_agent(agent_id)
                    conversation_ids.extend(self.db.list_conversation_ids_for_account_pairs(bound_pairs))
                conversation_ids = sorted({cid for cid in conversation_ids if cid})
                if conversation_ids:
                    event_filters["conversation_id"] = conversation_ids
                    total_filters["conversation_id"] = conversation_ids
            query_session_id = None
        events, normalized = self._event_query(session_id=query_session_id, filters=event_filters)
        self._send_json(
            {
                "session_id": session_id,
                "session": overview,
                "overview": {
                    "session_id": overview.get("session_id", session_id),
                    "event_count": overview.get("event_count", 0),
                    "agent_count": overview.get("agent_count", 0),
                    "source_count": overview.get("source_count", 0),
                    "channel_id": overview.get("channel_id", ""),
                    "account_id": overview.get("account_id", ""),
                    "conversation_id": overview.get("conversation_id", ""),
                    "session_key": overview.get("session_key", ""),
                },
                "filters": {
                    "limit": normalized["limit"],
                    "offset": state["offset"],
                    "source": state["source"],
                    "event_type": state["event_type"],
                    "role": state["role"],
                    "channel_id": state["channel_id"],
                    "account_id": state["account_id"],
                    "conversation_id": state["conversation_id"],
                    "direction": state["direction"],
                    "status": state["status"],
                    "q": state["q"],
                    "since": total_filters.get("since"),
                    "until": total_filters.get("until"),
                    "sort": normalized["sort"],
                },
                "events": events,
                "count": len(events),
            }
        )

    def _handle_api_accounts(self, query: Dict[str, List[str]]) -> None:
        state = self._query_state(query, {"limit": 200, "offset": 0, "sort": "desc"})
        selected_audit_path = self._ensure_audit_file_scanned(state["audit_file"])
        rows = self.db.get_message_account_summary_rows(
            agent_id=state["agent_id"],
            channel_id=state["channel_id"],
            account_id=state["account_id"],
            conversation_id=state["conversation_id"],
            since=state["since"],
            until=state["until"],
            q=state["q"],
            path=str(selected_audit_path),
        )
        alert_bundle = self._build_alert_bundle()
        self._attach_alert_summary_to_accounts(rows, alert_bundle["account_index"])
        payload = []
        for row in rows:
            payload.append(
                {
                    "channel_id": row.get("channel_id", ""),
                    "account_id": row.get("account_id", ""),
                    "account_name": row.get("account_name", ""),
                    "bound_agent_id": row.get("bound_agent_id", ""),
                    "configured": int(boolish(row.get("configured"))),
                    "enabled": int(boolish(row.get("enabled"))),
                    "loaded": int(boolish(row.get("loaded"))),
                    "running": int(boolish(row.get("running"))),
                    "inventory_state": row.get("inventory_state", ""),
                    "display_status": row.get("display_status", row.get("inventory_state", "")),
                    "status_tags": row.get("status_tags", []),
                    "last_config_scan_at": row.get("last_config_scan_at", 0.0),
                    "last_seen": row.get("last_seen"),
                    "event_count": row.get("event_count", 0),
                    "distinct_agents": row.get("distinct_agents", 0),
                    "distinct_sessions": row.get("distinct_sessions", 0),
                    "distinct_conversations": row.get("distinct_conversations", 0),
                    "sources": row.get("sources", {}),
                    "source_config": row.get("source_config", ""),
                    "alerts_count": row.get("alerts_count", 0),
                    "highest_severity": row.get("highest_severity", ""),
                    "alert_types": row.get("alert_types", []),
                }
            )
        self._send_json({"filters": state, "accounts": payload, "count": len(payload), "total": len(rows)})

    def _handle_api_alerts(self, query: Dict[str, List[str]]) -> None:
        state = self._query_state(query, {"refresh": 0})
        state["severity"] = self._clean_value(self._first(query, "severity", ""))
        state["alert_type"] = self._clean_value(self._first(query, "alert_type", ""))
        bundle = self._build_alert_bundle()
        account_alerts = self._filter_alerts(bundle["accounts_alerts"], state)
        agent_alerts = self._filter_alerts(bundle["agents_alerts"], state)
        summary = self._alert_summary(account_alerts + agent_alerts)
        summary["accounts_total"] = len(account_alerts)
        summary["agents_total"] = len(agent_alerts)
        self._send_json(
            {
                "filters": {
                    "severity": state["severity"],
                    "alert_type": state["alert_type"],
                    "channel_id": state["channel_id"],
                    "agent_id": state["agent_id"],
                },
                "accounts_alerts": account_alerts,
                "agents_alerts": agent_alerts,
                "summary": summary,
            }
        )

    def _handle_api_configured_agents(self, query: Dict[str, List[str]]) -> None:
        state = self._query_state(query, {"limit": 200, "offset": 0, "refresh": 0})
        rows = self.db.get_configured_agents_rows(q=state["q"] or state["agent_q"])
        payload = rows[state["offset"] : state["offset"] + max(1, min(int(state["limit"] or 200), 500))]
        self._send_json({"filters": state, "agents": payload, "count": len(payload), "total": len(rows)})

    def _handle_api_configured_accounts(self, query: Dict[str, List[str]]) -> None:
        state = self._query_state(query, {"limit": 200, "offset": 0, "refresh": 0})
        rows = self.db.get_configured_accounts_rows(
            q=state["q"],
            channel_id=state["channel_id"],
            account_id=state["account_id"],
            bound_agent_id=state["agent_id"] or None,
        )
        payload = rows[state["offset"] : state["offset"] + max(1, min(int(state["limit"] or 200), 500))]
        self._send_json({"filters": state, "accounts": payload, "count": len(payload), "total": len(rows)})

    def _handle_api_account(self, account_slug: str, query: Dict[str, List[str]]) -> None:
        parts = account_slug.split("/", 1)
        if len(parts) != 2:
            self._send_error_text(HTTPStatus.NOT_FOUND, "Not Found")
            return
        channel_id = unquote(parts[0])
        account_id = unquote(parts[1])
        state = self._query_state(query, {"limit": 200, "offset": 0, "sort": "desc", "channel_id": channel_id, "account_id": account_id})
        state["channel_id"] = channel_id
        state["account_id"] = account_id
        events, normalized = self._event_query(filters=state)
        overview = self.db.get_account_details(channel_id, account_id)
        self._send_json(
            {
                "account": overview,
                "overview": {
                    "channel_id": channel_id,
                    "account_id": account_id,
                    "event_count": overview.get("event_count", 0),
                    "distinct_agents": overview.get("distinct_agents", 0),
                    "distinct_sessions": overview.get("distinct_sessions", 0),
                    "distinct_conversations": overview.get("distinct_conversations", 0),
                    "last_seen": overview.get("last_seen"),
                    "sources": {
                        "transcript": overview.get("transcript_count", 0),
                        "gateway_log": overview.get("gateway_log_count", 0),
                        "commands_log": overview.get("commands_log_count", 0),
                        "audit_event": overview.get("audit_event_count", 0),
                    },
                },
                "filters": {
                    "limit": normalized["limit"],
                    "offset": state["offset"],
                    "source": state["source"],
                    "event_type": state["event_type"],
                    "role": state["role"],
                    "q": state["q"],
                    "since": state["since"],
                    "until": state["until"],
                    "sort": normalized["sort"],
                    "agent_id": state["agent_id"],
                    "conversation_id": state["conversation_id"],
                    "direction": state["direction"],
                    "status": state["status"],
                    "channel_id": channel_id,
                    "account_id": account_id,
                },
                "events": events,
                "count": len(events),
            }
        )

    def _human_bytes(self, value: int) -> str:
        size = max(0, int(value or 0))
        units = ["B", "KB", "MB", "GB", "TB"]
        amount = float(size)
        unit = units[0]
        for candidate in units:
            unit = candidate
            if amount < 1024.0 or candidate == units[-1]:
                break
            amount /= 1024.0
        if unit == "B":
            return f"{size} B"
        return f"{amount:.1f} {unit}"

    def _cleanup_operation_info(self, op: str) -> Dict[str, str]:
        operations = {
            "clear_gateway_log_cache": {
                "title": "Clear gateway_log cache",
                "button": "Clear gateway_log cache",
                "summary": "Delete cached gateway_log rows from viewer sqlite without touching source logs.",
            },
            "clear_commands_log_cache": {
                "title": "Clear commands_log cache",
                "button": "Clear commands_log cache",
                "summary": "Delete cached commands_log rows from viewer sqlite without touching source logs.",
            },
            "clear_non_audit_cache": {
                "title": "Clear non-audit cache",
                "button": "Clear non-audit cache",
                "summary": "Delete all cached rows whose source is not audit_event.",
            },
            "rebuild_audit_only": {
                "title": "Rebuild sqlite, keep audit_event",
                "button": "Rebuild sqlite",
                "summary": "Delete cached rows, then re-import audit_event data while leaving the original logs untouched.",
            },
        }
        return operations.get(op, {})

    def _cleanup_action_preview(self, op: str) -> Dict[str, Any]:
        counts = self.db.event_source_counts()
        size_bytes = 0
        try:
            size_bytes = os.path.getsize(self.db.db_path)
        except Exception:
            size_bytes = 0
        info = self._cleanup_operation_info(op)
        return {
            "op": op,
            "info": info,
            "counts": counts,
            "db_size_bytes": size_bytes,
        }

    def _apply_cleanup_operation(self, op: str) -> Dict[str, Any]:
        before = self.db.event_source_counts()
        before_size = 0
        try:
            before_size = os.path.getsize(self.db.db_path)
        except Exception:
            before_size = 0
        scanner = getattr(self.server, "scanner", None)
        config_scanner = getattr(self.server, "config_scanner", None)
        details: Dict[str, Any] = {"op": op, "before": before, "before_size_bytes": before_size}
        if op == "clear_gateway_log_cache":
            deleted = self.db.delete_events_by_sources(["gateway_log"])
            details["deleted_events"] = deleted
        elif op == "clear_commands_log_cache":
            deleted = self.db.delete_events_by_sources(["commands_log"])
            details["deleted_events"] = deleted
        elif op == "clear_non_audit_cache":
            deleted = self.db.delete_events_not_audit()
            details["deleted_events"] = deleted
        elif op == "rebuild_audit_only":
            deleted = self.db.delete_all_events()
            deleted_file_state = self.db.delete_file_state_kinds(["audit_event"])
            details["deleted_events"] = deleted
            details["deleted_file_state"] = deleted_file_state
            if config_scanner is not None:
                try:
                    config_scanner.scan_all()
                except Exception:
                    pass
            if scanner is not None:
                try:
                    scanner.scan_all()
                except Exception:
                    pass
            try:
                self.db.vacuum()
            except Exception:
                pass
        else:
            raise ValueError(f"unknown cleanup operation: {op}")
        after = self.db.event_source_counts()
        after_size = 0
        try:
            after_size = os.path.getsize(self.db.db_path)
        except Exception:
            after_size = 0
        details["after"] = after
        details["after_size_bytes"] = after_size
        return details

    def _handle_diagnostics(self) -> None:
        scanner = getattr(self.server, "scanner", None)
        if scanner is None:
            scanner_state = {}
        else:
            scanner_state = scanner.snapshot()
        diagnostics = self._diagnostics_payload(scanner_state)
        config_state = diagnostics.get("config_scanner", {}) or {}
        body = f"""
        {self._page_shell(
            title="Diagnostics",
            subtitle="运行状态与数据源检查",
            state={"refresh": 0},
            total=diagnostics["total_events"],
            shown=diagnostics["total_events"],
            offset=0,
            back_href="/",
            back_label="Home",
            extra_links=' <a class="btn" href="/agents">Agents</a> <a class="btn" href="/accounts">Accounts</a> <a class="btn" href="/configured-agents">Configured Agents</a> <a class="btn" href="/configured-accounts">Configured Accounts</a> <a class="btn" href="/api/diagnostics">API</a>',
            summary_keys=("refresh",),
            stats=[
                ("recent 5m events", diagnostics["recent_5m_events"]),
                ("recent 1h events", diagnostics["recent_1h_events"]),
                ("audit_event", diagnostics["audit_events"]),
                ("gateway_log", diagnostics["gateway_events"]),
                ("commands_log", diagnostics["commands_events"]),
                ("non-message events", diagnostics["non_message_events"]),
                ("sqlite size", self._human_bytes(diagnostics["db_size_bytes"])),
                ("unknown agent events", diagnostics["unknown_agent_events"]),
                ("channel keyed events", diagnostics["channel_keyed_events"]),
                ("account keyed events", diagnostics["account_keyed_events"]),
                ("conversation keyed events", diagnostics["conversation_keyed_events"]),
            ],
        )}
        <div class="grid">
          <div class="card">
            <h2>Data Sources</h2>
            <div class="stack">
              <div><strong>transcript</strong>: {html.escape(str(TRANSCRIPT_ROOT))} | exists={str(TRANSCRIPT_ROOT.exists()).lower()}</div>
              <div><strong>gateway logs</strong>: {html.escape(GATEWAY_LOG_GLOB)} | found={diagnostics['gateway_files']}</div>
              <div><strong>audit events</strong>: {html.escape(AUDIT_EVENT_GLOB)} | found={diagnostics['audit_event_files']}</div>
              <div><strong>commands log</strong>: {html.escape(str(COMMANDS_LOG))} | exists={str(COMMANDS_LOG.exists()).lower()}</div>
            </div>
          </div>
          <div class="card">
            <h2>Database</h2>
            <div class="stack">
              <div>path: {html.escape(str(self.db.db_path))}</div>
              <div>sqlite size: {html.escape(self._human_bytes(diagnostics['db_size_bytes']))} ({diagnostics['db_size_bytes']} bytes)</div>
              <div>events: {diagnostics['total_events']}</div>
              <div>state entries: {self.db.state_count()}</div>
              <div>tracked files: {diagnostics['tracked_files']}</div>
              <div>transcript events: {diagnostics['transcript_events']}</div>
              <div>gateway events: {diagnostics['gateway_events']}</div>
              <div>commands events: {diagnostics['commands_events']}</div>
              <div>audit events: {diagnostics['audit_events']}</div>
              <div>non-message events: {diagnostics['non_message_events']}</div>
              <div>channel events: {diagnostics['channel_keyed_events']}</div>
              <div>account events: {diagnostics['account_keyed_events']}</div>
              <div>conversation events: {diagnostics['conversation_keyed_events']}</div>
            </div>
          </div>
          <div class="card">
            <h2>Cleanup</h2>
            <div class="notice">这些操作只处理 viewer 自己的 sqlite，不会删除 /tmp/openclaw/openclaw-*.log 原始日志。</div>
            <div class="row">
              <a class="btn" href="/maintenance/cleanup?op=clear_gateway_log_cache">Clear gateway_log cache</a>
              <a class="btn" href="/maintenance/cleanup?op=clear_commands_log_cache">Clear commands_log cache</a>
              <a class="btn" href="/maintenance/cleanup?op=clear_non_audit_cache">Clear non-audit cache</a>
              <a class="btn primary" href="/maintenance/cleanup?op=rebuild_audit_only">Rebuild sqlite</a>
            </div>
          </div>
          <div class="card">
            <h2>Scan Times</h2>
            <div class="stack">
              <div>last scan started: {html.escape(iso_from_ts(scanner_state.get('last_scan_started_at')))}</div>
              <div>last scan finished: {html.escape(iso_from_ts(scanner_state.get('last_scan_finished_at')))}</div>
              <div>last tail started: {html.escape(iso_from_ts(scanner_state.get('last_cycle_started_at')))}</div>
              <div>last tail finished: {html.escape(iso_from_ts(scanner_state.get('last_cycle_finished_at')))}</div>
              <div>last tail duration: {scanner_state.get('last_cycle_duration', 0.0):.3f}s</div>
              <div>last config scan started: {html.escape(iso_from_ts(config_state.get('last_config_scan_started_at')))}</div>
              <div>last config scan finished: {html.escape(iso_from_ts(config_state.get('last_config_scan_finished_at')))}</div>
              <div>last config tail started: {html.escape(iso_from_ts(config_state.get('last_config_cycle_started_at')))}</div>
              <div>last config tail finished: {html.escape(iso_from_ts(config_state.get('last_config_cycle_finished_at')))}</div>
              <div>last audit scan started: {html.escape(iso_from_ts(scanner_state.get('last_audit_scan_started_at')))}</div>
              <div>last audit scan finished: {html.escape(iso_from_ts(scanner_state.get('last_audit_scan_finished_at')))}</div>
              <div>last audit tail started: {html.escape(iso_from_ts(scanner_state.get('last_audit_cycle_started_at')))}</div>
              <div>last audit tail finished: {html.escape(iso_from_ts(scanner_state.get('last_audit_cycle_finished_at')))}</div>
              <div>last audit event: {html.escape(iso_from_ts(scanner_state.get('last_audit_event_ts')))}</div>
            </div>
          </div>
          <div class="card">
            <h2>Last Counts</h2>
            <pre>{html.escape(json.dumps(scanner_state.get('last_counts', {}), ensure_ascii=False, indent=2))}</pre>
          </div>
          <div class="card">
            <h2>Config Counts</h2>
            <pre>{html.escape(json.dumps(config_state.get('last_config_counts', {}), ensure_ascii=False, indent=2))}</pre>
          </div>
          <div class="card">
            <h2>API Snapshot</h2>
            <pre>{html.escape(json.dumps(diagnostics, ensure_ascii=False, indent=2))}</pre>
          </div>
        </div>
        """
        self._write_text(self._html_page("OpenClaw Timeline - Diagnostics", body))

    def _handle_cleanup(self, query: Dict[str, List[str]]) -> None:
        op = self._clean_value(self._first(query, "op", ""))
        preview = self._cleanup_action_preview(op or "")
        info = preview.get("info") or {}
        if not info:
            self._send_error_text(HTTPStatus.NOT_FOUND, "Not Found")
            return
        counts = preview["counts"]
        body = f"""
        <div class="topbar">
          <div class="brand">
            <h1>Cleanup Confirmation</h1>
            <span class="sub">{html.escape(info.get("title", op or ""))}</span>
          </div>
          <div class="row">
            <a class="btn" href="/diagnostics">Back</a>
          </div>
        </div>
        {self._nav()}
        <div class="card">
          <div class="notice">这只会修改 viewer 自己的 sqlite，不会删除 /tmp/openclaw/openclaw-*.log 原始日志。</div>
          <div class="summary-grid">
            <div class="summary-item"><div class="label">operation</div><div class="value">{html.escape(op)}</div></div>
            <div class="summary-item"><div class="label">title</div><div class="value">{html.escape(info.get("title", op or ""))}</div></div>
            <div class="summary-item"><div class="label">before total events</div><div class="value">{counts.get("total_events", 0)}</div></div>
            <div class="summary-item"><div class="label">before audit_event</div><div class="value">{counts.get("audit_events", 0)}</div></div>
            <div class="summary-item"><div class="label">before gateway_log</div><div class="value">{counts.get("gateway_events", 0)}</div></div>
            <div class="summary-item"><div class="label">before commands_log</div><div class="value">{counts.get("commands_events", 0)}</div></div>
            <div class="summary-item"><div class="label">before non-message</div><div class="value">{counts.get("non_message_events", 0)}</div></div>
            <div class="summary-item"><div class="label">sqlite size</div><div class="value">{html.escape(self._human_bytes(preview["db_size_bytes"]))}</div></div>
          </div>
          <p>{html.escape(info.get("summary", ""))}</p>
          <form method="post" action="/maintenance/cleanup" onsubmit="return confirm('确认执行 {html.escape(info.get("button", op or ""))} ?');">
            <input type="hidden" name="op" value="{html.escape(op)}">
            <button class="btn primary" type="submit">{html.escape(info.get("button", "Run cleanup"))}</button>
          </form>
        </div>
        """
        self._write_text(self._html_page("OpenClaw Timeline - Cleanup", body))

    def _handle_cleanup_post(self, form: Dict[str, List[str]]) -> None:
        op = self._clean_value(self._first(form, "op", ""))
        info = self._cleanup_operation_info(op or "")
        if not info:
            self._send_error_text(HTTPStatus.NOT_FOUND, "Not Found")
            return
        result = self._apply_cleanup_operation(op or "")
        before = result["before"]
        after = result["after"]
        body = f"""
        <div class="topbar">
          <div class="brand">
            <h1>Cleanup Result</h1>
            <span class="sub">{html.escape(info.get("title", op or ""))}</span>
          </div>
          <div class="row">
            <a class="btn" href="/diagnostics">Back to Diagnostics</a>
          </div>
        </div>
        {self._nav()}
        <div class="grid">
          <div class="card">
            <h2>Before</h2>
            <div class="summary-grid">
              <div class="summary-item"><div class="label">total</div><div class="value">{before.get('total_events', 0)}</div></div>
              <div class="summary-item"><div class="label">audit_event</div><div class="value">{before.get('audit_events', 0)}</div></div>
              <div class="summary-item"><div class="label">gateway_log</div><div class="value">{before.get('gateway_events', 0)}</div></div>
              <div class="summary-item"><div class="label">commands_log</div><div class="value">{before.get('commands_events', 0)}</div></div>
              <div class="summary-item"><div class="label">non-message</div><div class="value">{before.get('non_message_events', 0)}</div></div>
              <div class="summary-item"><div class="label">sqlite size</div><div class="value">{html.escape(self._human_bytes(result.get('before_size_bytes', 0)))}</div></div>
            </div>
          </div>
          <div class="card">
            <h2>After</h2>
            <div class="summary-grid">
              <div class="summary-item"><div class="label">total</div><div class="value">{after.get('total_events', 0)}</div></div>
              <div class="summary-item"><div class="label">audit_event</div><div class="value">{after.get('audit_events', 0)}</div></div>
              <div class="summary-item"><div class="label">gateway_log</div><div class="value">{after.get('gateway_events', 0)}</div></div>
              <div class="summary-item"><div class="label">commands_log</div><div class="value">{after.get('commands_events', 0)}</div></div>
              <div class="summary-item"><div class="label">non-message</div><div class="value">{after.get('non_message_events', 0)}</div></div>
              <div class="summary-item"><div class="label">sqlite size</div><div class="value">{html.escape(self._human_bytes(result.get('after_size_bytes', 0)))}</div></div>
            </div>
          </div>
          <div class="card">
            <h2>Operation</h2>
            <div class="stack">
              <div>op: {html.escape(op or "")}</div>
              <div>deleted_events: {result.get('deleted_events', 0)}</div>
              <div>deleted_file_state: {result.get('deleted_file_state', 0)}</div>
            </div>
            <pre>{html.escape(json.dumps(result, ensure_ascii=False, indent=2))}</pre>
          </div>
        </div>
        """
        self._write_text(self._html_page("OpenClaw Timeline - Cleanup Result", body))

    def _count_events(self) -> int:
        with self.db.lock:
            row = self.db.conn.execute("SELECT COUNT(*) AS n FROM events").fetchone()
        return int(row["n"] if row else 0)

    def _parse_int(self, value: str, default: int) -> int:
        try:
            return int(value)
        except Exception:
            return default

    def _clean_value(self, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        text = str(value).strip()
        return text or None

    def _query_state(self, query: Dict[str, List[str]], defaults: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        defaults = defaults or {}
        view = self._clean_value(self._first(query, "view", defaults.get("view", "messages")))
        if view not in {"messages", "all"}:
            view = "messages"
        state = {
            "limit": self._parse_int(self._first(query, "limit", str(defaults.get("limit", 200))), int(defaults.get("limit", 200))),
            "offset": self._parse_int(self._first(query, "offset", str(defaults.get("offset", 0))), int(defaults.get("offset", 0))),
            "view": view,
            "audit_file": self._clean_value(self._first(query, "audit_file", defaults.get("audit_file"))),
            "source": self._clean_value(self._first(query, "source", defaults.get("source"))),
            "event_type": self._clean_value(self._first(query, "event_type", defaults.get("event_type"))),
            "role": self._clean_value(self._first(query, "role", defaults.get("role"))),
            "q": self._clean_value(self._first(query, "q", defaults.get("q"))),
            "channel_id": self._clean_value(self._first(query, "channel_id", defaults.get("channel_id"))),
            "account_id": self._clean_value(self._first(query, "account_id", defaults.get("account_id"))),
            "conversation_id": self._clean_value(self._first(query, "conversation_id", defaults.get("conversation_id"))),
            "direction": self._clean_value(self._first(query, "direction", defaults.get("direction"))),
            "status": self._clean_value(self._first(query, "status", defaults.get("status"))),
            "agent_id": self._clean_value(self._first(query, "agent_id", defaults.get("agent_id"))),
            "since": self._parse_time(self._first(query, "since", defaults.get("since"))),
            "until": self._parse_time(self._first(query, "until", defaults.get("until"))),
            "sort": self._sort_value(self._first(query, "sort", defaults.get("sort", "desc"))),
            "agent_q": self._clean_value(self._first(query, "agent_q", defaults.get("agent_q"))),
            "refresh": self._refresh_value(query, int(defaults.get("refresh", 0) or 0)),
        }
        return state

    def _selected_audit_file_path(self, value: Any) -> Path:
        path = resolve_audit_event_file(value)
        if path is None:
            return latest_audit_event_file() or current_audit_event_path()
        return path

    def _audit_file_value(self, value: Any) -> str:
        path = resolve_audit_event_file(value)
        if path is None:
            return ""
        return path.name

    def _audit_file_select(self, value: Any) -> str:
        current = self._audit_file_value(value)
        options = ['<option value="">today</option>']
        for path in list_audit_event_files():
            selected = " selected" if path.name == current else ""
            label = path.name
            options.append(f'<option value="{html.escape(path.name)}"{selected}>{html.escape(label)}</option>')
        return f'<select name="audit_file">{"".join(options)}</select>'

    def _ensure_audit_file_scanned(self, audit_file: Any) -> Path:
        path = self._selected_audit_file_path(audit_file)
        scanner = getattr(self.server, "scanner", None)
        if scanner and path.exists():
            try:
                scanner.scan_audit_event_file(path)
            except Exception:
                pass
        return path

    def _first(self, query: Dict[str, List[str]], key: str, default: Any = None) -> Any:
        values = query.get(key)
        if not values:
            return default
        value = values[0]
        return value if value is not None else default

    def _parse_time(self, value: Any) -> Optional[float]:
        value = self._clean_value(value) if value is not None else None
        if not value:
            return None
        return safe_float(value)

    def _sort_value(self, value: Any) -> str:
        text = str(value or "desc").strip().lower()
        return "asc" if text == "asc" else "desc"

    def _event_query(self, *, agent_id: Optional[str] = None, session_id: Optional[str] = None, filters: Optional[Dict[str, Any]] = None) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
        filters = filters or {}
        limit = max(1, min(int(filters.get("limit", 200) or 200), 5000))
        offset = max(0, int(filters.get("offset", 0) or 0))
        sort = self._sort_value(filters.get("sort", "desc"))
        effective_filters = dict(filters)
        if str(effective_filters.get("view") or "messages").strip().lower() == "messages":
            effective_filters["source"] = "audit_event"
            effective_filters["event_type"] = list(MESSAGE_VIEW_EVENT_TYPES)
        events = self.db.query_events(
            agent_id=effective_filters.get("agent_id", agent_id),
            session_id=session_id,
            source=effective_filters.get("source"),
            event_type=effective_filters.get("event_type"),
            role=effective_filters.get("role"),
            channel_id=effective_filters.get("channel_id"),
            account_id=effective_filters.get("account_id"),
            conversation_id=effective_filters.get("conversation_id"),
            direction=effective_filters.get("direction"),
            status=effective_filters.get("status"),
            q=effective_filters.get("q"),
            since=effective_filters.get("since"),
            until=effective_filters.get("until"),
            limit=limit,
            offset=offset,
            order_desc=(sort != "asc"),
        )
        return events, {"limit": limit, "offset": offset, "sort": sort}

    def _query_string(self, params: Dict[str, Any], keep_none: bool = False) -> str:
        items = []
        for key, value in params.items():
            if value in (None, "") and not keep_none:
                continue
            items.append((key, value))
        return urlencode(items)

    def _page_link(self, base: str, params: Dict[str, Any], label: str, cls: str = "btn") -> str:
        query = self._query_string(params)
        href = base if not query else f"{base}?{query}"
        return f'<a class="{cls}" href="{html.escape(href)}">{html.escape(label)}</a>'

    def _pager_links(self, base: str, params: Dict[str, Any], offset: int, shown: int, total: int) -> str:
        page_limit = max(1, int(params.get("limit") or shown or 1))
        prev_html = '<span class="chip">Prev</span>'
        next_html = '<span class="chip">Next</span>'
        if offset > 0:
            prev_params = dict(params)
            prev_params["offset"] = max(0, offset - page_limit)
            prev_html = self._page_link(base, prev_params, "Prev")
        if shown > 0 and offset + shown < total:
            next_params = dict(params)
            next_params["offset"] = offset + page_limit
            next_html = self._page_link(base, next_params, "Next")
        return prev_html + next_html


class TimelineHTTPServer(ThreadingHTTPServer):
    def __init__(
        self,
        server_address: Tuple[str, int],
        RequestHandlerClass,
        db: TimelineDB,
        scanner: FileScanner,
        poller: Optional[Poller],
        config_scanner: Optional[ConfigScanner] = None,
        config_poller: Optional[ConfigPoller] = None,
        inactive_threshold_minutes: float = 10.0,
    ):
        super().__init__(server_address, RequestHandlerClass)
        self.db = db
        self.scanner = scanner
        self.poller = poller
        self.config_scanner = config_scanner
        self.config_poller = config_poller
        self.inactive_threshold_minutes = inactive_threshold_minutes


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="OpenClaw agent timeline viewer",
        epilog=(
            "Pages support query params like limit, offset, sort and refresh=0|5|10|30.\n"
            "Configured inventory pages: /configured-agents, /configured-accounts, /api/configured-agents, /api/configured-accounts.\n"
            "Alert routes: /alerts, /api/alerts.\n"
            "Export routes: /export/agents.json, /export/accounts.json, /export/agent/<id>.json, "
            "/export/session/<id>.json, /export/account/<channel>/<account>.json.\n"
            "Machine-readable diagnostics: /api/diagnostics."
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--rebuild", action="store_true", help="clear and rebuild the sqlite cache")
    parser.add_argument("--scan-once", action="store_true", help="scan once and exit")
    parser.add_argument("--poll-interval", type=float, default=POLL_INTERVAL_SECONDS)
    parser.add_argument("--db", default=str(Path.cwd() / DB_FILENAME))
    parser.add_argument("--transcript-root", default=str(TRANSCRIPT_ROOT))
    parser.add_argument("--gateway-log-glob", default=GATEWAY_LOG_GLOB)
    parser.add_argument("--commands-log", default=str(COMMANDS_LOG))
    parser.add_argument("--audit-event-glob", default=AUDIT_EVENT_GLOB)
    parser.add_argument("--inactive-threshold-minutes", type=float, default=10.0)
    parser.add_argument("--host", default=DEFAULT_HOST)
    parser.add_argument("--port", type=int, default=DEFAULT_PORT)
    return parser


def init_db(db_path: Path, rebuild: bool = False) -> TimelineDB:
    sidecars = (
        db_path,
        Path(f"{db_path}-shm"),
        Path(f"{db_path}-wal"),
    )

    def remove_cache_files() -> None:
        for path in sidecars:
            try:
                if path.exists():
                    path.unlink()
            except FileNotFoundError:
                pass

    if rebuild:
        remove_cache_files()
        return TimelineDB(db_path)

    try:
        return TimelineDB(db_path)
    except sqlite3.OperationalError as exc:
        if "disk I/O error" not in str(exc):
            raise
        remove_cache_files()
        return TimelineDB(db_path)


def serve(
    host: str,
    port: int,
    db: TimelineDB,
    scanner: FileScanner,
    poller: Optional[Poller],
    config_scanner: Optional[ConfigScanner] = None,
    config_poller: Optional[ConfigPoller] = None,
    inactive_threshold_minutes: float = 10.0,
) -> None:
    server = TimelineHTTPServer(
        (host, port),
        TimelineHTTPRequestHandler,
        db,
        scanner,
        poller,
        config_scanner,
        config_poller,
        inactive_threshold_minutes=inactive_threshold_minutes,
    )

    def _shutdown(*_: Any) -> None:
        if poller:
            poller.stop()
        if config_poller:
            config_poller.stop()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _shutdown)
    signal.signal(signal.SIGTERM, _shutdown)
    print(f"[{APP_NAME}] listening on http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    finally:
        if poller:
            poller.stop()
            poller.join(timeout=5)
        if config_poller:
            config_poller.stop()
            config_poller.join(timeout=5)
        server.server_close()
        db.close()


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    global TRANSCRIPT_ROOT, COMMANDS_LOG, GATEWAY_LOG_GLOB, AUDIT_EVENT_GLOB
    TRANSCRIPT_ROOT = normalize_path(args.transcript_root)
    COMMANDS_LOG = normalize_path(args.commands_log)
    GATEWAY_LOG_GLOB = os.path.expanduser(str(args.gateway_log_glob))
    AUDIT_EVENT_GLOB = os.path.expanduser(str(args.audit_event_glob))

    db_path = normalize_path(args.db)
    db = init_db(db_path, rebuild=bool(args.rebuild))
    scanner = FileScanner(db)
    config_scanner = ConfigScanner(db)

    # Always do an initial scan so the cache is populated before the web UI starts.
    try:
        config_scanner.scan_all()
    except Exception:
        pass
    scanner.scan_all()

    if args.scan_once:
        db.close()
        return 0

    poller = Poller(scanner, interval=REALTIME_REFRESH_SECONDS)
    config_poller = ConfigPoller(config_scanner, interval=CONFIG_SCAN_INTERVAL_SECONDS)
    poller.start()
    config_poller.start()
    try:
        serve(
            args.host,
            args.port,
            db,
            scanner,
            poller,
            config_scanner,
            config_poller,
            inactive_threshold_minutes=float(args.inactive_threshold_minutes),
        )
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
