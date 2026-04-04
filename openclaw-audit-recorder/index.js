'use strict';

const fs = require('fs');
const path = require('path');

const DEFAULT_ROOT_DIR = path.resolve(process.cwd(), 'audit_events');
const AUDIT_SOURCE = 'audit_event';
const DEFAULT_PREVIEW_LIMIT = 360;
const DEFAULT_EVENT_TYPE = 'unknown';

const TYPE_DEFAULTS = {
  'message:received': { direction: 'in', status: 'received' },
  'message:transcribed': { direction: 'in', status: 'transcribed' },
  'message:preprocessed': { direction: 'internal', status: 'preprocessed' },
  'message:sent': { direction: 'out', status: 'sent' },
  before_tool_call: { direction: 'internal', status: 'before_tool_call' },
  after_tool_call: { direction: 'internal', status: 'after_tool_call' },
};

const FIELD_ALIASES = {
  agent_id: ['agent_id', 'agentId', 'agent', 'agent_name'],
  session_id: ['session_id', 'sessionId', 'session', 'sessionName'],
  session_key: ['session_key', 'sessionKey'],
  channel_id: ['channel_id', 'channelId'],
  account_id: ['account_id', 'accountId'],
  conversation_id: ['conversation_id', 'conversationId'],
  provider_message_id: ['provider_message_id', 'providerMessageId', 'message_id', 'messageId'],
  peer: ['peer', 'recipient', 'target', 'to', 'from', 'sender'],
  direction: ['direction'],
  status: ['status'],
  role: ['role', 'speaker', 'actor', 'author'],
  level: ['level', 'severity', 'log_level'],
  preview: ['preview', 'message', 'content', 'text', 'body', 'summary', 'detail', 'details', 'prompt', 'response', 'output', 'result', 'value'],
  ts: ['ts', 'timestamp', 'time', 'created_at', 'createdAt', 'datetime', 'date'],
  path: ['path'],
};

const KNOWN_EXTRAS = new Set([
  ...FIELD_ALIASES.agent_id,
  ...FIELD_ALIASES.session_id,
  ...FIELD_ALIASES.session_key,
  ...FIELD_ALIASES.channel_id,
  ...FIELD_ALIASES.account_id,
  ...FIELD_ALIASES.conversation_id,
  ...FIELD_ALIASES.provider_message_id,
  ...FIELD_ALIASES.peer,
  ...FIELD_ALIASES.direction,
  ...FIELD_ALIASES.status,
  ...FIELD_ALIASES.role,
  ...FIELD_ALIASES.level,
  ...FIELD_ALIASES.preview,
  ...FIELD_ALIASES.ts,
  ...FIELD_ALIASES.path,
  'event_type',
  'type',
  'source',
  'raw_json',
  'extra_json',
  'session_file',
]);

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function firstDefined(...values) {
  for (const value of values) {
    if (value === null || value === undefined) {
      continue;
    }
    if (typeof value === 'string' && value.trim() === '') {
      continue;
    }
    return value;
  }
  return undefined;
}

function clampPreview(text, limit = DEFAULT_PREVIEW_LIMIT) {
  const clean = String(text || '').replace(/\s+/g, ' ').trim();
  if (clean.length <= limit) {
    return clean;
  }
  return `${clean.slice(0, Math.max(0, limit - 1)).trimEnd()}…`;
}

function deepFind(value, keys, depth = 2, seen = new WeakSet()) {
  if (depth < 0 || value === null || value === undefined) {
    return undefined;
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      return undefined;
    }
    seen.add(value);
    for (const item of value) {
      const found = deepFind(item, keys, depth - 1, seen);
      if (found !== undefined) {
        return found;
      }
    }
    return undefined;
  }
  if (!isPlainObject(value)) {
    return undefined;
  }
  if (seen.has(value)) {
    return undefined;
  }
  seen.add(value);
  for (const key of keys) {
    if (value[key] !== undefined && value[key] !== null && String(value[key]).trim() !== '') {
      return value[key];
    }
  }
  for (const item of Object.values(value)) {
    const found = deepFind(item, keys, depth - 1, seen);
    if (found !== undefined) {
      return found;
    }
  }
  return undefined;
}

function toUnixSeconds(value, fallback = Date.now() / 1000) {
  if (value === null || value === undefined || value === '') {
    return fallback;
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value > 1e12 ? value / 1000 : value;
  }
  if (typeof value === 'string') {
    const text = value.trim();
    if (!text) {
      return fallback;
    }
    const numeric = Number(text);
    if (Number.isFinite(numeric)) {
      return numeric > 1e12 ? numeric / 1000 : numeric;
    }
    const parsed = Date.parse(text);
    if (!Number.isNaN(parsed)) {
      return parsed / 1000;
    }
  }
  return fallback;
}

function localDayFromTs(ts) {
  const date = new Date(toUnixSeconds(ts) * 1000);
  const year = date.getFullYear();
  const month = String(date.getMonth() + 1).padStart(2, '0');
  const day = String(date.getDate()).padStart(2, '0');
  return `${year}-${month}-${day}`;
}

function safeJson(value) {
  const seen = new WeakSet();
  return JSON.stringify(value, (key, current) => {
    if (typeof current === 'bigint') {
      return current.toString();
    }
    if (typeof current === 'function') {
      return undefined;
    }
    if (current && typeof current === 'object') {
      if (seen.has(current)) {
        return '[Circular]';
      }
      seen.add(current);
    }
    return current;
  });
}

function tryParseJson(text) {
  if (typeof text !== 'string') {
    return null;
  }
  const trimmed = text.trim();
  if (!trimmed) {
    return null;
  }
  try {
    return JSON.parse(trimmed);
  } catch {
    return null;
  }
}

function normalizeDirection(value, eventType) {
  const text = String(firstDefined(value, TYPE_DEFAULTS[eventType]?.direction, '') || '').trim().toLowerCase();
  if (!text) {
    return '';
  }
  if (['in', 'incoming', 'received', 'recv', 'input'].includes(text)) {
    return 'in';
  }
  if (['out', 'outgoing', 'sent', 'send', 'egress', 'output'].includes(text)) {
    return 'out';
  }
  if (['internal', 'system', 'tool'].includes(text)) {
    return 'internal';
  }
  return text;
}

function normalizeStatus(value, eventType) {
  const text = String(firstDefined(value, TYPE_DEFAULTS[eventType]?.status, '') || '').trim().toLowerCase();
  return text;
}

function normalizeLevel(value) {
  return String(value || '').trim().toLowerCase();
}

function extractText(value, seen = new WeakSet()) {
  if (value === null || value === undefined) {
    return '';
  }
  if (typeof value === 'string') {
    return value;
  }
  if (typeof value === 'number' || typeof value === 'boolean') {
    return String(value);
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      return '';
    }
    seen.add(value);
    return value.map((item) => extractText(item, seen)).filter(Boolean).join(' ');
  }
  if (isPlainObject(value)) {
    if (seen.has(value)) {
      return '';
    }
    seen.add(value);
    for (const key of FIELD_ALIASES.preview) {
      if (value[key] !== undefined && value[key] !== null) {
        const nested = extractText(value[key], seen);
        if (nested) {
          return nested;
        }
      }
    }
    return safeJson(value);
  }
  return String(value);
}

function pickField(obj, name, context) {
  const aliases = FIELD_ALIASES[name] || [name];
  return firstDefined(
    ...aliases.map((key) => obj?.[key]),
    deepFind(obj, aliases, 3),
    ...aliases.map((key) => context?.[key]),
    deepFind(context, aliases, 2),
  );
}

function buildExtraJson(obj, context) {
  const extra = {};
  if (isPlainObject(obj)) {
    for (const [key, value] of Object.entries(obj)) {
      if (!KNOWN_EXTRAS.has(key)) {
        extra[key] = value;
      }
    }
  }
  if (isPlainObject(context)) {
    const ctx = {};
    for (const [key, value] of Object.entries(context)) {
      if (!KNOWN_EXTRAS.has(key) && key !== 'hook' && key !== 'event_type' && key !== 'type') {
        ctx[key] = value;
      }
    }
    if (Object.keys(ctx).length) {
      extra.context = ctx;
    }
  }
  return extra;
}

function normalizeAuditEvent(eventType, input, context = {}) {
  const sourceEventType = String(firstDefined(eventType, input?.event_type, input?.type, context?.event_type, context?.type, DEFAULT_EVENT_TYPE) || DEFAULT_EVENT_TYPE).trim();
  const payload = typeof input === 'string'
    ? (tryParseJson(input) || { text: input })
    : (isPlainObject(input) ? input : { value: input });
  const ctx = isPlainObject(context) ? context : {};
  const defaults = TYPE_DEFAULTS[sourceEventType] || {};
  const rawJson = typeof input === 'string' ? input : safeJson(payload);
  const ts = toUnixSeconds(firstDefined(
    pickField(payload, 'ts', ctx),
    pickField(ctx, 'ts', payload),
    Date.now() / 1000,
  ));
  const normalized = {
    ts,
    source: AUDIT_SOURCE,
    event_type: sourceEventType,
    agent_id: String(firstDefined(pickField(payload, 'agent_id', ctx), pickField(ctx, 'agent_id', payload), '') || ''),
    session_id: String(firstDefined(pickField(payload, 'session_id', ctx), pickField(ctx, 'session_id', payload), '') || ''),
    session_key: String(firstDefined(pickField(payload, 'session_key', ctx), pickField(ctx, 'session_key', payload), '') || ''),
    channel_id: String(firstDefined(pickField(payload, 'channel_id', ctx), pickField(ctx, 'channel_id', payload), '') || ''),
    account_id: String(firstDefined(pickField(payload, 'account_id', ctx), pickField(ctx, 'account_id', payload), '') || ''),
    conversation_id: String(firstDefined(pickField(payload, 'conversation_id', ctx), pickField(ctx, 'conversation_id', payload), '') || ''),
    provider_message_id: String(firstDefined(pickField(payload, 'provider_message_id', ctx), pickField(ctx, 'provider_message_id', payload), '') || ''),
    peer: String(firstDefined(pickField(payload, 'peer', ctx), pickField(ctx, 'peer', payload), '') || ''),
    direction: normalizeDirection(firstDefined(pickField(payload, 'direction', ctx), pickField(ctx, 'direction', payload), defaults.direction)),
    status: normalizeStatus(firstDefined(pickField(payload, 'status', ctx), pickField(ctx, 'status', payload), defaults.status), sourceEventType),
    role: String(firstDefined(pickField(payload, 'role', ctx), pickField(ctx, 'role', payload), '') || ''),
    preview: clampPreview(firstDefined(
      pickField(payload, 'preview', ctx),
      pickField(ctx, 'preview', payload),
      sourceEventType,
      extractText(payload),
      ''
    )),
    raw_json: rawJson,
    path: String(firstDefined(pickField(payload, 'path', ctx), pickField(ctx, 'path', payload), '') || ''),
    extra_json: '',
    level: normalizeLevel(firstDefined(pickField(payload, 'level', ctx), pickField(ctx, 'level', payload), defaults.level, '')),
  };
  normalized.extra_json = safeJson(buildExtraJson(payload, ctx));
  return normalized;
}

function normalizeHookArgs(args) {
  if (!args.length) {
    return { payload: {}, context: {} };
  }
  if (args.length === 1) {
    return { payload: args[0], context: {} };
  }
  const payload = args[0];
  const context = args[1] && isPlainObject(args[1]) ? args[1] : {};
  if (args.length > 2) {
    for (const extra of args.slice(2)) {
      if (isPlainObject(extra)) {
        Object.assign(context, extra);
      }
    }
  }
  return { payload, context };
}

class AuditEventWriter {
  constructor(options = {}) {
    this.rootDir = path.resolve(options.rootDir || DEFAULT_ROOT_DIR);
    this.encoding = options.encoding || 'utf8';
    fs.mkdirSync(this.rootDir, { recursive: true });
  }

  fileForTs(ts) {
    return path.join(this.rootDir, `${localDayFromTs(ts)}.jsonl`);
  }

  write(record) {
    const event = isPlainObject(record) ? record : normalizeAuditEvent(DEFAULT_EVENT_TYPE, record, {});
    const filePath = this.fileForTs(event.ts);
    fs.mkdirSync(path.dirname(filePath), { recursive: true });
    fs.appendFileSync(filePath, `${safeJson(event)}\n`, this.encoding);
    return filePath;
  }

  emit(eventType, payload, context = {}) {
    const event = normalizeAuditEvent(eventType, payload, context);
    return this.write(event);
  }
}

function createAuditHooks(writer = new AuditEventWriter()) {
  const emit = (eventType, ...args) => {
    const { payload, context } = normalizeHookArgs(args);
    return writer.emit(eventType, payload, context);
  };
  return {
    onMessageReceived: (...args) => emit('message:received', ...args),
    onMessageTranscribed: (...args) => emit('message:transcribed', ...args),
    onMessagePreprocessed: (...args) => emit('message:preprocessed', ...args),
    onMessageSent: (...args) => emit('message:sent', ...args),
    onBeforeToolCall: (...args) => emit('before_tool_call', ...args),
    onAfterToolCall: (...args) => emit('after_tool_call', ...args),
  };
}

module.exports = {
  AUDIT_SOURCE,
  AuditEventWriter,
  createAuditHooks,
  normalizeAuditEvent,
  normalizeHookArgs,
  localDayFromTs,
};
