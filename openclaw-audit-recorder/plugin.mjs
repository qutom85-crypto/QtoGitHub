import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const {
  AuditEventWriter,
  normalizeAuditEvent,
} = require('./index.js');

const PLUGIN_DIR = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_ROOT_DIR = path.resolve(PLUGIN_DIR, '..', 'audit_events');
const PLUGIN_ID = 'openclaw-audit-recorder';
const PLUGIN_NAME = 'OpenClaw Audit Recorder';
const OUTBOUND_FALLBACK_TTL_MS = 15000;

const recentOutboundEvents = new Map();

function cleanupRecentOutboundEvents(now = Date.now()) {
  for (const [key, expiresAt] of recentOutboundEvents) {
    if (expiresAt <= now) {
      recentOutboundEvents.delete(key);
    }
  }
}

function markRecentOutboundEvent(signature, ttlMs = OUTBOUND_FALLBACK_TTL_MS) {
  const key = String(signature || '').trim();
  if (!key) {
    return;
  }
  cleanupRecentOutboundEvents();
  recentOutboundEvents.set(key, Date.now() + ttlMs);
}

function hasRecentOutboundEvent(signature) {
  const key = String(signature || '').trim();
  if (!key) {
    return false;
  }
  cleanupRecentOutboundEvents();
  return recentOutboundEvents.has(key);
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

function toUnixSeconds(value) {
  if (value === null || value === undefined || value === '') {
    return Date.now() / 1000;
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    return value > 1e12 ? value / 1000 : value;
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (!trimmed) {
      return Date.now() / 1000;
    }
    const numeric = Number(trimmed);
    if (Number.isFinite(numeric)) {
      return numeric > 1e12 ? numeric / 1000 : numeric;
    }
    const parsed = Date.parse(trimmed);
    if (!Number.isNaN(parsed)) {
      return parsed / 1000;
    }
  }
  return Date.now() / 1000;
}

function resolveRootDir(api) {
  const configured = api?.pluginConfig?.rootDir;
  if (typeof configured === 'string' && configured.trim()) {
    return path.resolve(typeof api?.resolvePath === 'function' ? api.resolvePath(configured) : configured);
  }
  return DEFAULT_ROOT_DIR;
}

function buildPayload(base, extra = {}) {
  return {
    ...base,
    ...extra,
  };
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
  if (typeof value === 'object') {
    if (seen.has(value)) {
      return '';
    }
    seen.add(value);
    if (typeof value.text === 'string') {
      return value.text;
    }
    if (typeof value.content === 'string') {
      return value.content;
    }
    if (Array.isArray(value.content)) {
      return extractText(value.content, seen);
    }
    if (typeof value.message === 'string') {
      return value.message;
    }
    if (typeof value.body === 'string') {
      return value.body;
    }
    if (Array.isArray(value.attachments) && value.attachments.length) {
      return value.attachments.map((attachment) => {
        if (attachment === null || attachment === undefined) {
          return '';
        }
        if (typeof attachment === 'string') {
          return attachment;
        }
        if (typeof attachment === 'object') {
          return firstDefined(
            attachment.filename,
            attachment.name,
            attachment.url,
            attachment.proxyUrl,
            attachment.contentType,
            attachment.content_type,
            attachment.type,
            '<attachment>'
          );
        }
        return String(attachment);
      }).filter(Boolean).join(' ');
    }
    if (Array.isArray(value.files) && value.files.length) {
      return value.files.map((file) => {
        if (file === null || file === undefined) {
          return '';
        }
        if (typeof file === 'string') {
          return file;
        }
        if (typeof file === 'object') {
          return firstDefined(
            file.filename,
            file.name,
            file.url,
            file.proxyUrl,
            file.contentType,
            file.content_type,
            file.type,
            '<file>'
          );
        }
        return String(file);
      }).filter(Boolean).join(' ');
    }
    if (Array.isArray(value.embeds) && value.embeds.length) {
      return value.embeds.map((embed) => {
        if (embed === null || embed === undefined) {
          return '';
        }
        if (typeof embed === 'string') {
          return embed;
        }
        if (typeof embed === 'object') {
          return firstDefined(
            embed.title,
            embed.description,
            embed.url,
            embed.type,
            '<embed>'
          );
        }
        return String(embed);
      }).filter(Boolean).join(' ');
    }
  }
  return '';
}

function summarizeMediaEvent(event) {
  return firstDefined(
    extractText(event?.bodyForAgent),
    extractText(event?.transcript),
    extractText(event?.body),
    extractText(event?.content),
    extractText(event?.attachments),
    extractText(event?.files),
    extractText(event?.embeds),
    ''
  );
}

function resolveOutboundFields(event, ctx) {
  const metadata = event?.metadata && typeof event.metadata === 'object' ? event.metadata : {};
  const channelId = firstDefined(ctx?.channelId, event?.channelId, metadata?.channelId, metadata?.channel, '');
  const accountId = firstDefined(ctx?.accountId, event?.accountId, metadata?.accountId, '');
  const conversationId = firstDefined(
    ctx?.conversationId,
    event?.conversationId,
    event?.threadId,
    metadata?.conversationId,
    metadata?.threadId,
    metadata?.groupId,
    ''
  );
  const peer = firstDefined(
    event?.to,
    event?.recipient,
    metadata?.to,
    metadata?.recipient,
    event?.from,
    ''
  );
  const content = firstDefined(event?.content, metadata?.content, '');
  return {
    channelId,
    accountId,
    conversationId,
    peer,
    content,
    metadata,
  };
}

function outboundSignature(eventType, fields) {
  return [
    eventType || '',
    fields.channelId || '',
    fields.accountId || '',
    fields.conversationId || '',
    fields.peer || '',
    fields.content || '',
  ].join('|');
}

function recordOutboundFallback(writer, api, eventType, event, ctx, fallbackPath) {
  const fields = resolveOutboundFields(event, ctx);
  const preview = extractText(fields.content);
  if (!preview) {
    return;
  }
  const signature = outboundSignature(eventType, { ...fields, content: preview, peer: fields.peer || '' });
  if (hasRecentOutboundEvent(signature)) {
    return;
  }
  writeSafe(
    writer,
    api,
    eventType,
    buildPayload({
      ts: Date.now() / 1000,
      channel_id: fields.channelId,
      account_id: fields.accountId,
      conversation_id: fields.conversationId,
      peer: fields.peer,
      direction: 'out',
      status: eventType === 'message:sent' ? 'sent' : 'preprocessed',
      role: 'assistant',
      preview,
      level: 'info',
      path: fallbackPath,
      content: preview,
    }),
    buildPayload({
      channelId: fields.channelId,
      accountId: fields.accountId,
      conversationId: fields.conversationId,
    }),
    { event, ctx },
    fallbackPath
  );
  markRecentOutboundEvent(signature);
}

function writeSafe(writer, api, eventType, payload, context, rawEvent, pathHint) {
  try {
    const normalized = normalizeAuditEvent(eventType, payload, context);
    normalized.path = firstDefined(normalized.path, pathHint, payload?.path, '') || '';
    normalized.raw_json = safeJson(rawEvent ?? { payload, context });
    writer.write(normalized);
  } catch (error) {
    api?.logger?.warn?.(
      `${PLUGIN_ID}: failed to record ${eventType}: ${String(error)}`
    );
  }
}

function registerMessageHooks(api, writer) {
  api.on('inbound_claim', (event, ctx) => {
    const preview = summarizeMediaEvent(event);
    writeSafe(
      writer,
      api,
      'message:received',
      buildPayload({
        ts: toUnixSeconds(event?.timestamp),
        channel_id: ctx?.channelId ?? '',
        account_id: firstDefined(ctx?.accountId, event?.accountId, ''),
        conversation_id: firstDefined(ctx?.conversationId, event?.conversationId, event?.parentConversationId, ''),
        provider_message_id: firstDefined(event?.messageId, ctx?.messageId, ''),
        peer: firstDefined(event?.senderId, event?.senderName, event?.senderUsername, event?.channel, ''),
        direction: 'in',
        status: 'received',
        role: 'user',
        preview,
        level: 'info',
        path: 'hook:inbound_claim',
        body: event?.body,
        body_for_agent: event?.bodyForAgent,
        transcript: event?.transcript,
        attachments: event?.attachments,
        embeds: event?.embeds,
        files: event?.files,
        sender_name: event?.senderName,
        sender_username: event?.senderUsername,
        thread_id: event?.threadId,
        is_group: event?.isGroup,
        command_authorized: event?.commandAuthorized,
        was_mentioned: event?.wasMentioned,
        metadata: event?.metadata,
      }),
      buildPayload({
        channelId: ctx?.channelId,
        accountId: firstDefined(ctx?.accountId, event?.accountId, ''),
        conversationId: firstDefined(ctx?.conversationId, event?.conversationId, event?.parentConversationId, ''),
        parentConversationId: event?.parentConversationId,
        senderId: event?.senderId,
        messageId: event?.messageId,
      }),
      { event, ctx },
      'hook:inbound_claim'
    );
  });

  api.on('message_received', (event, ctx) => {
    const preview = summarizeMediaEvent(event);
    writeSafe(
      writer,
      api,
      'message:transcribed',
      buildPayload({
        ts: toUnixSeconds(event?.timestamp),
        channel_id: ctx?.channelId ?? '',
        account_id: firstDefined(ctx?.accountId, ''),
        conversation_id: firstDefined(ctx?.conversationId, ''),
        provider_message_id: firstDefined(event?.metadata?.messageId, event?.metadata?.providerMessageId, ''),
        peer: firstDefined(event?.from, ''),
        direction: 'in',
        status: 'transcribed',
        role: 'user',
        preview,
        level: 'info',
        path: 'hook:message_received',
        from: event?.from,
        content: event?.content,
        attachments: event?.attachments,
        embeds: event?.embeds,
        files: event?.files,
        metadata: event?.metadata,
      }),
      buildPayload({
        channelId: ctx?.channelId,
        accountId: firstDefined(ctx?.accountId, ''),
        conversationId: firstDefined(ctx?.conversationId, ''),
      }),
      { event, ctx },
      'hook:message_received'
    );
  });

  api.on('message_sending', (event, ctx) => {
    const fields = resolveOutboundFields(event, ctx);
    const preview = extractText(fields.content);
    writeSafe(
      writer,
      api,
      'message:preprocessed',
      buildPayload({
        ts: Date.now() / 1000,
        channel_id: fields.channelId,
        account_id: fields.accountId,
        conversation_id: fields.conversationId,
        peer: fields.peer,
        direction: 'out',
        status: 'preprocessed',
        role: 'assistant',
        preview,
        level: 'info',
        path: 'hook:message_sending',
        to: event?.to,
        content: preview,
        metadata: fields.metadata,
      }),
      buildPayload({
        channelId: fields.channelId,
        accountId: fields.accountId,
        conversationId: fields.conversationId,
      }),
      { event, ctx },
      'hook:message_sending'
    );
    markRecentOutboundEvent(outboundSignature('message:preprocessed', { ...fields, content: preview }));
  });

  api.on('message_sent', (event, ctx) => {
    const fields = resolveOutboundFields(event, ctx);
    const preview = extractText(fields.content);
    writeSafe(
      writer,
      api,
      'message:sent',
      buildPayload({
        ts: Date.now() / 1000,
        channel_id: fields.channelId,
        account_id: fields.accountId,
        conversation_id: fields.conversationId,
        peer: fields.peer,
        direction: 'out',
        status: event?.success === false ? 'error' : 'sent',
        role: 'assistant',
        preview,
        level: event?.success === false ? 'error' : 'info',
        path: 'hook:message_sent',
        to: event?.to,
        content: preview,
        success: event?.success,
        error: event?.error,
      }),
      buildPayload({
        channelId: fields.channelId,
        accountId: fields.accountId,
        conversationId: fields.conversationId,
      }),
      { event, ctx },
      'hook:message_sent'
    );
    markRecentOutboundEvent(outboundSignature('message:sent', { ...fields, content: preview }));
  });

  api.on('before_message_write', (event, ctx) => {
    const message = event?.message;
    if (!message || message.role !== 'assistant') {
      return;
    }
    const preview = extractText(message.content);
    if (!preview) {
      return;
    }
    const fields = resolveOutboundFields(message, ctx);
    const signature = outboundSignature('message:sent', { ...fields, content: preview, peer: fields.peer || '' });
    if (hasRecentOutboundEvent(signature)) {
      return;
    }
    recordOutboundFallback(writer, api, 'message:preprocessed', message, ctx, 'hook:before_message_write');
    recordOutboundFallback(writer, api, 'message:sent', message, ctx, 'hook:before_message_write');
  });
}

function registerToolHooks(api, writer) {
  api.on('before_tool_call', (event, ctx) => {
    writeSafe(
      writer,
      api,
      'before_tool_call',
      buildPayload({
        ts: Date.now() / 1000,
        agent_id: firstDefined(ctx?.agentId, ''),
        session_id: firstDefined(ctx?.sessionId, ''),
        session_key: firstDefined(ctx?.sessionKey, ''),
        peer: firstDefined(event?.toolName, ctx?.toolName, ''),
        direction: 'internal',
        status: 'before_tool_call',
        role: 'tool',
        preview: firstDefined(event?.toolName, ''),
        level: 'info',
        path: 'hook:before_tool_call',
        tool_name: event?.toolName,
        params: event?.params,
        run_id: event?.runId,
        tool_call_id: event?.toolCallId,
      }),
      buildPayload({
        agentId: firstDefined(ctx?.agentId, ''),
        sessionId: firstDefined(ctx?.sessionId, ''),
        sessionKey: firstDefined(ctx?.sessionKey, ''),
        runId: firstDefined(ctx?.runId, event?.runId, ''),
        toolName: firstDefined(ctx?.toolName, event?.toolName, ''),
        toolCallId: firstDefined(ctx?.toolCallId, event?.toolCallId, ''),
      }),
      { event, ctx },
      'hook:before_tool_call'
    );
  });

  api.on('after_tool_call', (event, ctx) => {
    writeSafe(
      writer,
      api,
      'after_tool_call',
      buildPayload({
        ts: Date.now() / 1000,
        agent_id: firstDefined(ctx?.agentId, ''),
        session_id: firstDefined(ctx?.sessionId, ''),
        session_key: firstDefined(ctx?.sessionKey, ''),
        peer: firstDefined(event?.toolName, ctx?.toolName, ''),
        direction: 'internal',
        status: event?.error ? 'error' : 'after_tool_call',
        role: 'tool',
        preview: firstDefined(event?.error, event?.toolName, ''),
        level: event?.error ? 'error' : 'info',
        path: 'hook:after_tool_call',
        tool_name: event?.toolName,
        params: event?.params,
        run_id: event?.runId,
        tool_call_id: event?.toolCallId,
        result: event?.result,
        error: event?.error,
        duration_ms: event?.durationMs,
      }),
      buildPayload({
        agentId: firstDefined(ctx?.agentId, ''),
        sessionId: firstDefined(ctx?.sessionId, ''),
        sessionKey: firstDefined(ctx?.sessionKey, ''),
        runId: firstDefined(ctx?.runId, event?.runId, ''),
        toolName: firstDefined(ctx?.toolName, event?.toolName, ''),
        toolCallId: firstDefined(ctx?.toolCallId, event?.toolCallId, ''),
      }),
      { event, ctx },
      'hook:after_tool_call'
    );
  });
}

export default {
  id: PLUGIN_ID,
  name: PLUGIN_NAME,
  description: 'Records OpenClaw gateway and tool hooks into daily JSONL files.',
  configSchema: {
    type: 'object',
    additionalProperties: false,
    properties: {
      rootDir: {
        type: 'string',
        description: 'Audit event output directory',
      },
    },
  },
  register(api) {
    const writer = new AuditEventWriter({ rootDir: resolveRootDir(api) });
    registerMessageHooks(api, writer);
    registerToolHooks(api, writer);
    api?.logger?.info?.(`${PLUGIN_ID}: writing audit events to ${writer.rootDir}`);
  },
};
