# OpenClaw Audit Recorder

最小的 Gateway 审计事件落盘器。

它只做一件事：

- 把 Gateway / hook 侧事件归一化成 JSONL
- 逐行追加到 `./audit_events/YYYY-MM-DD.jsonl`

它不做：

- 页面
- sqlite
- 配置自动修复
- 联网

## 文件列表

- `package.json`
- `index.js`
- `plugin.mjs`
- `openclaw.plugin.json`
- `README.md`

## 入口

`index.js`

`plugin.mjs` 是 OpenClaw 运行时的 native plugin 入口。

## 事件类型

支持这些审计事件名：

- `message:received`
- `message:transcribed`
- `message:preprocessed`
- `message:sent`
- `before_tool_call`
- `after_tool_call`

## 输出字段

每条 JSONL 记录至少包含：

- `ts`
- `source`，固定为 `audit_event`
- `event_type`
- `agent_id`
- `session_id`
- `session_key`
- `channel_id`
- `account_id`
- `conversation_id`
- `provider_message_id`
- `peer`
- `direction`
- `status`
- `role`
- `preview`
- `raw_json`
- `path`
- `extra_json`
- `level`

## 安装 / 启用

这个项目不带第三方依赖，所以不需要 `npm install`。

把这个目录作为一个本地 OpenClaw plugin 安装或 link 进去即可：

```bash
openclaw plugins install -l ./openclaw-audit-recorder
```

如果你更想自己接到某个现有插件包里，只要让 OpenClaw 加载 `plugin.mjs`
即可。这个入口只做 hook 采集，不修改 OpenClaw 配置。

插件入口已经对接到 OpenClaw 的 native plugin 机制，注册了这些 hooks：

- `inbound_claim`
- `message_received`
- `message_sending`
- `message_sent`
- `before_tool_call`
- `after_tool_call`

这些 hooks 会分别落成：

- `message:received`
- `message:transcribed`
- `message:preprocessed`
- `message:sent`
- `before_tool_call`
- `after_tool_call`

如果你只是想本地验证 recorder 核心，仍然可以直接引用 `index.js`：

```js
const { AuditEventWriter, createAuditHooks } = require('./openclaw-audit-recorder');

const writer = new AuditEventWriter({ rootDir: './audit_events' });
module.exports = createAuditHooks(writer);
```

如果你的 OpenClaw hook 入口不是这种命名，只要把对应事件回调接到下面这些方法即可：

- `onMessageReceived`
- `onMessageTranscribed`
- `onMessagePreprocessed`
- `onMessageSent`
- `onBeforeToolCall`
- `onAfterToolCall`

## 运行时输出目录

默认写到：

```text
./audit_events/YYYY-MM-DD.jsonl
```

如果要改目录，可以在 plugin config 里传 `rootDir`。

## 如何验证输出

手工触发一次写入：

```bash
node - <<'NODE'
const { AuditEventWriter, normalizeAuditEvent } = require('./openclaw-audit-recorder');
const writer = new AuditEventWriter({ rootDir: './audit_events' });
writer.write(normalizeAuditEvent('message:received', {
  agent_id: 'agent-1',
  session_id: 'sess-1',
  session_key: 'sess-key-1',
  channel_id: 'chan-1',
  account_id: 'acct-1',
  conversation_id: 'conv-1',
  provider_message_id: 'msg-1',
  peer: 'user',
  direction: 'in',
  status: 'received',
  role: 'user',
  message: 'hello'
}, { path: '/tmp/sample.jsonl' }));
NODE
```

然后检查：

```bash
ls ./audit_events
tail -n 1 ./audit_events/*.jsonl
```

## 与现有查看器联动

现有查看器已经支持读取这个目录。

启动或重启查看器时指定：

```bash
python3 openclaw_agent_timeline.py --audit-event-glob './audit_events/*.jsonl'
```

如果查看器已经在运行，等下一轮轮询，或者重启它。
