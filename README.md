# Veil

把发给大模型的消息先过一遍：IP、域名、手机号、邮箱、密码、用户名、姓名、地址、证件号、API Key 等替换成稳定的占位符，再发给模型。

包含三个原生插件，共用同一套配置、规则、密钥和临时开关：

- **dsh**（DeepSeek Harness）Cordis 插件：`packages/dsh-veil`
- **Hermes Agent** Python 插件：`packages/hermes-veil`
- **OpenCode** V2 插件：`packages/opencode-veil`

> 为什么不用 Skill：Skill 只能影响模型行为，无法改写真正发给 provider 的请求。dsh 的 Claude Code hook 桥也明确不支持 input rewriting，所以这里必须用原生插件。

## 工作方式

每条模型输入走两层：

1. **规则层（本地、零延迟）**：正则 + 校验和，覆盖 IPv4/IPv6、域名、邮箱、手机号、密码/密钥、用户名、姓名、地址、API Key、云厂商 AK/SK（`ak`/`sk`/`accessKeyId`/`SecretKey`、`LTAI…`/`AKID…`）、JWT、Bearer、连接串凭据、银行卡、身份证、IBAN 等。
2. **大模型评定（可选、可关）**：把散文段落批量发给一个 OpenAI 兼容模型，找出规则抓不到的自由文本 PII（主要是人名、账号、地址）。代码块默认跳过，避免破坏代码。

模型完全是可选项：`judge.model` 留空（内置默认值）时不会创建评审客户端，也就不会发起任何网络请求，只跑本地规则层；配置了 `judge.model` 后才启用评审；`judge.enabled: false` 可以显式关闭。评审超时、连不上或返回坏 JSON 时自动回退到规则层。规则层单独可覆盖 IP、域名、手机号、邮箱、密码、用户名、证件号等结构化数据；自由文本里的人名、住址需要模型在线。

命中后替换为键控占位符：

```text
你输入： 联系 张三，手机 13800138000，服务器 10.1.2.3，域名 api.corp.internal
模型看到：联系 [[PERSON_6bfc2bf8]]，手机 [[PHONE_670a9fb8]]，服务器 [[IPV4_ff8d3919]]，域名 [[DOMAIN_...]]
```

（哈希示例固定使用测试密钥；实际值由本机 `~/.veil/veil.key` 决定。）

占位符由 `HMAC-SHA256(key, TYPE + 归一化值)` 生成，同一个值在 dsh / Hermes / OpenCode / 不同会话 / 重启后都是同一个占位符。密钥在 `~/.veil/veil.key`；默认只在进程内存保留反向表用于还原，不落盘，`restore.enabled: false` 可恢复严格单向。

大模型评审不可用、超时或返回坏 JSON 时自动降级为规则层，不会阻塞请求。

## 目录结构

```text
Veil/
├── config.example.json          # 共享配置模板
├── scripts/
│   ├── install.py               # 一键安装到 dsh / Hermes / OpenCode
│   ├── check.py                 # 不上 Agent，直接试脱敏效果
│   ├── veilfile.py              # 离线脱敏文本文件
│   ├── veil_demo.py             # 批量测试并生成 TEST_RESULTS.md
│   └── veilctl.py               # 运行时开关：on / off / status / toggle
├── TEST_RESULTS.md              # 批量测试结果表
├── packages/
│   ├── dsh-veil/                # DeepSeek Harness 插件
│   │   ├── src/{index,config,detectors,pseudonym,redactor,hooks,bypass}.mjs
│   │   ├── cordis.patch.yml
│   │   └── test/
│   ├── hermes-veil/             # Hermes Agent 插件
│   │   ├── plugin.yaml
│   │   ├── __init__.py
│   │   ├── veil_core/{config,detectors,pseudonym,redactor,request,bypass}.py
│   │   └── tests/
│   └── opencode-veil/           # OpenCode V2 插件
│       ├── src/{index,opencode,config,detectors,pseudonym,redactor,bypass}.mjs
│       └── test/
```

## 快速开始

### 0. 准备评审模型

任选一个 OpenAI 兼容端点。推荐本地 Ollama（原文不出本机）：

```bash
ollama pull qwen2.5:7b
```

或使用云端 API（注意：评审请求会携带原文）：

```powershell
$env:VEIL_JUDGE_BASE_URL = "https://api.deepseek.com/v1"
$env:VEIL_JUDGE_MODEL = "deepseek-chat"
$env:VEIL_JUDGE_API_KEY = "sk-..."
```

### 1. 共享配置

```powershell
New-Item -ItemType Directory -Force "$HOME\.veil" | Out-Null
Copy-Item config.example.json "$HOME\.veil\config.json"
```

默认指向本地 Ollama 的 `qwen2.5:7b`。改完即对两个插件同时生效。

### 2. Hermes Agent

```powershell
python scripts/install.py hermes
hermes plugins enable veil
```

重启 Hermes（CLI 或 gateway）。插件注册了：

- `llm_request` middleware：改写实际发给 provider 的 `messages` / `system` / `instructions` / `input` / `prompt`；
- `transform_tool_result`：工具结果进入上下文前脱敏；
- `transform_terminal_output`：终端前台输出脱敏。

### 3. DeepSeek Harness (dsh)

```powershell
python scripts/install.py dsh --profile default
```

把插件复制到 `~/.dsh/profiles/node_modules/dsh-veil`，并把 `dsh-veil` 写进该 profile 的 `dependencies` 和 `dsh.profile.bundles`（原 `package.json` 备份为 `package.json.veil.bak`）。重启：

```powershell
dsh --profile default
```

插件通过 `cordis.patch.yml` 挂载，注册三个 Hook：

- `agent/pre-step`：进入每一步的所有消息（用户输入、快照、AGENTS.md、recall、relay、skill 目录、工具结果上下文）；
- `system-prompt/assemble`：system prompt 分段、runtime context、字符串变量；
- `tools/post-execute`：模型将读到的工具结果内容。

> dsh 需要 Node 24.9+。低于该版本会在启动时报错。手动安装时，把 `packages/dsh-veil` 放进 profile 的共享 `node_modules`，并在 profile 的 `package.json` 中同时加入 `dependencies` 与 `dsh.profile.bundles` 即可。

### 4. OpenCode

项目级安装（写入 `<项目>/.opencode/plugins/veil`，OpenCode 会自动发现）：

```powershell
python scripts/install.py opencode --project .
```

全局安装（不传 `--project`，写入 `~/.config/opencode/plugins/veil`，对所有项目生效）：

```powershell
python scripts/install.py opencode
```

重启 OpenCode（或 `opencode service restart`）。插件使用 OpenCode 的 V2 插件 API，注册：

- `ctx.session.hook("context" | "compaction" | "generate" | "title")`：改写实际发给 provider 的 `system` / `messages`；
- `ctx.tool.hook("execute.after")`：工具结果在进入上下文前提前脱敏。

> 需要 OpenCode 2.x（V2 插件 API，`@opencode/plugin`）。更早的 1.x beta 使用的是另一套 V2 包名，本插件未覆盖。

## 临时开关（原样发送）

有些情况需要把原始消息直接发给模型（例如排查脱敏误伤）。不需要改配置，也不用重启：

```powershell
python scripts/veilctl.py off               # 关闭脱敏，后续请求原样发送
python scripts/veilctl.py off --minutes 30  # 30 分钟后自动恢复
python scripts/veilctl.py status
python scripts/veilctl.py on                # 恢复脱敏
python scripts/veilctl.py toggle            # 在开/关之间切换
```

开关实际是 `~/.veil/bypass` 文件，三个插件每次请求都会检查：

- 文件存在且为空：一直关闭，直到 `veilctl.py on`；
- 文件内容是毫秒时间戳：到期自动恢复；
- `VEIL_BYPASS=1` 环境变量也可以强制关闭，适合脚本或容器；
- 优先级高于配置里的 `enabled`。

关闭期间规则层和模型评审都跳过，敏感信息会原样发给 provider。已经脱敏的历史消息里的占位符不会因此还原（占位符是单向的）。

## 验证

不用启动 Agent，直接看脱敏结果：

```powershell
python scripts/check.py "联系 张三，手机 13800138000，服务器 10.1.2.3，邮箱 a@corp.example.com，密码 P@ssw0rd!"
```

规则覆盖的值应只以占位符出现；`findings` 列出类型和数量，不含原值。人名、住址等自由文本需要评审模型在线才会被替换，评审不可用时只跑规则层。

批量回归和四列表格：

```powershell
python scripts/veil_demo.py
```

结果写入 [TEST_RESULTS.md](TEST_RESULTS.md)，包含输入、脱敏后、模拟 AI 回复、还原后四列。

单元测试：

```powershell
cd packages/dsh-veil; npm test
cd packages/hermes-veil; python -m unittest discover -s tests -t . -v
cd packages/opencode-veil; npm test
```

## 配置参考

`~/.veil/config.json`（两个插件共享）：

| 字段 | 默认 | 说明 |
| --- | --- | --- |
| `enabled` | `true` | 总开关 |
| `notify` | `true` | dsh：命中时向会话追加一条“已脱敏 N 项”的用户消息（只含类型和数量） |
| `systemPrompt` | `true` | dsh：是否改写 system prompt / runtime context |
| `toolResults` | `true` | dsh：是否改写工具结果 |
| `judge.enabled` | `true` | 是否启用大模型评定 |
| `judge.baseUrl` | `http://127.0.0.1:11434/v1` | OpenAI 兼容地址（Ollama / DeepSeek / vLLM / OpenRouter） |
| `judge.model` | 空 | 评审模型；为空则只跑规则层 |
| `judge.apiKey` | 空 | 云端 provider 的 key |
| `judge.timeoutMs` | `4000` | 单次评审超时，超时降级 |
| `judge.retryAfterMs` | `60000` | 评审失败后的冷却时间，期间只跑规则层 |
| `judge.maxCharsPerText` | `8000` | 每段文本最多评审多少字符 |
| `judge.maxTextsPerCall` | `12` | 单次请求最多带多少段 |
| `judge.maxCallsPerStep` | `3` | 每个 hook 最多几次评审请求 |
| `judge.judgeCode` | `false` | 是否让评审模型看代码块（规则层始终看） |
| `allowlist.values` | `localhost` 等 | 永不脱敏的精确值 |
| `allowlist.domains` | `[]` | 永不脱敏的域名后缀，如 `corp.internal` |
| `allowlist.ips` | `[]` | 永不脱敏的 IP |
| `allowlist.names` | `[]` | 永不脱敏的姓名 |
| `types` | `{}` | 按类型关闭检测，如 `{"DOMAIN": false}` |
| `customRules` | `[]` | 自定义正则规则，见下文 |
| `restore.enabled` | `true` | 内存反向表，用于还原模型回复中的占位符；`false` 为严格单向 |
| `extraTlds` | `[]` | 追加自定义域名后缀，如 `corp`、`internal` |
| `keyFile` | `~/.veil/veil.key` | 占位符密钥 |

环境变量优先级最高：

```text
VEIL_ENABLED / VEIL_NOTIFY / VEIL_DEBUG
VEIL_JUDGE_ENABLED / VEIL_JUDGE_BASE_URL / VEIL_JUDGE_API_KEY / VEIL_JUDGE_MODEL
VEIL_JUDGE_TIMEOUT_MS / VEIL_JUDGE_CODE
VEIL_ALLOWLIST=a.com,b.com
VEIL_BYPASS=1                  # 临时关闭脱敏（原样发送）
VEIL_HOME / VEIL_CONFIG
```

配置优先级：默认值 < dsh 插件内联配置 < `~/.veil/config.json` < 环境变量。

## 自定义规则

现在的规则层是**正则 + 校验和**，另外可以选择接入大模型评定自由文本。内置规则没覆盖到的内容，用 `customRules` 自己加：

```json
{
  "customRules": [
    { "type": "EMPLOYEE_ID", "pattern": "\\bEMP-\\d{6}\\b" },
    { "type": "PROJECT_CODE", "pattern": "PRJ-[A-Z0-9]{6}", "priority": 10, "enabled": true },
    { "type": "PATH_USER", "pattern": "/home/([^/\\s]+)/", "group": 1 }
  ]
}
```

| 字段 | 说明 |
| --- | --- |
| `type` | 占位符类型，如 `EMPLOYEE_ID`，生成 `[[EMPLOYEE_ID_哈希]]` |
| `pattern` | 正则表达式 |
| `flags` | 可选，支持 `i` / `m` / `s` / `u`（Python 还支持 `x`）；不填则区分大小写，也可用 `(?i)` 内联 |
| `group` | 只脱敏第 N 个捕获组，默认 0（整个匹配） |
| `priority` | 与内置规则重叠时数字小优先；默认 15（低于内置域名/手机等），想覆盖内置规则可设 0-10 |
| `enabled` | `false` 可临时关闭这条规则 |

自定义规则始终在本地运行，不依赖模型；无效正则会被跳过并记录警告。不要写可能灾难性回溯的正则。

`.env` 形式的 `*_USER`、`*_USERNAME`、`*_LOGIN`、`*_ACCOUNT` 已由内置规则识别；其他业务字段（如 `PROJECT_CODE`）用上面的自定义规则补充。

## 响应还原

`restore.enabled: true`（默认）时，插件会在**进程内存**里保留 `占位符 → 原值` 的反向表，用于把模型回复里的占位符换回真实值。反向表不会写盘，重启后丢失；最多保留 5000 条。

- **Hermes**：通过 `transform_llm_output` 自动还原最终回复。
- **dsh / OpenCode**：当前宿主没有模型输出改写 Hook，聊天记录里仍显示占位符；核心的 `Redactor.restore()` 可用于脚本或测试。`TEST_RESULTS.md` 的“还原后的消息”列就是用它生成的。
- 设 `restore.enabled: false` 可恢复严格单向模式。

## 文件脱敏

- 文本文件被 Agent 的工具读取时（`read` / `grep` / `cat` / shell 输出等），内容会作为工具结果或消息进入脱敏层，三个插件都覆盖。
- 图片、PDF、二进制附件属于非文本内容，不做内容脱敏。
- 需要离线处理单个文本文件时：

```powershell
python scripts/veilfile.py notes.txt              # 生成 notes.redacted.txt
python scripts/veilfile.py .env --no-judge        # 只用规则层
python scripts/veilfile.py config.yaml --stdout   # 输出到终端
```

## 覆盖范围

| 位置 | dsh | Hermes | OpenCode |
| --- | --- | --- | --- |
| 用户输入 | `agent/pre-step` | `llm_request` | `session.context` |
| system prompt / runtime context | `system-prompt/assemble` | `llm_request` | `session.context` |
| 历史消息、recall、relay、skill 目录 | `agent/pre-step` | `llm_request` | `session.context` |
| 工具结果 | `tools/post-execute` | `transform_tool_result` | `session.context` + `tool.execute.after` |
| 终端输出 | 工具结果路径 | `transform_terminal_output` | 工具结果路径 |
| 标题 / 压缩 / 独立生成请求 | — | 辅助调用取决于运行时 | `session.compaction` / `session.generate` / `session.title` |

不覆盖：

- 模型输出（占位符不会还原）；
- 本地会话日志 / transcript / 磁盘文件（原值仍在本机，仅发给 provider 的内容被改写）；
- 工具 schema（工具名、描述、参数结构）；
- 其他插件绕过 agent loop 直接发出的模型请求；
- Hermes 的辅助模型调用（会话标题、上下文压缩等）如果走独立路径、不经过 `llm_request` middleware，则不在覆盖范围；主请求、历史消息与工具结果均覆盖；
- OpenCode 仅覆盖 V2 插件 API 的 session / tool hook；更早的 1.x beta 或绕过这些 hook 的请求不在范围；
- 图片、PDF、二进制附件等非文本内容（文本文件被工具读取时会覆盖）；
- dsh 中标记为 `complete: true` 的 system prompt 分段，以及跳过 `tools/post-execute` 的取消/管线失败结果；
- 关闭评审或评审不可用时的人名、地址等自由文本 PII。

## 限制与安全

- **评审模型会收到原文**。最稳妥的做法是 Ollama / vLLM 本地部署；用云端 API 就等于把待评审文本发给该 provider。
- **默认内存反向表可还原，但不落盘**。模型只能看到 `[[PHONE_...]]`；反向表只存在于插件进程内，用于把模型回复还原给用户。`restore.enabled: false` 可关闭，恢复严格单向。
- **域名识别用常见 TLD 表**，不是完整 IANA 列表。内部域名用 `extraTlds` 补，误杀用 `allowlist.domains` 放行。
- **过度脱敏会影响调试**。IP / 域名被替换后 Agent 无法直接访问真实地址；把需要保留的基础设施加进 allowlist。
- **规则层会看代码**，但只匹配明确的结构（如 `password = "..."`、`API_KEY=...`），不会因为代码里有 `name` 就脱敏。
- **云端 API key 建议用 `VEIL_JUDGE_API_KEY` 环境变量**，不要写进 `~/.veil/config.json`。
- `~/.veil/veil.key` 是占位符稳定性的唯一依赖。删掉它，之后所有占位符都会变；丢失不会泄露原值。
- 配置文件和密钥不要提交到仓库（`.gitignore` 已忽略）。

## 卸载

Hermes：

```powershell
hermes plugins disable veil
Remove-Item -Recurse "$HOME\.hermes\plugins\veil"
```

dsh：删除 `~/.dsh/profiles/node_modules/dsh-veil`，并从 profile 的 `package.json` 中移除 `dependencies.dsh-veil` 与 `dsh.profile.bundles` 里的 `dsh-veil`（或用 `package.json.veil.bak` 还原）。

OpenCode：删除 `<项目>/.opencode/plugins/veil` 或 `~/.config/opencode/plugins/veil`，然后重启 OpenCode。

共享配置和密钥可按需删除：`~/.veil/`。
