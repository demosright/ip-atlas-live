# IP Atlas Live · 本机 AI 网络安全状态

由两个现有项目融合而成：

- **IP Atlas Web**：IP 信誉、代理 / VPN / Tor / 托管识别、RIR 与 BGP 归属、三网去回程、连接测量、报告导出。
- **AI 服务网络体检**：ChatGPT、Claude、Gemini 的专属出口、DNS、网页、API、时区和官方状态检测，并扩展了 Grok。

结果是一个无需 Node.js 或数据库的本地 Web 监控台。打开页面即检测运行服务的这台电脑，而不是把回环地址 `127.0.0.1` 当成出口。

> 技术连通不等于账号、地区、组织或支付资格，也不能保证不会封号。本工具用于发现网络证据和异常，不预测平台内部风控。

## 本地完整版与 GitHub Pages 公共版

**公共版在线地址：<https://demosright.github.io/ip-atlas-live/>**  
**源代码仓库：<https://github.com/demosright/ip-atlas-live>**

| 能力 | 本地 Python 完整版 | `docs/` 公共静态版 |
| --- | --- | --- |
| 检测对象 | 运行本地服务的电脑 | 每位访客自己的浏览器和公网出口 |
| 本机 IP、GeoIP、IPQuery、BGP / RIR | 支持 | 支持，浏览器直接查询 |
| ChatGPT / Claude / Grok 专属 Trace | 支持 | 支持，浏览器直接读取 |
| 官网与 API | 服务端详细自动化探测 + 浏览器复核 | 按 CORS 能力读取或明确降级为不透明响应 |
| 大型公开信誉清单、三网线路、系统代理 | 支持 | 不提供，不在公共版伪装成功 |
| API Key | 仅从本地环境变量读取 | 不支持、不收集 |
| 托管 | 本机或 VPS | GitHub Pages，纯静态，无应用服务器 |

公共版入口是 `docs/index.html`，所有资源使用相对路径，可直接部署到项目 Pages。仓库使用 GitHub Pages 原生的 `main` 分支 + `docs/` 目录部署，推送到 `main` 后自动更新，无需 Actions 或额外 `workflow` 权限。

## 本地完整版启动

### Windows

安装 Python 3.10+，双击 `start.cmd`。浏览器会打开本地页面，终端按 Ctrl+C 停止。

### 终端

```shell
python server.py --open-browser
```

默认地址：<http://127.0.0.1:8137>。端口被占用时会自动选择空闲端口。指定端口：

```shell
python server.py --port 8137
```

本地模式只监听 `127.0.0.1`，实时接口也只允许本机回环控制台调用。基础功能只使用 Python 标准库，无需安装依赖。

## 页面能力

### 实时状态

- 通过 `ipwho.is` 获取本机通用公网出口、GeoIP、运营商和时区，失败时回退到 `ipapi.co`。
- 单独检测 IPv6 能力和 Cloudflare 通用 Trace；IPv6 存在不等于发生“泄漏”。
- 检查系统 HTTP 代理配置。TUN / 路由模式不会显示在系统 HTTP 代理摘要中。
- 默认每 5 分钟复测，可改为 1 / 15 / 30 分钟或关闭。后台标签页不发起自动检测。
- 顶部导航固定在可视区域，支持连续跳转、当前栏目高亮和锚点偏移；手机布局同样可用。
- 比较同协议的上次出口，变化时突出提醒。最近 12 次摘要只存于当前浏览器的 localStorage。

### 四个 AI 平台

每个平台展示：地区政策、服务专属出口 / 分流、DNS、官网自动化探测、模型 API、时区环境和官方故障状态。

- ChatGPT / Claude / Grok 通过各自 Cloudflare Trace 观察服务实际出口；若与通用出口不同，会另行查询该服务出口地区。
- Gemini 没有同类 Trace，因此明确标为按通用出口评估，不伪造“专属 IP”结果。
- Grok 使用 `grok.com`、`api.x.ai/v1/models` 和 `status.x.ai`。官方说明其可用国家随 X 的可用范围变化，因此不内置未经验证的国家列表。
- 官网自动化探测不带 Cookie 或登录会话。普通 401 / 403 会标为“自动化网页探测未确认”，不再称为“你的网页被拒绝”；正常浏览器能打开时，无需因此换 IP。
- 匿名 API 返回 HTTP 401（Gemini 可能为 400 / 403）通常只表示端点可达且需要鉴权，**未验证账号**。
- 网页 HTTP 200 只表示入口可达，不代表登录和对话成功。页面提供官网链接和“本人实测”记录。
- “测当前浏览器连通”使用跨站 `no-cors` 请求，只能观察是否收到不透明响应，不能读取 HTTP 状态或页面内容。

### IP 档案与高级诊断

- 默认展示本机出口的公开信誉和网络档案，也可输入其他公网 IPv4 / IPv6。
- 信誉来源：Spamhaus DROP、blocklist.de 近 48 小时清单、可选 AbuseIPDB 近 90 天举报。
- 网络属性：IPQuery 与 proxycheck.io 的代理、VPN、Tor、托管标记；来源分歧会保留。
- 地址身份：RIPEstat 的 BGP 起源、公告前缀、最具体 RIR 登记及两个定位来源对照。
- 三网线路：Globalping 国内探针去程、本机三网回程、本机去程，以及可导入的异地 VPS 报告。
- 连接测量：8 次 HTTP 采样的中位耗时、相邻耗时波动和成功次数。
- 导出 JSON 或打印 / 保存 PDF，包含实时结果、安全判定和已执行的高级测量。

自动检测不会启动三网 traceroute，也不会向 AI 账号发送消息。

## 安全状态如何判定

页面不使用看似精确但无依据的“纯净度分数”。顶部直接显示最主要的具体问题，而不是只显示“需要复核”。

“发现了什么 / 现在怎么处理”位于服务长卡片之前。每条事项分为“优先核查、需处理、环境提示、数据缺失”，附处理步骤、原始证据链接；服务问题还直接提供官网按钮。多个服务重复的时区提示会合并，机房和时区差异不会暗示你必须换 IP。

- **存在明确访问风险**：官方地区不支持、明确地区限制 / 访问阻断，或通用出口命中高风险网段。
- **建议先处理注意事项**：公开滥用记录、代理 / VPN / Tor、机房属性、服务拒绝、连接失败、分流、来源分歧或时区环境差异。
- **当前未见明显异常**：本次基础检查未发现明确限制或公开信誉命中；仍不是账号资格或防封保证。
- **暂时无法判断**：关键出口或服务数据不足。

普通超时、官方故障和 API Key 鉴权失败不会被直接描述成“IP 被封”。通用出口的信誉也不能直接套用到不同的服务专属出口。

## 可选密钥

基础检测不需要密钥。需要提高覆盖时，可在服务启动前设置环境变量：

| 环境变量 | 用途 |
| --- | --- |
| `PROXYCHECK_KEY` | 使用自己的 proxycheck.io 额度 |
| `ABUSEIPDB_KEY` | 增加 AbuseIPDB 近 90 天举报统计 |
| `IPATLAS_OPENAI_KEY` | ChatGPT 模型目录鉴权实测 |
| `IPATLAS_ANTHROPIC_KEY` | Claude 模型目录鉴权实测 |
| `IPATLAS_GEMINI_KEY` | Gemini 模型目录鉴权实测 |
| `IPATLAS_XAI_KEY` | Grok / xAI 模型目录鉴权实测 |

也兼容标准变量 `OPENAI_API_KEY`、`ANTHROPIC_API_KEY`、`GEMINI_API_KEY`、`XAI_API_KEY`。Key 只从服务端环境读取，网页没有 Key 输入框；不会返回前端或写入导出文件。跨域重定向会移除鉴权头。

PowerShell 示例：

```powershell
$env:ABUSEIPDB_KEY = '你的密钥'
python server.py --open-browser
```

直接运行 Python 时只读取操作系统环境变量，不会自动加载 `.env`。Docker Compose 会读取同目录 `.env`。

## API

- `GET /api/health`：服务状态。
- `GET /api/live`：本机实时融合报告，仅本机回环控制台可用，无查询参数。
- `GET /api/report?ip=1.1.1.1`：指定公网地址的 IP 档案。
- `GET /api/platforms`：原 IP Atlas 的 ChatGPT / Claude 端点检查，供兼容和 VPS 导出使用。
- `POST /api/routes/forward?ip=1.1.1.1`、`POST /api/routes/return`、`POST /api/routes/local?ip=...`：按需线路任务；需 `X-IPAtlas-Action: measure`。
- `GET /api/routes/job?id=...`：读取线路任务。
- `GET /api/ping`：HTTP 204，连接测量使用。

### VPS 采集

在目标 VPS 的项目目录运行：

```shell
python3 server.py --export-vps vps.json --origin-ip 你的VPS公网IP
```

在页面“三网线路 → 本机去程与异地 VPS 报告”载入 `vps.json`。文件仅在浏览器内解析。原采集格式包含三网回程和 ChatGPT / Claude 检测。

## 隐私与数据源

实时检测会把观测到的公网 IP 发送给对应 IP 地理 / 信誉数据源，并连接四家 AI 官方端点。公开清单位于服务端内存。应用不写查询数据库；历史摘要和本人实测选择仅在浏览器中。部署者另行配置的代理或系统仍可能记录流量。

主要来源：ipwho.is、ipapi.co、ipify、Cloudflare、IPQuery、proxycheck.io、RIPEstat、Spamhaus、blocklist.de、AbuseIPDB、Globalping、OpenAI、Anthropic、Google。官方地区名单是随项目保存的快照，页面同时提供实时官方名单链接供复核。

## 测试

```shell
python -m unittest discover -s tests
node --check web/app.js
node --check web/diagnostics.js
```

测试覆盖输入与地址范围、信誉证据不足、网络属性分歧、平台响应分类、地区快照、风险分级、密钥脱敏、回环接口限制、三网解析和测量任务。

## Docker（高级 / VPS）

原有指定 IP 和线路部署能力保留：

```shell
docker compose up -d --build
```

生产模式不会向远程访客开放 `/api/live`，避免暴露服务器实时出口。本地使用请优先运行 `start.cmd` 或 `python server.py --open-browser`。
