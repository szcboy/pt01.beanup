# pt01.beanup

把本机 `cups-web` 的打印能力封装成 **MCP 服务（Streamable HTTP）**，供 AI Agent 按用户需求完成打印。适合私人自用：首次对接时验证一次打印系统密码，之后凭长期 token 免密使用。

## 架构

```
AI Agent ──HTTPS──▶ 反向代理 (pt01.beanup.com)
                        │
                        ▼ 本机 1180 (server.mjs, 零依赖 Node)
                   ├── /mcp  → MCP 协议（认证、工具调用）
                   └── 其它  → 透明反代到 127.0.0.1:1181 (cups-web)
```

- `server.mjs`：零依赖 Node 网关，实现 MCP JSON-RPC 2.0、工具集、认证与状态持久化、网页转 PDF（无头 Edge）。
- `cups-web`：仍负责实际打印、记录、队列管理，仅监听本机回环 `127.0.0.1:1181`。
- 对外只需把域名/端口反代到本机 `1180`，TLS 在反向代理终止即可。

## 前置条件

- macOS（使用系统 CUPS 与 cups-web 二进制）
- Node.js ≥ 18（建议 22）
- 已部署并可使用 `cups-web`（默认监听 1180，本方案将其改到 1181）
- 可选：`/Applications/Microsoft Edge.app`（`print_url` 打印网页时用于转 PDF）

## 部署

```bash
git clone https://github.com/szcboy/pt01.beanup.git
cd pt01.beanup
./deploy/install.sh
```

`install.sh` 会：

1. 把 `server.mjs` 安装到 `~/Library/Application Support/cups-web-mcp/`
2. 生成并加载 LaunchAgent `com.cupsweb.mcp`（监听 1180，开机自启、异常自动重启，日志在 `~/Library/Logs/cups-web-mcp*.log`）
3. 若检测到 `~/Library/LaunchAgents/com.cupsweb.local.plist`，将其 `LISTEN_ADDR` 改为 `127.0.0.1:1181` 并重载 cups-web

也可以手动运行（不使用 launchd）：

```bash
PORT=1180 CUPSWEB_URL=http://127.0.0.1:1181 \
STATE_FILE="$HOME/Library/Application Support/cups-web-mcp/state.json" \
node server.mjs
```

### 反向代理

Nginx 示例（TLS 证书自行配置）：

```nginx
server {
    listen 443 ssl;
    server_name pt01.beanup.com;

    # 大文件上传（base64 文件经 MCP 传入，建议 ≥ 80m）
    client_max_body_size 100m;

    location / {
        proxy_pass http://127.0.0.1:1180;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_read_timeout 300s;
        proxy_send_timeout 300s;
    }
}
```

## 配置 AI Agent

- 传输方式：**Streamable HTTP**
- URL：`https://pt01.beanup.com/mcp`

### 认证（首次验证，之后免密）

1. 首次连接时，让 Agent 调用 `login` 工具并提交 cups-web 的 admin 密码（参数 `password`，可选 `label`）。
2. 验证成功后返回一次性展示的长期 token（`mcp_` 开头），当前会话同时免密。
3. 把 token 配到 MCP 请求头：`Authorization: Bearer <token>`（也支持 `X-MCP-Token`），此后永久免密。

> 网关会在首次登录时自动向 cups-web 申请一个永不过期的后端 API Key 并保存在 `state.json`（权限 0600），后续业务调用都用它，不再需要密码。

**作废 token**：停止 `com.cupsweb.mcp`，删除 `state.json` 中 `tokens` 对应条目（hash 存储，只有 hash 没有明文），再启动服务。

**重置状态**：删除 `state.json` 后重启，即可重新走首次登录流程。

### 登录限速

cups-web 对同一 IP + 用户名在 15 分钟内连续失败 5 次会锁定 15 分钟。请勿反复试错密码。

## 文件上传方案（按打印类型）

所有上传最终由网关提交到 cups-web 的 `POST /api/print`（multipart）。Agent 也可随时调用 `print_guide` 工具获取同一份说明。

| 打印类型 | 工具 | 文件如何提供 | 说明 |
| --- | --- | --- | --- |
| 纯文本 | `print_text` | `text` 字符串 | 无需上传文件；网关生成 UTF-8 文本文件（默认 `print-text-<时间戳>.txt`）后打印 |
| 文档/文件（PDF、Office doc/xls/ppt/docx/xlsx/pptx、OFD、TXT/MD/CSV） | `print_file` | `url` / `content_base64` / `file_path` 三选一 | 见下方三种方案 |
| 图片（png/jpg/jpeg/gif/webp/bmp/heic/heif/tif/tiff） | `print_file` | `url` / `content_base64` / `file_path` 三选一 | 每次调用一个文件，多张逐张调用；`content_base64` 必须带扩展名的 `filename` |
| 网页 | `print_url` | `url` | HTML 自动用网关本机无头 Edge 转 PDF（超时 90s）；PDF/图片/Office 等直链直接提交 |
| 历史文件 | `reprint` | `record_id` | 复用服务端已保存的文件，无需重新上传 |

`print_file` 的三种上传方案（只能给一个）：

1. **`url`**：公网可访问的文件直链（http/https），网关服务端下载后提交；单文件 ≤50MB，下载超时 90s；不会把 HTML 转 PDF（网页请用 `print_url`）。
2. **`content_base64`**：文件字节的 base64（支持 `data:...;base64,` 前缀），**必须同时提供带正确扩展名的 `filename`**（如 `report.pdf`、`photo.jpg`）；解码后 ≤50MB；HTTP 请求体上限 80MB（base64 约为原文件 1.33 倍）。适合 Agent 既拿不到链接、服务端也访问不到文件路径的场景。
3. **`file_path`**：网关所在机器的本机路径（支持 `~`），仅当 Agent 与网关同机或能访问该文件系统时可用；≤50MB；文件名默认取 basename。

类型判定：优先按响应 `Content-Type`，其次按 `filename` 扩展名映射 MIME（`.pdf .txt .md .csv .png .jpg .jpeg .gif .webp .bmp .heic .heif .tif .tiff .doc .docx .xls .xlsx .ppt .pptx .ofd`）。缺少正确扩展名可能导致后端无法识别。

通用限制：单文件 ≤50MB；MCP 请求体 ≤80MB；打印提交超时 300s；返回 `jobId` 仅表示已进入打印队列，可用 `list_jobs` / `list_print_history` 查询进展。

## MCP 工具

| 工具 | 说明 |
| --- | --- |
| `login` | 首次验证密码，签发长期 token（免认证可调） |
| `auth_status` | 查看当前认证状态（免认证可调） |
| `print_guide` | 获取各打印类型上传方案与路径说明（免认证可调） |
| `list_printers` | 列出打印机（名称、URI、型号） |
| `get_printer_status` | 查询打印机实时状态（不传 printer 则查全部） |
| `get_printer_options` | 查询指定打印机的驱动选项 |
| `print_text` | 打印纯文本（text） |
| `print_file` | 打印文件：`url` / `content_base64` / `file_path` 三选一，支持 PDF、图片、Office、文本 |
| `print_url` | 打印网页：HTML 自动用无头 Edge 转 PDF，PDF/图片直传，Office 走后端转换 |
| `list_jobs` | 查看当前打印队列中未完成的任务 |
| `cancel_job` | 取消指定任务（`job_id` + `printer` 或 `printer_uri`） |
| `list_print_history` | 查看打印历史（`limit`、`start`、`end`） |
| `reprint` | 重打历史记录（`record_id`，可覆盖份数、纸张、双面等参数） |

通用打印选项（多数打印工具可用）：`copies`、`duplex`、`sides`、`color`、`orientation`、`paper_size`、`paper_type`、`media_source`、`print_scaling`、`page_range`、`page_set`、`mirror`、`number_up`、`page_border`、`watermark_text`、`allow_font_fallback`。

## 环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `PORT` | `1180` | 网关监听端口 |
| `CUPSWEB_URL` | `http://127.0.0.1:1181` | 上游 cups-web 地址 |
| `STATE_FILE` | 与 `server.mjs` 同目录的 `state.json` | 状态文件（密钥、token hash、会话） |
| `ADMIN_USERNAME` | `admin` | 首次登录使用的 cups-web 用户名 |

## 目录

```
server.mjs            MCP 网关单文件实现（零依赖）
deploy/install.sh     macOS 一键安装脚本（LaunchAgent）
```

## 安全提示

- `state.json` 含 cups-web API Key 明文与 token hash，已加入 `.gitignore`，请勿提交或外泄。
- cups-web 仅监听 `127.0.0.1:1181`，不要直接暴露到公网。
- 对外务必使用 HTTPS，并妥善保管 MCP token。
