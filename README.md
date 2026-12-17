# pt01.beanup

把本机 `cups-web` 的打印能力封装成 **MCP 服务（Streamable HTTP）**，供 AI Agent 按用户需求完成打印。

**核心原则：远端 Agent 只提交原始文件和打印需求**（份数、页码、旋转、缩放、反色、日期水印、压缩、格式转换等），**不需要在远端解析、编辑、转换任何文档或图片**。所有文档转换、图片处理、PDF 页码抽取与缩放，全部由与打印机同机的 MCP 网关（`server.mjs`，macOS 原生框架 + Edge + textutil）在本地完成。

适合私人自用：首次对接时验证一次打印系统密码，之后凭长期 token 免密使用。

## 架构

```
AI Agent ──HTTPS──▶ 反向代理 (pt01.beanup.com)
                        │
                        ▼ 本机 1180 (server.mjs, 零依赖 Node)
                   ├── /mcp    → MCP 协议（认证、工具调用、本机文档/图片/PDF 处理）
                   ├── /upload → 文件提交 API（需 Bearer token，返回 file_id 供 print_file 使用）
                   └── 其它    → 透明反代到 127.0.0.1:1181 (cups-web)
```

- `server.mjs`：零依赖 Node 网关，实现 MCP JSON-RPC 2.0、工具集、认证与状态持久化，以及**本机文档/图片/PDF 处理管线**。
- `cups-web`：仍负责实际打印、记录、队列管理，仅监听本机回环 `127.0.0.1:1181`。
- 对外只需把域名/端口反代到本机 `1180`，TLS 在反向代理终止即可。

## 前置条件

- macOS（使用系统 CUPS、PDFKit/CoreGraphics/ImageIO/AppKit、`textutil`、cups-web 二进制）
- Node.js ≥ 18（建议 22）
- 已部署并可使用 `cups-web`（默认监听 1180，本方案将其改到 1181）
- `/Applications/Microsoft Edge.app`（**必需**：HTML/网页/SVG/Markdown/CSV/纯文本/Word/RTF 转 PDF 均通过无头 Edge 渲染）

> 本机处理不依赖 LibreOffice、Pandoc、Ghostscript、ImageMagick 或 Python Pillow。Word/RTF/ODT 用系统 `textutil`，图片与 PDF 用系统 Cocoa 框架（JXA），网页与排版用 Edge。若 Edge 不在默认路径，可用环境变量 `EDGE_BIN` 指定。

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

    # 大文件上传（/upload 或 base64 经 MCP 传入，建议 ≥ 100m）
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
- 首次连接建议先调用 `print_guide` 工具，获取完整使用说明。

### 认证（首次验证，之后免密）

1. 首次连接时，让 Agent 调用 `login` 工具并提交 cups-web 的账号和密码（参数 `username` 默认 `admin`、`password`，可选 `label`）。
2. 验证成功后返回一次性展示的长期 token（`mcp_` 开头），当前会话同时免密。
3. 把 token 配到 MCP 请求头：`Authorization: Bearer <token>`（也支持 `X-MCP-Token`），此后永久免密。

> 网关会在首次登录时自动向 cups-web 申请一个永不过期的后端 API Key 并保存在 `state.json`（权限 0600），后续业务调用都用它，不再需要密码。

**作废 token**：停止 `com.cupsweb.mcp`，删除 `state.json` 中 `tokens` 对应条目（hash 存储，只有 hash 没有明文），再启动服务。

**重置状态**：删除 `state.json` 后重启，即可重新走首次登录流程。

### 登录限速

cups-web 对同一 IP + 用户名在 15 分钟内连续失败 5 次会锁定 15 分钟。请勿反复试错密码。

### 推荐给远端客户端的提示词

部分 MCP 客户端会忽略或截断 `initialize.instructions`，也不一定会主动调用 `print_guide`。建议在远端客户端的系统提示或首次会话中附上下面这段，确保对方 Agent 遵守本服务的打印规则：

```text
你已接入一个打印 MCP 服务。使用前先调用 print_guide 工具获取打印规则，并遵守以下原则：
1. 若尚未认证，先调用 login(username, password)（账号密码由用户单独提供），返回的 mcp_ token 只显示一次，请保存并写入 MCP 请求头 Authorization: Bearer <token>。
2. 你只需提交原始文件和打印需求（份数 copies、页码范围 page_range、奇偶页 page_set、图片旋转 rotation、缩放 print_scaling、反色 invert、压缩 compress_images/max_side/quality、日期水印 photo_date_watermark、格式转换 image_format 等），不要先在本机用 sips/ImageMagick/Pillow/LibreOffice 等工具解析、转换或编辑文件。
3. 文件用 print_file 上传：file_id / url / content_base64 / file_path 四选一，必须且只能一个。推荐先用 POST https://pt01.beanup.com/upload（Authorization: Bearer <token>，multipart 字段名 file）上传原文件拿到 file_id，再调用 print_file(file_id=...)，避免把大文件转成 base64 塞进 MCP 请求；用 content_base64 时必须同时提供带正确扩展名的 filename。网页用 print_url，纯文字用 print_text（服务端默认用 A4 纸张、宋体 5 号字 10.5pt 排版，无需远端指定字体字号）。
4. 所有文档转换、图片处理、PDF 抽页与缩放均由打印服务端本机完成。返回中的 convertedFrom 是转换前的原始文件名，localProcessing 是本机实际执行的处理步骤。
5. 注意默认值：color 默认 false（黑白），打印彩色内容必须显式传 color=true；所有参数只传需要覆盖默认值的项，不要传空字符串或 null。
6. 多张图片请逐张调用 print_file；多图拼版（每页 2/4/6/9 张）需在 cups-web 网页端提交。
```

## 文件上传与打印方式

所有上传最终由网关处理后提交到 cups-web 的 `POST /api/print`（multipart）。Agent 可随时调用 `print_guide` 获取完整指南（认证、推荐顺序、上传方案、本机处理格式与参数配方、默认值、reprint、排查）。

| 打印类型 | 工具 | 文件如何提供 | 说明 |
| --- | --- | --- | --- |
| 纯文本 | `print_text` | `text` 字符串 | 无需上传文件；网关本机按 A4 纸张、宋体 5 号字（10.5pt）默认排版为 PDF 后打印 |
| 文件（PDF、图片、文档、表格/演示、OFD 等） | `print_file` | `file_id` / `url` / `content_base64` / `file_path` 四选一 | 推荐先 `POST /upload` 拿 `file_id`；直接传原始文件 + 打印需求，网关本机自动转换/处理 |
| 网页或网络链接 | `print_url` | `url` | HTML 网页用本机无头 Edge 渲染为 PDF；文件直链按类型走本机处理管线 |
| 历史文件 | `reprint` | `record_id` | 复用服务端已保存的文件，无需重新上传 |

`print_file` 的四种上传方案（必须且只能给一个）：

1. **`file_id`（推荐，适合外网/大文件）**：先调用 `POST /upload` 上传原文件，拿到 `file_id`（`up_` 开头）后传给 `print_file`。因网关的 MCP 与 `/upload` 同一公网入口（如 `https://pt01.beanup.com`），外网 Agent 无需公网文件直链、也无需在 MCP JSON 里塞大段 base64。详见下方“文件提交 API”。
2. **`url`**：公网可访问的文件直链（http/https），网关服务端下载后提交；单文件 ≤50MB，下载超时 90s；不适用于 HTML 网页（网页请用 `print_url`）。
3. **`content_base64`**：文件字节的 base64（支持 `data:...;base64,` 前缀），**必须同时提供带正确扩展名的 `filename`**（如 `report.pdf`、`photo.jpg`）；解码后 ≤50MB；HTTP 请求体上限 80MB（base64 约为原文件 1.33 倍）。**直接把原文件编码上传即可，无需在远端转换或处理。**
4. **`file_path`**：网关所在机器的本机路径（支持 `~`），仅当 Agent 与网关同机或能访问该文件系统时可用；≤50MB；文件名默认取 basename。

通用限制：单文件 ≤50MB；MCP/上传请求体 ≤80MB；打印提交超时 300s；返回 `jobId` 仅表示已进入打印队列，可用 `list_jobs` / `list_print_history` 查询进展。

### 文件提交 API：`POST /upload`

与 MCP 同源、同 token 认证，用于在 MCP 之外提交原始文件。上传成功后返回 `file_id`，在有效期内可重复用于 `print_file(file_id=...)`。

- 地址：`https://pt01.beanup.com/upload`
- 认证（二选一）：`Authorization: Bearer <mcp_ token>`，或 `Mcp-Session-Id: <已认证会话 ID>`；未认证返回 `401`
- 支持两种请求体：
  1. **`multipart/form-data`**（推荐）：文件字段名 `file`；可额外传 `filename` 表单字段覆盖显示文件名（默认取上传文件名）
  2. **非 multipart 原始字节**：请求体直接放文件内容，并必须通过 `?filename=report.pdf` 或请求头 `X-Filename: report.pdf` 指定文件名
- 响应 `200` 示例：

```json
{
  "ok": true,
  "file_id": "up_8f3c...",
  "filename": "report.pdf",
  "mime": "application/pdf",
  "size": 123456,
  "created_at": "2026-12-17T07:40:46.650Z",
  "expires_at": "2026-12-17T08:40:46.650Z",
  "usage": "随后调用 print_file 时传 file_id=\"up_8f3c...\" 即可（与 url/content_base64/file_path 互斥）"
}
```

- 有效期：默认 1 小时（由 `UPLOAD_TTL_MS` 配置，最小 1 分钟）；过期或不存在时 `print_file` 会返回中文错误，重新上传即可；过期文件会自动清理。
- 限制：单文件 ≤50MB；请求体 ≤80MB；空文件返回 `400`；仅支持 `POST`（其他方法 `405`）。
- 文件名为 `filename` 中的 basename，自动去除路径和控制字符；MIME 缺失或 `application/octet-stream` 时按扩展名推断。**仍须保留正确扩展名。**
- 存储：`UPLOAD_DIR`（默认系统临时目录下的 `cups-mcp-uploads`），目录权限 `0700`、文件权限 `0600`。

curl 示例：

```bash
curl -sS -H "Authorization: Bearer $MCP_TOKEN" \
  -F "file=@report.pdf" \
  https://pt01.beanup.com/upload

# 拿到 file_id 后，通过 MCP 调用 print_file：
# { "name": "print_file", "arguments": { "file_id": "up_...", "copies": 2, "page_range": "1-3" } }
```

### 支持格式与本机处理方式

网关按扩展名 / MIME 自动识别，无需指定转换器。**务必保留正确扩展名。**

| 类别 | 格式 | 本机处理方式 |
| --- | --- | --- |
| 图片 | `.png .jpg .jpeg .gif .webp .bmp .heic .heif .tif .tiff .psd .ico .jp2 .avif` | 系统图像框架解码：自动按 EXIF 方向摆正，再执行旋转、反色、百分比缩放、压缩、日期水印、格式转换，输出 JPEG 或 PNG。**无任何处理需求时原样透传，不重编码**。GIF 只取第一帧。 |
| PDF | `.pdf` | 本机读取页数并按 `page_range` / `page_set` 抽取重排；百分比 `print_scaling` 在本机按内容缩放并居中（页面尺寸不变）。 |
| 本机转 PDF | `.html .htm .xhtml`、`.svg`、`.md .markdown`、`.csv`、`.txt .text .log`、`.rtf .rtfd .doc .docx .odt` | HTML 用无头 Edge 渲染；SVG 排版居中后 Edge 渲染；Markdown/CSV/纯文本先生成排版 HTML 再 Edge 渲染；其中纯文本（含 `print_text`）默认 A4 纸张、20mm 页边距、宋体 5 号字（10.5pt）、1.5 倍行距；RTF/DOC/DOCX/ODT 先用 `textutil` 转 HTML 再 Edge 渲染。转出 PDF 后同样支持页码抽取与百分比缩放。 |
| 交 cups-web 后端 | `.xls .xlsx .ppt .pptx .ofd` | 原样提交由 cups-web 转换（若失败或效果不佳，建议提供 PDF 重试）。 |

- 加密、需要密码或损坏的文件无法解析会报错。
- 图片若本机无法解码：未传任何显式图片处理参数时原样交给 cups-web；传了显式处理参数时报错“本机无法解析图片…”。
- 其他未列出格式：建议先在本地转为 PDF 再上传（但不要做与打印参数重复的旋转/缩放/裁剪）。

### 返回字段：本机处理记录

`print_file` / `print_url` / `print_text` 的返回除 `ok`、`printer`、`filename`、`jobId`、`pages`、`sides`、`isColor`、`copies` 外，还可能包含：

- `convertedFrom`：发生了格式转换或文件名变化时的原始文件名（如 `photo.heic` → `photo.jpg`、`report.docx` → `report.pdf`）。
- `localProcessing`：字符串数组，列出本机实际执行的每一步处理（如“本机抽取 PDF 页面：2-4（原文档共 5 页）”“本机按 80% 缩放 PDF 并居中”“叠加拍摄日期水印 2024-05-06 07:08”），可用于确认需求是否生效。

### 推荐调用顺序与默认值

1. 未认证时先 `login`（只需一次）。
2. 只有一台打印机时 `printer` 可省略；多台或不确定时先 `list_printers`，再把名称或 URI 原样传给 `printer`（支持模糊匹配名称）。
3. 需要非默认纸张/纸张类型/纸盒时，先 `get_printer_options(printer)` 查合法取值；用默认设置则无需调用。
4. 调用 `print_text` / `print_file` / `print_url` 提交打印（**原始文件 + 打印需求一次传全**，无需预处理）。
5. 用 `list_jobs` 查排队/打印中任务，`list_print_history` 查历史，`cancel_job` 取消任务。

重要默认值：`color` 默认 **false（黑白）**，彩色务必显式 `color=true`；`copies=1`；`duplex=false`；`orientation=auto`；`number_up=1`；`allow_font_fallback=false`。所有参数只传需要覆盖默认的项，不要传空字符串或 `null`。

## 打印参数

### 通用打印选项

| 参数 | 取值 | 默认 | 说明 |
| --- | --- | --- | --- |
| `copies` | 整数 ≥1 | `1` | 打印份数 |
| `color` | `true` / `false` | **`false`** | **默认黑白！**彩色照片/彩色文档务必显式传 `true` |
| `duplex` | `true` / `false` | `false` | 是否双面；与 `sides` 同时传时 `sides` 优先 |
| `sides` | `one-sided` / `two-sided-long-edge` / `two-sided-short-edge` | — | 单面 / 双面长边翻页 / 双面短边翻页 |
| `orientation` | `auto` / `portrait` / `landscape` | `auto` | 页面/纸张方向（不是旋转图片本身）；图片场景单图且 `auto` 时按图片横竖自动选横/纵向 |
| `paper_size` | 仅 `A4` | `A4` | 本机打印机仅支持 A4 纸张：建议省略或传 `"A4"`，其他尺寸会直接报错（不再支持 4x6/Letter 等） |
| `paper_type` | `plain` / `photo` 等 | 打印机默认 | 纸张类型（依驱动支持） |
| `media_source` | 纸盒/进纸来源 | 打印机默认 | 仅在需要指定纸盒时传 |
| `print_scaling` | `fit` / `fill` / `auto` / `none` / 百分比 `"10"`–`"400"` | 打印机/CUPS 默认 | 缩放方式，见下 |
| `page_range` | 如 `"1-3,5"` | 全部 | 页码范围；PDF 与可转 PDF 的文档由网关**本机抽取**指定页后打印 |
| `page_set` | `all` / `even` / `odd` / `even-reverse` | `all` | 奇偶页：`odd`=奇数页；`even`=偶数页；`even-reverse`=偶数页倒序（手动翻页常用）；与 `page_range` 同时使用时基于其结果再筛选 |
| `mirror` | `true` / `false` | `false` | 镜像打印 |
| `number_up` | `1` / `2` / `4` / `6` / `9` / `16` | `1` | 每张纸打印 N 页 |
| `page_border` | 字符串 | — | N-up 页边框 |
| `watermark_text` | 字符串 | — | 文字水印 |
| `allow_font_fallback` | `true` / `false` | `false` | 允许缺失字体回退；因缺字体报错时可按需改为 `true`（排版可能变化） |

### 图片专用选项（全部由网关本机执行）

`print_file` 每次提交一张图片（多张请逐张调用）。网关先按 EXIF 方向自动摆正，再按参数一次性处理并输出 JPEG（PNG 输入默认保持 PNG）。

| 参数 | 取值 | 默认 | 说明 |
| --- | --- | --- | --- |
| `rotation` | 任意数字（度） | `0` | **顺时针旋转图片内容**，支持任意角度（如 `90`、`180`、`-15`、`37.5`）；本机会先按 EXIF 摆正再旋转 |
| `invert` | `true` / `false` | `false` | 反色（负片） |
| `compress_images` | `true` / `false` | `false` | 打印前压缩：默认最长边缩到 ≤2400px 且 JPEG 质量 82，可配合 `max_side` / `quality` 自定 |
| `max_side` | 200–12000 整数 | 不缩放 | 按最长边等比缩小到不超过该像素值（不放大） |
| `quality` | 1–100 整数 | `92`（压缩时 `82`） | 输出 JPEG 质量 |
| `image_format` | `jpeg` / `png` | PNG 输入保持 PNG，其余输出 JPEG | 本机处理后的输出格式 |
| `photo_date_watermark` | `true` / `false` | `false` | 叠加拍摄日期水印（取 EXIF 拍摄日期，右下角黄色黑描边；无日期则跳过并在 `localProcessing` 中说明） |

`rotation` 与 `orientation` 的区别：`rotation` 旋转图片内容；`orientation` 选择纸张/画布横竖，两者独立，可同时使用。

### print_scaling 详解

- **`fit`**：完整显示整张图片，保持比例、不裁切，四周可能留白（想完整看到整张图时用）。
- **`fill`**：等比放大铺满纸张/内容区，超出部分裁切（类似手机“铺满”）；cups-web 会标记该布局避免 CUPS 二次裁切；是否真正无边距取决于打印机驱动与纸张支持。
- **`auto` / `none` / 不传**：交给 CUPS/驱动按默认策略处理。
- **百分比**（`"10"`–`"400"`，如 `"80"` 或 `"80%"`，数字可带或不带 `%`，`100` 为原尺寸）由网关本机处理：
  - 图片：把内容按百分比缩小并扩张画布留白居中（例如 `"80"` 表示图片内容缩到 80%，四周留白 10%），再以 `fit` 方式打印；**不会放大到铺满**（放大铺满请用 `fill`）。
  - PDF / 转出文档：用本机 PDF 框架把页面内容按百分比缩放并居中，页面尺寸不变。
  - 不再需要 Ghostscript。

### 常见需求 → 参数配方

| 需求 | 参数 |
| --- | --- |
| 照片完整打印不裁切 | `print_scaling="fit"`（可选 `paper_size`、`orientation="auto"`） |
| 照片铺满 A4 打印（可能裁切） | `paper_type="photo", print_scaling="fill", color=true`（纸张固定 A4） |
| 只打印第 2–4 页，打印 3 份 | `page_range="2-4", copies=3`（PDF/文档本机抽页） |
| 只打印奇数页 / 偶数页倒序 | `page_set="odd"` / `page_set="even-reverse"` |
| 照片方向横着出来了 | `rotation=90`（或 `-90`/`180`，支持任意角度）旋转图片内容；整页横竖不对再调 `orientation="landscape"/"portrait"` |
| 手机照片 EXIF 方向异常 | 无需本地处理，网关自动按 EXIF 摆正；如需额外旋转再传 `rotation`（只转一次） |
| 缩小到 80% | `print_scaling="80"`（或 `"80%"`） |
| 彩色照片/彩色文档 | `color=true`（默认黑白） |
| 负片效果 | `invert=true` |
| 打印 EXIF 拍摄日期 | `photo_date_watermark=true` |
| 超大照片打印/上传慢 | `compress_images=true`（可配 `max_side`、`quality`），由网关本机压缩 |
| HEIC/WebP/TIFF 转 JPEG 打印 | 直接上传原图即可（可传 `image_format="jpeg"`、`quality` 指定）；网关本机转换 |
| Word/RTF/ODT/Markdown/CSV/TXT/HTML/SVG 打印 | 直接上传原文件即可，网关本机转为 PDF；转出后也可用 `page_range` 指定页码 |
| 多图拼版每页 2/4/6/9 张 | `print_file` 不支持（每次一张），可在 cups-web 网页端提交，或对历史多图照片记录用 `reprint` 覆盖 `per_page` |

### 限制与排查

- 动图（GIF 等）只取首帧打印。
- 日期水印依赖 EXIF 拍摄日期，无日期时不叠加；可查看 `localProcessing` 确认。
- 文档转出的 PDF 是重新排版的，页码与源文档不一定对应；需要特定页时按转出后的 PDF 页码传 `page_range`。
- 图片若本机无法解码：无显式处理需求原样提交；有显式需求报“本机无法解析图片…”，可改用其他格式或 PDF。
- 文档转 PDF 失败（`textutil`/Edge）：检查文件是否损坏或加密，或直接提供 PDF；`xls/xlsx/ppt/pptx/ofd` 由 cups-web 后端转换，失败请提供 PDF。
- 缩放没生效/报错：百分比范围 10–400（如 `"80"` 或 `"80%"`）；`fit/fill/auto/none` 为小写英文；图片百分比是“缩小内容并留白居中”，放大铺满请用 `fill`。
- 打印成黑白：`color` 默认 `false`，传 `color=true`。
- 网页打印失败/排版异常：优先用 `print_url`（Edge 直接渲染 URL，可加载相对资源）；需要登录、验证码或强交互的页面可能失败，改用 PDF 或 `print_file`。
- “尚未认证”/“token 无效”：先 `login` 获取 token，并在请求头带 `Authorization: Bearer <token>`。
- “存在多台打印机，请用 printer 参数指定”：从错误信息或 `list_printers` 取名称/URI 传给 `printer`。
- 返回 `jobId` 但没出纸：`jobId` 仅代表已入队；用 `list_jobs` 看是否卡住、`get_printer_status` 看缺纸/离线，必要时 `cancel_job`。

## MCP 工具

| 工具 | 说明 |
| --- | --- |
| `login` | 首次验证密码，签发长期 token（免认证可调） |
| `auth_status` | 查看当前认证状态（免认证可调） |
| `print_guide` | 获取完整打印指南（认证、推荐顺序、上传方案、本机处理格式、参数与配方、返回字段、reprint、排查；免认证可调） |
| `list_printers` | 列出打印机（名称、URI、型号）；多台或不确定时先调用 |
| `get_printer_status` | 查询打印机实时状态（不传 printer 则查全部） |
| `get_printer_options` | 查询指定打印机的驱动选项（纸张尺寸/类型/纸盒合法取值） |
| `print_text` | 打印纯文本（text）；默认 A4、宋体 5 号（10.5pt）排版 |
| `print_file` | 打印文件：`file_id` / `url` / `content_base64` / `file_path` 四选一（推荐 `POST /upload` 拿 `file_id`）；原始文件 + 打印需求，解析/转换/图片处理全部本机完成 |
| `print_url` | 打印网页或链接：HTML 用无头 Edge 转 PDF，文件直链走本机处理管线 |
| `list_jobs` | 查看当前打印队列中未完成的任务 |
| `cancel_job` | 取消指定任务（`job_id` + `printer` 或 `printer_uri`） |
| `list_print_history` | 查看打印历史（`limit`、`start`、`end`）；返回完整参数快照（含图片 photoSources 旋转角度、imagesPerPage、invert、compressImages、photoDateWatermark） |
| `reprint` | 重打历史记录（`record_id`） |

### reprint 行为

- 必填 `record_id`（来自 `list_print_history` 返回的 `records[].id`），无需重新上传文件；原文件已被清理时会失败，需重新上传。
- MCP 会先读取原记录快照，自动沿用原记录的**全部参数**（打印机、份数、单双面、彩色、方向、纸张/纸张类型/纸盒、缩放、页码范围、水印、N-up、图片排版等），再叠加本次显式传入的参数——只需传要修改的项。
- `printer` 可省略（沿用原记录）；传了则改用指定打印机，且不会沿用原打印机的 `driverOptions`。
- 返回中的 `appliedOptions` 是最终生效参数。
- 图片记录的 `per_page`（每页 1/2/4/6/9 张）可通过 `reprint` 修改；`compress_images`、`invert`、`photo_date_watermark` 也可覆盖。图片的 `rotation` 旋转角度沿用原记录，**不能**通过 `reprint` 修改（要改旋转请用 `print_file` 重新上传原图）。
- `reprint` 直接使用已保存的打印文件，不再走本机转换/图片处理管线。

## 环境变量

| 变量 | 默认 | 说明 |
| --- | --- | --- |
| `PORT` | `1180` | 网关监听端口 |
| `CUPSWEB_URL` | `http://127.0.0.1:1181` | 上游 cups-web 地址 |
| `STATE_FILE` | 与 `server.mjs` 同目录的 `state.json` | 状态文件（密钥、token hash、会话） |
| `ADMIN_USERNAME` | `admin` | 首次登录使用的 cups-web 用户名 |
| `EDGE_BIN` | `/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge` | 无头 Edge 可执行文件路径（HTML/SVG/Markdown/CSV/TXT/Word/RTF 转 PDF 依赖） |
| `UPLOAD_DIR` | 系统临时目录下 `cups-mcp-uploads` | `POST /upload` 临时文件存储目录（建议用持久且仅本用户可读的目录） |
| `UPLOAD_TTL_MS` | `3600000`（1 小时） | 上传文件有效期的毫秒数，最小 `60000`（1 分钟）；过期自动清理 |

## 目录

```
server.mjs            MCP 网关单文件实现（零依赖；含本机文档/图片/PDF 处理管线）
deploy/install.sh     macOS 一键安装脚本（LaunchAgent）
```

## 安全提示

- `state.json` 含 cups-web API Key 明文与 token hash，已加入 `.gitignore`，请勿提交或外泄。
- `POST /upload` 与 MCP 共用 token 认证；上传文件仅存于 `UPLOAD_DIR`（目录 `0700`、文件 `0600`），默认 1 小时后自动清理。
- cups-web 仅监听 `127.0.0.1:1181`，不要直接暴露到公网。
- 对外务必使用 HTTPS，并妥善保管 MCP token。
