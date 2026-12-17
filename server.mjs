#!/usr/bin/env node
// cups-web MCP 网关：对外暴露 MCP (Streamable HTTP) 打印服务，其余请求透明反代到 cups-web。
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFile } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const PORT = Number(process.env.PORT || 1180);
const CUPSWEB_URL = (process.env.CUPSWEB_URL || 'http://127.0.0.1:1181').replace(/\/+$/, '');
const CUPSWEB = new URL(CUPSWEB_URL);
const STATE_FILE = process.env.STATE_FILE || path.join(path.dirname(fileURLToPath(import.meta.url)), 'state.json');
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || 'admin';
const MAX_FETCH_BYTES = 50 * 1024 * 1024;
const MAX_REQUEST_BYTES = 80 * 1024 * 1024;
const EDGE_BIN = '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge';
const SERVER_NAME = 'cups-print-mcp';
const SERVER_VERSION = '1.0.0';

function log(...a) {
  console.log(new Date().toISOString(), '[cups-mcp]', ...a);
}

// ---------------- state ----------------

function normalizeState(s) {
  return {
    cupsWebApiKey: typeof s.cupsWebApiKey === 'string' ? s.cupsWebApiKey : '',
    tokens: Array.isArray(s.tokens) ? s.tokens : [],
    sessions: s.sessions && typeof s.sessions === 'object' ? s.sessions : {},
  };
}

function loadState() {
  try {
    return normalizeState(JSON.parse(fs.readFileSync(STATE_FILE, 'utf8')));
  } catch {
    return normalizeState({});
  }
}

let state = loadState();

function saveState() {
  try {
    const tmp = STATE_FILE + '.tmp';
    fs.writeFileSync(tmp, JSON.stringify(state, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, STATE_FILE);
    fs.chmodSync(STATE_FILE, 0o600);
  } catch (e) {
    log('saveState failed:', e.message);
  }
}

const sha256hex = (s) => crypto.createHash('sha256').update(s).digest('hex');
const randomMcpToken = () => 'mcp_' + crypto.randomBytes(32).toString('base64url');

// ---------------- auth ----------------

function extractBearer(req) {
  const v = String(req.headers['authorization'] || '').trim();
  const m = /^Bearer\s+(.+)$/i.exec(v);
  if (m) return m[1].trim();
  return String(req.headers['x-mcp-token'] || '').trim();
}

function getSessionId(req) {
  return String(req.headers['mcp-session-id'] || '').trim();
}

function checkAuth(req) {
  const token = extractBearer(req);
  if (token) {
    const hash = sha256hex(token);
    const entry = state.tokens.find((t) => t.hash === hash);
    if (entry) {
      entry.lastUsedAt = new Date().toISOString();
      saveState();
      return { ok: true, via: 'token' };
    }
    return { ok: false, invalidToken: true };
  }
  const sid = getSessionId(req);
  if (sid && state.sessions[sid]?.authenticated) {
    return { ok: true, via: 'session', sid };
  }
  return { ok: false };
}

function getSetCookies(res) {
  if (typeof res.headers.getSetCookie === 'function') return res.headers.getSetCookie();
  const v = res.headers.get('set-cookie');
  return v ? [v] : [];
}

async function isBackendKeyValid(key) {
  if (!key) return false;
  try {
    const res = await fetch(CUPSWEB_URL + '/api/printers', {
      headers: { Authorization: `Bearer ${key}` },
      signal: AbortSignal.timeout(10000),
    });
    return res.ok;
  } catch {
    return false;
  }
}

async function createBackendApiKey(cookieHeader, csrfToken) {
  const res = await fetch(CUPSWEB_URL + '/api/api-keys', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Cookie: cookieHeader,
      'X-CSRF-Token': csrfToken,
    },
    body: JSON.stringify({ name: 'mcp-gateway', expiresInDays: 0 }),
    signal: AbortSignal.timeout(15000),
  });
  if (!res.ok) {
    const t = await res.text().catch(() => '');
    throw new Error(`创建后端凭据失败 (${res.status}) ${t.slice(0, 200)}`);
  }
  const data = await res.json();
  if (!data?.key) throw new Error('创建后端凭据失败：响应中没有 key');
  return data.key;
}

async function loginAndIssueToken(password, sessionId, label) {
  if (typeof password !== 'string' || password.length === 0) {
    throw new Error('缺少 password 参数');
  }
  const res = await fetch(CUPSWEB_URL + '/api/login', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ username: ADMIN_USERNAME, password }),
    signal: AbortSignal.timeout(15000),
  });
  if (res.status === 401) throw new Error('密码错误');
  if (res.status === 429) throw new Error('密码错误次数过多，请 15 分钟后再试');
  if (!res.ok) {
    const t = await res.text().catch(() => '');
    throw new Error(`登录验证失败 (${res.status}) ${t.slice(0, 200)}`);
  }

  const setCookies = getSetCookies(res);
  const pairs = [];
  let csrf = '';
  for (const sc of setCookies) {
    const pair = sc.split(';')[0].trim();
    if (!pair) continue;
    pairs.push(pair);
    const idx = pair.indexOf('=');
    if (idx > 0) {
      const k = pair.slice(0, idx).trim();
      const v = pair.slice(idx + 1).trim();
      if (k === 'csrf_token') csrf = decodeURIComponent(v);
    }
  }

  if (!(await isBackendKeyValid(state.cupsWebApiKey))) {
    state.cupsWebApiKey = await createBackendApiKey(pairs.join('; '), csrf);
    log('created cups-web api key for gateway');
  }

  const plain = randomMcpToken();
  state.tokens.push({
    hash: sha256hex(plain),
    label: typeof label === 'string' && label.trim() ? label.trim().slice(0, 64) : 'default',
    createdAt: new Date().toISOString(),
    lastUsedAt: '',
  });
  if (state.tokens.length > 50) state.tokens.splice(0, state.tokens.length - 50);

  if (sessionId) {
    state.sessions[sessionId] = {
      ...(state.sessions[sessionId] || {}),
      authenticated: true,
      authedAt: new Date().toISOString(),
    };
  }
  pruneSessions();
  saveState();
  return plain;
}

function pruneSessions() {
  const ids = Object.keys(state.sessions);
  if (ids.length <= 100) return;
  ids.sort((a, b) => String(state.sessions[a]?.createdAt || '').localeCompare(String(state.sessions[b]?.createdAt || '')));
  for (const id of ids.slice(0, ids.length - 100)) delete state.sessions[id];
}

// ---------------- cups-web API ----------------

async function cupsFetch(apiPath, opts = {}) {
  if (!state.cupsWebApiKey) {
    throw new Error('MCP 尚未初始化：请先调用 login 工具验证密码');
  }
  const headers = new Headers(opts.headers || {});
  headers.set('Authorization', `Bearer ${state.cupsWebApiKey}`);
  const res = await fetch(CUPSWEB_URL + apiPath, {
    method: opts.method || 'GET',
    headers,
    body: opts.body,
    signal: AbortSignal.timeout(opts.timeoutMs || 180000),
  });
  const ct = String(res.headers.get('content-type') || '');
  let data;
  if (ct.includes('application/json')) {
    const txt = await res.text();
    try {
      data = JSON.parse(txt);
    } catch {
      data = txt;
    }
  } else {
    data = await res.text();
  }
  if (!res.ok) {
    const msg = typeof data === 'string' ? data : data?.message || data?.error || JSON.stringify(data);
    const err = new Error(`cups-web 返回 ${res.status}: ${String(msg).slice(0, 400)}`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  return data;
}

function pickPrinterUri(p) {
  return p?.uri || p?.printerUri || p?.printer_uri || p?.deviceUri || '';
}
function pickPrinterName(p) {
  return p?.name || p?.printerName || p?.queue || '';
}

async function listPrintersRaw() {
  const data = await cupsFetch('/api/printers');
  if (Array.isArray(data)) return data;
  if (Array.isArray(data?.printers)) return data.printers;
  if (Array.isArray(data?.items)) return data.items;
  return [];
}

async function resolvePrinter(input) {
  const printers = await listPrintersRaw();
  if (printers.length === 0) throw new Error('未发现任何打印机');
  const norm = (s) => String(s || '').trim().toLowerCase();
  if (input !== undefined && input !== null && String(input).trim() !== '') {
    const q = norm(input);
    const exact = printers.find((p) => norm(pickPrinterUri(p)) === q || norm(pickPrinterName(p)) === q);
    const fuzzy =
      exact ||
      printers.find(
        (p) =>
          norm(pickPrinterUri(p)).endsWith('/' + q) ||
          norm(pickPrinterName(p)).includes(q) ||
          norm(pickPrinterUri(p)).includes(q)
      );
    if (!fuzzy) {
      throw new Error(
        `未找到打印机 "${input}"，可用打印机：${printers
          .map((p) => `${pickPrinterName(p)} (${pickPrinterUri(p)})`)
          .join('；')}`
      );
    }
    return { uri: pickPrinterUri(fuzzy), name: pickPrinterName(fuzzy), raw: fuzzy };
  }
  if (printers.length === 1) {
    return { uri: pickPrinterUri(printers[0]), name: pickPrinterName(printers[0]), raw: printers[0] };
  }
  throw new Error(
    `存在多台打印机，请用 printer 参数指定：${printers
      .map((p) => `${pickPrinterName(p)} (${pickPrinterUri(p)})`)
      .join('；')}`
  );
}

// ---------------- printing helpers ----------------

function appendPrintOptions(form, args) {
  const direct = [
    'copies',
    'sides',
    'orientation',
    'paper_size',
    'paper_type',
    'media_source',
    'print_scaling',
    'page_range',
    'page_set',
    'watermark_text',
    'number_up',
    'number_up_layout',
    'page_border',
    'name',
  ];
  for (const key of direct) {
    if (args[key] !== undefined && args[key] !== null && args[key] !== '') {
      form.append(key, String(args[key]));
    }
  }
  if (args.rotation !== undefined && args.rotation !== null && args.rotation !== '') {
    const rotation = Number(args.rotation);
    if (![0, 90, 180, 270].includes(rotation)) {
      throw new Error('rotation 仅支持 0、90、180、270（度）');
    }
    // 后端图片接口的字段名是 rotations（CSV，需与图片数量一致）；单图直接传一个角度
    form.append('rotations', String(rotation));
  }
  if (args.driver_options !== undefined && args.driver_options !== null) {
    const v = typeof args.driver_options === 'string' ? args.driver_options : JSON.stringify(args.driver_options);
    if (v) form.append('driver_options', v);
  }
  for (const boolKey of [
    'duplex',
    'color',
    'mirror',
    'allow_font_fallback',
    'invert',
    'compress_images',
    'photo_date_watermark',
  ]) {
    if (args[boolKey] !== undefined && args[boolKey] !== null) {
      form.append(boolKey, args[boolKey] ? 'true' : 'false');
    }
  }
}

async function submitPrint(printer, blob, filename, args) {
  const resolved = await resolvePrinter(printer);
  const form = new FormData();
  form.append('printer', resolved.uri);
  form.append('file', blob, filename);
  appendPrintOptions(form, args);
  const data = await cupsFetch('/api/print', { method: 'POST', body: form, timeoutMs: 300000 });
  return {
    ok: data?.ok ?? true,
    printer: resolved.name,
    printerUri: resolved.uri,
    filename,
    jobId: data?.jobId ?? null,
    pages: data?.pages ?? null,
    sides: data?.sides ?? null,
    isDuplex: data?.isDuplex ?? null,
    isColor: data?.isColor ?? null,
    copies: data?.copies ?? null,
    note: '任务已提交到打印队列（IPP 已接受，不代表已物理打印完成）。可用 list_jobs 查看进行中任务，用 list_print_history 查看历史记录。',
  };
}

const MIME_BY_EXT = {
  '.pdf': 'application/pdf',
  '.txt': 'text/plain',
  '.md': 'text/plain',
  '.csv': 'text/csv',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.gif': 'image/gif',
  '.webp': 'image/webp',
  '.bmp': 'image/bmp',
  '.heic': 'image/heic',
  '.heif': 'image/heif',
  '.tif': 'image/tiff',
  '.tiff': 'image/tiff',
  '.doc': 'application/msword',
  '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  '.xls': 'application/vnd.ms-excel',
  '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  '.ppt': 'application/vnd.ms-powerpoint',
  '.pptx': 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  '.ofd': 'application/ofd',
};

function mimeFromFilename(name, fallback = 'application/octet-stream') {
  const ext = path.extname(String(name || '')).toLowerCase();
  return MIME_BY_EXT[ext] || fallback;
}

function filenameFromUrl(u) {
  try {
    const p = new URL(u).pathname;
    const base = decodeURIComponent(path.basename(p));
    return base && base !== '/' ? base : '';
  } catch {
    return '';
  }
}

async function fetchUrlBuffer(url) {
  let u;
  try {
    u = new URL(url);
  } catch {
    throw new Error(`无效的 URL: ${url}`);
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') {
    throw new Error('仅支持 http/https URL');
  }
  const res = await fetch(u, {
    redirect: 'follow',
    headers: {
      'User-Agent': 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0 Safari/537.36',
      Accept: '*/*',
    },
    signal: AbortSignal.timeout(90000),
  });
  if (!res.ok) throw new Error(`下载失败 (${res.status})`);
  const len = Number(res.headers.get('content-length') || 0);
  if (len > MAX_FETCH_BYTES) throw new Error(`文件过大（${len} 字节），上限 ${MAX_FETCH_BYTES} 字节`);
  const buf = Buffer.from(await res.arrayBuffer());
  if (buf.length > MAX_FETCH_BYTES) throw new Error(`文件过大（${buf.length} 字节），上限 ${MAX_FETCH_BYTES} 字节`);
  return {
    buf,
    contentType: String(res.headers.get('content-type') || '').split(';')[0].trim().toLowerCase(),
    filename: filenameFromUrl(res.url || url),
  };
}

function htmlToPdfBuffer(url) {
  if (!fs.existsSync(EDGE_BIN)) {
    throw new Error('未找到 Microsoft Edge，无法将网页转为 PDF；请改用 print_file 提供 PDF 文件或链接');
  }
  return new Promise((resolve, reject) => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cups-mcp-'));
    const out = path.join(dir, 'page.pdf');
    const profile = path.join(dir, 'profile');
    const args = [
      '--headless=new',
      '--disable-gpu',
      '--no-sandbox',
      '--no-pdf-header-footer',
      `--user-data-dir=${profile}`,
      `--print-to-pdf=${out}`,
      '--virtual-time-budget=15000',
      url,
    ];
    execFile(EDGE_BIN, args, { timeout: 90000, maxBuffer: 1024 * 1024 }, (err) => {
      try {
        if (err) return reject(new Error('网页转 PDF 失败: ' + err.message));
        if (!fs.existsSync(out) || fs.statSync(out).size < 100) return reject(new Error('网页转 PDF 失败: 未生成文件'));
        resolve(fs.readFileSync(out));
      } catch (e) {
        reject(e);
      } finally {
        try {
          fs.rmSync(dir, { recursive: true, force: true });
        } catch {}
      }
    });
  });
}

function expandHome(p) {
  if (!p) return p;
  if (p === '~') return os.homedir();
  if (p.startsWith('~/')) return path.join(os.homedir(), p.slice(2));
  return p;
}

// ---------------- MCP tools ----------------

const printOptionProps = {
  copies: { type: 'integer', minimum: 1, description: '份数，默认 1' },
  duplex: { type: 'boolean', description: '是否双面打印；与 sides 二选一' },
  sides: {
    type: 'string',
    enum: ['one-sided', 'two-sided-long-edge', 'two-sided-short-edge'],
    description: '单双面及翻页方向，优先级高于 duplex',
  },
  color: { type: 'boolean', description: '是否彩色打印（默认 false，黑白）' },
  orientation: {
    type: 'string',
    enum: ['auto', 'portrait', 'landscape'],
    description:
      '页面方向，默认 auto。图片场景：单图且 auto 时按图片横竖自动选择页面方向；portrait/landscape 强制纵向/横向（纸张方向，不是旋转图片本身）',
  },
  paper_size: { type: 'string', description: '纸张/画布尺寸，如 A4、Letter、4x6、5inch 等（依打印机驱动支持）；不传使用打印机默认' },
  paper_type: { type: 'string', description: '纸张类型，如 plain、photo（照片纸）' },
  media_source: { type: 'string', description: '进纸来源/纸盒' },
  print_scaling: {
    type: 'string',
    description:
      '缩放方式：fit=完整适应纸张（保持比例，可能留白）；fill=铺满纸张（保持比例，超出部分裁切，图片会按内容区铺满且避免 CUPS 二次裁切）；auto/none=交给 CUPS 处理；也可传纯数字百分比字符串 "10"–"400"（如 "80" 表示 80%，不要带 %，100 为原尺寸；由后端用 Ghostscript 预缩放并居中，需安装在 cups-web 主机）',
  },
  rotation: {
    type: 'integer',
    enum: [0, 90, 180, 270],
    description: '仅图片：顺时针旋转角度（0=不旋转，90=顺时针 90°，180=倒置，270=顺时针 270°），默认 0',
  },
  invert: { type: 'boolean', description: '仅图片：是否反色（负片效果），默认 false' },
  compress_images: {
    type: 'boolean',
    description: '仅图片：打印前压缩图片（超大图按长边等比缩小并降低 JPEG 质量，减少处理与传输开销），默认 false',
  },
  photo_date_watermark: {
    type: 'boolean',
    description: '仅图片：是否在照片上打印拍摄日期水印（取 EXIF 拍摄日期，无日期则跳过），默认 false',
  },
  page_range: { type: 'string', description: '页码范围，如 "1-3,5"' },
  page_set: { type: 'string', enum: ['all', 'even', 'odd', 'even-reverse'], description: '奇偶页打印' },
  mirror: { type: 'boolean', description: '是否镜像打印' },
  number_up: { type: 'integer', enum: [1, 2, 4, 6, 9, 16], description: '每张纸打印 N 页' },
  page_border: { type: 'string', description: 'N-up 页边框' },
  watermark_text: { type: 'string', description: '文字水印' },
  allow_font_fallback: {
    type: 'boolean',
    description: '允许缺失字体回退。默认 false；若因缺少字体报错，可按需改为 true（排版可能变化）',
  },
};

const UPLOAD_GUIDE = `cups-web 打印服务完整指南（MCP）
入口：POST <MCP服务地址>/mcp（Streamable HTTP，JSON-RPC 2.0）
工具清单：login、auth_status、print_guide、list_printers、get_printer_status、get_printer_options、print_text、print_file、print_url、list_jobs、cancel_job、list_print_history、reprint

================================================================
【一、认证（首次使用必需）】
- 首次对接：调用 login(password="cups-web 管理员密码", label="可选备注") → 返回 mcp_ 开头的长期 token（只返回一次，请保存）。
- 之后每次请求在 HTTP 头带：Authorization: Bearer <token>（也兼容 X-MCP-Token: <token>）即可永久免密。
- login 成功后当前 MCP 会话立即免密；已认证时不要重复调用 login。可用 auth_status 查看是否已认证与可用打印机数量。
- 未认证时调用打印工具会返回错误，提示先 login 或配置 token。

================================================================
【二、推荐调用顺序（照做即可，避免多余尝试）】
1. 若未认证：login（只需一次）。
2. 只有一台打印机时 printer 可省略；有多台或不确定时先调用 list_printers 获取名称（name）与 URI，再在打印调用里原样传 printer（名称或 URI 均可，支持模糊匹配名称）。
3. 需要非默认纸张/纸张类型/纸盒时，调用 get_printer_options(printer) 查看驱动支持的具体取值（paper_size、paper_type、media_source 等）；用默认设置则无需调用。
4. 调用 print_text / print_file / print_url 提交打印。
5. 返回 ok、jobId、printer、filename、pages、sides、isColor、copies。jobId 只代表已进入打印队列（IPP 已接受），不代表已物理打印完成。
6. 查询进度用 list_jobs（排队/打印中）或 list_print_history（历史，含状态）；取消用 cancel_job(job_id + printer 或 printer_uri)。
提示：所有参数都有默认值，只传需要的参数；不要传空字符串或 null。

================================================================
【三、按内容类型选择工具（速查表）】
- 纯文字（便签、小票、临时文本）→ print_text：文字直接放 text，不需要上传文件。
- 文件（PDF、Office、TXT/MD/CSV、OFD、图片）→ print_file：url / content_base64 / file_path 三选一（必须且只能传一个）。
- 网页或网络链接 → print_url：HTML 会自动用本机无头 Edge 转 PDF；文件直链直接打印。
- 重打历史文件 → reprint：传 record_id，无需重新上传。
- 图片：统一建议用 print_file（可用 url 方案并配图片参数）；每页多图排版（per_page）MCP 不支持，见图片章节。

================================================================
【四、print_file 的三种上传方案（文档/文件/图片通用）】
三种方案必须且只能提供一种：
1) url（http/https 公网可访问的文件直链）
   - 网关在服务端下载后提交；单文件 ≤50MB，下载超时 90 秒。
   - 文件名/类型优先取响应 Content-Type、Content-Disposition 或 URL 路径；若 URL 无扩展名且响应头无法判断类型，请同时传 filename（含扩展名）。
   - 需要登录、临时签名、仅内网/localhost 可访问的地址会失败；改用 content_base64 或 file_path。
   - 重要：url 方案不会把 HTML 网页转成 PDF！打印网页请用 print_url。
2) content_base64（文件字节的 base64 字符串）
   - 必须同时提供 filename 且带正确扩展名（如 "report.pdf"、"photo.jpg"）；支持 data URL 前缀（data:application/pdf;base64,....）。
   - 解码后单文件 ≤50MB；整个 MCP HTTP 请求体 ≤80MB（base64 体积约为原文件 1.33 倍，请留余量）。
   - 适合：Agent 本地有文件、既没有公网链接、也无法访问网关文件系统时。
   - 编码命令（任一）：
     macOS/Linux：python3 -c "import base64,sys; print(base64.b64encode(open(sys.argv[1],'rb').read()).decode())" photo.jpg
     macOS：base64 -i photo.jpg（可能带换行，建议用上面的 python 命令）
3) file_path（网关所在机器的本机文件路径）
   - 支持 ~ 展开（如 "~/Documents/a.pdf"）；单文件 ≤50MB；必须是已存在的普通文件，否则报“文件不存在”。
   - 文件名默认取 basename。仅当 Agent 与网关同机或共享文件系统时可用；否则请用 content_base64 或 url（不要猜路径）。
类型判定与支持列表：
- 优先按响应 Content-Type，其次按 filename 扩展名映射 MIME。
- 支持扩展名：.pdf .txt .md .csv .png .jpg .jpeg .gif .webp .bmp .heic .heif .tif .tiff .doc .docx .xls .xlsx .ppt .pptx .ofd
- 务必保留正确扩展名；Office 文档由 cups-web 转换，损坏/加密/需要密码的文档可能转换失败（建议本地导出 PDF 后用 print_file 打印）。
限制：单文件 ≤50MB；MCP 请求体 ≤80MB；打印提交超时 300 秒；每次只打印一个文件。

================================================================
【五、图片打印与图片处理（重点）】
5.1 处理流程
- print_file 每次提交一张图片（支持 .png .jpg .jpeg .gif .webp .bmp .heic .heif .tif .tiff；三种上传方案同第四章）。
- 图片会先由 cups-web 按参数渲染成 PDF（计算方向、纸张、缩放、旋转等），再交给 CUPS 打印。
- 重要默认值：color 默认 false（黑白）！打印彩色照片/彩色图必须显式传 color=true。
- 多张图片请逐张调用 print_file（可分别设置参数）；每页多图排版（per_page=2/4/6/9）需要一次提交多张，MCP 不支持，可在 cups-web 网页端提交，或对历史多图照片记录用 reprint 覆盖 per_page。

5.2 服务端支持的图片处理参数（能直接满足的优先用这些，不要本地重复处理）
参数            取值                              默认      作用
rotation        0 / 90 / 180 / 270（整数，度）      0         旋转图片内容，顺时针：90=向右转 90°，180=倒置，270=顺时针 270°；仅支持 90° 整数倍。只支持 0/90/180/270，其他值报错
orientation     auto / portrait / landscape        auto      页面/纸张方向（不是旋转图片本身）：auto 时单图按图片横竖自动选横/纵向；portrait=纵向；landscape=横向
paper_size      A4 / Letter / 4x6 / 5inch 等     打印机默认 纸张/画布尺寸，取值依驱动支持（先 get_printer_options 确认）
paper_type      plain / photo 等                  打印机默认 纸张类型；照片纸可传 photo（依驱动支持）
media_source    纸盒/进纸来源名                    打印机默认 仅在需要指定纸盒时传
print_scaling   fit / fill / auto / none / "10"–"400"  默认   缩放方式，详见 5.3
invert          true / false                      false     反色（负片）
compress_images true / false                      false     打印前压缩图片（大图按长边等比缩小并降低 JPEG 质量）
photo_date_watermark true / false                 false     在照片上打印拍摄日期水印（取 EXIF 日期，无日期则跳过）
copies          整数 ≥1                           1         份数
color           true / false                      false     是否彩色（默认黑白，彩色务必 true）
watermark_text  任意文字                            无        文字水印（生成 PDF 后叠加；图片排版后也是 PDF）
rotation 与 orientation 的区别：rotation 转图片内容；orientation 选纸张/画布横竖，两者独立，可同时使用。

5.3 print_scaling 缩放详解
- fit：完整显示整张图片，保持比例，不裁切，四周可能留白（想完整看到整张图时用）。
- fill：等比放大铺满纸张/内容区，保持比例，超出部分会被裁切（类似手机“铺满”）；cups-web 会标记该布局，避免 CUPS 二次裁切；是否真正无边距取决于打印机驱动与纸张支持。
- auto / none / 不传：交给 CUPS/驱动按默认策略处理（各驱动可能不同，不适合精确控制时改用 fit/fill/百分比）。
- 纯数字百分比：字符串形式，范围 10–400 的整数，如 "80" 表示 80%，"100" 为原尺寸，不要带 %（传 "80%" 不会生效）。后端用 Ghostscript 将生成的 PDF 内容按百分比缩放并居中（页面尺寸不变），需要 cups-web 主机安装 gs；范围外或 gs 未安装时会忽略并回退默认。图片先生成 PDF，因此也支持百分比缩放。

5.4 常见图片打印需求 → 参数配方
- 照片完整打印不裁切：print_scaling="fit"（可选 paper_size、orientation="auto"）。
- 6 寸照片无边距铺满：paper_size="4x6", paper_type="photo", print_scaling="fill", color=true（orientation 可 auto 或显式指定；无边距取决于驱动/纸张）。
- 照片方向横着出来了：用 rotation=90（或 270）旋转图片内容；若整页横竖不对，再调 orientation="landscape"/"portrait"。两者不要混淆。
- 手机照片 EXIF 方向异常（本地查看正常但打印方向不对）：先在本地按 EXIF 摆正（见 5.5），再按需传 rotation（不要既本地旋转又传同样的 rotation，否则会转两次）。
- 要求缩小到 80%：print_scaling="80"（字符串、纯数字、不带 %）。
- 黑白/彩色：默认黑白；彩色照片传 color=true。
- 负片效果：invert=true。
- 超大照片打印慢/上传慢：compress_images=true，或本地先缩小/压缩（见 5.5）。
- 需要打印拍摄日期：photo_date_watermark=true（EXIF 有 DateTaken 时生效）。
- 需要多图拼版每页 2/4/6/9 张：MCP print_file 不支持（每次一张），请本地拼成一张图打印，或使用 cups-web 网页端。

5.5 本地预处理（服务端不支持的图片处理，或为了减小上传体积）
适用场景：任意角度旋转/校正、精确裁剪/改宽高比、格式转换（如 HEIC/WebP 转 JPEG）、按目标体积压缩、调整色彩/灰度/亮度、拼接多图、自定义水印/文字、去除或归一化 EXIF 方向。
原则：同一变换只在本地或服务端做一次；本地处理后的文件用正确的扩展名和 MIME 提交（print_file 的 filename 必须带扩展名）；处理完成后直接用 print_file 上传（file_path / content_base64 / url 视所在环境选择）。
常用命令（按本机可用工具任选其一）：
A) macOS 自带 sips（无需安装）：
   顺时针旋转 90°：sips -r 90 photo.jpg --out photo-rot.jpg
   按最长边等比缩小到 ≤2000px：sips -Z 2000 photo.jpg --out photo-small.jpg
   居中裁剪为 宽1200×高1800：sips -c 1800 1200 photo.jpg --out photo-crop.jpg   （-c 顺序为 高 宽）
   HEIC 转 JPEG：sips -s format jpeg photo.heic --out photo.jpg
   JPEG 质量 80 压缩：sips -s format jpeg -s formatOptions 80 photo.jpg --out photo-q80.jpg
B) ImageMagick（v7 用 magick；v6 用 convert）：
   按 EXIF 自动摆正：magick photo.jpg -auto-orient photo-fixed.jpg
   顺时针旋转 90°：magick photo.jpg -rotate 90 photo-rot.jpg
   等比缩小到最长边 ≤2000（不放大）：magick photo.jpg -resize "2000x2000>" photo-small.jpg
   4x6@300dpi 铺满居中裁切（竖图 1200×1800）：magick photo.jpg -auto-orient -resize "1200x1800^" -gravity center -extent 1200x1800 photo-4x6.jpg
   压缩质量 82：magick photo.jpg -quality 82 photo-q82.jpg
C) Python Pillow：
   from PIL import Image, ImageOps
   img = ImageOps.exif_transpose(Image.open("photo.jpg"))   # 按 EXIF 摆正
   img = img.rotate(-90, expand=True)                       # Pillow 正角度为逆时针；-90 即顺时针 90°
   img.thumbnail((2000, 2000))                              # 等比缩小到最长边 ≤2000，不放大
   img.convert("RGB").save("photo-out.jpg", quality=85)
   居中裁切铺满 1200×1800：ImageOps.fit(img, (1200, 1800), method=Image.Resampling.LANCZOS).save("photo-4x6.jpg", quality=88)
D) 生成 base64（用于 content_base64 方案）：
   python3 -c "import base64,sys; print(base64.b64encode(open(sys.argv[1],'rb').read()).decode())" photo.jpg
注意：base64 会增大约 33% 体积，单文件仍受 50MB、请求体受 80MB 限制；超大图片先本地缩小/压缩或改用 url/file_path。

================================================================
【六、print_text（纯文本）】
- 必填：text（非空字符串，支持多行、UTF-8）。filename 可选（默认 print-text-<时间戳>.txt）。
- 无需上传文件；网关生成 UTF-8 文本文件后提交打印。适合便签、小票、临时文字。
- 支持通用打印参数（copies、color、duplex/sides、paper_size、orientation 等）。

================================================================
【七、print_url（网页与网络链接）】
- 必填：url（http/https）。网关先请求判定类型：
  * 网页（Content-Type 为 text/html 或 application/xhtml+xml，或扩展名 .html/.htm，或无法判定）→ 网关在本机用无头 Microsoft Edge 渲染为 PDF（超时 90 秒，输出 "<网页名>.pdf"）后打印。要求网关主机已装 Edge；需要登录、验证码、强交互或依赖登录态的页面可能失败；失败时请改用 PDF 直链或 print_file。
  * PDF/图片/Office/文本等文件直链 → 直接按原类型提交（Office 由 cups-web 转换）。
- 限制：单文件 ≤50MB，下载超时 90 秒；HTML 渲染 90 秒。print_url 也支持通用参数；图片直链建议用 print_file 的 url 方案以便明确图片参数。
- 注意：print_file 的 url 方案不会转 HTML；打印网页请用 print_url。

================================================================
【八、通用打印参数（print_text / print_file / print_url 均可用，未传用默认）】
copies              整数 ≥1，默认 1（份数）
color               true/false，默认 false（黑白）；彩色务必 true
sides               one-sided / two-sided-long-edge / two-sided-short-edge（单面 / 双面长边翻页 / 双面短边翻页）
duplex              true/false；与 sides 同时传时 sides 优先
orientation         auto（默认）/ portrait（纵向）/ landscape（横向）
paper_size          纸张尺寸，如 A4、Letter；依驱动支持，先 get_printer_options 查可用值
paper_type          纸张类型，如 plain、photo（依驱动支持）
media_source        进纸来源/纸盒（依驱动支持）
print_scaling       fit / fill / auto / none 或 10–400 纯数字字符串（见 5.3）
rotation            仅图片：0/90/180/270 顺时针旋转（见 5.2）
invert              仅图片：反色
compress_images     仅图片：打印前压缩
photo_date_watermark 仅图片：EXIF 拍摄日期水印
page_range          页码范围，如 "1-3,5"（多页文档）
page_set            all（默认）/ even / odd / even-reverse（奇偶页）
mirror              true/false（镜像），默认 false
number_up           每张纸打印 N 页：1/2/4/6/9/16，默认 1
page_border         N-up 页边框（仅 N-up 时生效）
watermark_text      文字水印（生成 PDF 后叠加）
allow_font_fallback true/false，默认 false；文档转换因缺字体失败时可改 true（排版可能变化）

================================================================
【九、reprint（重打历史记录）】
- 必填：record_id（来自 list_print_history 返回的 records[].id）。
- MCP 会先读取原记录快照，自动沿用原记录的全部参数（打印机、份数、单双面、彩色、方向、纸张/纸张类型/纸盒、缩放、页码范围、水印、N-up、图片排版等），再叠加本次显式传入的参数；只需传要修改的项。返回里的 appliedOptions 是最终生效参数。
- printer 可选：不传沿用原记录的打印机；传了则改用指定打印机（换打印机时不会沿用原驱动的 driverOptions）。
- 可覆盖：printer、copies、sides/duplex、color、orientation、paper_size、paper_type、media_source、print_scaling、page_range、page_set、mirror、watermark_text、number_up、page_border。
- 图片记录额外可覆盖：compress_images、invert、per_page（每页 1/2/4/6/9 张）、photo_date_watermark；多图照片记录也可用 reprint 调整 per_page。图片的 rotation 旋转角度沿用原记录，不能通过 reprint 修改（要改旋转请重新用 print_file 上传原图）。
- 无需重新上传文件；如果原文件已被清理，重打会失败，需重新上传打印。返回的 jobId 含义同普通打印。

================================================================
【十、任务查询与管理】
- list_printers：返回可用打印机（名称、URI、状态等）。多台打印机时必须在打印调用中传 printer。
- get_printer_status：不传 printer 返回全部；传 printer 返回该打印机实时状态/能力。
- get_printer_options(printer)：返回驱动可选项（纸张尺寸/类型/纸盒等），用于确定 paper_size/paper_type/media_source 的合法取值。
- list_jobs：当前未完成（排队/打印中/卡住）的任务。
- cancel_job(job_id, printer 或 printer_uri)：取消未完成任务；参数来自 list_jobs。
- list_print_history(limit=10, start="YYYY-MM-DD", end="YYYY-MM-DD")：历史记录（倒序，limit 1–100）。

================================================================
【十一、常见错误与排查】
- “尚未认证”/“token 无效”：先 login 获取 token，并在请求头带 Authorization: Bearer <token>；token 无效则重新 login。
- “存在多台打印机，请用 printer 参数指定”：错误信息里会列出可用名称与 URI，任选一个原样传给 printer。
- “请提供 url、content_base64、file_path 三者之一（且只能一个）”：三种方案恰好传一个；content_base64 必须带 filename。
- “使用 content_base64 时必须提供 filename 参数且带扩展名”：补 filename（如 photo.jpg / report.pdf）。
- “文件不存在”：file_path 必须是网关所在机器上存在的路径；跨机器请改用 content_base64 或 url。
- “文件过大”：单文件 50MB / 请求体 80MB 限制；先本地压缩/缩小图片或导出更小的 PDF。
- 打印网页却得到源码/失败：用 print_url，不要用 print_file 的 url 方案；需登录页面改用 PDF 或 print_file。
- 图片方向不对：rotation 转图片内容（0/90/180/270 顺时针）；orientation 选页面横竖；先确认是否 EXIF 方向问题。
- 图片打印成黑白：color 默认 false，传 color=true。
- 缩放没生效/报错：百分比必须是不带 % 的 10–400 整数且为字符串（如 "80"）；fit/fill/auto/none 为小写英文。
- 图片被裁切：fill 会铺满裁切，想要完整图用 fit。
- “rotation 仅支持 0、90、180、270”：传其他角度会报错；任意角度请本地预处理后再上传。
- 文档转换失败/缺字体：检查文件是否损坏/加密；导出为 PDF 后打印；或 allow_font_fallback=true。
- 返回 jobId 但没出纸：jobId 仅代表已入队；用 list_jobs 看是否卡住、缺纸/离线（get_printer_status），必要时 cancel_job。
- reprint 找不到 record_id：先用 list_print_history 查询；注意记录分页/日期过滤。`;



const TOOLS = [
  {
    name: 'login',
    description:
      '首次对接时验证打印系统密码。验证成功后返回一个长期有效的 token（只显示一次），并让当前 MCP 会话免密；后续请求在 HTTP 头带 Authorization: Bearer <token> 即可永久免密。已认证时无需重复调用。',
    inputSchema: {
      type: 'object',
      properties: {
        password: { type: 'string', description: '打印系统（cups-web 管理员账号）的密码' },
        label: { type: 'string', description: '可选，给该 token 的备注名' },
      },
      required: ['password'],
    },
  },
  {
    name: 'auth_status',
    description: '查看当前 MCP 连接是否已经通过认证，以及认证方式和可用打印机数量。',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'print_guide',
    description:
      '获取完整打印指南（首次使用或不确定时强烈建议先调用）：认证方式、推荐调用顺序、按内容类型选择工具、print_file 三种上传方案（url / content_base64 / file_path）规则与限制、图片打印全部参数（rotation / orientation / paper_size / print_scaling / invert / compress_images / photo_date_watermark）与常见需求参数配方、本地图片预处理明确命令（macOS sips / ImageMagick / Pillow / 生成 base64）、通用参数默认值、reprint 行为、常见错误与排查。',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'list_printers',
    description:
      '列出本机可用打印机（名称、URI、状态等）。只有一台打印机时打印工具可省略 printer；有多台或不确定时先调用它，再把名称或 URI 原样传给 printer（支持模糊匹配名称）。',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'get_printer_status',
    description:
      '查询打印机实时状态与能力（在线/离线、排队任务数、纸张/缺纸等）。不传 printer 返回所有打印机；传 printer 只查该打印机（名称或 URI）。任务卡住或打印异常时调用。',
    inputSchema: {
      type: 'object',
      properties: {
        printer: { type: 'string', description: '打印机名称或 URI；不传则返回所有打印机的状态' },
      },
    },
  },
  {
    name: 'get_printer_options',
    description:
      '查询指定打印机驱动支持的选项（纸张尺寸 paper_size、纸张类型 paper_type、纸盒 media_source 等合法取值）。需要非默认纸张/纸张类型/纸盒或不确定合法取值时先调用它，再把取值传给打印工具的对应参数。',
    inputSchema: {
      type: 'object',
      properties: {
        printer: { type: 'string', description: '打印机名称或 URI' },
      },
      required: ['printer'],
    },
  },
  {
    name: 'print_text',
    description:
      '打印纯文本（无需上传文件）：text 直接放要打印的内容（支持多行 UTF-8），网关生成 UTF-8 TXT 后提交打印；filename 可选（默认 print-text-<时间戳>.txt）。适合便签、小票、临时内容。支持全部通用打印参数；注意 color 默认 false（黑白），如需彩色请传 color=true。',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: '要打印的文本内容（可直接传多行文本，非空）' },
        printer: { type: 'string', description: '打印机名称或 URI；不传且只有一台打印机时自动使用该打印机' },
        filename: { type: 'string', description: '可选，显示在打印历史中的文件名，默认 print-text-<时间戳>.txt' },
        ...printOptionProps,
      },
      required: ['text'],
    },
  },
  {
    name: 'print_file',
    description:
      '打印单个文件（PDF、Office doc/docx/xls/xlsx/ppt/pptx、图片 png/jpg/jpeg/gif/webp/bmp/heic/heif/tif/tiff、TXT/MD/CSV、OFD）。上传方案三选一（必须且只能给一个）：① url=公网可访问的文件直链，网关服务端下载（≤50MB，超时90s；不会把 HTML 转 PDF，网页请用 print_url）；② content_base64=文件字节 base64，必须同时给 filename（含扩展名，可带 data URL 前缀；解码后≤50MB，HTTP 请求体≤80MB）；③ file_path=网关所在机器的本机路径（支持 ~，仅 Agent 与网关同机/可访问该文件系统时可用，≤50MB）。图片同样走这三种方案，每次一张。图片参数：rotation=0/90/180/270（顺时针旋转图片内容）、orientation=auto/portrait/landscape（页面方向，auto 按单图横竖自动）、paper_size（A4/4x6 等）、print_scaling=fit（完整留白）/fill（铺满裁切）/auto/none/纯数字百分比 "10"–"400"（如 "80"，不要带 %，100 为原尺寸）、invert（反色）、compress_images（打印前压缩）、photo_date_watermark（EXIF 日期水印）；color 默认 false（黑白），彩色照片务必 color=true。多张图片请逐张调用。服务端不支持的图片处理（任意角度旋转、裁剪、格式转换、精确压缩等）可在本地预处理后上传，具体命令与需求配方见 print_guide 第五章。',
    inputSchema: {
      type: 'object',
      properties: {
        url: {
          type: 'string',
          description: '方案①：文件直链（http/https），网关服务端下载后打印（≤50MB，90s 超时；不适用于 HTML 网页）',
        },
        content_base64: {
          type: 'string',
          description:
            '方案②：文件字节的 base64（可带 data:...;base64, 前缀）；使用本方案必须同时提供 filename（含正确扩展名），解码后 ≤50MB',
        },
        file_path: {
          type: 'string',
          description: '方案③：网关所在机器的本机文件路径（支持 ~）；仅同机/可直接访问该文件系统时可用，≤50MB',
        },
        filename: {
          type: 'string',
          description:
            '文件名，用于判定类型和显示在历史中。content_base64 方案必填且必须带正确扩展名（如 report.pdf、photo.jpg）；url/file_path 方案可省略',
        },
        printer: { type: 'string', description: '打印机名称或 URI；不传且只有一台打印机时自动使用该打印机' },
        ...printOptionProps,
      },
    },
  },
  {
    name: 'print_url',
    description:
      '打印一个网页或网络链接（上传方案：URL）。网关先请求该 URL 判断类型：HTML 网页（Content-Type text/html/xhtml、扩展名 .html/.htm 或无法判定）会自动用网关本机的无头 Microsoft Edge 渲染为 PDF 再打印（超时 90s，需要网页可公开访问；需登录/强交互页面可能失败，失败改用 PDF 直链或 print_file）；PDF/图片/Office/文本等文件直链则直接按原类型提交（Office 由 cups-web 转换）。单文件 ≤50MB，下载超时 90s。支持全部通用打印参数（color 默认 false 黑白）。若链接实际是文件且想跳过 HTML 检测，也可用 print_file 的 url 方案。',
    inputSchema: {
      type: 'object',
      properties: {
        url: { type: 'string', description: '网页或文件直链（http/https，≤50MB）' },
        printer: { type: 'string', description: '打印机名称或 URI；不传且只有一台打印机时自动使用该打印机' },
        ...printOptionProps,
      },
      required: ['url'],
    },
  },
  {
    name: 'list_jobs',
    description:
      '查看 CUPS 中当前未完成（排队/打印中/卡住）的打印任务。返回任务 id、状态、printerUri 等；打印返回 jobId 只代表已入队，可在这里查看进度，必要时用 cancel_job 取消。',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'cancel_job',
    description:
      '取消一个未完成的打印任务。job_id 来自 list_jobs 的 id/jobId；printer_uri 来自 list_jobs 的 printerUri（推荐）或 printer 传打印机名称/URI（二者给一个即可）。',
    inputSchema: {
      type: 'object',
      properties: {
        job_id: { type: 'integer', description: '任务 ID（来自 list_jobs 的 id / jobId）' },
        printer: { type: 'string', description: '打印机名称或 URI（与 printer_uri 二选一）' },
        printer_uri: { type: 'string', description: '打印机 URI（来自 list_jobs 的 printerUri，推荐）' },
      },
      required: ['job_id'],
    },
  },
  {
    name: 'list_print_history',
    description:
      '查看打印历史记录（按时间倒序，limit 1–100 默认 10，start/end 为 YYYY-MM-DD）。每条记录返回完整参数快照：打印机、状态、份数、单双面、彩色、方向、纸张/纸张类型/纸盒、缩放、水印、N-up；图片记录还包含 photoSources（含 rotation）、imagesPerPage、invert、compressImages、photoDateWatermark、hasRenderedPDF。可用于确认打印结果或挑选 id 进行 reprint。',
    inputSchema: {
      type: 'object',
      properties: {
        limit: { type: 'integer', minimum: 1, maximum: 100, description: '返回条数，默认 10' },
        start: { type: 'string', description: '起始日期 YYYY-MM-DD（可选）' },
        end: { type: 'string', description: '结束日期 YYYY-MM-DD（可选）' },
      },
    },
  },
  {
    name: 'reprint',
    description:
      '按历史记录重打，无需重新上传文件。MCP 会自动读取原记录并沿用其全部参数（打印机、份数、单双面、彩色、方向、纸张/纸张类型/纸盒、缩放、页码范围、水印、N-up、图片排版等），只需传要覆盖的参数；返回 appliedOptions 为最终生效参数。record_id 来自 list_print_history；printer 不传沿用原记录。图片记录还可覆盖 compress_images、invert、per_page（每页 1/2/4/6/9 张）、photo_date_watermark；图片旋转角度沿用原记录，不能通过 reprint 修改（需改旋转请用 print_file 重新上传原图）。',
    inputSchema: {
      type: 'object',
      properties: {
        record_id: { type: 'integer', description: '历史记录 ID（来自 list_print_history 的 records[].id）' },
        printer: { type: 'string', description: '打印机名称或 URI；不传沿用原记录打印机' },
        copies: { type: 'integer', minimum: 1, description: '份数；默认沿用原记录' },
        duplex: { type: 'boolean', description: '是否双面；默认沿用原记录。只传 duplex=true 时按长边翻页双面处理；与 sides 同时传时 sides 优先' },
        sides: {
          type: 'string',
          enum: ['one-sided', 'two-sided-long-edge', 'two-sided-short-edge'],
          description: '单双面及翻页方向；默认沿用原记录',
        },
        color: { type: 'boolean', description: '是否彩色；默认沿用原记录（原记录 isColor）' },
        orientation: {
          type: 'string',
          enum: ['auto', 'portrait', 'landscape'],
          description: '页面方向；默认沿用原记录',
        },
        paper_size: { type: 'string', description: '纸张尺寸（如 A4、4x6）；默认沿用原记录' },
        paper_type: { type: 'string', description: '纸张类型（如 plain、photo）；默认沿用原记录' },
        media_source: { type: 'string', description: '进纸来源/纸盒；默认沿用原记录' },
        print_scaling: {
          type: 'string',
          description: '缩放方式：fit/fill/auto/none 或 10–400 纯数字百分比（如 "80"，可带或不带 %）；默认沿用原记录',
        },
        page_range: { type: 'string', description: '页码范围（如 "1-3,5"）；默认沿用原记录' },
        page_set: {
          type: 'string',
          enum: ['all', 'even', 'odd', 'even-reverse'],
          description: '奇偶页打印；默认沿用原记录',
        },
        mirror: { type: 'boolean', description: '是否镜像打印；默认沿用原记录' },
        watermark_text: { type: 'string', description: '文字水印；默认沿用原记录' },
        number_up: { type: 'integer', enum: [1, 2, 4, 6, 9, 16], description: '每张纸打印 N 页；默认沿用原记录' },
        page_border: { type: 'string', description: 'N-up 页边框；默认沿用原记录' },
        compress_images: { type: 'boolean', description: '仅图片记录：是否打印前压缩图片；默认沿用原记录' },
        invert: { type: 'boolean', description: '仅图片记录：是否反色；默认沿用原记录' },
        per_page: {
          type: 'integer',
          enum: [1, 2, 4, 6, 9],
          description: '仅图片记录：每页照片张数（多图排版）；默认沿用原记录',
        },
        photo_date_watermark: {
          type: 'boolean',
          description: '仅图片记录：是否打印 EXIF 拍摄日期水印；默认沿用原记录',
        },
      },
      required: ['record_id'],
    },
  },
];

function toolText(data, isError = false) {
  const text = typeof data === 'string' ? data : JSON.stringify(data, null, 2);
  return isError ? { content: [{ type: 'text', text }], isError: true } : { content: [{ type: 'text', text }] };
}

const REPRINT_FIELD_MAP = {
  printer: 'printer',
  copies: 'copies',
  sides: 'sides',
  duplex: 'duplex',
  color: 'color',
  orientation: 'orientation',
  paper_size: 'paperSize',
  paper_type: 'paperType',
  media_source: 'mediaSource',
  print_scaling: 'printScaling',
  page_range: 'pageRange',
  page_set: 'pageSet',
  mirror: 'mirror',
  watermark_text: 'watermarkText',
  number_up: 'numberUp',
  page_border: 'pageBorder',
  compress_images: 'compressImages',
  invert: 'invert',
  per_page: 'imagesPerPage',
  photo_date_watermark: 'photoDateWatermark',
};

async function callTool(name, args, authCtx, req) {
  switch (name) {
    case 'login': {
      const token = await loginAndIssueToken(args.password, getSessionId(req), args.label);
      return {
        ok: true,
        token,
        message:
          '密码验证成功。请妥善保存此 token（仅显示这一次）。当前 MCP 会话已标记为已认证；后续可在 MCP 请求头携带 Authorization: Bearer <token> 实现永久免密，否则重新调用 login 即可。',
      };
    }
    case 'auth_status': {
      const printers = authCtx.ok && state.cupsWebApiKey ? await listPrintersRaw() : [];
      return {
        authenticated: Boolean(authCtx.ok),
        via: authCtx.via || null,
        hasBackendCredential: Boolean(state.cupsWebApiKey),
        printerCount: printers.length,
        printers: printers.map((p) => ({ name: pickPrinterName(p), uri: pickPrinterUri(p) })),
      };
    }
    case 'list_printers': {
      const printers = await listPrintersRaw();
      return { count: printers.length, printers };
    }
    case 'get_printer_status': {
      if (args.printer) {
        const p = await resolvePrinter(args.printer);
        const info = await cupsFetch('/api/printer-info?uri=' + encodeURIComponent(p.uri));
        return { printer: p.name, uri: p.uri, info };
      }
      const printers = await listPrintersRaw();
      const out = [];
      for (const raw of printers) {
        const uri = pickPrinterUri(raw);
        const name = pickPrinterName(raw);
        try {
          const info = await cupsFetch('/api/printer-info?uri=' + encodeURIComponent(uri));
          out.push({ printer: name, uri, info });
        } catch (e) {
          out.push({ printer: name, uri, error: e.message });
        }
      }
      return { count: out.length, status: out };
    }
    case 'get_printer_options': {
      const p = await resolvePrinter(args.printer);
      const data = await cupsFetch('/api/printer-options?uri=' + encodeURIComponent(p.uri));
      return { printer: p.name, uri: p.uri, options: data };
    }
    case 'print_guide': {
      return UPLOAD_GUIDE;
    }
    case 'print_text': {
      const { text, filename } = args;
      if (typeof text !== 'string' || text.length === 0) throw new Error('缺少 text 参数');
      const fname = filename || `print-text-${Date.now()}.txt`;
      const blob = new Blob([text], { type: 'text/plain;charset=utf-8' });
      return submitPrint(args.printer, blob, fname, args);
    }
    case 'print_file': {
      const hasUrl = typeof args.url === 'string' && args.url.trim();
      const hasB64 = typeof args.content_base64 === 'string' && args.content_base64.trim();
      const hasPath = typeof args.file_path === 'string' && args.file_path.trim();
      const sources = [hasUrl, hasB64, hasPath].filter(Boolean).length;
      if (sources !== 1) throw new Error('请提供 url、content_base64、file_path 三者之一（且只能一个）');
      let buf;
      let filename = typeof args.filename === 'string' && args.filename.trim() ? args.filename.trim() : '';
      let mime = '';
      if (hasUrl) {
        const f = await fetchUrlBuffer(args.url.trim());
        buf = f.buf;
        mime = f.contentType || '';
        if (!filename) filename = f.filename || `file-${Date.now()}`;
      } else if (hasB64) {
        let b64 = args.content_base64.trim();
        const m = /^data:[^;]*;base64,(.*)$/s.exec(b64);
        if (m) b64 = m[1];
        buf = Buffer.from(b64, 'base64');
        if (buf.length === 0) throw new Error('content_base64 解码为空');
        if (!filename)
          throw new Error(
            '使用 content_base64 时必须提供 filename 参数且带扩展名（如 "report.pdf"、"photo.jpg"），否则无法判定文件类型；可调用 print_guide 查看各类型上传方案'
          );
      } else {
        const p = expandHome(args.file_path.trim());
        if (!fs.existsSync(p) || !fs.statSync(p).isFile()) throw new Error(`文件不存在: ${p}`);
        const st = fs.statSync(p);
        if (st.size > MAX_FETCH_BYTES) throw new Error(`文件过大（${st.size} 字节），上限 ${MAX_FETCH_BYTES} 字节`);
        buf = fs.readFileSync(p);
        if (!filename) filename = path.basename(p);
      }
      if (buf.length > MAX_FETCH_BYTES) throw new Error(`文件过大，上限 ${MAX_FETCH_BYTES} 字节`);
      if (!mime || mime === 'application/octet-stream') mime = mimeFromFilename(filename, mime || 'application/octet-stream');
      const blob = new Blob([buf], { type: mime });
      return submitPrint(args.printer, blob, filename, args);
    }
    case 'print_url': {
      const url = String(args.url || '').trim();
      if (!/^https?:\/\//i.test(url)) throw new Error('请提供合法的 http/https URL');
      const f = await fetchUrlBuffer(url);
      const ext = path.extname(f.filename).toLowerCase();
      const isHtml =
        f.contentType === 'text/html' ||
        f.contentType === 'application/xhtml+xml' ||
        ext === '.html' ||
        ext === '.htm' ||
        (!ext && f.contentType === '');
      if (isHtml) {
        const pdfBuf = await htmlToPdfBuffer(url);
        const baseName = (f.filename || 'webpage').replace(/\.(html?|xhtml)$/i, '') || 'webpage';
        return submitPrint(args.printer, new Blob([pdfBuf], { type: 'application/pdf' }), `${baseName}.pdf`, args);
      }
      let filename = f.filename || `download-${Date.now()}`;
      let mime = f.contentType || mimeFromFilename(filename, 'application/octet-stream');
      if (!ext && mime === 'application/pdf') filename += '.pdf';
      return submitPrint(args.printer, new Blob([f.buf], { type: mime }), filename, args);
    }
    case 'list_jobs': {
      const data = await cupsFetch('/api/cups-jobs');
      const jobs = Array.isArray(data) ? data : data?.jobs || data || [];
      return { count: Array.isArray(jobs) ? jobs.length : null, jobs };
    }
    case 'cancel_job': {
      const jobId = Number(args.job_id);
      if (!Number.isInteger(jobId) || jobId <= 0) throw new Error('缺少合法的 job_id');
      let printerUri = typeof args.printer_uri === 'string' ? args.printer_uri.trim() : '';
      if (!printerUri) {
        if (!args.printer) throw new Error('需要提供 printer 或 printer_uri 参数');
        printerUri = (await resolvePrinter(args.printer)).uri;
      }
      const data = await cupsFetch('/api/cups-jobs/cancel', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ printerUri, jobId }),
      });
      return data;
    }
    case 'list_print_history': {
      const qs = new URLSearchParams();
      if (args.start) qs.set('start', String(args.start));
      if (args.end) qs.set('end', String(args.end));
      const suffix = qs.toString() ? '?' + qs.toString() : '';
      const data = await cupsFetch('/api/print-records' + suffix);
      const list = Array.isArray(data) ? data : data?.records || [];
      const limit = Number.isInteger(args.limit) && args.limit > 0 ? Math.min(args.limit, 100) : 10;
      const items = list.slice(0, limit).map((r) => ({
        id: r.id,
        filename: r.filename,
        status: r.status,
        printerUri: r.printerUri,
        jobId: r.jobId,
        pages: r.pages,
        copies: r.copies,
        sides: r.sides,
        isColor: r.isColor,
        orientation: r.orientation,
        paperSize: r.paperSize,
        paperType: r.paperType,
        mediaSource: r.mediaSource,
        printScaling: r.printScaling,
        pageRange: r.pageRange,
        pageSet: r.pageSet,
        mirror: r.mirror,
        watermarkText: r.watermarkText,
        numberUp: r.numberUp,
        numberUpLayout: r.numberUpLayout,
        pageBorder: r.pageBorder,
        isPhoto: Array.isArray(r.photoSources) && r.photoSources.length > 0,
        photoSources: r.photoSources || [],
        imagesPerPage: r.imagesPerPage,
        invert: r.invert,
        compressImages: r.compressImages,
        photoDateWatermark: r.photoDateWatermark,
        hasRenderedPDF: r.hasRenderedPDF,
        createdAt: r.createdAt,
      }));
      return { total: list.length, count: items.length, records: items };
    }
    case 'reprint': {
      const id = Number(args.record_id);
      if (!Number.isInteger(id) || id <= 0) throw new Error('缺少合法的 record_id');
      const records = await cupsFetch('/api/print-records');
      const list = Array.isArray(records) ? records : records?.records || [];
      const record = list.find((r) => Number(r.id) === id);
      if (!record) {
        throw new Error(
          `未找到历史记录 record_id=${id}，请先调用 list_print_history 获取正确的 id（历史记录可能已被清理）`
        );
      }
      const isPhoto = Array.isArray(record.photoSources) && record.photoSources.length > 0;
      let printerUri = record.printerUri;
      let printerChanged = false;
      if (args.printer !== undefined && args.printer !== null && String(args.printer).trim() !== '') {
        printerUri = (await resolvePrinter(args.printer)).uri;
        printerChanged = printerUri !== record.printerUri;
      }
      if (!printerUri) throw new Error('原记录缺少打印机信息，请显式传 printer 参数');
      // 后端 reprint 接口不会自动继承原记录字段（仅照片 orientation 例外），
      // 这里先按记录快照填充全部字段，再用本次显式传入的参数覆盖，确保“只传要改的”。
      const body = {
        printer: printerUri,
        sides: record.sides || (record.isDuplex ? 'two-sided-long-edge' : 'one-sided'),
        duplex: Boolean(record.isDuplex),
        color: Boolean(record.isColor),
        copies: Number.isInteger(record.copies) && record.copies > 0 ? record.copies : 1,
        orientation: record.orientation || (isPhoto ? 'portrait' : 'auto'),
        paperSize: record.paperSize || '',
        paperType: record.paperType || '',
        mediaSource: record.mediaSource || '',
        printScaling: record.printScaling || '',
        pageRange: record.pageRange || '',
        pageSet: record.pageSet || '',
        mirror: Boolean(record.mirror),
        photoDateWatermark: Boolean(record.photoDateWatermark),
        watermarkText: record.watermarkText || '',
        numberUp: record.numberUp || 1,
        numberUpLayout: record.numberUpLayout || '',
        pageBorder: record.pageBorder || '',
        driverOptions:
          !printerChanged && record.driverOptions && typeof record.driverOptions === 'object'
            ? record.driverOptions
            : {},
      };
      if (isPhoto) {
        body.compressImages = Boolean(record.compressImages);
        body.invert = Boolean(record.invert);
        body.imagesPerPage = record.imagesPerPage || 1;
      }
      for (const [k, target] of Object.entries(REPRINT_FIELD_MAP)) {
        if (args[k] === undefined || args[k] === null) continue;
        if (k === 'printer') continue;
        if (k === 'duplex' && args.sides === undefined) {
          body.duplex = Boolean(args[k]);
          body.sides = args[k] ? 'two-sided-long-edge' : 'one-sided';
          continue;
        }
        if (k === 'sides') {
          body.sides = args[k];
          body.duplex = args[k] !== 'one-sided';
          continue;
        }
        if (k === 'print_scaling') {
          const v = String(args[k]).trim();
          if (['fit', 'fill', 'auto', 'none'].includes(v.toLowerCase())) {
            body[target] = v.toLowerCase();
            continue;
          }
          const n = Number(v.replace(/%$/, ''));
          if (!Number.isFinite(n) || n < 10 || n > 400) {
            throw new Error('print_scaling 仅支持 fit、fill、auto、none 或 10–400 的纯数字百分比（如 "80"，不要带 %）');
          }
          body[target] = String(Math.round(n));
          continue;
        }
        body[target] = args[k];
      }
      const data = await cupsFetch(`/api/print-records/${id}/reprint`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      const applied = {
        printer: printerUri,
        copies: body.copies,
        sides: body.sides,
        color: body.color,
        orientation: body.orientation,
        paperSize: body.paperSize,
        printScaling: body.printScaling,
      };
      if (isPhoto) {
        Object.assign(applied, {
          imagesPerPage: body.imagesPerPage,
          invert: body.invert,
          compressImages: body.compressImages,
          photoDateWatermark: body.photoDateWatermark,
        });
      }
      return {
        ...data,
        appliedOptions: applied,
        note:
          '重打任务已提交到打印队列（已沿用原记录参数，仅覆盖本次显式传入的参数）。' +
          (isPhoto
            ? ' 图片旋转角度沿用原记录，无法通过 reprint 修改；要改旋转请用 print_file 重新上传原图。'
            : '') +
          ' 可用 list_jobs 查看进行中任务，用 list_print_history 查看历史记录。',
      };
    }
    default:
      throw new Error(`未知工具: ${name}`);
  }
}

// ---------------- MCP JSON-RPC ----------------

async function processJsonRpc(req, msg, sessionIdRef) {
  if (!msg || typeof msg !== 'object' || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    return { jsonrpc: '2.0', id: msg?.id ?? null, error: { code: -32600, message: 'Invalid Request' } };
  }
  const isNotification = msg.id === undefined || msg.id === null;
  const reply = (result) => (isNotification ? null : { jsonrpc: '2.0', id: msg.id, result });
  const replyError = (code, message) =>
    isNotification ? null : { jsonrpc: '2.0', id: msg.id, error: { code, message } };

  try {
    switch (msg.method) {
      case 'initialize': {
        if (!sessionIdRef.value || !state.sessions[sessionIdRef.value]) {
          sessionIdRef.value = crypto.randomUUID();
          state.sessions[sessionIdRef.value] = { createdAt: new Date().toISOString(), authenticated: false };
          pruneSessions();
          saveState();
        }
        const protocolVersion =
          typeof msg.params?.protocolVersion === 'string' && msg.params.protocolVersion
            ? msg.params.protocolVersion
            : '2025-06-18';
        return reply({
          protocolVersion,
          capabilities: { tools: { listChanged: false } },
          serverInfo: { name: SERVER_NAME, version: SERVER_VERSION },
          instructions:
            '这是私人打印机 MCP 服务（Streamable HTTP，入口 POST /mcp）。首次使用或不确定流程时，先调用 print_guide 获取完整中文指南（上传方案、图片参数与本地处理命令、参数默认值、常见错误排查）。\n' +
            '【认证】首次调用 login(password) 提交 cups-web 管理员密码，返回长期 token（仅显示一次）；后续请求头带 Authorization: Bearer <token> 永久免密，当前会话也免密。已认证时不要重复 login。\n' +
            '【推荐顺序】login（未认证时）→ 多台或不确定时 list_printers 取打印机名称/URI → 需要非默认纸张/纸张类型/纸盒时 get_printer_options → print_text / print_file / print_url → list_jobs 或 list_print_history 查进度，cancel_job 取消。所有参数都有默认值，只传需要的，不要传空字符串或 null。\n' +
            '【按内容选工具】纯文字用 print_text（文字放 text，无需上传）；文件/图片用 print_file（url / content_base64 / file_path 三选一，必须且只能一个，每次一个文件，多张图片逐张调用）；网页用 print_url（HTML 自动用本机无头 Edge 转 PDF；print_file 的 url 不会转 HTML）；重打历史用 reprint(record_id)。\n' +
            '【上传方案】url=公网可访问直链（网关下载，≤50MB，90s 超时，不适用 HTML 网页）；content_base64=文件字节 base64（必须同时给带正确扩展名的 filename，可带 data URL 前缀，解码后≤50MB，请求体≤80MB；生成命令见 print_guide 5.5D）；file_path=网关所在机器本机路径（支持 ~，仅同机/共享文件系统时可用）。支持扩展名 .pdf .txt .md .csv .png .jpg .jpeg .gif .webp .bmp .heic .heif .tif .tiff .doc .docx .xls .xlsx .ppt .pptx .ofd。\n' +
            '【图片打印】color 默认 false（黑白）！彩色照片/图片务必传 color=true。rotation=0/90/180/270（顺时针旋转图片内容，仅 90° 整数倍）；orientation=auto/portrait/landscape（页面/纸张方向，auto 单图自动横竖，不是旋转图片）；paper_size（A4、4x6、5inch 等，依驱动支持）；paper_type（plain/photo 等）；print_scaling=fit（完整不裁切，可能留白）/fill（等比铺满裁切）/auto/none/纯数字百分比字符串 "10"–"400"（如 "80" 表示 80%，不要带 %）；invert（反色）、compress_images（打印前压缩）、photo_date_watermark（EXIF 拍摄日期水印）。MCP 每次一张图片，多图每页排版（per_page）需网页端提交或对多图历史记录 reprint；服务端不支持的图片处理（任意角度旋转、裁剪、格式转换、精确压缩、拼接等）先在本地预处理再上传，明确命令（macOS sips / ImageMagick / Pillow / base64）见 print_guide 5.5；同一变换只做一次，本地旋转后不要再传相同 rotation。\n' +
            '【常用默认值】copies=1；color=false（黑白）；sides=单面；orientation=auto；number_up=1；print_scaling 默认交给 CUPS/驱动。\n' +
            '【重打】reprint(record_id) 会自动沿用原记录全部参数（含原打印机）并叠加本次传入的覆盖项；图片记录旋转角度不可通过 reprint 修改，需用 print_file 重新上传原图。\n' +
            '【返回含义】打印返回 jobId 仅代表已入队（IPP 已接受），不代表已物理打印完成；用 list_jobs / get_printer_status 查看是否卡住或缺纸。文档转换失败/缺字体可改 PDF 或 allow_font_fallback=true。更多细节与错误处理见 print_guide。',
        });
      }
      case 'notifications/initialized':
      case 'notifications/cancelled':
      case 'notifications/roots/list_changed':
      case 'notifications/progress':
        return null;
      case 'ping':
        return reply({});
      case 'tools/list':
        return reply({ tools: TOOLS });
      case 'tools/call': {
        const name = msg.params?.name;
        const args = msg.params?.arguments && typeof msg.params.arguments === 'object' ? msg.params.arguments : {};
        if (typeof name !== 'string' || !name) {
          return reply(toolText('缺少工具名称', true));
        }
        if (name === 'login') {
          try {
            const data = await callTool(name, args, { ok: true, via: 'login' }, req);
            return reply(toolText(data));
          } catch (e) {
            return reply(toolText('认证失败：' + e.message, true));
          }
        }
        const auth = checkAuth(req);
        if (name === 'auth_status' || name === 'print_guide') {
          try {
            const data = await callTool(name, args, auth, req);
            return reply(toolText(data));
          } catch (e) {
            return reply(toolText(`执行失败：${e.message}`, true));
          }
        }
        if (!auth.ok) {
          return reply(
            toolText(
              auth.invalidToken
                ? '认证失败：提供的 token 无效。请重新调用 login 工具验证密码获取新 token。'
                : '尚未认证：请先调用 login 工具提交密码完成首次验证，或在 MCP 请求头配置 Authorization: Bearer <token>。',
              true
            )
          );
        }
        try {
          const data = await callTool(name, args, auth, req);
          return reply(toolText(data));
        } catch (e) {
          log(`tool ${name} failed:`, e.message);
          return reply(toolText(`执行失败：${e.message}`, true));
        }
      }
      case 'resources/list':
        return reply({ resources: [] });
      case 'prompts/list':
        return reply({ prompts: [] });
      default:
        if (msg.method.startsWith('notifications/')) return null;
        return replyError(-32601, `Method not found: ${msg.method}`);
    }
  } catch (e) {
    log('rpc error:', e.message);
    return replyError(-32603, `Internal error: ${e.message}`);
  }
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (c) => {
      size += c.length;
      if (size > limit) {
        reject(new Error('请求体过大'));
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
  });
}

async function handleMcp(req, res) {
  const sessionIdRef = { value: getSessionId(req) };
  try {
    if (req.method === 'DELETE') {
      const sid = getSessionId(req);
      if (sid && state.sessions[sid]) {
        delete state.sessions[sid];
        saveState();
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end('{"ok":true}');
      return;
    }
    if (req.method === 'GET') {
      res.writeHead(405, { 'Content-Type': 'application/json', Allow: 'POST, DELETE' });
      res.end(
        JSON.stringify({
          jsonrpc: '2.0',
          id: null,
          error: { code: -32000, message: 'SSE stream not supported; use POST /mcp' },
        })
      );
      return;
    }
    if (req.method !== 'POST') {
      res.writeHead(405, { 'Content-Type': 'application/json', Allow: 'POST, DELETE' });
      res.end(JSON.stringify({ error: 'method not allowed' }));
      return;
    }

    const raw = await readBody(req, MAX_REQUEST_BYTES);
    let payload;
    try {
      payload = JSON.parse(raw.toString('utf8'));
    } catch {
      res.writeHead(400, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'Parse error' } }));
      return;
    }

    const msgs = Array.isArray(payload) ? payload : [payload];
    const responses = [];
    for (const msg of msgs) {
      const r = await processJsonRpc(req, msg, sessionIdRef);
      if (r) responses.push(r);
    }

    const headers = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' };
    if (sessionIdRef.value) headers['Mcp-Session-Id'] = sessionIdRef.value;

    if (responses.length === 0) {
      res.writeHead(202, headers);
      res.end();
      return;
    }
    res.writeHead(200, headers);
    res.end(JSON.stringify(Array.isArray(payload) ? responses : responses[0]));
  } catch (e) {
    log('mcp handler error:', e.message);
    if (!res.headersSent) {
      res.writeHead(e.message === '请求体过大' ? 413 : 500, { 'Content-Type': 'application/json' });
    }
    res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32603, message: e.message } }));
  }
}

// ---------------- reverse proxy ----------------

function proxyToCupsWeb(req, res) {
  const headers = { ...req.headers };
  if (req.headers.host) headers.host = req.headers.host;
  const proxyReq = http.request(
    {
      host: CUPSWEB.hostname,
      port: Number(CUPSWEB.port || 80),
      method: req.method,
      path: req.url,
      headers,
    },
    (proxyRes) => {
      res.writeHead(proxyRes.statusCode || 502, proxyRes.rawHeaders);
      proxyRes.pipe(res);
    }
  );
  proxyReq.on('error', (err) => {
    log('proxy error:', err.message, req.method, req.url);
    if (!res.headersSent) {
      res.writeHead(502, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, error: 'cups-web 服务不可用' }));
    } else {
      res.end();
    }
  });
  req.on('aborted', () => proxyReq.destroy());
  req.pipe(proxyReq);
}

// ---------------- server ----------------

const server = http.createServer((req, res) => {
  const pathname = String(req.url || '').split('?')[0];
  if (pathname === '/mcp' || pathname === '/mcp/') {
    handleMcp(req, res);
    return;
  }
  proxyToCupsWeb(req, res);
});

server.requestTimeout = 300000;
server.headersTimeout = 65000;

server.listen(PORT, '0.0.0.0', () => {
  log(`listening on 0.0.0.0:${PORT}; /mcp -> MCP, others -> ${CUPSWEB_URL}; state=${STATE_FILE}`);
});

process.on('SIGTERM', () => {
  log('SIGTERM, shutting down');
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 3000).unref();
});
