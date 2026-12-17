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

const UPLOAD_GUIDE = `打印文件上传方案与路径（cups-web MCP）
MCP 入口：POST <MCP服务地址>/mcp（Streamable HTTP，JSON-RPC 2.0）

【一、纯文本】工具 print_text
- 无需上传文件：把要打印的文字直接放入 text 参数（支持多行）。
- 路径：text → UTF-8 文本文件（默认 print-text-<时间戳>.txt）→ 网关 POST /api/print → cups-web → CUPS 打印队列。

【二、文档/文件】工具 print_file（PDF、Office doc/xls/ppt/docx/xlsx/pptx、OFD、TXT/MD/CSV）
三种上传方案任选其一（且只能一个）：
1) url（http/https 链接）：网关在服务端下载后提交，适合公开可访问的文件直链；单文件 ≤50MB，下载超时 90 秒。文件名与类型取自 URL 路径或响应头。
2) content_base64（文件字节的 base64）：由 Agent 读取文件后编码传入，必须同时提供 filename（含正确扩展名，如 "report.pdf"、"合同.docx"）；支持 data URL 前缀（data:application/pdf;base64,....）。解码后 ≤50MB；HTTP 请求体上限 80MB（base64 约为原文件 1.33 倍）。适合 Agent 既拿不到链接、服务端也访问不到文件路径的场景。
3) file_path（网关所在机器的本机路径）：支持 ~ 展开，如 "~/Documents/a.pdf"；仅在 Agent 与网关同机或能访问该文件系统时可用；≤50MB；文件名默认取 basename。
类型判定：优先按响应 Content-Type，其次按 filename 扩展名（.pdf .txt .md .csv .png .jpg .jpeg .gif .webp .bmp .heic .heif .tif .tiff .doc .docx .xls .xlsx .ppt .pptx .ofd）映射 MIME。请务必保留正确扩展名，否则后端可能无法识别。

【三、图片】工具 print_file（.png .jpg .jpeg .gif .webp .bmp .heic .heif .tif .tiff）
- 同样三种方案任选其一：url / content_base64 / file_path。
- content_base64 必须带 filename（如 "photo.jpg"）；file_path 自动取文件名与扩展名；url 若路径无扩展名需显式传 filename。
- 每次调用打印一个图片文件；多张图片请逐张调用（可各自设置旋转/缩放/方向等参数）。
- 处理流程：cups-web 会先把图片按下列参数渲染成 PDF（图片排版），再交给 CUPS 打印。
- 旋转（rotation，仅图片）：0（默认）、90、180、270，单位度，顺时针旋转（90=向右转 90°，180=倒置，270=顺时针 270°）。
  注意：rotation 是旋转图片内容；orientation 是选择纸张/画布方向，二者独立。
- 方向（orientation，默认 auto）：单张图片且 auto 时按图片横竖自动选择页面横/纵向；portrait=纵向；landscape=横向。
- 纸张/画布（paper_size）：如 A4、Letter、4x6、5inch 等（以打印机驱动支持为准）；不传用打印机默认。照片纸可配合 paper_type=photo。
- 缩放（print_scaling）：
  * fit：完整显示整张图片，保持比例，不裁切，四周可能留白（默认推荐）。
  * fill：等比放大铺满纸张/内容区，保持比例，超出部分会被裁切（类似手机“铺满”）；cups-web 会标记该布局，避免 CUPS 二次裁切；是否真正无边距取决于打印机驱动与纸张支持。
  * auto / none：交给 CUPS/驱动处理（按打印机默认缩放策略）。
  * 自定义百分比：传纯数字字符串，如 "80" 表示 80%，范围 10–400，不要带 %；100 等同原尺寸；后端用 Ghostscript 对生成的 PDF 预缩放并居中（cups-web 主机需安装 gs，未安装则回退默认）。
  * 不传 print_scaling：使用 CUPS 默认缩放策略。
- 其他图片选项：
  * invert=true：反色（负片）。
  * compress_images=true：打印前压缩图片（大图/照片体积大时启用）。
  * photo_date_watermark=true：在照片上打印拍摄日期水印（来自 EXIF 日期）。
  * 通用选项同样可用：copies、color（彩色需显式 true，默认黑白）、media_source、watermark_text 等。
- 多图排版限制：每页多张（per_page = 1/2/4/6/9）需要一次提交多张图片，print_file 每次只提交一张，因此单图保持每页 1 张；如需多图排版，可在 cups-web 网页端提交，或对历史多图记录用 reprint 覆盖每页张数。

【四、网页与任意链接】工具 print_url
- 传入 http/https URL，网关先请求判定类型：
  - 网页（Content-Type 为 text/html 或 application/xhtml+xml，或扩展名 .html/.htm，或无法判定）→ 网关在本机用无头 Microsoft Edge 渲染为 PDF（超时 90 秒，输出 "<网页名>.pdf"）→ 提交打印；要求网关机器已安装 Edge，需登录/强交互页面可能失败，建议改用 PDF 直链或 print_file。
  - PDF/图片/Office/文本等文件直链 → 直接按原类型提交（Office 由 cups-web 转换）。
- 注意：print_file 的 url 方案不会把 HTML 转 PDF，打印网页请用 print_url。

【五、重打历史文件】工具 reprint
- 传入 record_id 即可复用服务端已保存的文件，无需重新上传；可覆盖 printer、copies、duplex、paper_size 等参数。

【通用限制与约定】
- 单文件上限 50MB；MCP HTTP 请求体上限 80MB；打印提交超时 300 秒。
- 所有方案最终都由网关以 multipart POST /api/print 提交到 cups-web。
- 返回 jobId 只代表任务已进入打印队列（IPP 已接受），不代表已物理打印完成；用 list_jobs 查进行中任务，用 list_print_history 查历史。
- printer 不传且仅有一台打印机时自动使用；多台时请先 list_printers 再显式传 printer。
- 首次使用请先调用 login 工具提交 cups-web 管理员密码，保存返回的 mcp_ token 并配置到请求头 Authorization: Bearer <token>。`;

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
      '获取每种打印类型的文件上传方案与路径说明：纯文本、文档/文件（PDF/Office/文本/OFD）、图片、网页各自如何传入（url / content_base64 / file_path / text），限制及注意事项。打印前不确定如何提供文件时先调用它。',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'list_printers',
    description: '列出本机可用的打印机（名称、URI、状态等）。打印前可先调用它确认目标打印机。',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'get_printer_status',
    description: '查询打印机实时状态与能力（在线/离线、排队任务数、纸张等）。',
    inputSchema: {
      type: 'object',
      properties: {
        printer: { type: 'string', description: '打印机名称或 URI；不传则返回所有打印机的状态' },
      },
    },
  },
  {
    name: 'get_printer_options',
    description: '查询某台打印机的驱动可选项（纸张尺寸、纸张类型、纸盒等）。',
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
      '打印纯文本：无需上传文件，直接把文字放入 text（支持多行）。网关会生成 UTF-8 文本文件并以普通文本打印。适合便签、小票、临时内容。',
    inputSchema: {
      type: 'object',
      properties: {
        text: { type: 'string', description: '要打印的文本内容（可直接传多行文本）' },
        printer: { type: 'string', description: '打印机名称或 URI；不传且只有一台打印机时自动使用该打印机' },
        filename: { type: 'string', description: '可选，显示在打印历史中的文件名' },
        ...printOptionProps,
      },
      required: ['text'],
    },
  },
  {
    name: 'print_file',
    description:
      '打印单个文件（PDF、Office doc/docx/xls/xlsx/ppt/pptx、图片、TXT/MD/CSV、OFD 等）。上传方案三选一（只能给一个）：① url=公网可访问的文件直链，网关服务端下载（≤50MB，超时90s；不会把 HTML 转 PDF，网页请用 print_url）；② content_base64=文件字节 base64，必须同时给 filename（含扩展名，可带 data URL 前缀；解码后≤50MB，HTTP 请求体≤80MB）；③ file_path=网关所在机器的本机路径（支持 ~，仅 Agent 与网关同机/可访问该文件系统时可用，≤50MB）。图片同样走这三种方案，每次一个文件；图片额外支持 rotation=0/90/180/270（顺时针旋转）、orientation=auto/portrait/landscape（页面方向）、paper_size（纸张/画布）、print_scaling=fit（完整留白）/fill（铺满裁切）/纯数字百分比 "10"–"400"（如 "80"，不要带 %）、invert、compress_images、photo_date_watermark；多张图片逐张调用。详细说明可调用 print_guide。',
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
      '打印一个网页或网络链接（上传方案：URL）。网关先请求该 URL 判断类型：HTML 网页（Content-Type text/html/xhtml、扩展名 .html/.htm 或无法判定）会自动用网关本机的无头 Microsoft Edge 渲染为 PDF 再打印（超时 90s，需要网页可公开访问；需登录/强交互页面可能失败）；PDF/图片/Office/文本等文件直链则直接按原类型提交（Office 由 cups-web 转换）。单文件 ≤50MB。若链接实际是文件且想跳过 HTML 检测，也可用 print_file 的 url 方案。',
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
    description: '查看 CUPS 中当前未完成（排队/打印中/卡住）的打印任务。',
    inputSchema: { type: 'object', properties: {} },
  },
  {
    name: 'cancel_job',
    description: '取消一个未完成的打印任务。',
    inputSchema: {
      type: 'object',
      properties: {
        job_id: { type: 'integer', description: '任务 ID（来自 list_jobs 的 id / jobId）' },
        printer: { type: 'string', description: '打印机名称或 URI（可与 printer_uri 二选一）' },
        printer_uri: { type: 'string', description: '打印机 URI（来自 list_jobs 的 printerUri）' },
      },
      required: ['job_id'],
    },
  },
  {
    name: 'list_print_history',
    description: '查看打印历史记录（按时间倒序）。',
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
    description: '按历史记录重新打印某次打印的文件，可覆盖部分打印参数。图片记录还可覆盖 compress_images、invert、per_page（每页张数）与 photo_date_watermark；图片的旋转角度沿用历史记录中的设置，不能通过重打修改。',
    inputSchema: {
      type: 'object',
      properties: {
        record_id: { type: 'integer', description: '历史记录 ID（来自 list_print_history 的 id）' },
        printer: { type: 'string', description: '打印机名称或 URI；不传沿用原记录' },
        copies: { type: 'integer', minimum: 1, description: '份数' },
        duplex: { type: 'boolean', description: '是否双面' },
        sides: { type: 'string', enum: ['one-sided', 'two-sided-long-edge', 'two-sided-short-edge'] },
        color: { type: 'boolean', description: '是否彩色' },
        orientation: { type: 'string', enum: ['auto', 'portrait', 'landscape'] },
        paper_size: { type: 'string', description: '纸张尺寸' },
        paper_type: { type: 'string', description: '纸张类型' },
        media_source: { type: 'string', description: '进纸来源' },
        print_scaling: { type: 'string', description: '缩放方式（同 print_file：fit/fill/auto/none 或 10–400 纯数字百分比）' },
        page_range: { type: 'string', description: '页码范围' },
        page_set: { type: 'string', enum: ['all', 'even', 'odd', 'even-reverse'] },
        mirror: { type: 'boolean' },
        watermark_text: { type: 'string' },
        number_up: { type: 'integer', enum: [1, 2, 4, 6, 9, 16] },
        page_border: { type: 'string' },
        compress_images: { type: 'boolean', description: '仅图片记录：是否压缩图片' },
        invert: { type: 'boolean', description: '仅图片记录：是否反色' },
        per_page: { type: 'integer', enum: [1, 2, 4, 6, 9], description: '仅图片记录：每页照片张数（多图排版）' },
        photo_date_watermark: { type: 'boolean', description: '仅图片记录：是否打印拍摄日期水印' },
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
        paperSize: r.paperSize,
        createdAt: r.createdAt,
      }));
      return { total: list.length, count: items.length, records: items };
    }
    case 'reprint': {
      const id = Number(args.record_id);
      if (!Number.isInteger(id) || id <= 0) throw new Error('缺少合法的 record_id');
      const body = {};
      for (const [k, target] of Object.entries(REPRINT_FIELD_MAP)) {
        if (args[k] === undefined || args[k] === null) continue;
        if (k === 'printer') {
          body[target] = (await resolvePrinter(args[k])).uri;
        } else {
          body[target] = args[k];
        }
      }
      const data = await cupsFetch(`/api/print-records/${id}/reprint`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      });
      return {
        ...data,
        note: '重打任务已提交到打印队列。可用 list_jobs 查看进行中任务，用 list_print_history 查看历史记录。',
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
            '这是私人打印机 MCP 服务（Streamable HTTP，入口 POST /mcp）。首次使用请先调用 login 工具提交 cups-web 管理员密码，验证成功会返回长期 token（仅显示一次）；后续请求头带 Authorization: Bearer <token> 即可永久免密，当前会话也会免密。\n' +
            '文件上传方案（不同打印类型）：\n' +
            '• 纯文本：用 print_text，直接把文字放 text 参数，无需上传文件。\n' +
            '• 文档/图片（PDF、Office、TXT、OFD、png/jpg 等）：用 print_file，三种方案三选一——url（公网文件直链，网关服务端下载，≤50MB，90s 超时，不会转 HTML）、content_base64（文件字节 base64，必须同时给带扩展名的 filename，单文件≤50MB、请求体≤80MB）、file_path（网关所在机器本机路径，支持 ~，仅同机/可访问该文件系统时可用）。每次调用一个文件，多张图片逐张调用。\n' +
            '• 图片旋转/缩放/方向：print_file 打印图片时可用 rotation=0/90/180/270（顺时针旋转图片内容）、orientation=auto/portrait/landscape（页面方向，auto 单图自动横竖）、paper_size（纸张/画布，如 A4、4x6）、print_scaling=fit（完整适应留白）/fill（铺满纸张裁切，避免 CUPS 二次裁切）/auto/none/纯数字百分比 "10"–"400"（如 "80" 即 80%，不带 %）；还可用 invert（反色）、compress_images（压缩）、photo_date_watermark（EXIF 日期水印）。一次调用一张图片，多张请逐张调用；多图每页排版（per_page）需在网页端提交。\n' +
            '• 网页：用 print_url，网关会用本机无头 Edge 把 HTML 渲染成 PDF 再打印；PDF/图片等文件直链直接打印。\n' +
            '• 重打历史文件：用 reprint（record_id），无需重新上传。\n' +
            '详细说明与限制可先调用 print_guide 工具。常用流程：list_printers → print_text / print_file / print_url → list_jobs / list_print_history。',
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
