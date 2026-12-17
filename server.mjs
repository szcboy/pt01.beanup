#!/usr/bin/env node
// cups-web MCP 网关：对外暴露 MCP (Streamable HTTP) 打印服务，其余请求透明反代到 cups-web。
import http from 'node:http';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { execFile } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';

const PORT = Number(process.env.PORT || 1180);
const CUPSWEB_URL = (process.env.CUPSWEB_URL || 'http://127.0.0.1:1181').replace(/\/+$/, '');
const CUPSWEB = new URL(CUPSWEB_URL);
const STATE_FILE = process.env.STATE_FILE || path.join(path.dirname(fileURLToPath(import.meta.url)), 'state.json');
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || 'admin';
const MAX_FETCH_BYTES = 50 * 1024 * 1024;
const MAX_REQUEST_BYTES = 80 * 1024 * 1024;
const EDGE_BIN = '/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge';
const TEXTUTIL_BIN = '/usr/bin/textutil';
const OSASCRIPT_BIN = '/usr/bin/osascript';
const SERVER_NAME = 'cups-print-mcp';
const SERVER_VERSION = '1.1.0';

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

async function submitPrint(printer, blob, filename, args, meta = {}) {
  const resolved = await resolvePrinter(printer);
  const form = new FormData();
  form.append('printer', resolved.uri);
  form.append('file', blob, filename);
  appendPrintOptions(form, args);
  const data = await cupsFetch('/api/print', { method: 'POST', body: form, timeoutMs: 300000 });
  const out = {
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
  if (meta.convertedFrom) out.convertedFrom = meta.convertedFrom;
  if (Array.isArray(meta.steps) && meta.steps.length) out.localProcessing = meta.steps;
  return out;
}

const MIME_BY_EXT = {
  '.pdf': 'application/pdf',
  '.txt': 'text/plain',
  '.text': 'text/plain',
  '.log': 'text/plain',
  '.md': 'text/markdown',
  '.markdown': 'text/markdown',
  '.csv': 'text/csv',
  '.html': 'text/html',
  '.htm': 'text/html',
  '.xhtml': 'application/xhtml+xml',
  '.rtf': 'application/rtf',
  '.rtfd': 'application/rtf',
  '.odt': 'application/vnd.oasis.opendocument.text',
  '.svg': 'image/svg+xml',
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
  '.psd': 'image/vnd.adobe.photoshop',
  '.ico': 'image/x-icon',
  '.jp2': 'image/jp2',
  '.avif': 'image/avif',
  '.doc': 'application/msword',
  '.docx': 'application/vnd.openxmlformats-officedocument.wordprocessingml.document',
  '.xls': 'application/vnd.ms-excel',
  '.xlsx': 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
  '.ppt': 'application/vnd.ms-powerpoint',
  '.pptx': 'application/vnd.openxmlformats-officedocument.presentationml.presentation',
  '.ofd': 'application/ofd',
};

const EXT_BY_MIME = {
  'application/pdf': '.pdf',
  'text/plain': '.txt',
  'text/markdown': '.md',
  'text/csv': '.csv',
  'text/html': '.html',
  'application/xhtml+xml': '.html',
  'application/rtf': '.rtf',
  'text/x-markdown': '.md',
  'application/vnd.oasis.opendocument.text': '.odt',
  'image/svg+xml': '.svg',
  'image/png': '.png',
  'image/jpeg': '.jpg',
  'image/gif': '.gif',
  'image/webp': '.webp',
  'image/bmp': '.bmp',
  'image/heic': '.heic',
  'image/heif': '.heif',
  'image/tiff': '.tiff',
  'image/vnd.adobe.photoshop': '.psd',
  'image/x-icon': '.ico',
  'image/jp2': '.jp2',
  'image/avif': '.avif',
  'application/msword': '.doc',
  'application/vnd.openxmlformats-officedocument.wordprocessingml.document': '.docx',
  'application/vnd.ms-excel': '.xls',
  'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': '.xlsx',
  'application/vnd.ms-powerpoint': '.ppt',
  'application/vnd.openxmlformats-officedocument.presentationml.presentation': '.pptx',
  'application/ofd': '.ofd',
};

function mimeFromFilename(name, fallback = 'application/octet-stream') {
  const ext = path.extname(String(name || '')).toLowerCase();
  return MIME_BY_EXT[ext] || fallback;
}

function withExtFromMime(filename, mime) {
  if (path.extname(String(filename || ''))) return filename;
  const ext = EXT_BY_MIME[String(mime || '').toLowerCase().split(';')[0].trim()];
  return ext ? `${filename}${ext}` : filename;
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

function edgePrintUrl(url, outPdf, opts = {}) {
  if (!fs.existsSync(EDGE_BIN)) {
    return Promise.reject(new Error('未找到 Microsoft Edge，无法将网页/文档转为 PDF'));
  }
  return new Promise((resolve, reject) => {
    const profile = fs.mkdtempSync(path.join(os.tmpdir(), 'cups-mcp-edge-'));
    const args = [
      '--headless=new',
      '--disable-gpu',
      '--no-sandbox',
      '--allow-file-access-from-files',
      '--no-pdf-header-footer',
      `--user-data-dir=${profile}`,
      `--print-to-pdf=${outPdf}`,
      `--virtual-time-budget=${opts.virtualTimeBudget || 15000}`,
      url,
    ];
    execFile(EDGE_BIN, args, { timeout: opts.timeout || 90000, maxBuffer: 1024 * 1024 }, (err) => {
      try {
        fs.rmSync(profile, { recursive: true, force: true });
      } catch {}
      try {
        if (err) return reject(new Error('转换为 PDF 失败: ' + err.message));
        if (!fs.existsSync(outPdf) || fs.statSync(outPdf).size < 100) {
          return reject(new Error('转换为 PDF 失败: 未生成文件'));
        }
        resolve(fs.readFileSync(outPdf));
      } catch (e) {
        reject(e);
      }
    });
  });
}

function htmlToPdfBuffer(url) {
  return (async () => {
    if (!fs.existsSync(EDGE_BIN)) {
      throw new Error('未找到 Microsoft Edge，无法将网页转为 PDF；请改用 print_file 提供 PDF 文件或链接');
    }
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cups-mcp-'));
    try {
      return await edgePrintUrl(url, path.join(dir, 'page.pdf'));
    } finally {
      try {
        fs.rmSync(dir, { recursive: true, force: true });
      } catch {}
    }
  })();
}

// ---------------- 本机预处理：文档/图片/PDF ----------------

const PDFOPS_JXA = String.raw`ObjC.import('PDFKit');
ObjC.import('AppKit');
ObjC.import('CoreGraphics');
ObjC.import('Foundation');
function rectData(w, h) {
  var chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  function b64(bytes) {
    var s = '';
    for (var i = 0; i < bytes.length; i += 3) {
      var b0 = bytes[i], b1 = i + 1 < bytes.length ? bytes[i + 1] : 0, b2 = i + 2 < bytes.length ? bytes[i + 2] : 0;
      s += chars[b0 >> 2] + chars[((b0 & 3) << 4) | (b1 >> 4)] +
        (i + 1 < bytes.length ? chars[((b1 & 15) << 2) | (b2 >> 6)] : '=') +
        (i + 2 < bytes.length ? chars[b2 & 63] : '=');
    }
    return s;
  }
  var buf = new ArrayBuffer(32);
  var dv = new DataView(buf);
  dv.setFloat64(0, 0, true); dv.setFloat64(8, 0, true);
  dv.setFloat64(16, w, true); dv.setFloat64(24, h, true);
  return $.NSData.alloc.initWithBase64EncodedStringOptions(b64(new Uint8Array(buf)), 0);
}
function run(argv) {
  var mode = argv[0];
  try {
    if (mode === 'count') {
      var d = $.PDFDocument.alloc.initWithURL($.NSURL.fileURLWithPath(argv[1]));
      console.log(JSON.stringify({ok:true, pages: (d && !d.isNil()) ? Number(d.pageCount) : -1}));
    } else if (mode === 'extract') {
      var src = $.PDFDocument.alloc.initWithURL($.NSURL.fileURLWithPath(argv[1]));
      var out = $.PDFDocument.alloc.init;
      var idxs = String(argv[3]).split(',');
      for (var k = 0; k < idxs.length; k++) {
        var p = src.pageAtIndex(parseInt(idxs[k], 10) - 1);
        if (p && !p.isNil()) out.insertPageAtIndex(p, out.pageCount);
      }
      var ok = out.writeToFile(argv[2]);
      console.log(JSON.stringify({ok: !!ok, pages: Number(out.pageCount)}));
    } else if (mode === 'scale') {
      var inPath = argv[1], outPath = argv[2], pct = parseFloat(argv[3]);
      var cgdoc = $.CGPDFDocumentCreateWithURL($.NSURL.fileURLWithPath(inPath));
      var n = Number($.CGPDFDocumentGetNumberOfPages(cgdoc));
      var data = $.NSMutableData.data;
      var consumer = $.CGDataConsumerCreateWithCFData(data);
      var ctx = $.CGPDFContextCreate(consumer, null, null);
      var s = pct / 100;
      for (var pg = 1; pg <= n; pg++) {
        var page = $.CGPDFDocumentGetPage(cgdoc, pg);
        var box = $.CGPDFPageGetBoxRect(page, 0);
        var w = box.size.width, h = box.size.height;
        var x0 = box.origin.x, y0 = box.origin.y;
        $.CGPDFContextBeginPage(ctx, $.NSDictionary.dictionaryWithObjectForKey(rectData(w, h), 'MediaBox'));
        $.CGContextSetRGBFillColor(ctx, 1, 1, 1, 1);
        $.CGContextFillRect(ctx, $.CGRectMake(0, 0, w, h));
        $.CGContextSaveGState(ctx);
        $.CGContextTranslateCTM(ctx, w * (1 - s) / 2 - x0 * s, h * (1 - s) / 2 - y0 * s);
        $.CGContextScaleCTM(ctx, s, s);
        $.CGContextDrawPDFPage(ctx, page);
        $.CGContextRestoreGState(ctx);
        $.CGPDFContextEndPage(ctx);
      }
      $.CGPDFContextClose(ctx);
      var ok3 = data.writeToFileAtomically(outPath, true);
      console.log(JSON.stringify({ok: !!ok3, bytes: Number(data.length), pages: n}));
    } else {
      console.log(JSON.stringify({ok:false, err:'unknown mode'}));
    }
  } catch (e) {
    console.log(JSON.stringify({ok:false, err: String(e) + '\n' + (e.stack || '')}));
  }
}`;

const IMGOPS_JXA = String.raw`ObjC.import('ImageIO');
ObjC.import('CoreGraphics');
ObjC.import('AppKit');
ObjC.import('Foundation');

function u(x) { return ObjC.castRefToObject(x); }
function num(v, def) {
  if (v === undefined || v === null) return def;
  var n = Number(v);
  return isFinite(n) ? n : def;
}
function readProps(src) {
  var props = {};
  try {
    props = ObjC.deepUnwrap(ObjC.castRefToObject($.CGImageSourceCopyPropertiesAtIndex(src, 0, null))) || {};
  } catch (e) { props = {}; }
  var orientation = Number(props.Orientation || 1);
  if (!(orientation >= 1 && orientation <= 8)) orientation = 1;
  var w = Number(props.PixelWidth || 0) || 0;
  var h = Number(props.PixelHeight || 0) || 0;
  var date = '';
  var exif = props['{Exif}'] || {};
  date = String(exif.DateTimeOriginal || exif.DateTimeDigitized || '');
  if (!date) {
    var tiff = props['{TIFF}'] || {};
    date = String(tiff.DateTime || '');
  }
  date = date.trim();
  if (date) {
    var m = /^(\d{4}):(\d{2}):(\d{2})[ T](\d{2}):(\d{2})/.exec(date);
    if (m) date = m[1] + '-' + m[2] + '-' + m[3] + ' ' + m[4] + ':' + m[5];
  }
  return { width: w, height: h, orientation: orientation, date: date };
}
function readInfo(argv) {
  var src = $.CGImageSourceCreateWithURL($.NSURL.fileURLWithPath(argv[1]), null);
  if (!src) return { ok: false, err: '无法读取图片' };
  var p = readProps(src);
  if (!(p.width > 0) || !(p.height > 0)) return { ok: false, err: '无法读取图片尺寸' };
  return { ok: true, width: p.width, height: p.height, orientation: p.orientation, date: p.date };
}

function processImg(argv) {
  var opt = JSON.parse(argv[3] || '{}');
  var src = $.CGImageSourceCreateWithURL($.NSURL.fileURLWithPath(argv[1]), null);
  if (!src) return { ok: false, err: '无法读取图片' };
  var img = $.CGImageSourceCreateImageAtIndex(src, 0, null);
  if (!img) return { ok: false, err: '无法解码图片' };
  var ow = num($.CGImageGetWidth(img), 0);
  var oh = num($.CGImageGetHeight(img), 0);
  if (!ow || !oh) return { ok: false, err: '无法获取图片尺寸' };
  var meta = readProps(src);
  var autoOrient = opt.autoOrient !== false;
  var orient = autoOrient ? num(opt.orientation, meta.orientation) : 1;
  if (orient < 1 || orient > 8) orient = 1;
  var swap = orient >= 5 && orient <= 8;
  var W = swap ? oh : ow;
  var H = swap ? ow : oh;

  var rot = num(opt.rotation, 0) % 360;
  if (rot < 0) rot += 360;
  var rad = rot * Math.PI / 180;
  var cosv = Math.cos(rad), sinv = Math.sin(rad);
  var W2 = W, H2 = H;
  if (Math.abs(rot) > 0.0001) {
    W2 = Math.ceil(Math.abs(W * cosv) + Math.abs(H * sinv) - 1e-6);
    H2 = Math.ceil(Math.abs(W * sinv) + Math.abs(H * cosv) - 1e-6);
  }
  var padPct = num(opt.padPct, 0);
  var W3 = W2, H3 = H2;
  if (padPct >= 10 && padPct <= 400 && Math.abs(padPct - 100) > 0.0001) {
    W3 = Math.max(1, Math.round(W2 * 100 / padPct));
    H3 = Math.max(1, Math.round(H2 * 100 / padPct));
  }
  var maxSide = num(opt.maxSide, 0);
  var W4 = W3, H4 = H3;
  if (maxSide > 0 && Math.max(W3, H3) > maxSide) {
    var sc = maxSide / Math.max(W3, H3);
    W4 = Math.max(1, Math.round(W3 * sc));
    H4 = Math.max(1, Math.round(H3 * sc));
  }
  var k = W4 / W3;

  var cs = $.CGColorSpaceCreateDeviceRGB();
  var ctx = $.CGBitmapContextCreate(null, W4, H4, 8, 0, cs, 1);
  if (!ctx) return { ok: false, err: '无法创建画布' };
  $.CGContextSetRGBFillColor(ctx, 1, 1, 1, 1);
  $.CGContextFillRect(ctx, $.CGRectMake(0, 0, W4, H4));
  $.CGContextSetInterpolationQuality(ctx, 1);

  $.CGContextSaveGState(ctx);
  $.CGContextTranslateCTM(ctx, W4 / 2, H4 / 2);
  $.CGContextScaleCTM(ctx, k, k);
  if (Math.abs(rot) > 0.0001) $.CGContextRotateCTM(ctx, -rad);
  $.CGContextTranslateCTM(ctx, -W / 2, -H / 2);

  if (orient === 2) {
    $.CGContextTranslateCTM(ctx, W, 0);
    $.CGContextScaleCTM(ctx, -1, 1);
  } else if (orient === 3) {
    $.CGContextTranslateCTM(ctx, W, H);
    $.CGContextRotateCTM(ctx, Math.PI);
  } else if (orient === 4) {
    $.CGContextTranslateCTM(ctx, 0, H);
    $.CGContextScaleCTM(ctx, 1, -1);
  } else if (orient === 5) {
    $.CGContextScaleCTM(ctx, -1, 1);
    $.CGContextRotateCTM(ctx, Math.PI / 2);
  } else if (orient === 6) {
    $.CGContextTranslateCTM(ctx, 0, H);
    $.CGContextRotateCTM(ctx, -Math.PI / 2);
  } else if (orient === 7) {
    $.CGContextTranslateCTM(ctx, W, H);
    $.CGContextScaleCTM(ctx, -1, 1);
    $.CGContextRotateCTM(ctx, -Math.PI / 2);
  } else if (orient === 8) {
    $.CGContextTranslateCTM(ctx, W, 0);
    $.CGContextRotateCTM(ctx, Math.PI / 2);
  }
  $.CGContextDrawImage(ctx, $.CGRectMake(0, 0, ow, oh), img);
  $.CGContextRestoreGState(ctx);

  if (opt.invert) {
    $.CGContextSetBlendMode(ctx, 10);
    $.CGContextSetRGBFillColor(ctx, 1, 1, 1, 1);
    $.CGContextFillRect(ctx, $.CGRectMake(0, 0, W4, H4));
    $.CGContextSetBlendMode(ctx, 0);
  }

  if (opt.dateText) {
    var fs = Math.max(14, Math.round(Math.min(W4, H4) * 0.034));
    var gc = $.NSGraphicsContext.graphicsContextWithCGContextFlipped(ctx, false);
    $.NSGraphicsContext.setCurrentContext(gc);
    var font = $.NSFont.fontWithNameSize($('Helvetica-Bold'), fs);
    if (!font || (font.isNil && font.isNil())) font = $.NSFont.boldSystemFontOfSize(fs);
    var s = $(String(opt.dateText));
    function attrs(color) {
      var a = $.NSMutableDictionary.dictionary;
      a.setObjectForKey(font, $.NSFontAttributeName);
      a.setObjectForKey(color, $.NSForegroundColorAttributeName);
      return a;
    }
    var yellow = attrs($.NSColor.colorWithCalibratedRedGreenBlueAlpha(1, 0.85, 0.15, 1));
    var black = attrs($.NSColor.colorWithCalibratedRedGreenBlueAlpha(0, 0, 0, 0.85));
    var size = s.sizeWithAttributes(yellow);
    var tw = num(size.width, 0);
    var pad = Math.max(6, Math.round(Math.min(W4, H4) * 0.02));
    var x = Math.max(4, W4 - pad - tw);
    var y = pad;
    var off = Math.max(1, Math.round(fs * 0.06));
    s.drawAtPointWithAttributes($.NSMakePoint(x + off, y - off), black);
    s.drawAtPointWithAttributes($.NSMakePoint(x, y), yellow);
  }

  var outImg = $.CGBitmapContextCreateImage(ctx);
  if (!outImg) return { ok: false, err: '生成图片失败' };
  var fmt = opt.format === 'png' ? 'public.png' : 'public.jpeg';
  var dest = $.CGImageDestinationCreateWithURL($.NSURL.fileURLWithPath(argv[2]), $(fmt), 1, null);
  if (!dest) return { ok: false, err: '无法写入输出文件' };
  var dprops = $.NSMutableDictionary.dictionary;
  if (fmt === 'public.jpeg') {
    dprops.setObjectForKey($(num(opt.quality, 0.92)), $('kCGImageDestinationLossyCompressionQuality'));
  }
  $.CGImageDestinationAddImage(dest, outImg, dprops);
  var ok = $.CGImageDestinationFinalize(dest);
  return { ok: !!ok, width: W4, height: H4, srcWidth: ow, srcHeight: oh, orientation: orient, rotated: rot, output: fmt };
}

function run(argv) {
  try {
    var mode = argv[0];
    var r;
    if (mode === 'info') r = readInfo(argv);
    else if (mode === 'process') r = processImg(argv);
    else r = { ok: false, err: 'unknown mode' };
    console.log(JSON.stringify(r));
  } catch (e) {
    console.log(JSON.stringify({ ok: false, err: String(e) + '\n' + (e.stack || '') }));
  }
}`;

function execFileAsync(bin, args, opts = {}) {
  return new Promise((resolve, reject) => {
    execFile(
      bin,
      args,
      { timeout: opts.timeout || 60000, maxBuffer: opts.maxBuffer || 32 * 1024 * 1024, encoding: 'utf8' },
      (err, stdout, stderr) => {
        if (err) {
          const label = opts.label || path.basename(bin);
          const e = new Error(
            `${label} 执行失败: ${err.message}${stderr ? ' | ' + String(stderr).trim().slice(0, 300) : ''}`
          );
          e.stdout = stdout;
          e.stderr = stderr;
          return reject(e);
        }
        resolve({ stdout: String(stdout || ''), stderr: String(stderr || '') });
      }
    );
  });
}

async function runJxa(script, args) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'cups-mcp-jxa-'));
  const file = path.join(dir, 'run.js');
  fs.writeFileSync(file, script);
  try {
    const { stdout, stderr } = await execFileAsync(
      OSASCRIPT_BIN,
      ['-l', 'JavaScript', file, ...args.map((a) => String(a))],
      { timeout: 60000, maxBuffer: 8 * 1024 * 1024, label: '本机图片/PDF 处理' }
    );
    // 注意：osascript 下 JXA 的 console.log 写到 stderr，这里兼容两者
    const raw = stdout.trim() || stderr.trim();
    const line = raw.split('\n').map((s) => s.trim()).filter(Boolean).pop() || '';
    let data;
    try {
      data = JSON.parse(line);
    } catch {
      throw new Error('本机处理返回无法解析: ' + line.slice(0, 200));
    }
    if (!data || data.ok === false) throw new Error(data?.err || '本机处理失败');
    return data;
  } finally {
    try {
      fs.rmSync(dir, { recursive: true, force: true });
    } catch {}
  }
}

async function imgInfo(file) {
  return runJxa(IMGOPS_JXA, ['info', file]);
}

async function imgProcess(file, outFile, opts) {
  return runJxa(IMGOPS_JXA, ['process', file, outFile, JSON.stringify(opts || {})]);
}

async function pdfPageCount(file) {
  const r = await runJxa(PDFOPS_JXA, ['count', file]);
  if (!(r.pages > 0)) throw new Error('无法读取 PDF（可能已加密或损坏）');
  return r.pages;
}

async function pdfExtractPages(src, out, pages) {
  return runJxa(PDFOPS_JXA, ['extract', src, out, pages.join(',')]);
}

async function pdfScalePct(src, out, pct) {
  return runJxa(PDFOPS_JXA, ['scale', src, out, String(pct)]);
}

function parsePageRangeList(spec, maxPages) {
  const out = new Set();
  for (const part of String(spec).split(/[,，]/)) {
    const s = part.trim();
    if (!s) continue;
    const m = /^(\d+)\s*[-–~]\s*(\d+)$/.exec(s);
    if (m) {
      let a = Number(m[1]);
      let b = Number(m[2]);
      if (a > b) [a, b] = [b, a];
      for (let i = a; i <= b; i++) if (i >= 1 && i <= maxPages) out.add(i);
    } else if (/^\d+$/.test(s)) {
      const i = Number(s);
      if (i >= 1 && i <= maxPages) out.add(i);
    } else {
      throw new Error(`page_range 格式无效: "${spec}"（示例 "1-3,5"）`);
    }
  }
  const list = [...out].sort((a, b) => a - b);
  if (list.length === 0) throw new Error(`page_range "${spec}" 没有有效页码（该文档共 ${maxPages} 页）`);
  return list;
}

// 返回 null 表示交给 cups-web 处理（fit/fill/auto/none），否则返回 10–400 的数字
function parseScalingPercent(v) {
  if (v === undefined || v === null) return null;
  const s = String(v).trim();
  if (!s) return null;
  const lower = s.toLowerCase();
  if (['fit', 'fill', 'auto', 'none'].includes(lower)) return null;
  if (/^\d+(\.\d+)?%?$/.test(s)) {
    const n = Number(s.replace(/%$/, ''));
    if (Number.isFinite(n) && n >= 10 && n <= 400) return Math.round(n * 100) / 100;
    throw new Error(`print_scaling 百分比超出范围（10–400）: "${s}"`);
  }
  throw new Error('print_scaling 仅支持 fit、fill、auto、none 或 10–400 的百分比（如 "80"，可带或不带 %）');
}

function escapeHtml(s) {
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function decodeTextBuffer(buf) {
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    try {
      return new TextDecoder('utf-16le').decode(buf).replace(/^\uFEFF/, '');
    } catch {}
  }
  if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    try {
      return new TextDecoder('utf-16be').decode(buf).replace(/^\uFEFF/, '');
    } catch {}
  }
  const s = buf.toString('utf8');
  if (s.includes('\uFFFD')) {
    try {
      const t = new TextDecoder('gb18030').decode(buf);
      if (t && !t.includes('\uFFFD')) return t.replace(/^\uFEFF/, '');
    } catch {}
  }
  return s.replace(/^\uFEFF/, '');
}

const BASE_DOC_CSS = `@page { margin: 14mm; }
html, body { margin: 0; padding: 0; }
body { font-family: "PingFang SC", "Hiragino Sans GB", "Songti SC", -apple-system, "Helvetica Neue", Arial, sans-serif; font-size: 11pt; line-height: 1.6; color: #111; }
pre { font-family: "SF Mono", Menlo, Monaco, "PingFang SC", monospace; font-size: 9.5pt; line-height: 1.5; white-space: pre-wrap; word-break: break-word; margin: 0; }
code { font-family: "SF Mono", Menlo, Monaco, "PingFang SC", monospace; font-size: 0.92em; }
h1 { font-size: 20pt; margin: 0.6em 0 0.4em; border-bottom: 1px solid #ddd; padding-bottom: 0.2em; }
h2 { font-size: 16pt; margin: 0.7em 0 0.35em; }
h3 { font-size: 13.5pt; margin: 0.6em 0 0.3em; }
h4, h5, h6 { font-size: 12pt; margin: 0.5em 0 0.25em; }
p { margin: 0.45em 0; }
ul, ol { margin: 0.4em 0; padding-left: 1.6em; }
li { margin: 0.15em 0; }
blockquote { margin: 0.5em 0; padding: 0.2em 0.8em; border-left: 3px solid #bbb; color: #444; }
hr { border: none; border-top: 1px solid #ddd; margin: 0.8em 0; }
a { color: #1a5fb4; text-decoration: none; }
pre.md-code { background: #f5f5f5; padding: 0.6em 0.8em; border-radius: 4px; white-space: pre-wrap; word-break: break-word; }
table { border-collapse: collapse; width: 100%; font-size: 9.5pt; margin: 0.5em 0; }
th, td { border: 1px solid #999; padding: 4px 6px; vertical-align: top; word-break: break-word; text-align: left; }
th { background: #eee; }
img { max-width: 100%; height: auto; }
`;

function buildHtmlDocument(title, bodyHtml, extraCss = '') {
  return `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8"><title>${escapeHtml(title)}</title><style>${BASE_DOC_CSS}${extraCss}</style></head><body>${bodyHtml}</body></html>`;
}

function mdInline(s) {
  let t = escapeHtml(s);
  t = t.replace(/`([^`]+)`/g, '<code>$1</code>');
  t = t.replace(/!\[([^\]]*)\]\(([^)\s]+)\)/g, '<img alt="$1" src="$2" />');
  t = t.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, '<a href="$2">$1</a>');
  t = t.replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>');
  t = t.replace(/__([^_]+)__/g, '<strong>$1</strong>');
  t = t.replace(/(^|[^*])\*([^*\n]+)\*/g, '$1<em>$2</em>');
  t = t.replace(/(^|[^_])_([^_\n]+)_/g, '$1<em>$2</em>');
  t = t.replace(/~~([^~]+)~~/g, '<del>$1</del>');
  return t;
}

function markdownToHtml(md) {
  const lines = String(md).replace(/\r\n?/g, '\n').split('\n');
  const out = [];
  let i = 0;
  let listType = '';
  const closeList = () => {
    if (listType) {
      out.push(`</${listType}>`);
      listType = '';
    }
  };
  while (i < lines.length) {
    const line = lines[i];
    if (/^\s*```/.test(line)) {
      closeList();
      const buf = [];
      i++;
      while (i < lines.length && !/^\s*```/.test(lines[i])) {
        buf.push(lines[i]);
        i++;
      }
      i++;
      out.push(`<pre class="md-code"><code>${escapeHtml(buf.join('\n'))}</code></pre>`);
      continue;
    }
    const h = /^(#{1,6})\s+(.*)$/.exec(line);
    if (h) {
      closeList();
      const lvl = h[1].length;
      out.push(`<h${lvl}>${mdInline(h[2].trim())}</h${lvl}>`);
      i++;
      continue;
    }
    if (/^\s*(-{3,}|\*{3,}|_{3,})\s*$/.test(line)) {
      closeList();
      out.push('<hr />');
      i++;
      continue;
    }
    if (/^\s*>\s?/.test(line)) {
      closeList();
      const buf = [];
      while (i < lines.length && /^\s*>\s?/.test(lines[i])) {
        buf.push(lines[i].replace(/^\s*>\s?/, ''));
        i++;
      }
      out.push(`<blockquote>${markdownToHtml(buf.join('\n'))}</blockquote>`);
      continue;
    }
    const ul = /^\s*[-*+]\s+(.*)$/.exec(line);
    const ol = /^\s*\d+[.)]\s+(.*)$/.exec(line);
    if (ul || ol) {
      const want = ul ? 'ul' : 'ol';
      if (listType !== want) {
        closeList();
        listType = want;
        out.push(`<${want}>`);
      }
      out.push(`<li>${mdInline((ul || ol)[1])}</li>`);
      i++;
      continue;
    }
    if (
      /^\s*\|.*\|\s*$/.test(line) &&
      i + 1 < lines.length &&
      /^\s*\|?\s*:?-{2,}/.test(lines[i + 1])
    ) {
      closeList();
      const splitRow = (l) =>
        l
          .trim()
          .replace(/^\|/, '')
          .replace(/\|$/, '')
          .split('|')
          .map((c) => c.trim());
      const head = splitRow(line);
      i += 2;
      const rows = [];
      while (i < lines.length && /^\s*\|.*\|\s*$/.test(lines[i])) {
        rows.push(splitRow(lines[i]));
        i++;
      }
      out.push(
        `<table><thead><tr>${head.map((c) => `<th>${mdInline(c)}</th>`).join('')}</tr></thead><tbody>${rows
          .map((r) => `<tr>${r.map((c) => `<td>${mdInline(c)}</td>`).join('')}</tr>`)
          .join('')}</tbody></table>`
      );
      continue;
    }
    if (!line.trim()) {
      closeList();
      i++;
      continue;
    }
    closeList();
    const buf = [line];
    i++;
    while (
      i < lines.length &&
      lines[i].trim() &&
      !/^\s*(```|#{1,6}\s|>|[-*+]\s|\d+[.)]\s|\|)/.test(lines[i]) &&
      !/^\s*(-{3,}|\*{3,}|_{3,})\s*$/.test(lines[i])
    ) {
      buf.push(lines[i]);
      i++;
    }
    out.push(`<p>${mdInline(buf.join('\n')).replace(/\n/g, '<br />')}</p>`);
  }
  closeList();
  return out.join('\n');
}

function parseCsvText(text) {
  const s = String(text).replace(/^\uFEFF/, '');
  const firstLine = s.split(/\r?\n/)[0] || '';
  const counts = [
    [',', (firstLine.match(/,/g) || []).length],
    [';', (firstLine.match(/;/g) || []).length],
    ['\t', (firstLine.match(/\t/g) || []).length],
  ];
  counts.sort((a, b) => b[1] - a[1]);
  const delim = counts[0][1] > 0 ? counts[0][0] : ',';
  const rows = [];
  let row = [];
  let cell = '';
  let inQ = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (inQ) {
      if (c === '"') {
        if (s[i + 1] === '"') {
          cell += '"';
          i++;
        } else inQ = false;
      } else cell += c;
    } else if (c === '"' && cell === '') {
      inQ = true;
    } else if (c === delim) {
      row.push(cell);
      cell = '';
    } else if (c === '\n' || c === '\r') {
      if (c === '\r' && s[i + 1] === '\n') i++;
      row.push(cell);
      cell = '';
      rows.push(row);
      row = [];
    } else cell += c;
  }
  if (cell !== '' || row.length > 0) {
    row.push(cell);
    rows.push(row);
  }
  const clean = rows.filter((r) => r.some((c) => String(c).trim() !== ''));
  if (!clean.length) return '<p>（空表格）</p>';
  const width = clean.reduce((m, r) => Math.max(m, r.length), 0);
  const esc = (v) => escapeHtml(String(v == null ? '' : v));
  const head = clean[0];
  const body = clean.slice(1);
  let html = '<table><thead><tr>';
  for (let i = 0; i < width; i++) html += `<th>${esc(head[i] || '')}</th>`;
  html += '</tr></thead><tbody>';
  for (const r of body) {
    html += '<tr>';
    for (let i = 0; i < width; i++) html += `<td>${esc(r[i] || '')}</td>`;
    html += '</tr>';
  }
  html += '</tbody></table>';
  return html;
}

// ---------------- 本机打印预处理管线（远端只提交文件 + 打印需求） ----------------

const IMAGE_EXTS = new Set([
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.bmp',
  '.heic',
  '.heif',
  '.tif',
  '.tiff',
  '.psd',
  '.ico',
  '.jp2',
  '.avif',
]);
const HTML_EXTS = new Set(['.html', '.htm', '.xhtml']);
const MD_EXTS = new Set(['.md', '.markdown']);
const CSV_EXTS = new Set(['.csv']);
const PLAIN_TEXT_EXTS = new Set(['.txt', '.text', '.log']);
const TEXTUTIL_EXTS = new Set(['.rtf', '.rtfd', '.doc', '.docx', '.odt']);

function extOf(filename) {
  return path.extname(String(filename || '')).toLowerCase();
}

function stripExt(filename) {
  const e = extOf(filename);
  return e ? filename.slice(0, -e.length) : filename;
}

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix || 'cups-mcp-'));
}

function cleanupDir(dir) {
  try {
    fs.rmSync(dir, { recursive: true, force: true });
  } catch {}
}

function htmlBufferToPdf(html, tempDir, name = 'doc') {
  const file = path.join(tempDir, `${name}.html`);
  fs.writeFileSync(file, html, 'utf8');
  return edgePrintUrl(pathToFileURL(file).href, path.join(tempDir, `${name}.pdf`));
}

function compressPageList(pages) {
  const parts = [];
  let start = pages[0];
  let prev = pages[0];
  for (let i = 1; i <= pages.length; i++) {
    const cur = pages[i];
    if (cur === prev + 1) {
      prev = cur;
      continue;
    }
    parts.push(start === prev ? String(start) : `${start}-${prev}`);
    start = cur;
    prev = cur;
  }
  return parts.join(',');
}

function normalizeHtmlEncoding(buf) {
  let html = decodeTextBuffer(buf);
  html = html.replace(/(<meta[^>]+charset\s*=\s*["']?)([^"'\s>]+)/i, '$1utf-8');
  if (!/<meta[^>]+charset/i.test(html) && !/<meta[^>]+http-equiv\s*=\s*["']?content-type/i.test(html)) {
    if (/<head[^>]*>/i.test(html)) html = html.replace(/<head([^>]*)>/i, '<head$1><meta charset="utf-8">');
    else html = `<meta charset="utf-8">${html}`;
  }
  return html;
}

function hasExplicitImageOps(args) {
  const nonEmpty = (v) => v !== undefined && v !== null && String(v).trim() !== '';
  if (nonEmpty(args.rotation) && Number(args.rotation) !== 0) return true;
  if (args.invert || args.compress_images || args.photo_date_watermark) return true;
  if (nonEmpty(args.max_side) || nonEmpty(args.quality) || nonEmpty(args.image_format)) return true;
  if (nonEmpty(args.print_scaling)) {
    const s = String(args.print_scaling).trim().toLowerCase();
    if (!['fit', 'fill', 'auto', 'none'].includes(s)) return true;
  }
  return false;
}

async function processImageLocally(buf, filename, ext, args, steps, tempDir) {
  const inFile = path.join(tempDir, `input${ext || '.img'}`);
  fs.writeFileSync(inFile, buf);
  const pct = parseScalingPercent(args.print_scaling);
  let rotation = 0;
  if (args.rotation !== undefined && args.rotation !== null && String(args.rotation).trim() !== '') {
    rotation = Number(args.rotation);
    if (!Number.isFinite(rotation)) throw new Error('rotation 需为数字角度（如 90、-15、37.5）');
    rotation = Math.round(rotation * 100) / 100;
  }
  let info;
  try {
    info = await imgInfo(inFile);
  } catch (e) {
    if (!hasExplicitImageOps(args)) return null; // 本机无法解码时原样提交
    throw new Error(`本机无法解析图片 ${filename}（${e.message}）；请确认图片未损坏`);
  }
  const invert = Boolean(args.invert);
  const wantDate = Boolean(args.photo_date_watermark);
  const dateText = wantDate && info.date ? info.date : '';
  let maxSide = 0;
  if (args.max_side !== undefined && args.max_side !== null && String(args.max_side).trim() !== '') {
    maxSide = Number(args.max_side);
    if (!Number.isFinite(maxSide) || maxSide < 200 || maxSide > 12000) {
      throw new Error('max_side 需为 200–12000 的像素值');
    }
    maxSide = Math.round(maxSide);
  }
  const compress = Boolean(args.compress_images);
  const explicitQuality = args.quality !== undefined && args.quality !== null && String(args.quality).trim() !== '';
  let quality = 0.92;
  if (explicitQuality) {
    const q = Number(args.quality);
    if (!Number.isFinite(q) || q < 1 || q > 100) throw new Error('quality 需为 1–100 的数值');
    quality = Math.min(1, Math.max(0.01, q / 100));
  } else if (compress) {
    quality = 0.82;
  }
  if (compress && !maxSide) maxSide = 2400;
  let fmt = 'jpeg';
  if (typeof args.image_format === 'string' && args.image_format.trim()) {
    const v = args.image_format.trim().toLowerCase();
    if (!['jpeg', 'jpg', 'png'].includes(v)) throw new Error('image_format 仅支持 jpeg 或 png');
    fmt = v === 'png' ? 'png' : 'jpeg';
  } else if (ext === '.png') {
    fmt = 'png';
  }
  const sameFormat = (fmt === 'jpeg' && (ext === '.jpg' || ext === '.jpeg')) || (fmt === 'png' && ext === '.png');
  const noChange =
    info.orientation <= 1 &&
    Math.abs(rotation) < 0.0001 &&
    !invert &&
    pct === null &&
    !wantDate &&
    !maxSide &&
    !compress &&
    sameFormat &&
    !explicitQuality;
  if (noChange) return null; // 无任何本机处理需求，原样提交
  const opts = { autoOrient: true, rotation, invert, quality, format: fmt };
  if (pct !== null) opts.padPct = pct;
  if (maxSide) opts.maxSide = maxSide;
  if (dateText) opts.dateText = dateText;
  const outExt = fmt === 'png' ? '.png' : '.jpg';
  const outFile = path.join(tempDir, `output${outExt}`);
  const res = await imgProcess(inFile, outFile, opts);

  steps.push(
    `本机图片处理：${info.width}×${info.height}` +
      (info.orientation > 1 ? `，按 EXIF 方向(${info.orientation})自动摆正` : '')
  );
  if (Math.abs(rotation) > 0.0001) steps.push(`顺时针旋转 ${rotation}°`);
  if (invert) steps.push('反色（负片）');
  if (pct !== null) steps.push(`按 ${pct}% 缩放并留白居中`);
  if (dateText) steps.push(`叠加拍摄日期水印 ${dateText}`);
  else if (wantDate) steps.push('未找到 EXIF 拍摄日期，未叠加日期水印');
  if (compress) steps.push(`压缩图片${maxSide ? `（最长边 ≤ ${maxSide}px）` : ''}，JPEG 质量 ${Math.round(quality * 100)}`);
  else if (maxSide) steps.push(`最长边限制为 ≤ ${maxSide}px`);
  steps.push(`输出 ${res.width}×${res.height} ${fmt.toUpperCase()}`);

  delete args.rotation;
  delete args.invert;
  delete args.compress_images;
  delete args.photo_date_watermark;
  delete args.max_side;
  delete args.quality;
  delete args.image_format;
  if (pct !== null) args.print_scaling = 'fit';

  return {
    buf: fs.readFileSync(outFile),
    filename: `${stripExt(filename)}${outExt}`,
    mime: fmt === 'png' ? 'image/png' : 'image/jpeg',
  };
}

async function applyPdfRequest(pdfBuf, args, steps, tempDir) {
  let cur = path.join(tempDir, 'stage.pdf');
  fs.writeFileSync(cur, pdfBuf);
  const pages = await pdfPageCount(cur);

  let selected = null;
  if (args.page_range !== undefined && args.page_range !== null && String(args.page_range).trim() !== '') {
    selected = parsePageRangeList(args.page_range, pages);
  }
  const setRaw = typeof args.page_set === 'string' ? args.page_set.trim().toLowerCase() : '';
  if (setRaw && setRaw !== 'all') {
    if (!['even', 'odd', 'even-reverse'].includes(setRaw)) {
      throw new Error('page_set 仅支持 all、even、odd、even-reverse');
    }
    const base = selected || Array.from({ length: pages }, (_, i) => i + 1);
    if (setRaw === 'odd') selected = base.filter((_, idx) => idx % 2 === 0);
    else if (setRaw === 'even') selected = base.filter((_, idx) => idx % 2 === 1);
    else selected = base.filter((_, idx) => idx % 2 === 1).reverse();
    if (!selected.length) throw new Error('按 page_range / page_set 筛选后没有可打印页面');
  }
  delete args.page_range;
  delete args.page_set;
  if (selected) {
    const full = selected.length === pages && selected.every((p, i) => p === i + 1);
    if (!full) {
      const out = path.join(tempDir, 'pages.pdf');
      await pdfExtractPages(cur, out, selected);
      cur = out;
      steps.push(`本机抽取 PDF 页面：${compressPageList(selected)}（原文档共 ${pages} 页）`);
    }
  }

  const pct = parseScalingPercent(args.print_scaling);
  if (pct !== null) {
    const out = path.join(tempDir, 'scaled.pdf');
    await pdfScalePct(cur, out, pct);
    cur = out;
    steps.push(`本机按 ${pct}% 缩放 PDF 并居中（页面尺寸不变）`);
    delete args.print_scaling;
  }
  return fs.readFileSync(cur);
}

async function convertDocumentToPdf(buf, filename, ext, steps, tempDir) {
  const base = stripExt(filename);
  if (HTML_EXTS.has(ext)) {
    const html = normalizeHtmlEncoding(buf);
    const htmlFile = path.join(tempDir, ext === '.xhtml' ? 'doc.xhtml' : 'doc.html');
    fs.writeFileSync(htmlFile, html, 'utf8');
    const pdf = await edgePrintUrl(pathToFileURL(htmlFile).href, path.join(tempDir, 'doc.pdf'));
    steps.push('本机用无头 Edge 将 HTML 渲染为 PDF');
    return pdf;
  }
  if (ext === '.svg') {
    const svg = decodeTextBuffer(buf)
      .replace(/^\uFEFF/, '')
      .replace(/<\?xml[\s\S]*?\?>/i, '')
      .replace(/<!DOCTYPE[\s\S]*?>/i, '')
      .trim();
    const html =
      '<!DOCTYPE html><html><head><meta charset="utf-8"><style>' +
      '@page{margin:10mm}html,body{margin:0;padding:0}' +
      'body{display:flex;align-items:center;justify-content:center;min-height:100vh}' +
      'svg{max-width:100%;max-height:100%}</style></head><body>' +
      svg +
      '</body></html>';
    const pdf = await htmlBufferToPdf(html, tempDir, 'svg');
    steps.push('本机将 SVG 渲染为 PDF');
    return pdf;
  }
  if (MD_EXTS.has(ext) || CSV_EXTS.has(ext) || PLAIN_TEXT_EXTS.has(ext)) {
    const text = decodeTextBuffer(buf);
    let body;
    let label;
    if (MD_EXTS.has(ext)) {
      body = markdownToHtml(text);
      label = 'Markdown';
    } else if (CSV_EXTS.has(ext)) {
      body = parseCsvText(text);
      label = 'CSV 表格';
    } else {
      body = `<pre>${escapeHtml(text)}</pre>`;
      label = '纯文本';
    }
    const html = buildHtmlDocument(base || filename, body);
    const pdf = await htmlBufferToPdf(html, tempDir, 'doc');
    steps.push(`本机将 ${label} 排版并渲染为 PDF`);
    return pdf;
  }
  if (TEXTUTIL_EXTS.has(ext)) {
    const srcFile = path.join(tempDir, `src${ext}`);
    fs.writeFileSync(srcFile, buf);
    const outHtml = path.join(tempDir, 'doc.html');
    try {
      await execFileAsync(TEXTUTIL_BIN, ['-convert', 'html', '-output', outHtml, srcFile], {
        timeout: 60000,
        label: '本机文档转换(textutil)',
      });
    } catch (e) {
      throw new Error(`本机无法转换 ${filename}：${e.message}。请将其另存为 PDF 后重试`);
    }
    if (!fs.existsSync(outHtml) || fs.statSync(outHtml).size < 10) {
      throw new Error(`本机无法转换 ${filename}：未生成有效中间 HTML。请将其另存为 PDF 后重试`);
    }
    const pdf = await edgePrintUrl(pathToFileURL(outHtml).href, path.join(tempDir, 'doc.pdf'));
    steps.push(`本机将 ${ext.slice(1).toUpperCase()} 转换为 PDF`);
    return pdf;
  }
  throw new Error(`不支持的文档类型: ${ext || filename}`);
}

async function prepareLocalPrint(buf, filename, mime, rawArgs) {
  const args = { ...rawArgs };
  const steps = [];
  const meta = { steps };
  const originalName = filename;
  if (!extOf(filename)) {
    const fixed = withExtFromMime(filename, mime);
    if (fixed !== filename) filename = fixed;
  }
  const ext = extOf(filename);
  const lowerMime = String(mime || '').toLowerCase().split(';')[0].trim();
  const isSvg = ext === '.svg' || lowerMime === 'image/svg+xml';
  const isImage = !isSvg && (IMAGE_EXTS.has(ext) || lowerMime.startsWith('image/'));
  const isPdf = ext === '.pdf' || lowerMime === 'application/pdf';
  const isDoc =
    HTML_EXTS.has(ext) ||
    isSvg ||
    MD_EXTS.has(ext) ||
    CSV_EXTS.has(ext) ||
    PLAIN_TEXT_EXTS.has(ext) ||
    TEXTUTIL_EXTS.has(ext) ||
    (!isPdf &&
      !isImage &&
      ['text/plain', 'text/html', 'text/markdown', 'text/csv', 'application/rtf', 'application/xhtml+xml'].includes(lowerMime));

  if (isImage) {
    const tempDir = makeTempDir('cups-mcp-img-');
    try {
      const r = await processImageLocally(buf, filename, ext, args, steps, tempDir);
      if (!r) return { buf, filename: originalName, mime, args, meta: { steps: [] } };
      if (r.filename !== originalName) meta.convertedFrom = originalName;
      return { ...r, args, meta };
    } finally {
      cleanupDir(tempDir);
    }
  }
  if (isPdf) {
    const tempDir = makeTempDir('cups-mcp-pdf-');
    try {
      const outBuf = await applyPdfRequest(buf, args, steps, tempDir);
      return { buf: outBuf, filename, mime: 'application/pdf', args, meta };
    } finally {
      cleanupDir(tempDir);
    }
  }
  if (isDoc) {
    const tempDir = makeTempDir('cups-mcp-doc-');
    try {
      const pdfBuf = await convertDocumentToPdf(buf, filename, ext, steps, tempDir);
      const outBuf = await applyPdfRequest(pdfBuf, args, steps, tempDir);
      meta.convertedFrom = originalName;
      return { buf: outBuf, filename: `${stripExt(filename)}.pdf`, mime: 'application/pdf', args, meta };
    } finally {
      cleanupDir(tempDir);
    }
  }
  // 其余格式（如 xls/xlsx/ppt/pptx/ofd）：原样交给本机 cups-web 后端
  return { buf, filename: originalName, mime, args, meta: { steps: [] } };
}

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
      '缩放方式：fit=完整适应纸张（保持比例，可能留白）；fill=铺满纸张（保持比例，超出部分裁切）；auto/none=交给 CUPS 处理；也可传百分比 "10"–"400"（如 "80" 表示 80%，可带或不带 %，100 为原尺寸）。百分比由本机 MCP 网关处理（图片：扩画布缩放并留白居中；PDF/文档：内容按比例缩放并居中，页面尺寸不变），无需 gs。注意：图片传百分比表示“在画布上缩小内容并保留白边”，如需放大到铺满请用 fill',
  },
  rotation: {
    type: 'number',
    description:
      '仅图片：顺时针旋转角度（度），支持任意角度（如 90、180、-15、37.5），默认 0；由网关本机处理，会自动先按 EXIF 摆正再旋转',
  },
  invert: { type: 'boolean', description: '仅图片：是否反色（负片效果），默认 false；网关本机处理' },
  compress_images: {
    type: 'boolean',
    description:
      '仅图片：打印前压缩图片（默认最长边缩到 ≤2400px 且 JPEG 质量 82，可配合 max_side/quality 自定），默认 false；网关本机处理',
  },
  max_side: {
    type: 'integer',
    minimum: 200,
    maximum: 12000,
    description: '仅图片：按最长边等比缩小到不超过该像素值（不放大），由网关本机处理；不传则不缩放',
  },
  quality: {
    type: 'integer',
    minimum: 1,
    maximum: 100,
    description: '仅图片：输出 JPEG 质量 1–100（默认 92；compress_images=true 时默认 82），由网关本机处理',
  },
  image_format: {
    type: 'string',
    enum: ['jpeg', 'png'],
    description: '仅图片：本机处理后的输出格式，默认 PNG 输入保持 PNG、其余输出 JPEG',
  },
  photo_date_watermark: {
    type: 'boolean',
    description: '仅图片：是否叠加拍摄日期水印（取 EXIF 拍摄日期，右下角黄色黑描边；无日期则跳过），默认 false；网关本机处理',
  },
  page_range: {
    type: 'string',
    description: '页码范围，如 "1-3,5"（PDF 与可转 PDF 的文档由网关本机抽取指定页后打印；其它格式交 cups-web）',
  },
  page_set: {
    type: 'string',
    enum: ['all', 'even', 'odd', 'even-reverse'],
    description:
      '奇偶页打印：all=全部；odd=奇数页；even=偶数页；even-reverse=偶数页倒序（双面手动翻页常用）。PDF/文档由网关本机处理',
  },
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

【重要原则：远端只提交文件和打印需求，不要在本机解析或编辑文档/图片】
- 调用方的 Agent 只需把原始文件（或链接/文本）和打印需求（份数、页码、旋转、缩放、反色、日期水印、压缩、格式转换等）交给本服务。
- 所有文档解析、格式转换、图片处理、PDF 页码抽取与缩放，全部由 MCP 网关（与打印机同机，macOS + Edge + textutil + 系统图像/PDF 框架）在本地完成；不需要也不建议先用 sips/ImageMagick/Pillow/LibreOffice 预处理，避免重复变换或画质损失。
- 打印结果中的 convertedFrom 表示本机转换前的原始文件名；localProcessing 数组列出本机实际执行的每一步处理，可用于确认需求是否生效。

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
4. 调用 print_text / print_file / print_url 提交打印（把原始文件 + 打印需求一次传全，网关本机自动处理）。
5. 返回 ok、printer、filename、jobId、pages、sides、isColor、copies，以及本机处理信息 convertedFrom、localProcessing。jobId 只代表已进入打印队列（IPP 已接受），不代表已物理打印完成。
6. 查询进度用 list_jobs（排队/打印中）或 list_print_history（历史，含状态）；取消用 cancel_job(job_id + printer 或 printer_uri)。
提示：所有参数都有默认值，只传需要的参数；不要传空字符串或 null。

================================================================
【三、按内容类型选择工具（速查表）】
- 纯文字（便签、小票、临时文本）→ print_text：文字直接放 text，不需要上传文件。
- 文件（PDF、图片、文档、表格/演示、OFD 等）→ print_file：url / content_base64 / file_path 三选一（必须且只能传一个）。
- 网页或网络链接 → print_url：HTML 网页用网关本机无头 Edge 渲染为 PDF；文件直链按类型自动走本机处理管线。
- 重打历史文件 → reprint：传 record_id，无需重新上传。
- 图片：统一用 print_file（三种上传方案均可，配图片参数即可）；每页多图排版（per_page）MCP 不支持，见第五章。

================================================================
【四、print_file 的三种上传方案与支持格式】
三种方案必须且只能提供一种：
1) url（http/https 公网可访问的文件直链）
   - 网关在服务端下载后提交；单文件 ≤50MB，下载超时 90 秒。
   - 文件名/类型优先取响应 Content-Type 或 URL 路径；若 URL 无扩展名且响应头无法判断类型，请同时传 filename（含扩展名）。
   - 需要登录、临时签名、仅内网/localhost 可访问的地址会失败；改用 content_base64 或 file_path。
   - 打印需要登录或相对资源较多的网页请用 print_url；本地 HTML 文件可用 print_file（网关同样会用 Edge 渲染为 PDF）。
2) content_base64（文件字节的 base64 字符串）
   - 必须同时提供 filename 且带正确扩展名（如 "report.pdf"、"photo.jpg"）；支持 data URL 前缀（data:application/pdf;base64,....）。
   - 解码后单文件 ≤50MB；整个 MCP HTTP 请求体 ≤80MB（base64 体积约为原文件 1.33 倍，请留余量）。
   - 适合：Agent 本地有文件、既没有公网链接、也无法访问网关文件系统时。直接把原文件编码上传即可，无需转换或处理。
   - 编码命令：python3 -c "import base64,sys; print(base64.b64encode(open(sys.argv[1],'rb').read()).decode())" photo.jpg
3) file_path（网关所在机器的本机文件路径）
   - 支持 ~ 展开（如 "~/Documents/a.pdf"）；单文件 ≤50MB；必须是已存在的普通文件，否则报“文件不存在”。
   - 文件名默认取 basename。仅当 Agent 与网关同机或共享文件系统时可用；否则请用 content_base64 或 url（不要猜路径）。

支持格式与处理方式（网关自动识别，无需指定 converter）：
A) 图片：.png .jpg .jpeg .gif .webp .bmp .heic .heif .tif .tiff .psd .ico .jp2 .avif
   - 网关本机解码，自动按 EXIF 方向摆正，再执行 rotation/invert/百分比缩放/压缩/日期水印/格式转换，输出 JPEG 或 PNG。
   - GIF 仅取第一帧；本机无法解码的图片，若没有显式图片处理需求会原样交给 cups-web；若带了显式图片处理需求则报错提示图片无法解析。
B) PDF：.pdf
   - 网关本机读取页数并按 page_range/page_set 抽取重排；百分比 print_scaling 在本机按内容缩放并居中（页面尺寸不变）。
C) 网关本机转换为 PDF 后打印（转换后同样支持页码抽取与百分比缩放）：
   - HTML 网页文件：.html .htm .xhtml（本机无头 Microsoft Edge 渲染，可用 file:// 同目录相对资源）
   - SVG 矢量图：.svg（本机排版居中后 Edge 渲染）
   - Markdown / CSV / 纯文本：.md .markdown / .csv / .txt .text .log（本机转成排版 HTML 再 Edge 渲染）
   - Word/RTF/ODT：.rtf .rtfd .doc .docx .odt（本机 textutil 转 HTML 再 Edge 渲染）
D) 交给本机 cups-web 后端转换：.xls .xlsx .ppt .pptx .ofd（若转换失败或效果不佳，建议提供 PDF 后重试）
E) 其他未列出格式：尽量先转为 PDF 再上传。
- 务必保留正确扩展名；加密/需要密码/损坏的文件无法解析会报错。
- 如需更精确的排版控制，可直接提供 PDF（PDF 是最稳妥的打印格式）。
限制：单文件 ≤50MB；MCP 请求体 ≤80MB；打印提交超时 300 秒；每次只打印一个文件。

================================================================
【五、图片打印与图片处理（全部由网关本机处理）】
5.1 处理流程
- print_file 每次提交一张图片（支持 .png .jpg .jpeg .gif .webp .bmp .heic .heif .tif .tiff .psd .ico .jp2 .avif；三种上传方案同第四章）。
- 网关本机先按 EXIF 方向自动摆正，再按传入的图片参数（旋转、反色、百分比缩放、压缩、日期水印、格式转换）一次性处理，输出 JPEG（PNG 输入默认保持 PNG，可用 image_format 指定），随后由本机 cups-web 按方向/纸张/缩放排版成 PDF 并交给 CUPS 打印。
- 重要默认值：color 默认 false（黑白）！打印彩色照片/彩色图必须显式传 color=true。
- 多张图片请逐张调用 print_file（可分别设置参数）；每页多图排版（per_page=2/4/6/9）需要一次提交多张，MCP 不支持，可在 cups-web 网页端提交，或对历史多图照片记录用 reprint 覆盖 per_page。
- 返回中如果本机处理改变了文件名/格式（如 photo.heic 处理为 photo.jpg），会带 convertedFrom: "photo.heic"；localProcessing 列出本机处理步骤。

5.2 图片处理参数（全部由网关本机执行，直接传原始图片 + 参数即可，不要在远端预处理）
参数                 取值                               默认        作用
rotation            任意数字（度）                     0           顺时针旋转图片内容，支持任意角度（如 90、-15、37.5）；本机会先按 EXIF 摆正再旋转。90=向右转 90°，180=倒置，-90/270=逆时针 90°
orientation         auto / portrait / landscape       auto        页面/纸张方向（不是旋转图片本身）：auto 时单图按图片横竖自动选横/纵向；portrait=纵向；landscape=横向
paper_size          A4 / Letter / 4x6 / 5inch 等      打印机默认  纸张/画布尺寸，取值依驱动支持（先 get_printer_options 确认）
paper_type          plain / photo 等                   打印机默认  纸张类型；照片纸可传 photo（依驱动支持）
media_source        纸盒/进纸来源名                     打印机默认  仅在需要指定纸盒时传
print_scaling       fit / fill / auto / none / "10"–"400"  默认    缩放方式，详见 5.3
invert              true / false                       false       反色（负片）
compress_images     true / false                       false       打印前压缩图片（默认最长边 ≤2400px、JPEG 质量 82）
max_side            200–12000 整数                     不缩放      按最长边等比缩小到不超过该像素值（不放大）
quality             1–100 整数                         92（压缩时 82） 输出 JPEG 质量
image_format        jpeg / png                          PNG 输入保持 PNG，其余 JPEG  本机处理后的输出格式
photo_date_watermark true / false                      false       叠加拍摄日期水印（取 EXIF 拍摄日期，右下角黄色黑描边；无日期则跳过）
copies              整数 ≥1                            1           份数
color               true / false                       false       是否彩色（默认黑白，彩色务必 true）
watermark_text      任意文字                             无          文字水印（由 cups-web 生成 PDF 后叠加）
rotation 与 orientation 的区别：rotation 转图片内容；orientation 选纸张/画布横竖，两者独立，可同时使用。

5.3 print_scaling 缩放详解
- fit：完整显示整张图片，保持比例，不裁切，四周可能留白（想完整看到整张图时用）。
- fill：等比放大铺满纸张/内容区，保持比例，超出部分会被裁切（类似手机“铺满”）；cups-web 会标记该布局，避免 CUPS 二次裁切；是否真正无边距取决于打印机驱动与纸张支持。
- auto / none / 不传：交给 CUPS/驱动按默认策略处理（各驱动可能不同，不适合精确控制时改用 fit/fill/百分比）。
- 百分比：可直接传 "80" 或 "80%"（范围 10–400，100 为原尺寸；数字可带或不带 %）。本机处理规则：
  * 图片：把内容按百分比缩小并扩张画布留白居中（例如 "80" 表示图片内容缩到 80%，四周留白 10%），再以 fit 方式打印；不会放大到铺满（放大铺满请用 fill）。
  * PDF/文档：用本机 PDF 框架把页面内容按百分比缩放并居中，页面尺寸不变，然后按实际页面打印。
  * 不再需要 Ghostscript。

5.4 常见图片打印需求 → 参数配方
- 照片完整打印不裁切：print_scaling="fit"（可选 paper_size、orientation="auto"）。
- 6 寸照片无边距铺满：paper_size="4x6", paper_type="photo", print_scaling="fill", color=true（orientation 可 auto 或显式指定；无边距取决于驱动/纸张）。
- 照片方向横着出来了：传 rotation=90（或 -90 / 180）；若整页横竖不对，再调 orientation="landscape"/"portrait"。两者不要混淆。
- 手机照片 EXIF 方向异常：不需要做任何本地处理，网关会自动按 EXIF 摆正；如需额外旋转再传 rotation（网关只会旋转一次）。
- 要求缩小到 80%：print_scaling="80"（或 "80%"）。
- 黑白/彩色：默认黑白；彩色照片传 color=true。
- 负片效果：invert=true。
- 超大照片打印慢/上传慢：compress_images=true（可配 max_side、quality 自定），由网关本机压缩。
- 需要打印拍摄日期：photo_date_watermark=true（EXIF 有拍摄日期时生效）。
- HEIC/WebP/TIFF 转 JPEG 打印：直接上传原图即可（可传 image_format="jpeg"、quality 指定）；网关本机转换。
- 需要多图拼版每页 2/4/6/9 张：MCP print_file 不支持（每次一张），可使用 cups-web 网页端提交。

5.5 图片处理限制
- 动图（GIF 等）只取第一帧打印。
- 日期水印依赖 EXIF 拍摄日期，无日期时跳过并在 localProcessing 中说明。
- 若本机无法解码某张图片：未传任何显式图片处理参数时原样提交给 cups-web；传了处理参数时报错“本机无法解析图片…”。

================================================================
【六、print_text（纯文本）】
- 必填：text（非空字符串，支持多行、UTF-8）。filename 可选（默认 print-text-<时间戳>.txt）。
- 无需上传文件；网关生成 UTF-8 文本文件后提交打印。适合便签、小票、临时文字。
- 支持通用打印参数（copies、color、duplex/sides、paper_size、orientation 等）。

================================================================
【七、print_url（网页与网络链接）】
- 必填：url（http/https）。网关先请求判定类型：
  * 网页（Content-Type 为 text/html 或 application/xhtml+xml，或扩展名 .html/.htm，或无法判定）→ 网关本机用无头 Microsoft Edge 直接渲染该 URL 为 PDF（超时 90 秒，输出 "<网页名>.pdf"），再执行本机 PDF 页码抽取 / 百分比缩放等处理。需要登录、验证码、强交互或依赖登录态的页面可能失败；失败时请改用 PDF 直链或 print_file。
  * PDF / 图片 / 文档（HTML、SVG、MD、CSV、TXT、RTF、DOC、DOCX、ODT）/ 表格演示 / OFD 等文件直链 → 按类型自动走与 print_file 相同的本机处理管线（图片处理、页码抽取、缩放、本机转换等全部生效）。
- 限制：单文件 ≤50MB，下载超时 90 秒；HTML 渲染 90 秒。print_url 支持全部通用参数（含 rotation 等图片参数）。
- 提示：需要相对资源/样式/脚本正常加载的在线网页优先用 print_url；print_file 的 url 方案适合直达文件。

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
print_scaling       fit / fill / auto / none 或 10–400 百分比（如 "80" / "80%"）；百分比由网关本机处理（详见 5.3）
rotation            仅图片：顺时针旋转角度（任意数字，度；见 5.2），网关本机处理
invert              仅图片：反色
compress_images     仅图片：打印前压缩
max_side            仅图片：最长边限制（像素），网关本机处理
quality             仅图片：JPEG 质量 1–100，网关本机处理
image_format        仅图片：输出格式 jpeg / png，网关本机处理
photo_date_watermark 仅图片：EXIF 拍摄日期水印，网关本机处理
page_range          页码范围，如 "1-3,5"；PDF 与已由网关转为 PDF 的文档在本机抽取后再打印（xls/xlsx/ppt/pptx/ofd 交后端处理）
page_set            all（默认）/ even / odd / even-reverse（奇偶页；even-reverse=偶数页倒序，方便手动双面）；与 page_range 同时使用时基于 page_range 结果再筛选
mirror              true/false（镜像），默认 false
number_up           每张纸打印 N 页：1/2/4/6/9/16，默认 1
page_border         N-up 页边框（仅 N-up 时生效）
watermark_text      文字水印（由 cups-web 生成 PDF 后叠加）
allow_font_fallback true/false，默认 false；cups-web 文档转换因缺字体失败时可改 true（排版可能变化）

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
- “文件过大”：单文件 50MB / 请求体 80MB 限制；可传 url/file_path 绕开 base64 膨胀，或请求网关用 compress_images/max_side 压缩（仍需先上传成功）。
- 打印网页失败/排版异常：优先用 print_url（Edge 直接渲染 URL，可加载相对资源）；需要登录、验证码或强交互的页面可能失败，改用 PDF 或 print_file。
- 图片方向不对：网关已自动按 EXIF 摆正；如需额外调整，用 rotation（任意角度，顺时针，如 90、-90、180）旋转图片内容，用 orientation 选页面横竖（两者独立）。
- 图片打印成黑白：color 默认 false，传 color=true。
- 缩放没生效/报错：百分比范围 10–400（如 "80" 或 "80%"）；fit/fill/auto/none 为小写英文。图片百分比是“缩小内容并留白居中”，放大铺满请用 fill。
- 图片被裁切：fill 会铺满裁切，想要完整图用 fit。
- “本机无法解析图片…”：图片损坏/格式本机无法解码；未传任何显式图片处理参数时会自动原样提交，传了处理参数则报此错，可改用其它图片格式或 PDF。
- “本机无法转换 …（textutil/Edge）”或文档转 PDF 失败：检查文件是否损坏/加密；可传 PDF 重试；Word/RTF/ODT 依赖本机文本转换能力，xls/xlsx/ppt/pptx/ofd 由 cups-web 后端转换，仍失败请提供 PDF。
- 日期水印没有出现：照片缺少 EXIF 拍摄日期（可查看 localProcessing 中是否提示“未找到 EXIF 拍摄日期”）。
- 动图只打印了一帧：GIF 等只取首帧，属预期行为。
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
      '获取完整打印指南（首次使用或不确定时强烈建议先调用）：认证方式、推荐调用顺序、按内容类型选择工具、print_file 三种上传方案（url / content_base64 / file_path）与支持格式（图片 / PDF / HTML / SVG / MD / CSV / TXT / RTF / DOC / DOCX / ODT 等由网关本机转换处理，xls/xlsx/ppt/pptx/ofd 交 cups-web）、全部打印参数（copies、页码 page_range/page_set、rotation 任意角度、print_scaling 百分比、invert、compress_images、max_side、quality、image_format、photo_date_watermark、纸张/方向等）与常见需求配方、返回字段 convertedFrom/localProcessing、限制与常见错误排查。核心原则：远端只需提交原始文件和打印需求，不要在远端解析或编辑文档/图片。',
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
      '打印单个文件：直接上传原始文件 + 打印需求即可，所有解析/转换/图片处理均由网关本机完成（不要在远端预处理）。支持：图片 png/jpg/jpeg/gif/webp/bmp/heic/heif/tif/tiff/psd/ico/jp2/avif；PDF；本机转 PDF 的 html/htm/xhtml、svg、md/markdown、csv、txt/text/log、rtf/rtfd、doc/docx/odt；xls/xlsx/ppt/pptx/ofd 交 cups-web 后端。上传方案三选一（必须且只能给一个）：① url=公网可访问直链，网关下载（≤50MB，超时90s）；② content_base64=文件字节 base64，必须同时给 filename（含扩展名，可带 data URL 前缀；解码后≤50MB，请求体≤80MB）；③ file_path=网关本机路径（支持 ~，仅同机/共享文件系统可用，≤50MB）。常用打印参数：copies（份数）、page_range="1-3,5"、page_set=all/even/odd/even-reverse（PDF 与转出文档由网关本机抽取，如转出文档第 2 页需传 page_range="2"）、rotation（图片顺时针任意角度，如 90、-15、37.5，自动先按 EXIF 摆正）、invert、compress_images、max_side、quality、image_format=jpeg/png、photo_date_watermark（EXIF 日期水印）、print_scaling=fit/fill/auto/none 或百分比 "10"–"400"（如 "80"，图片为缩小留白居中，PDF/文档为内容缩放居中，均由本机处理）、orientation/paper_size/paper_type/media_source、number_up、watermark_text、mirror、sides/duplex、color（默认 false 黑白，彩色务必 color=true）。多张图片请逐张调用。返回含 convertedFrom（原始文件名）与 localProcessing（本机处理步骤）。详见 print_guide。',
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
      '打印一个网页或网络链接（上传方案：URL）。网关先请求该 URL 判断类型：HTML 网页（Content-Type text/html/xhtml、扩展名 .html/.htm 或无法判定）自动用网关本机无头 Microsoft Edge 直接渲染为 PDF（超时 90s；需登录/验证码/强交互页面可能失败，失败改用 PDF 直链或 print_file），并支持本机页码抽取/缩放；PDF/图片/文档/表格演示/OFD 等文件直链按类型走与 print_file 相同的本机处理管线（图片参数、页码、缩放、本机转换全部生效）。单文件 ≤50MB，下载超时 90s。支持全部通用与图片打印参数（color 默认 false 黑白，彩色务必 color=true）。',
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
      const prepared = await prepareLocalPrint(buf, filename, mime, args);
      const blob = new Blob([prepared.buf], { type: prepared.mime });
      return submitPrint(args.printer, blob, prepared.filename, prepared.args, prepared.meta);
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
        const localArgs = { ...args };
        const steps = [];
        const tempDir = makeTempDir('cups-mcp-web-');
        let outBuf = pdfBuf;
        try {
          outBuf = await applyPdfRequest(pdfBuf, localArgs, steps, tempDir);
        } finally {
          cleanupDir(tempDir);
        }
        steps.unshift('本机用无头 Edge 将网页渲染为 PDF');
        return submitPrint(
          args.printer,
          new Blob([outBuf], { type: 'application/pdf' }),
          `${baseName}.pdf`,
          localArgs,
          { steps }
        );
      }
      let filename = f.filename || `download-${Date.now()}`;
      let mime = f.contentType || mimeFromFilename(filename, 'application/octet-stream');
      if (!path.extname(filename)) {
        const fixed = withExtFromMime(filename, mime);
        if (fixed !== filename) filename = fixed;
      }
      if (mime === 'application/octet-stream') mime = mimeFromFilename(filename, mime);
      const prepared = await prepareLocalPrint(f.buf, filename, mime, args);
      return submitPrint(
        args.printer,
        new Blob([prepared.buf], { type: prepared.mime }),
        prepared.filename,
        prepared.args,
        prepared.meta
      );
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
            throw new Error('print_scaling 仅支持 fit、fill、auto、none 或 10–400 的百分比（如 "80" 或 "80%"）');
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
            '这是私人打印机 MCP 服务（Streamable HTTP，入口 POST /mcp）。首次使用或不确定流程时，先调用 print_guide 获取完整中文指南（上传方案、支持格式、全部参数与常见错误排查）。\n' +
            '【核心原则】调用方只需提交原始文件和打印需求（份数、页码、旋转、缩放、反色、日期水印、压缩、格式转换等）；所有文档解析、格式转换、图片处理、PDF 页码抽取与缩放均由网关本机完成，不要在远端预处理或转换文件。\n' +
            '【认证】首次调用 login(password) 提交 cups-web 管理员密码，返回长期 token（仅显示一次）；后续请求头带 Authorization: Bearer <token> 永久免密，当前会话也免密。已认证时不要重复 login。\n' +
            '【推荐顺序】login（未认证时）→ 多台或不确定时 list_printers 取打印机名称/URI → 需要非默认纸张/纸张类型/纸盒时 get_printer_options → print_text / print_file / print_url → list_jobs 或 list_print_history 查进度，cancel_job 取消。所有参数都有默认值，只传需要的，不要传空字符串或 null。\n' +
            '【按内容选工具】纯文字用 print_text（文字放 text，无需上传）；文件/图片用 print_file（url / content_base64 / file_path 三选一，必须且只能一个，每次一个文件，多张图片逐张调用）；网页用 print_url（HTML 用本机无头 Edge 渲染为 PDF；文件直链走同一本机处理管线）；重打历史用 reprint(record_id)。\n' +
            '【上传方案】url=公网可访问直链（网关下载，≤50MB，90s 超时）；content_base64=文件字节 base64（必须同时给带正确扩展名的 filename，可带 data URL 前缀，解码后≤50MB，请求体≤80MB）；file_path=网关所在机器本机路径（支持 ~，仅同机/共享文件系统时可用）。\n' +
            '【支持格式】图片 .png .jpg .jpeg .gif .webp .bmp .heic .heif .tif .tiff .psd .ico .jp2 .avif；.pdf；本机转 PDF 的 .html .htm .xhtml、.svg、.md/.markdown、.csv、.txt/.text/.log、.rtf/.rtfd、.doc/.docx/.odt；xls/xlsx/ppt/pptx/ofd 交 cups-web 后端。转换后支持 page_range/page_set 与百分比缩放。\n' +
            '【打印参数】copies（份数）；page_range="1-3,5"；page_set=all/even/odd/even-reverse；rotation（仅图片，顺时针任意角度，如 90、-15、37.5，自动先按 EXIF 摆正）；invert；compress_images；max_side；quality(1–100)；image_format=jpeg/png；photo_date_watermark（EXIF 日期水印）；print_scaling=fit/fill/auto/none 或百分比 "10"–"400"（如 "80"，图片缩小留白居中，PDF/文档内容缩放居中）；orientation=auto/portrait/landscape（页面/纸张方向，非旋转图片）；paper_size（A4、4x6 等，先 get_printer_options 确认）；paper_type（plain/photo 等）；media_source；number_up；watermark_text；mirror；sides/duplex；color（默认 false 黑白！彩色务必 color=true）。\n' +
            '【返回含义】打印返回含 ok、jobId、pages、sides、isColor、copies，以及 convertedFrom（原始文件名）和 localProcessing（本机处理步骤）；jobId 仅代表已入队（IPP 已接受），不代表已物理打印完成；用 list_jobs / get_printer_status 查看是否卡住或缺纸。\n' +
            '【重打】reprint(record_id) 自动沿用原记录全部参数（含原打印机）并叠加本次传入的覆盖项；图片旋转已在本机处理进文件，不能通过 reprint 修改，需用 print_file 重新上传原图。\n' +
            '【限制】GIF 等动图只取首帧；加密/损坏文件会报错；xls/xlsx/ppt/pptx/ofd 转换失败时请改用 PDF；MCP 每次一张图片，多图每页排版需网页端提交。更多细节与错误处理见 print_guide。',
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
