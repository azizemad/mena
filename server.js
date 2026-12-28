/**
 * FEEDMASTER PRO ULTIMATE — Secure Backend Server (Zero Dependencies)
 *
 * Responsibilities:
 * 1. Serves the static frontend (index.html).
 * 2. Proxies Telegram Bot API requests securely using server-side Secret Environment Variables.
 * 3. NEVER exposes, returns, or logs TELEGRAM_BOT_TOKEN.
 * 4. Prevents duplicate inventory report sending via idempotency keys.
 * 5. Persists a sanitized delivery log in data/telegram_logs.json.
 *
 * Requires Node.js >= 18 (uses built-in fetch, FormData, Blob).
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

// Load .env file safely without external dependencies
function loadEnvFile(envPath) {
  if (!fs.existsSync(envPath)) return;
  const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const eqIndex = line.indexOf('=');
    if (eqIndex <= 0) continue;
    const key = line.slice(0, eqIndex).trim();
    let val = line.slice(eqIndex + 1).trim();
    if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
      val = val.slice(1, -1);
    }
    if (!Object.prototype.hasOwnProperty.call(process.env, key)) {
      process.env[key] = val;
    }
  }
}

loadEnvFile(path.join(__dirname, '.env'));

const PORT = parseInt(process.env.PORT || '3000', 10);
const HOST = process.env.HOST || '127.0.0.1';
const CORS_ORIGIN = process.env.CORS_ORIGIN || '*';
const TELEGRAM_API_BASE = (process.env.TELEGRAM_API_BASE || 'https://api.telegram.org').replace(/\/+$/, '');
const DATA_DIR = path.join(__dirname, 'data');
const LOG_FILE = path.join(DATA_DIR, 'telegram_logs.json');
const MAX_BODY_BYTES = 18 * 1024 * 1024; // 18 MB max for multi-page base64 PNGs
const MAX_LOGS = 200;

function getToken() {
  const token = (process.env.TELEGRAM_BOT_TOKEN || '').trim();
  if (!token || token === '9241249510:AAFt-jGBcGLaEx5rb3rWbkkQcB-EwKJXUbQ') return '';
  return token;
}

function getChatId() {
  return (process.env.TELEGRAM_CHAT_ID || '').trim();
}

function maskChatId(chatId) {
  if (!chatId) return '';
  if (chatId.length <= 4) return '****';
  return `${chatId.slice(0, 2)}${'*'.repeat(Math.max(2, chatId.length - 4))}${chatId.slice(-2)}`;
}

function sanitizeError(errMsg) {
  const token = getToken();
  let msg = String(errMsg || 'Unknown error');
  if (token) msg = msg.split(token).join('[REDACTED]');
  return msg.replace(/bot\d+:[A-Za-z0-9_-]+/g, 'bot[REDACTED]');
}

function ensureDataDir() {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
}

function readLogs() {
  try {
    if (!fs.existsSync(LOG_FILE)) return { logs: [], sentKeys: {} };
    const parsed = JSON.parse(fs.readFileSync(LOG_FILE, 'utf8'));
    return {
      logs: Array.isArray(parsed.logs) ? parsed.logs : [],
      sentKeys: parsed.sentKeys && typeof parsed.sentKeys === 'object' ? parsed.sentKeys : {}
    };
  } catch {
    return { logs: [], sentKeys: {} };
  }
}

function writeLogs(store) {
  try {
    ensureDataDir();
    if (store.logs.length > MAX_LOGS) {
      store.logs = store.logs.slice(0, MAX_LOGS);
    }
    fs.writeFileSync(LOG_FILE, JSON.stringify(store, null, 2), 'utf8');
  } catch (err) {
    console.error('Failed to persist sanitized Telegram logs:', sanitizeError(err.message));
  }
}

function appendLog(entry, idempotencyKey) {
  const store = readLogs();
  const logEntry = {
    id: crypto.randomUUID ? crypto.randomUUID() : `${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
    timestamp: new Date().toISOString(),
    ...entry
  };
  store.logs.unshift(logEntry);
  if (idempotencyKey && entry.success) {
    store.sentKeys[idempotencyKey] = {
      logId: logEntry.id,
      timestamp: logEntry.timestamp,
      messageIds: entry.messageIds || []
    };
  }
  writeLogs(store);
  return logEntry;
}

function setCorsHeaders(res) {
  res.setHeader('Access-Control-Allow-Origin', CORS_ORIGIN);
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Idempotency-Key');
}

function sendJson(res, statusCode, payload) {
  setCorsHeaders(res);
  res.writeHead(statusCode, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(payload));
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    req.on('data', chunk => {
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        reject(new Error('حجم الطلب يتجاوز الحد المسموح به'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (total === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(new Error('صيغة JSON غير صالحة'));
      }
    });
    req.on('error', err => reject(err));
  });
}

function decodeBase64Image(dataUrlOrBase64) {
  if (!dataUrlOrBase64 || typeof dataUrlOrBase64 !== 'string') {
    throw new Error('بيانات الصورة غير موجودة');
  }
  const commaIdx = dataUrlOrBase64.indexOf(',');
  const base64 = dataUrlOrBase64.startsWith('data:') && commaIdx !== -1
    ? dataUrlOrBase64.slice(commaIdx + 1)
    : dataUrlOrBase64;
  const buffer = Buffer.from(base64, 'base64');
  if (!buffer.length) throw new Error('الصورة فارغة أو تالفة');
  // Basic PNG header signature check or JPEG fallback
  const isPng = buffer.length > 8 && buffer[0] === 0x89 && buffer[1] === 0x50 && buffer[2] === 0x4e && buffer[3] === 0x47;
  const isJpeg = buffer.length > 3 && buffer[0] === 0xff && buffer[1] === 0xd8;
  return {
    buffer,
    mime: isPng ? 'image/png' : (isJpeg ? 'image/jpeg' : 'image/png'),
    ext: isJpeg ? 'jpg' : 'png'
  };
}

async function callTelegramGetMe(token) {
  const response = await fetch(`${TELEGRAM_API_BASE}/bot${token}/getMe`, { method: 'GET' });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.ok) {
    throw new Error(sanitizeError(data.description || `Telegram HTTP ${response.status}`));
  }
  return data.result;
}

async function callTelegramSendMessage(token, chatId, text) {
  const response = await fetch(`${TELEGRAM_API_BASE}/bot${token}/sendMessage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      chat_id: chatId,
      text: String(text).slice(0, 4096),
      parse_mode: 'HTML',
      disable_web_page_preview: true
    })
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.ok) {
    throw new Error(sanitizeError(data.description || `Telegram HTTP ${response.status}`));
  }
  return data.result;
}

async function callTelegramSendPhoto(token, chatId, imgObj, caption, filename) {
  const form = new FormData();
  form.append('chat_id', chatId);
  if (caption) form.append('caption', String(caption).slice(0, 1024));
  const safeName = String(filename || `report.${imgObj.ext}`).replace(/[^a-zA-Z0-9._-]/g, '_');
  const blob = new Blob([imgObj.buffer], { type: imgObj.mime });
  form.append('photo', blob, safeName);

  const response = await fetch(`${TELEGRAM_API_BASE}/bot${token}/sendPhoto`, {
    method: 'POST',
    body: form
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok || !data.ok) {
    throw new Error(sanitizeError(data.description || `Telegram HTTP ${response.status}`));
  }
  return data.result;
}

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon'
};

function serveStaticFile(reqPath, res) {
  const cleanPath = reqPath === '/' ? '/index.html' : reqPath;
  const resolved = path.normalize(path.join(__dirname, cleanPath));
  // Security: prevent directory traversal & never serve .env / server.js / data/
  if (!resolved.startsWith(__dirname)) {
    return sendJson(res, 403, { ok: false, error: 'Forbidden' });
  }
  const base = path.basename(resolved);
  if (base.startsWith('.env') || base === 'server.js' || resolved.includes(`${path.sep}data${path.sep}`)) {
    return sendJson(res, 403, { ok: false, error: 'Forbidden' });
  }
  if (!fs.existsSync(resolved) || fs.statSync(resolved).isDirectory()) {
    res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
    return res.end('Not Found');
  }
  const ext = path.extname(resolved).toLowerCase();
  res.writeHead(200, { 'Content-Type': MIME_TYPES[ext] || 'application/octet-stream' });
  fs.createReadStream(resolved).pipe(res);
}

const server = http.createServer(async (req, res) => {
  const urlObj = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const pathname = urlObj.pathname;

  if (req.method === 'OPTIONS') {
    setCorsHeaders(res);
    res.writeHead(204);
    return res.end();
  }

  // Health / Status endpoint
  if (pathname === '/api/telegram/status' && req.method === 'GET') {
    const token = getToken();
    const chatId = getChatId();
    const store = readLogs();
    return sendJson(res, 200, {
      ok: true,
      backendOnline: true,
      tokenConfigured: Boolean(token),
      chatIdConfigured: Boolean(chatId),
      chatIdMasked: maskChatId(chatId),
      lastSend: store.logs[0] || null,
      totalLogs: store.logs.length,
      sentSuccessCount: store.logs.filter(l => l.success).length
    });
  }

  // Sanitized logs endpoint
  if (pathname === '/api/telegram/logs' && req.method === 'GET') {
    const store = readLogs();
    return sendJson(res, 200, {
      ok: true,
      logs: store.logs.slice(0, 50)
    });
  }

  // Connection test (getMe)
  if (pathname === '/api/telegram/test' && req.method === 'POST') {
    const token = getToken();
    const chatId = getChatId();
    if (!token) {
      return sendJson(res, 503, {
        ok: false,
        error: 'لم يتم إعداد TELEGRAM_BOT_TOKEN في متغيرات البيئة على الخادم.'
      });
    }
    try {
      const me = await callTelegramGetMe(token);
      const entry = appendLog({
        type: 'test_connection',
        success: true,
        summary: `اختبار الاتصال ناجح (@${me.username || 'bot'})`,
        chatIdMasked: maskChatId(chatId)
      });
      return sendJson(res, 200, {
        ok: true,
        bot: {
          id: me.id,
          username: me.username,
          first_name: me.first_name
        },
        chatIdConfigured: Boolean(chatId),
        chatIdMasked: maskChatId(chatId),
        log: entry
      });
    } catch (err) {
      const safeMsg = sanitizeError(err.message);
      const entry = appendLog({
        type: 'test_connection',
        success: false,
        error: safeMsg
      });
      return sendJson(res, 502, { ok: false, error: safeMsg, log: entry });
    }
  }

  // Send text message endpoint
  if (pathname === '/api/telegram/send-message' && req.method === 'POST') {
    const token = getToken();
    const chatId = getChatId();
    if (!token || !chatId) {
      return sendJson(res, 503, {
        ok: false,
        error: 'متغيرات TELEGRAM_BOT_TOKEN و TELEGRAM_CHAT_ID غير مضبوطة على الخادم.'
      });
    }
    try {
      const body = await readJsonBody(req);
      const text = String(body.text || '').trim();
      const idempotencyKey = String(body.idempotencyKey || req.headers['x-idempotency-key'] || '').trim();
      if (!text) return sendJson(res, 400, { ok: false, error: 'نص الرسالة فارغ' });

      if (idempotencyKey) {
        const store = readLogs();
        if (store.sentKeys[idempotencyKey]) {
          return sendJson(res, 409, {
            ok: false,
            duplicate: true,
            error: 'تم إرسال هذا التقرير مسبقاً (حماية من التكرار).',
            previousSend: store.sentKeys[idempotencyKey]
          });
        }
      }

      const result = await callTelegramSendMessage(token, chatId, text);
      const entry = appendLog({
        type: body.isTest ? 'test_message' : 'message',
        success: true,
        messageIds: [result.message_id],
        branch: body.branch || '',
        summary: body.isTest ? 'رسالة تجريبية' : (body.summary || 'ملخص نصي'),
        chatIdMasked: maskChatId(chatId)
      }, idempotencyKey || null);

      return sendJson(res, 200, { ok: true, messageId: result.message_id, log: entry });
    } catch (err) {
      const safeMsg = sanitizeError(err.message);
      const entry = appendLog({ type: 'message', success: false, error: safeMsg });
      return sendJson(res, 502, { ok: false, error: safeMsg, log: entry });
    }
  }

  // Send photo (single or multi-page) + optional text summary
  if (pathname === '/api/telegram/send-photo' && req.method === 'POST') {
    const token = getToken();
    const chatId = getChatId();
    if (!token || !chatId) {
      return sendJson(res, 503, {
        ok: false,
        error: 'متغيرات TELEGRAM_BOT_TOKEN و TELEGRAM_CHAT_ID غير مضبوطة على الخادم.'
      });
    }
    try {
      const body = await readJsonBody(req);
      const idempotencyKey = String(body.idempotencyKey || req.headers['x-idempotency-key'] || '').trim();
      const imagesInput = Array.isArray(body.images) && body.images.length > 0
        ? body.images
        : (body.imageBase64 ? [{ dataUrl: body.imageBase64, filename: body.filename || 'report.png' }] : []);

      if (imagesInput.length === 0) {
        return sendJson(res, 400, { ok: false, error: 'لم يتم إرسال أي صورة' });
      }

      if (idempotencyKey && !body.forceResend) {
        const store = readLogs();
        if (store.sentKeys[idempotencyKey]) {
          return sendJson(res, 409, {
            ok: false,
            duplicate: true,
            error: 'تم إرسال هذا الجرد مسبقاً إلى Telegram.',
            previousSend: store.sentKeys[idempotencyKey]
          });
        }
      }

      const messageIds = [];
      for (let i = 0; i < imagesInput.length; i++) {
        const item = imagesInput[i];
        const imgObj = decodeBase64Image(item.dataUrl || item);
        const pageCaption = i === 0
          ? (body.caption || (imagesInput.length > 1 ? `صفحة 1 من ${imagesInput.length}` : ''))
          : `صفحة ${i + 1} من ${imagesInput.length}`;
        const fname = item.filename || `FEEDMASTER_REPORT_${i + 1}.${imgObj.ext}`;
        const resPhoto = await callTelegramSendPhoto(token, chatId, imgObj, pageCaption, fname);
        messageIds.push(resPhoto.message_id);
      }

      if (body.summaryText) {
        const resMsg = await callTelegramSendMessage(token, chatId, body.summaryText);
        messageIds.push(resMsg.message_id);
      }

      const entry = appendLog({
        type: body.isTest ? 'test_photo' : 'inventory_report',
        success: true,
        pages: imagesInput.length,
        messageIds,
        branch: body.branch || '',
        inventoryId: body.inventoryId || '',
        summary: body.isTest ? 'صورة تجريبية' : `تقرير جرد (${imagesInput.length} صفحة) - ${body.branch || 'غير محدد'}`,
        chatIdMasked: maskChatId(chatId)
      }, body.isTest ? null : (idempotencyKey || null));

      return sendJson(res, 200, {
        ok: true,
        messageIds,
        pagesSent: imagesInput.length,
        log: entry
      });
    } catch (err) {
      const safeMsg = sanitizeError(err.message);
      const entry = appendLog({
        type: 'inventory_report',
        success: false,
        error: safeMsg
      });
      return sendJson(res, 502, { ok: false, error: safeMsg, log: entry });
    }
  }

  serveStaticFile(pathname, res);
});

server.listen(PORT, HOST, () => {
  const tokenStatus = getToken() ? 'CONFIGURED' : 'MISSING';
  const chatStatus = getChatId() ? maskChatId(getChatId()) : 'MISSING';
  console.log(`FEEDMASTER PRO ULTIMATE server running at http://${HOST}:${PORT}`);
  console.log(`Telegram Bot Token: ${tokenStatus} | Chat ID: ${chatStatus}`);
});
