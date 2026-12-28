/**
 * FEEDMASTER PRO ULTIMATE — Vercel / Serverless Function Handler
 * Path: /api/telegram
 *
 * Configure Secret Environment Variables in Vercel/Netlify:
 * - TELEGRAM_BOT_TOKEN
 * - TELEGRAM_CHAT_ID
 *
 * Usage from frontend: set Telegram Backend URL to "" (same origin) or your deployed URL.
 * Supports action via query or JSON body:
 * - GET  /api/telegram?action=status
 * - POST /api/telegram?action=test
 * - POST /api/telegram?action=send-message
 * - POST /api/telegram?action=send-photo
 */

const TELEGRAM_API_BASE = 'https://api.telegram.org';

function maskChatId(id) {
  if (!id) return '';
  if (id.length <= 4) return '****';
  return `${id.slice(0, 2)}${'*'.repeat(Math.max(2, id.length - 4))}${id.slice(-2)}`;
}

function sanitizeError(msg, token) {
  let out = String(msg || 'Unknown error');
  if (token) out = out.split(token).join('[REDACTED]');
  return out.replace(/bot\d+:[A-Za-z0-9_-]+/g, 'bot[REDACTED]');
}

function decodeBase64(dataUrl) {
  const idx = dataUrl.indexOf(',');
  const raw = dataUrl.startsWith('data:') && idx !== -1 ? dataUrl.slice(idx + 1) : dataUrl;
  return Buffer.from(raw, 'base64');
}

export default async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', process.env.CORS_ORIGIN || '*');
  res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
  res.setHeader('Access-Control-Allow-Headers', 'Content-Type, X-Idempotency-Key');

  if (req.method === 'OPTIONS') return res.status(204).end();

  const token = (process.env.TELEGRAM_BOT_TOKEN || '').trim();
  const chatId = (process.env.TELEGRAM_CHAT_ID || '').trim();
  const action = req.query?.action || req.body?.action || 'status';

  if (action === 'status' && req.method === 'GET') {
    return res.status(200).json({
      ok: true,
      backendOnline: true,
      tokenConfigured: Boolean(token),
      chatIdConfigured: Boolean(chatId),
      chatIdMasked: maskChatId(chatId)
    });
  }

  if (!token) {
    return res.status(503).json({ ok: false, error: 'TELEGRAM_BOT_TOKEN غير مضبوط في متغيرات البيئة.' });
  }

  try {
    if (action === 'test') {
      const r = await fetch(`${TELEGRAM_API_BASE}/bot${token}/getMe`);
      const data = await r.json();
      if (!r.ok || !data.ok) throw new Error(data.description || 'Telegram API error');
      return res.status(200).json({
        ok: true,
        bot: { id: data.result.id, username: data.result.username, first_name: data.result.first_name },
        chatIdConfigured: Boolean(chatId),
        chatIdMasked: maskChatId(chatId)
      });
    }

    if (!chatId) {
      return res.status(503).json({ ok: false, error: 'TELEGRAM_CHAT_ID غير مضبوط في متغيرات البيئة.' });
    }

    if (action === 'send-message') {
      const text = String(req.body?.text || '').trim();
      if (!text) return res.status(400).json({ ok: false, error: 'نص الرسالة فارغ' });
      const r = await fetch(`${TELEGRAM_API_BASE}/bot${token}/sendMessage`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ chat_id: chatId, text: text.slice(0, 4096), parse_mode: 'HTML' })
      });
      const data = await r.json();
      if (!r.ok || !data.ok) throw new Error(data.description || 'Telegram API error');
      return res.status(200).json({ ok: true, messageId: data.result.message_id });
    }

    if (action === 'send-photo') {
      const images = Array.isArray(req.body?.images) && req.body.images.length
        ? req.body.images
        : (req.body?.imageBase64 ? [{ dataUrl: req.body.imageBase64, filename: req.body.filename || 'report.png' }] : []);
      if (!images.length) return res.status(400).json({ ok: false, error: 'لا توجد صور للإرسال' });

      const messageIds = [];
      for (let i = 0; i < images.length; i++) {
        const img = images[i];
        const buf = decodeBase64(img.dataUrl || img);
        const form = new FormData();
        form.append('chat_id', chatId);
        const cap = i === 0 ? (req.body?.caption || '') : `صفحة ${i + 1} من ${images.length}`;
        if (cap) form.append('caption', String(cap).slice(0, 1024));
        form.append('photo', new Blob([buf], { type: 'image/png' }), img.filename || `report_${i + 1}.png`);
        const r = await fetch(`${TELEGRAM_API_BASE}/bot${token}/sendPhoto`, { method: 'POST', body: form });
        const data = await r.json();
        if (!r.ok || !data.ok) throw new Error(data.description || 'Telegram API error');
        messageIds.push(data.result.message_id);
      }

      if (req.body?.summaryText) {
        const rm = await fetch(`${TELEGRAM_API_BASE}/bot${token}/sendMessage`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ chat_id: chatId, text: String(req.body.summaryText).slice(0, 4096), parse_mode: 'HTML' })
        });
        const dm = await rm.json();
        if (rm.ok && dm.ok) messageIds.push(dm.result.message_id);
      }

      return res.status(200).json({ ok: true, messageIds, pagesSent: images.length });
    }

    return res.status(404).json({ ok: false, error: 'Unknown action' });
  } catch (err) {
    return res.status(502).json({ ok: false, error: sanitizeError(err.message, token) });
  }
}
