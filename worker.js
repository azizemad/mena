/**
 * FEEDMASTER PRO ULTIMATE — Cloudflare Worker
 *
 * Set Secrets using Wrangler CLI:
 *   wrangler secret put TELEGRAM_BOT_TOKEN
 *   wrangler secret put TELEGRAM_CHAT_ID
 *
 * Optional var: CORS_ORIGIN (default "*")
 */

function maskChatId(id) {
  if (!id) return '';
  if (id.length <= 4) return '****';
  return `${id.slice(0, 2)}${'*'.repeat(Math.max(2, id.length - 4))}${id.slice(-2)}`;
}

function base64ToUint8Array(dataUrl) {
  const idx = dataUrl.indexOf(',');
  const b64 = dataUrl.startsWith('data:') && idx !== -1 ? dataUrl.slice(idx + 1) : dataUrl;
  const bin = atob(b64);
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

function jsonResp(data, status = 200, cors = '*') {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': cors,
      'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type, X-Idempotency-Key'
    }
  });
}

export default {
  async fetch(request, env) {
    const cors = env.CORS_ORIGIN || '*';
    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          'Access-Control-Allow-Origin': cors,
          'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, X-Idempotency-Key'
        }
      });
    }

    const url = new URL(request.url);
    const token = (env.TELEGRAM_BOT_TOKEN || '').trim();
    const chatId = (env.TELEGRAM_CHAT_ID || '').trim();

    if (url.pathname.endsWith('/status') && request.method === 'GET') {
      return jsonResp({
        ok: true,
        backendOnline: true,
        tokenConfigured: Boolean(token),
        chatIdConfigured: Boolean(chatId),
        chatIdMasked: maskChatId(chatId)
      }, 200, cors);
    }

    if (!token) {
      return jsonResp({ ok: false, error: 'TELEGRAM_BOT_TOKEN غير مضبوط' }, 503, cors);
    }

    try {
      if (url.pathname.endsWith('/test') && request.method === 'POST') {
        const r = await fetch(`https://api.telegram.org/bot${token}/getMe`);
        const d = await r.json();
        if (!d.ok) throw new Error(d.description || 'Telegram error');
        return jsonResp({
          ok: true,
          bot: { id: d.result.id, username: d.result.username, first_name: d.result.first_name },
          chatIdConfigured: Boolean(chatId),
          chatIdMasked: maskChatId(chatId)
        }, 200, cors);
      }

      if (!chatId) return jsonResp({ ok: false, error: 'TELEGRAM_CHAT_ID غير مضبوط' }, 503, cors);

      const body = await request.json();

      if (url.pathname.endsWith('/send-message')) {
        const r = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ chat_id: chatId, text: String(body.text || '').slice(0, 4096), parse_mode: 'HTML' })
        });
        const d = await r.json();
        if (!d.ok) throw new Error(d.description || 'Telegram error');
        return jsonResp({ ok: true, messageId: d.result.message_id }, 200, cors);
      }

      if (url.pathname.endsWith('/send-photo')) {
        const images = Array.isArray(body.images) && body.images.length
          ? body.images
          : (body.imageBase64 ? [{ dataUrl: body.imageBase64, filename: body.filename || 'report.png' }] : []);
        if (!images.length) return jsonResp({ ok: false, error: 'لا توجد صور' }, 400, cors);

        const messageIds = [];
        for (let i = 0; i < images.length; i++) {
          const item = images[i];
          const bytes = base64ToUint8Array(item.dataUrl || item);
          const form = new FormData();
          form.append('chat_id', chatId);
          const cap = i === 0 ? (body.caption || '') : `صفحة ${i + 1} من ${images.length}`;
          if (cap) form.append('caption', String(cap).slice(0, 1024));
          form.append('photo', new Blob([bytes], { type: 'image/png' }), item.filename || `report_${i + 1}.png`);
          const r = await fetch(`https://api.telegram.org/bot${token}/sendPhoto`, { method: 'POST', body: form });
          const d = await r.json();
          if (!d.ok) throw new Error(d.description || 'Telegram error');
          messageIds.push(d.result.message_id);
        }
        return jsonResp({ ok: true, messageIds, pagesSent: images.length }, 200, cors);
      }

      return jsonResp({ ok: false, error: 'Not found' }, 404, cors);
    } catch (err) {
      const safe = String(err.message || 'Error').split(token).join('[REDACTED]');
      return jsonResp({ ok: false, error: safe }, 502, cors);
    }
  }
};
