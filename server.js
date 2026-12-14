// Deploy this file as server.js in the procare-mail-bridge GitHub repository.
// No dependencies required. Keep BRIDGE_SECRET in Render Environment, never in source.
const http = require('node:http');
const tls = require('node:tls');
const { randomUUID, timingSafeEqual } = require('node:crypto');

function createBridgeServer({ secret, connectSocket = tls.connect } = {}) {
  if (!secret || secret.length < 24) throw new Error('Set a BRIDGE_SECRET of at least 24 characters');
  const sessions = new Map();
  const MAX_BYTES = 32 * 1024 * 1024;
  const send = (res, status, body) => {
    res.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store' });
    res.end(JSON.stringify(body));
  };
  const remove = id => {
    const s = sessions.get(id);
    if (!s) return;
    sessions.delete(id);
    s.ended = true;
    s.socket.destroy();
    s.wake?.();
  };
  const cleanup = setInterval(() => {
    for (const [id, s] of sessions) {
      if (Date.now() - s.used > 90000 || Date.now() - s.created > 300000) remove(id);
    }
  }, 10000);
  cleanup.unref();
  const server = http.createServer(async (req, res) => {
    if (req.method === 'GET' && req.url === '/health') return send(res, 200, { status: 'ok', transport: 1 });
    const token = req.headers['x-bridge-token'];
    if (typeof token !== 'string' || Buffer.byteLength(token) !== Buffer.byteLength(secret) ||
        !timingSafeEqual(Buffer.from(token), Buffer.from(secret))) return send(res, 401, { error: 'Unauthorized bridge request' });
    if (req.method !== 'POST' || !['/transport/open', '/transport/read', '/transport/write', '/transport/close'].includes(req.url)) {
      return send(res, 404, { error: 'Unknown operation' });
    }
    let body;
    try {
      const chunks = []; let size = 0;
      for await (const chunk of req) {
        size += chunk.length;
        if (size > MAX_BYTES) { send(res, 413, { error: 'Request too large' }); req.destroy(); return; }
        chunks.push(chunk);
      }
      body = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      if (!body || typeof body !== 'object' || Array.isArray(body)) throw new Error();
    } catch { return send(res, 400, { error: 'Invalid request' }); }
    try {
      if (req.url === '/transport/open') {
        const allowed = (body.host === 'mail.livemail.co.uk' && body.port === 993) ||
          (body.host === 'smtp.livemail.co.uk' && body.port === 465);
        if (!allowed) return send(res, 400, { error: 'Mail destination not allowed' });
        if (sessions.size >= 8) return send(res, 429, { error: 'Mail bridge is busy' });
        const id = randomUUID();
        const s = { socket: connectSocket({ host: body.host, port: body.port, servername: body.host, rejectUnauthorized: true }),
          chunks: [], bytes: 0, ended: false, failed: false, reading: false, writing: false,
          created: Date.now(), used: Date.now(), wake: null };
        sessions.set(id, s);
        s.socket.on('data', chunk => {
          s.bytes += chunk.length;
          if (s.bytes > MAX_BYTES) { s.failed = true; remove(id); return; }
          s.chunks.push(chunk); s.wake?.();
        });
        s.socket.on('error', () => { s.failed = true; s.ended = true; s.wake?.(); });
        s.socket.on('close', () => { s.ended = true; s.wake?.(); });
        try {
          await new Promise((resolve, reject) => {
            const timer = setTimeout(() => { s.socket.destroy(); reject(new Error()); }, 12000);
            const done = () => { clearTimeout(timer); s.socket.off('error', fail); resolve(); };
            const fail = () => { clearTimeout(timer); s.socket.off('secureConnect', done); reject(new Error()); };
            s.socket.once('secureConnect', done); s.socket.once('error', fail);
          });
          return send(res, 200, { id });
        } catch { remove(id); return send(res, 502, { error: 'Mail connection failed' }); }
      }
      if (typeof body.id !== 'string') return send(res, 400, { error: 'Session required' });
      if (req.url === '/transport/close') { remove(body.id); return send(res, 200, { ok: true }); }
      const s = sessions.get(body.id);
      if (!s) return send(res, 410, { error: 'Mail session expired' });
      s.used = Date.now();
      if (req.url === '/transport/write') {
        if (typeof body.text !== 'string' || s.ended || s.writing) return send(res, 409, { error: 'Cannot write mail data' });
        s.writing = true;
        try {
          await new Promise((resolve, reject) => {
            const timer = setTimeout(() => { remove(body.id); reject(new Error()); }, 30000);
            s.socket.write(body.text, 'utf8', error => { clearTimeout(timer); error ? reject(error) : resolve(); });
          });
          return send(res, 200, { ok: true });
        } finally { s.writing = false; }
      }
      if (s.reading) return send(res, 409, { error: 'Read already in progress' });
      s.reading = true;
      try {
        if (!s.chunks.length && !s.ended) await new Promise(resolve => {
          const timer = setTimeout(() => { s.failed = true; remove(body.id); }, 30000);
          s.wake = () => { clearTimeout(timer); s.wake = null; resolve(); };
        });
        if (s.failed) { remove(body.id); return send(res, 502, { error: 'Mail connection failed' }); }
        if (!s.chunks.length) { remove(body.id); return send(res, 200, { ended: true }); }
        // Bound each response while preserving exact binary literals and MIME bytes.
        const chunks = []; let bytes = 0;
        while (s.chunks.length && bytes < 256 * 1024) { const chunk = s.chunks.shift(); chunks.push(chunk); bytes += chunk.length; }
        s.bytes -= bytes; s.used = Date.now();
        return send(res, 200, { base64: Buffer.concat(chunks).toString('base64') });
      } finally { s.reading = false; }
    } catch { if (body.id) remove(body.id); send(res, 502, { error: 'Mail connection failed' }); }
  });
  server.on('close', () => { clearInterval(cleanup); for (const id of sessions.keys()) remove(id); });
  return server;
}

module.exports = { createBridgeServer };
if (require.main === module) {
  createBridgeServer({ secret: process.env.BRIDGE_SECRET }).listen(Number(process.env.PORT) || 10000, '0.0.0.0',
    () => console.log('Mail bridge transport ready'));
}