'use strict';

class HttpError extends Error {
  constructor(status, message, extra) {
    super(message);
    this.status = status;
    this.extra = extra || {};
  }
}
const bad = message => new HttpError(400, message);
const str = v => (typeof v === 'string' ? v : '');

function readJson(req, limit) {
  return new Promise((resolve, reject) => {
    if (Number(req.headers['content-length'] || 0) > limit) {
      req.resume();
      return reject(new HttpError(413, 'That request is too large.'));
    }
    const chunks = [];
    let size = 0;
    let finished = false;
    req.on('data', chunk => {
      if (finished) return;
      size += chunk.length;
      if (size > limit) {
        finished = true;
        req.resume();
        return reject(new HttpError(413, 'That request is too large.'));
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (finished) return;
      finished = true;
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw) return resolve({});
      try {
        const value = JSON.parse(raw);
        if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error('not an object');
        resolve(value);
      } catch {
        reject(bad('Invalid request body.'));
      }
    });
    req.on('error', reject);
  });
}

function sendJson(res, status, payload, cookies = [], extraHeaders = {}) {
  const body = JSON.stringify(payload);
  const headers = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    'Content-Length': Buffer.byteLength(body),
    ...extraHeaders
  };
  if (cookies.length) headers['Set-Cookie'] = cookies;
  res.writeHead(status, headers);
  res.end(body);
}

function nairaToKobo(value, label = 'amount') {
  if (typeof value === 'boolean' || value === null || value === undefined || (typeof value === 'string' && value.trim() === '')) {
    throw bad(`Enter a valid ${label}.`);
  }
  const n = Number(typeof value === 'string' ? value.trim() : value);
  if (!Number.isFinite(n) || n <= 0) throw bad(`Enter a valid ${label} greater than zero.`);
  const kobo = Math.round(n * 100);
  if (Math.abs(n * 100 - kobo) > 1e-6) throw bad('Amounts can have at most 2 decimal places.');
  if (kobo > 1_000_000_000) throw bad(`That ${label} is too large.`);
  return kobo;
}

function createLimiter({ windowMs, max }) {
  const hits = new Map();
  const sweep = setInterval(() => {
    const t = Date.now();
    for (const [k, v] of hits) if (v.reset <= t) hits.delete(k);
  }, Math.min(windowMs, 60_000));
  sweep.unref();
  return {
    hit(key) {
      const t = Date.now();
      let e = hits.get(key);
      if (!e || e.reset <= t) { e = { count: 0, reset: t + windowMs }; hits.set(key, e); }
      e.count++;
      return { ok: e.count <= max, retryAfter: Math.ceil((e.reset - t) / 1000) };
    },
    reset(key) { hits.delete(key); },
    stop() { clearInterval(sweep); }
  };
}

module.exports = { HttpError, bad, str, readJson, sendJson, nairaToKobo, createLimiter };
