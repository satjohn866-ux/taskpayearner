'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const defaults = require('./config');
const { openDb, tx } = require('./db');
const sec = require('./security');
const { HttpError, bad, str, readJson, sendJson, nairaToKobo, createLimiter } = require('./util');

const PUBLIC = path.join(__dirname, '..', 'public');
const HANDLED = Symbol('handled');
const MIME = {
  '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml', '.png': 'image/png', '.ico': 'image/x-icon', '.txt': 'text/plain; charset=utf-8'
};
const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

function createApp(overrides = {}) {
  const cfg = { ...defaults, ...overrides };
  const db = openDb(cfg.dbPath);
  fs.mkdirSync(cfg.uploadDir, { recursive: true });
  const box = sec.makeBox(cfg.dataKey, cfg.production);

  const one = (sql, ...p) => db.prepare(sql).get(...p);
  const all = (sql, ...p) => db.prepare(sql).all(...p);
  const run = (sql, ...p) => db.prepare(sql).run(...p);
  const nowIso = () => new Date().toISOString();
  const naira = kobo => kobo / 100;
  const mask = account => (account ? '••••' + account.slice(-4) : '');
  const SID = cfg.cookieSecure ? '__Host-sid' : 'sid';

  const limits = {
    api: createLimiter({ windowMs: 60_000, max: cfg.apiMax }),
    auth: createLimiter({ windowMs: 15 * 60_000, max: cfg.authMax }),
    login: createLimiter({ windowMs: 15 * 60_000, max: cfg.loginMax })
  };

  function randomCode(prefix, length) {
    let c = prefix;
    for (let i = 0; i < length; i++) c += CODE_ALPHABET[crypto.randomInt(CODE_ALPHABET.length)];
    return c;
  }
  function uniqueCode(prefix, length, table, column) {
    for (let i = 0; i < 10; i++) {
      const c = randomCode(prefix, length);
      if (!one(`SELECT 1 x FROM ${table} WHERE ${column} = ?`, c)) return c;
    }
    throw new Error('Could not generate a unique code');
  }
  const bankOut = row => (row.bank_account_enc
    ? { name: row.bank_account_name, bank: row.bank_name, account: box.dec(row.bank_account_enc) }
    : null);

  function parseBank(b) {
    const name = str(b.name).trim(), bank = str(b.bank).trim(), account = str(b.account).trim();
    if (name.length < 2 || name.length > 100 || bank.length < 2 || bank.length > 100 || !/^\d{10}$/.test(account)) {
      throw bad('Enter the account name, bank name and a valid 10-digit account number.');
    }
    return { name, bank, account };
  }

  function credit(userId, kobo, kind, ref) {
    run('UPDATE users SET balance_kobo = balance_kobo + ? WHERE id = ?', kobo, userId);
    run('INSERT INTO ledger(user_id, kind, amount_kobo, ref, created_at) VALUES (?,?,?,?,?)', userId, kind, kobo, ref, nowIso());
  }

  function expireClaims() {
    run('UPDATE tasks SET claimed_by = NULL, claimed_at = NULL WHERE claimed_by IS NOT NULL AND claimed_at <= ?', Date.now() - cfg.claimTtlMs);
  }
  const expirySweep = setInterval(() => { try { expireClaims(); } catch { /* db closed */ } }, 60_000);
  expirySweep.unref();

  async function createUser({ username, email, password, role = 'user', referredBy = null }) {
    const hash = await sec.hashPassword(password);
    return tx(db, () => {
      if (one('SELECT 1 x FROM users WHERE username = ?', username)) throw new HttpError(409, 'That username is already taken.');
      if (one('SELECT 1 x FROM users WHERE email = ?', email)) throw new HttpError(409, 'That email is already registered.');
      const r = run(
        `INSERT INTO users(username, email, password_hash, role, referral_code, referred_by, created_at) VALUES (?,?,?,?,?,?,?)`,
        username, email, hash, role, uniqueCode('TP-', 8, 'users', 'referral_code'), referredBy, nowIso()
      );
      return Number(r.lastInsertRowid);
    });
  }

  const cookieStr = (name, value, maxAgeSec) =>
    `${name}=${value}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSec}${cfg.cookieSecure ? '; Secure' : ''}`;

  function parseCookies(header) {
    const out = {};
    String(header || '').split(';').forEach(part => {
      const i = part.indexOf('=');
      if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
    });
    return out;
  }
  function startSession(ctx, userId) {
    const token = sec.newToken();
    run('DELETE FROM sessions WHERE expires_at < ?', Date.now());
    run('INSERT INTO sessions(token_hash, user_id, expires_at, created_at) VALUES (?,?,?,?)',
      sec.hashToken(token), userId, Date.now() + cfg.sessionTtlMs, nowIso());
    ctx.cookies.push(cookieStr(SID, token, Math.floor(cfg.sessionTtlMs / 1000)));
  }
  function sessionUser(req) {
    const token = parseCookies(req.headers.cookie)[SID];
    if (!token) return null;
    const row = one(
      'SELECT u.*, s.expires_at AS session_expires FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?',
      sec.hashToken(token)
    );
    return row && row.session_expires > Date.now() ? row : null;
  }
  function clientIp(req) {
    if (cfg.trustProxy) {
      const parts = String(req.headers['x-forwarded-for'] || '').split(',').map(s => s.trim()).filter(Boolean);
      if (parts.length) return parts[parts.length - 1];
    }
    return req.socket.remoteAddress || 'unknown';
  }

  const routes = [];
  function route(method, pattern, opts, handler) {
    const keys = [];
    const re = new RegExp('^' + pattern.replace(/:([a-z]+)/g, (_, k) => { keys.push(k); return '([0-9]+)'; }) + '$');
    routes.push({ method, re, keys, opts, handler });
  }

  route('POST', '/api/auth/register', { limiter: 'auth' }, async ctx => {
    const { body } = ctx;
    const username = str(body.username).trim();
    const email = str(body.email).trim().toLowerCase();
    const password = str(body.password);
    if (!/^[A-Za-z0-9_]{3,30}$/.test(username)) throw bad('Username must be 3 to 30 letters, numbers or underscores.');
    if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) throw bad('Enter a valid email address.');
    if (password.length < 8 || password.length > 128) throw bad('Password must be 8 to 128 characters.');
    let referredBy = null;
    const code = str(body.referralCode).trim().toUpperCase();
    if (code) {
      const referrer = one('SELECT id FROM users WHERE referral_code = ?', code);
      if (!referrer) throw bad('Referral code not found. Leave it blank or enter a valid code.');
      referredBy = referrer.id;
    }
    const id = await createUser({ username, email, password, referredBy });
    startSession(ctx, id);
    return { user: { id, username, role: 'user' } };
  });

  route('POST', '/api/auth/login', { limiter: 'auth' }, async ctx => {
    const ident = str(ctx.body.username).trim().slice(0, 254);
    const password = str(ctx.body.password).slice(0, 128);
    const key = `${ctx.ip}|${ident.toLowerCase()}`;
    const l = limits.login.hit(key);
    if (!l.ok) throw new HttpError(429, 'Too many sign-in attempts. Try again later.', { retryAfter: l.retryAfter });
    const u = ident ? one('SELECT * FROM users WHERE username = ? OR email = ?', ident, ident) : undefined;
    const valid = await sec.verifyPassword(password, u ? u.password_hash : await sec.dummyHash());
    if (!u || !valid) throw new HttpError(401, 'Incorrect username or password.');
    limits.login.reset(key);
    startSession(ctx, u.id);
    return { user: { id: u.id, username: u.username, role: u.role } };
  });

  route('POST', '/api/auth/logout', {}, ctx => {
    const token = parseCookies(ctx.req.headers.cookie)[SID];
    if (token) run('DELETE FROM sessions WHERE token_hash = ?', sec.hashToken(token));
    ctx.cookies.push(cookieStr(SID, '', 0));
    return { ok: true };
  });

  route('GET', '/api/me', {}, ctx => ({ user: ctx.user ? { id: ctx.user.id, username: ctx.user.username, role: ctx.user.role } : null }));

  route('GET', '/api/dashboard', { auth: 'user' }, ctx => {
    expireClaims();
    const u = one('SELECT * FROM users WHERE id = ?', ctx.user.id);
    const tasks = all(`SELECT id, title, description, reward_kobo, reference, claimed_by FROM tasks WHERE is_open = 1 AND completed_by IS NULL AND deleted_at IS NULL ORDER BY id DESC`).filter(t => t.claimed_by !== u.id).map(t => ({ id: t.id, title: t.title, description: t.description, reward: naira(t.reward_kobo), reference: t.reference, state: t.claimed_by ? 'claimed' : 'open' }));
    const a = one('SELECT id, title, description, reward_kobo, reference, claimed_at FROM tasks WHERE claimed_by = ? AND deleted_at IS NULL', u.id);
    const bank = bankOut(u);
    return {
      user: { username: u.username, email: u.email, balance: naira(u.balance_kobo), referralCode: u.referral_code, referralEarnings: naira(u.referral_earnings_kobo), referralCount: one('SELECT COUNT(*) c FROM users WHERE referred_by = ?', u.id).c, hasPaymentMethod: !!bank, bank },
      feeRate: cfg.feeRate,
      tasks,
      activeTask: a ? { id: a.id, title: a.title, description: a.description, reward: naira(a.reward_kobo), reference: a.reference, expiresInMs: Math.max(0, a.claimed_at + cfg.claimTtlMs - Date.now()) } : null,
      submissions: all(`SELECT id, task_title, reward_kobo, status, created_at, proof_file IS NOT NULL AS has_proof FROM submissions WHERE user_id = ? ORDER BY id DESC LIMIT 200`, u.id).map(s => ({ id: s.id, taskTitle: s.task_title, reward: naira(s.reward_kobo), status: s.status, date: s.created_at, hasProof: !!s.has_proof })),
      withdrawals: all('SELECT * FROM withdrawals WHERE user_id = ? ORDER BY id DESC LIMIT 200', u.id).map(w => ({ id: w.id, date: w.created_at, amount: naira(w.amount_kobo), fee: naira(w.fee_kobo), net: naira(w.net_kobo), status: w.status, bank: { name: w.account_name, bank: w.bank_name, account: mask(box.dec(w.account_enc)) } }))
    };
  });

  route('PUT', '/api/bank', { auth: 'user' }, ctx => { const b = parseBank(ctx.body); run('UPDATE users SET bank_account_name = ?, bank_name = ?, bank_account_enc = ? WHERE id = ?', b.name, b.bank, box.enc(b.account), ctx.user.id); return { ok: true }; });

  route('POST', '/api/tasks/:id/claim', { auth: 'user' }, ctx => {
    const taskId = Number(ctx.params.id);
    try { tx(db, () => { expireClaims(); const u = one('SELECT * FROM users WHERE id = ?', ctx.user.id); if (one('SELECT 1 x FROM tasks WHERE claimed_by = ?', u.id)) throw new HttpError(409, 'You already have an active task. Submit it or cancel it first.'); const r = run(`UPDATE tasks SET claimed_by = ?, claimed_at = ? WHERE id = ? AND is_open = 1 AND claimed_by IS NULL AND completed_by IS NULL AND deleted_at IS NULL`, u.id, Date.now(), taskId); if (r.changes !== 1) throw new HttpError(409, 'This task is no longer available.'); }); }
    catch (err) { if (/UNIQUE/.test(String(err.message))) throw new HttpError(409, 'You already have an active task.'); throw err; }
    return { ok: true };
  });

  route('POST', '/api/tasks/cancel', { auth: 'user' }, ctx => { run('UPDATE tasks SET claimed_by = NULL, claimed_at = NULL WHERE claimed_by = ?', ctx.user.id); return { ok: true }; });

  route('POST', '/api/tasks/submit', { auth: 'user', bodyLimit: 3 * 1024 * 1024 }, ctx => {
    const evidence = str(ctx.body.evidence).trim(); const notes = str(ctx.body.notes).trim();
    if (evidence.length > 1000) throw bad('The evidence link or reference is too long (1,000 characters max).');
    if (notes.length > 2000) throw bad('Notes are too long (2,000 characters max).');
    let proof = null; const p = ctx.body.proof;
    if (p && typeof p === 'object') {
      const data = str(p.data);
      if (!data || data.length > Math.ceil(cfg.maxProofBytes * 4 / 3) + 16 || !/^[A-Za-z0-9+/=\r\n]+$/.test(data)) throw bad('That proof file could not be read.');
      const buf = Buffer.from(data, 'base64');
      if (buf.length > cfg.maxProofBytes) throw bad('Proof file is too large (1.5 MB max). Use a smaller file or an evidence link.');
      const kind = sec.sniffFile(buf); if (!kind) throw bad('Proof must be a PNG, JPG, GIF, WEBP image or a PDF.');
      const cleanName = path.basename(str(p.name)).replace(/[^\w.\- ]/g, '_').slice(0, 100) || `proof.${kind.ext}`;
      proof = { buf, file: crypto.randomBytes(16).toString('hex') + '.' + kind.ext, type: kind.type, name: cleanName };
    }
    if (!evidence && !proof) throw bad('Provide an evidence link or upload a proof file.');
    if (proof) fs.writeFileSync(path.join(cfg.uploadDir, proof.file), proof.buf, { mode: 0o600 });
    try { tx(db, () => { expireClaims(); const t = one('SELECT * FROM tasks WHERE claimed_by = ? AND deleted_at IS NULL', ctx.user.id); if (!t) throw new HttpError(409, 'You have no active task. It may have expired. Choose a task again.'); run(`INSERT INTO submissions(user_id, task_id, task_title, task_description, task_reference, reward_kobo, evidence, notes, proof_file, proof_name, proof_type, status, created_at) VALUES (?,?,?,?,?,?,?,?,?,?,?, 'Pending', ?)`, ctx.user.id, t.id, t.title, t.description, t.reference, t.reward_kobo, evidence, notes, proof ? proof.file : null, proof ? proof.name : null, proof ? proof.type : null, nowIso()); run('UPDATE tasks SET claimed_by = NULL, claimed_at = NULL, completed_by = ?, completed_at = ? WHERE id = ?', ctx.user.id, nowIso(), t.id); }); }
    catch (err) { if (proof) fs.rm(path.join(cfg.uploadDir, proof.file), () => {}); throw err; }
    return { ok: true };
  });

  route('POST', '/api/withdrawals', { auth: 'user' }, ctx => {
    const b = parseBank(ctx.body); const amount = nairaToKobo(ctx.body.amount, 'withdrawal amount');
    if (amount < cfg.minWithdrawalKobo) throw bad('The minimum withdrawal amount is ₦500.');
    const fee = Math.round(amount * cfg.feeRate); const net = amount - fee;
    tx(db, () => { const u = one('SELECT * FROM users WHERE id = ?', ctx.user.id); if (!u.bank_account_enc) run('UPDATE users SET bank_account_name = ?, bank_name = ?, bank_account_enc = ? WHERE id = ?', b.name, b.bank, box.enc(b.account), u.id); const r = run('UPDATE users SET balance_kobo = balance_kobo - ? WHERE id = ? AND balance_kobo >= ?', amount, u.id, amount); if (r.changes !== 1) throw bad('Insufficient available balance for this withdrawal.'); const w = run(`INSERT INTO withdrawals(user_id, amount_kobo, fee_kobo, net_kobo, account_name, bank_name, account_enc, status, created_at) VALUES (?,?,?,?,?,?,?, 'Pending', ?)`, u.id, amount, fee, net, b.name, b.bank, box.enc(b.account), nowIso()); run('INSERT INTO ledger(user_id, kind, amount_kobo, ref, created_at) VALUES (?,?,?,?,?)', u.id, 'withdrawal', -amount, `withdrawal:${w.lastInsertRowid}`, nowIso()); });
    return { ok: true, fee: naira(fee), net: naira(net) };
  });

  route('GET', '/api/admin/overview', { auth: 'admin' }, () => {
    expireClaims();
    const stats = { users: one("SELECT COUNT(*) c FROM users WHERE role = 'user'").c, submissions: one('SELECT COUNT(*) c FROM submissions').c, pending: one("SELECT COUNT(*) c FROM submissions WHERE status = 'Pending'").c, approvedTotal: naira(one("SELECT COALESCE(SUM(reward_kobo),0) s FROM submissions WHERE status = 'Approved'").s), feesEarned: naira(one("SELECT COALESCE(SUM(fee_kobo),0) s FROM withdrawals WHERE status = 'Successful'").s) };
    const submissions = all(`SELECT s.id, s.task_title, s.status, s.created_at, s.proof_file IS NOT NULL AS has_proof, u.username, u.email, u.bank_account_name, u.bank_name, u.bank_account_enc FROM submissions s JOIN users u ON u.id = s.user_id ORDER BY s.id DESC LIMIT 500`).map(s => ({ id: s.id, username: s.username, email: s.email, taskTitle: s.task_title, date: s.created_at, status: s.status, hasProof: !!s.has_proof, bank: bankOut(s) }));
    const tasks = all(`SELECT t.id, t.title, t.description, t.reward_kobo, t.reference, t.is_open, c.username AS completed_by, k.username AS claimed_by FROM tasks t LEFT JOIN users c ON c.id = t.completed_by LEFT JOIN users k ON k.id = t.claimed_by WHERE t.deleted_at IS NULL ORDER BY t.id DESC LIMIT 500`).map(t => ({ id: t.id, title: t.title, description: t.description, reward: naira(t.reward_kobo), reference: t.reference, open: !!t.is_open, completedBy: t.completed_by, claimedBy: t.claimed_by }));
    const withdrawals = all(`SELECT w.*, u.username, u.email FROM withdrawals w JOIN users u ON u.id = w.user_id ORDER BY w.id DESC LIMIT 500`).map(w => ({ id: w.id, username: w.username, email: w.email, date: w.created_at, amount: naira(w.amount_kobo), fee: naira(w.fee_kobo), net: naira(w.net_kobo), status: w.status, bank: { name: w.account_name, bank: w.bank_name, account: box.dec(w.account_enc) } }));
    const users = all(`SELECT u.*, r.username AS referred_by_name FROM users u LEFT JOIN users r ON r.id = u.referred_by WHERE u.role = 'user' ORDER BY u.id DESC LIMIT 500`).map(u => ({ id: u.id, username: u.username, email: u.email, joined: u.created_at, referralCode: u.referral_code, referredBy: u.referred_by_name, bank: bankOut(u) }));
    return { stats, submissions, tasks, withdrawals, users };
  });

  route('POST', '/api/admin/tasks', { auth: 'admin' }, ctx => { const title = str(ctx.body.title).trim(), description = str(ctx.body.description).trim(); if (!title || title.length > 100) throw bad('Enter a task title (100 characters max).'); if (!description || description.length > 500) throw bad('Enter a task description (500 characters max).'); const reward = nairaToKobo(ctx.body.reward, 'reward'); const r = run('INSERT INTO tasks(title, description, reward_kobo, reference, created_at) VALUES (?,?,?,?,?)', title, description, reward, uniqueCode('TP-', 6, 'tasks', 'reference'), nowIso()); return { ok: true, id: Number(r.lastInsertRowid) }; });

  route('PATCH', '/api/admin/tasks/:id', { auth: 'admin' }, ctx => { const id = Number(ctx.params.id); if (!one('SELECT 1 x FROM tasks WHERE id = ? AND deleted_at IS NULL', id)) throw new HttpError(404, 'Task not found.'); if (ctx.body.reward !== undefined) run('UPDATE tasks SET reward_kobo = ? WHERE id = ?', nairaToKobo(ctx.body.reward, 'reward'), id); if (ctx.body.open !== undefined) run('UPDATE tasks SET is_open = ? WHERE id = ?', ctx.body.open ? 1 : 0, id); return { ok: true }; });

  route('DELETE', '/api/admin/tasks/:id', { auth: 'admin' }, ctx => { const r = run('UPDATE tasks SET deleted_at = ?, claimed_by = NULL, claimed_at = NULL WHERE id = ? AND deleted_at IS NULL', nowIso(), Number(ctx.params.id)); if (r.changes !== 1) throw new HttpError(404, 'Task not found.'); return { ok: true }; });

  route('GET', '/api/admin/submissions/:id', { auth: 'admin' }, ctx => { const s = one(`SELECT s.*, u.username, u.email FROM submissions s JOIN users u ON u.id = s.user_id WHERE s.id = ?`, Number(ctx.params.id)); if (!s) throw new HttpError(404, 'Submission not found.'); return { submission: { id: s.id, username: s.username, email: s.email, taskTitle: s.task_title, taskDescription: s.task_description, taskReference: s.task_reference, reward: naira(s.reward_kobo), evidence: s.evidence, notes: s.notes, status: s.status, date: s.created_at, hasProof: !!s.proof_file, proofName: s.proof_name, proofType: s.proof_type, proofUrl: s.proof_file ? `/api/admin/submissions/${s.id}/proof` : null } }; });

  route('GET', '/api/admin/submissions/:id/proof', { auth: 'admin' }, ctx => { const s = one('SELECT proof_file, proof_type, proof_name FROM submissions WHERE id = ?', Number(ctx.params.id)); if (!s || !s.proof_file || !/^[a-f0-9]{32}\.(png|jpg|gif|webp|pdf)$/.test(s.proof_file)) throw new HttpError(404, 'No proof file.'); const file = path.join(cfg.uploadDir, s.proof_file); if (!fs.existsSync(file)) throw new HttpError(404, 'Proof file is missing.'); const isImage = s.proof_type.startsWith('image/'); ctx.res.writeHead(200, { 'Content-Type': s.proof_type, 'Content-Disposition': `${isImage ? 'inline' : 'attachment'}; filename="${(s.proof_name || 'proof').replace(/"/g, '')}"`, 'Cache-Control': 'private, no-store', 'Content-Security-Policy': "default-src 'none'; sandbox" }); fs.createReadStream(file).on('error', () => ctx.res.destroy()).pipe(ctx.res); return HANDLED; });

  route('POST', '/api/admin/submissions/:id/review', { auth: 'admin' }, ctx => { const status = ctx.body.status; if (status !== 'Approved' && status !== 'Rejected') throw bad('Status must be Approved or Rejected.'); const id = Number(ctx.params.id); tx(db, () => { const s = one('SELECT * FROM submissions WHERE id = ?', id); if (!s) throw new HttpError(404, 'Submission not found.'); const r = run("UPDATE submissions SET status = ?, reviewed_at = ? WHERE id = ? AND status = 'Pending'", status, nowIso(), id); if (r.changes !== 1) throw new HttpError(409, 'This submission has already been reviewed.'); if (status === 'Approved') { credit(s.user_id, s.reward_kobo, 'task_reward', `submission:${id}`); const user = one('SELECT referred_by FROM users WHERE id = ?', s.user_id); if (user.referred_by) { const commission = Math.round(s.reward_kobo * cfg.referralRate); credit(user.referred_by, commission, 'referral_commission', `submission:${id}`); run('UPDATE users SET referral_earnings_kobo = referral_earnings_kobo + ? WHERE id = ?', commission, user.referred_by); } } else run('UPDATE tasks SET completed_by = NULL, completed_at = NULL WHERE id = ? AND completed_by = ? AND deleted_at IS NULL', s.task_id, s.user_id); }); return { ok: true }; });

  route('POST', '/api/admin/withdrawals/:id/complete', { auth: 'admin' }, ctx => { const r = run("UPDATE withdrawals SET status = 'Successful', resolved_at = ? WHERE id = ? AND status = 'Pending'", nowIso(), Number(ctx.params.id)); if (r.changes !== 1) throw new HttpError(409, 'This withdrawal is not pending.'); return { ok: true }; });

  route('POST', '/api/admin/withdrawals/:id/reject', { auth: 'admin' }, ctx => { const id = Number(ctx.params.id); tx(db, () => { const w = one('SELECT * FROM withdrawals WHERE id = ?', id); if (!w) throw new HttpError(404, 'Withdrawal not found.'); const r = run("UPDATE withdrawals SET status = 'Rejected', resolved_at = ? WHERE id = ? AND status = 'Pending'", nowIso(), id); if (r.changes !== 1) throw new HttpError(409, 'This withdrawal is not pending.'); credit(w.user_id, w.amount_kobo, 'withdrawal_refund', `withdrawal:${id}`); }); return { ok: true }; });

  async function handleApi(req, res, url) {
    const ip = clientIp(req); const lim = limits.api.hit(ip); if (!lim.ok) throw new HttpError(429, 'Too many requests. Slow down and try again.', { retryAfter: lim.retryAfter });
    let matched = null, pathMatched = false;
    for (const r of routes) { const m = r.re.exec(url.pathname); if (!m) continue; pathMatched = true; if (r.method === req.method) { matched = { r, m }; break; } }
    if (!matched) throw new HttpError(pathMatched ? 405 : 404, pathMatched ? 'Method not allowed.' : 'Not found.');
    const { r, m } = matched;
    if (req.method !== 'GET') { if (req.headers['x-requested-with'] !== 'taskpay') throw new HttpError(403, 'Forbidden.'); const origin = req.headers.origin; if (origin) { let same = false; try { same = new URL(origin).host === req.headers.host; } catch { /* malformed */ } if (!same) throw new HttpError(403, 'Forbidden.'); } }
    if (r.opts.limiter) { const l = limits[r.opts.limiter].hit(ip); if (!l.ok) throw new HttpError(429, 'Too many attempts. Try again later.', { retryAfter: l.retryAfter }); }
    const user = sessionUser(req); if (r.opts.auth) { if (!user) throw new HttpError(401, 'Please sign in.'); if (user.role !== r.opts.auth) throw new HttpError(403, 'You do not have access to this.'); }
    let body = {}; if (['POST', 'PUT', 'PATCH'].includes(req.method)) { if (Number(req.headers['content-length'] || 0) > 0 && !/^application\/json/i.test(req.headers['content-type'] || '')) throw new HttpError(415, 'Content-Type must be application/json.'); body = await readJson(req, r.opts.bodyLimit || 32 * 1024); }
    const params = {}; r.keys.forEach((k, i) => { params[k] = m[i + 1]; });
    const ctx = { req, res, ip, user, params, body, cookies: [] }; const result = await r.handler(ctx); if (result === HANDLED) return; sendJson(res, 200, result === undefined ? { ok: true } : result, ctx.cookies);
  }

  function serveStatic(req, res, url) {
    if (req.method !== 'GET' && req.method !== 'HEAD') { res.writeHead(405, { Allow: 'GET, HEAD' }); return res.end(); }
    let rel; try { rel = decodeURIComponent(url.pathname); } catch { rel = '/'; } if (rel === '/') rel = '/index.html';
    const file = path.normalize(path.join(PUBLIC, rel)); const dotfile = rel.split('/').some(seg => seg.startsWith('.')); if (!file.startsWith(PUBLIC + path.sep) || dotfile) { res.writeHead(404); return res.end('Not found'); }
    fs.stat(file, (err, st) => { if (err || !st.isFile()) { res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' }); return res.end('Not found'); } res.writeHead(200, { 'Content-Type': MIME[path.extname(file).toLowerCase()] || 'application/octet-stream', 'Content-Length': st.size, 'Cache-Control': 'no-cache' }); if (req.method === 'HEAD') return res.end(); fs.createReadStream(file).on('error', () => res.destroy()).pipe(res); });
  }

  const server = http.createServer(async (req, res) => {
    const started = Date.now();
    res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
    res.setHeader('X-Content-Type-Options', 'nosniff'); res.setHeader('X-Frame-Options', 'DENY'); res.setHeader('Referrer-Policy', 'no-referrer'); res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()'); if (cfg.cookieSecure) res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    try { const url = new URL(req.url, 'http://localhost'); if (url.pathname.startsWith('/api/')) await handleApi(req, res, url); else serveStatic(req, res, url); }
    catch (err) { let status = 500, message = 'Something went wrong on our side. Please try again.', extra = {}; if (err instanceof HttpError) { status = err.status; message = err.message; extra = err.extra; } else if (/UNIQUE constraint/.test(String(err && err.message))) { status = 409; message = 'That already exists.'; } else if (err instanceof TypeError && /Invalid URL/.test(err.message)) { status = 400; message = 'Bad request.'; } else console.error('[taskpay] unhandled error:', err); if (!res.headersSent) { const headers = {}; if (extra.retryAfter) headers['Retry-After'] = String(extra.retryAfter); if (status === 413) headers.Connection = 'close'; sendJson(res, status, { error: message }, [], headers); } else res.destroy(); }
    finally { if (!cfg.quiet && req.url && req.url.startsWith('/api/')) console.log(`${new Date().toISOString()} ${req.method} ${req.url.split('?')[0]} ${res.statusCode} ${Date.now() - started}ms`); }
  });
  server.requestTimeout = 30_000; server.headersTimeout = 15_000; server.keepAliveTimeout = 5_000;

  return { server, db, cfg, createUser, expireClaims, start: (port = cfg.port, host = '0.0.0.0') => new Promise(resolve => server.listen(port, host, () => resolve(server.address().port))), close: () => new Promise(resolve => { clearInterval(expirySweep); Object.values(limits).forEach(l => l.stop()); server.close(() => { try { db.close(); } catch { /* already closed */ } resolve(); }); server.closeAllConnections(); }) };
}

module.exports = { createApp };
