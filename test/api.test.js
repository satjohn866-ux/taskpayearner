'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { createApp } = require('../src/app');

const KEY = 'ab'.repeat(32);
const PNG = Buffer.concat([Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]), Buffer.alloc(32, 1)]);

let app, base, dir;
class Client {
  constructor() { this.cookie = ''; }
  async req(method, url, body, headers = {}) {
    const h = { 'X-Requested-With': 'taskpay', ...headers };
    if (body !== undefined) h['Content-Type'] = 'application/json';
    if (this.cookie) h.Cookie = this.cookie;
    const res = await fetch(base + url, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
    for (const c of res.headers.getSetCookie?.() || []) {
      const pair = c.split(';')[0];
      this.cookie = pair.endsWith('=') ? '' : pair;
    }
    const ct = res.headers.get('content-type') || '';
    const data = ct.includes('json') ? await res.json() : Buffer.from(await res.arrayBuffer());
    return { status: res.status, body: data, headers: res.headers };
  }
  get(u) { return this.req('GET', u); }
  post(u, b) { return this.req('POST', u, b ?? {}); }
}
const bank = { name: 'Ada Obi', bank: 'GTBank', account: '0123456789' };
async function register(name, extra = {}) {
  const c = new Client();
  const r = await c.post('/api/auth/register', { username: name, email: `${name}@example.com`, password: 'password123', ...extra });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  return c;
}
const dash = async c => (await c.get('/api/dashboard')).body;
let admin;
async function newTask(reward = 1500, title = 'Task') {
  const r = await admin.post('/api/admin/tasks', { title, description: 'Do the thing', reward });
  assert.equal(r.status, 200, JSON.stringify(r.body));
  return r.body.id;
}
async function fund(c, naira) {
  await c.req('PUT', '/api/bank', bank);
  const id = await newTask(naira);
  assert.equal((await c.post(`/api/tasks/${id}/claim`)).status, 200);
  assert.equal((await c.post('/api/tasks/submit', { evidence: 'https://example.com/done' })).status, 200);
  const me = (await c.get('/api/me')).body.user.username;
  const subs = (await admin.get('/api/admin/overview')).body.submissions;
  const sub = subs.find(s => s.status === 'Pending' && s.username === me);
  assert.equal((await admin.post(`/api/admin/submissions/${sub.id}/review`, { status: 'Approved' })).status, 200);
}

test.before(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'taskpay-'));
  app = createApp({ dbPath: path.join(dir, 't.db'), uploadDir: path.join(dir, 'up'), dataKey: KEY, quiet: true, authMax: 1000, apiMax: 100000 });
  base = 'http://127.0.0.1:' + await app.start(0, '127.0.0.1');
  await app.createUser({ username: 'boss', email: 'boss@example.com', password: 'a-very-long-admin-pass', role: 'admin' });
  admin = new Client();
  assert.equal((await admin.post('/api/auth/login', { username: 'boss', password: 'a-very-long-admin-pass' })).status, 200);
});
test.after(async () => { await app.close(); fs.rmSync(dir, { recursive: true, force: true }); });

test('serves the site with security headers; blocks path traversal', async () => {
  const r = await fetch(base + '/');
  assert.equal(r.status, 200);
  assert.match(r.headers.get('content-security-policy'), /script-src 'self'/);
  assert.equal(r.headers.get('x-content-type-options'), 'nosniff');
  assert.equal((await fetch(base + '/..%2f..%2fetc%2fpasswd')).status, 404);
  assert.equal((await fetch(base + '/.env')).status, 404);
  assert.equal((await fetch(base + '/api/nope')).status, 404);
});

test('registration validation, duplicates, sessions and logout', async () => {
  const c = new Client();
  assert.equal((await c.post('/api/auth/register', { username: 'a', email: 'x', password: 'short' })).status, 400);
  const ok = await register('alice');
  assert.equal((await ok.get('/api/me')).body.user.username, 'alice');
  const dup = await new Client().post('/api/auth/register', { username: 'ALICE', email: 'other@example.com', password: 'password123' });
  assert.equal(dup.status, 409);
  assert.equal((await new Client().get('/api/dashboard')).status, 401);
  await ok.post('/api/auth/logout');
  assert.equal((await ok.get('/api/me')).body.user, null);
  const row = app.db.prepare("SELECT password_hash FROM users WHERE username='alice'").get();
  assert.ok(row.password_hash.startsWith('scrypt$') && !row.password_hash.includes('password123'));
});

test('CSRF: state-changing requests need the custom header and same origin', async () => {
  const c = await register('csrfguy');
  const noHeader = await fetch(base + '/api/tasks/cancel', { method: 'POST', headers: { Cookie: c.cookie } });
  assert.equal(noHeader.status, 403);
  const evil = await c.req('POST', '/api/tasks/cancel', {}, { Origin: 'https://evil.example' });
  assert.equal(evil.status, 403);
  assert.equal((await c.post('/api/tasks/cancel')).status, 200);
});

test('role separation', async () => {
  const u = await register('plainuser');
  assert.equal((await u.get('/api/admin/overview')).status, 403);
  assert.equal((await u.post('/api/admin/tasks', { title: 't', description: 'd', reward: 5 })).status, 403);
  assert.equal((await new Client().get('/api/admin/overview')).status, 401);
  assert.equal((await admin.get('/api/dashboard')).status, 403);
  assert.equal((await new Client().post('/api/auth/register', { username: 'sneaky', email: 's@example.com', password: 'password123', role: 'admin' })).status, 200);
  assert.equal(app.db.prepare("SELECT role FROM users WHERE username='sneaky'").get().role, 'user');
});

test('bank details are encrypted at rest and validated', async () => {
  const c = await register('banker');
  assert.equal((await c.req('PUT', '/api/bank', { name: 'A', bank: 'B', account: '123' })).status, 400);
  assert.equal((await c.req('PUT', '/api/bank', bank)).status, 200);
  const raw = app.db.prepare("SELECT bank_account_enc FROM users WHERE username='banker'").get().bank_account_enc;
  assert.ok(!raw.includes('0123456789'));
  assert.equal((await dash(c)).user.bank.account, '0123456789');
});

test('tasks: bank details are optional, one active task, race on the same task', async () => {
  const id = await newTask(800, 'Race');
  const a = await register('racer1'), b = await register('racer2');
  assert.equal((await a.post(`/api/tasks/${id}/claim`)).status, 200);
  const selected = await dash(a);
  assert.equal(selected.activeTask.id, id, 'chosen task must appear in the user dashboard');
  assert.equal(selected.tasks.some(t => t.id === id), false, 'chosen task must leave the available list');
  await a.post('/api/tasks/cancel');
  await b.req('PUT', '/api/bank', bank);
  const [ra, rb] = await Promise.all([a.post(`/api/tasks/${id}/claim`), b.post(`/api/tasks/${id}/claim`)]);
  assert.deepEqual([ra.status, rb.status].sort(), [200, 409]);
  const id2 = await newTask(900, 'Second');
  const winner = ra.status === 200 ? a : b;
  assert.equal((await winner.post(`/api/tasks/${id2}/claim`)).status, 409);
  const loser = ra.status === 200 ? b : a;
  const seen = (await dash(loser)).tasks.find(t => t.id === id);
  assert.equal(seen.state, 'claimed');
  await winner.post('/api/tasks/cancel');
  assert.equal((await loser.post(`/api/tasks/${id}/claim`)).status, 200);
});

test('reservation expires after two hours', async () => {
  const id = await newTask(700, 'Expiring');
  const c = await register('slowpoke');
  await c.req('PUT', '/api/bank', bank);
  await c.post(`/api/tasks/${id}/claim`);
  assert.ok((await dash(c)).activeTask.expiresInMs > 7_000_000);
  app.db.prepare('UPDATE tasks SET claimed_at = ? WHERE id = ?').run(Date.now() - 2 * 3600 * 1000 - 1000, id);
  const d = await dash(c);
  assert.equal(d.activeTask, null);
  assert.equal(d.tasks.find(t => t.id === id).state, 'open');
  assert.equal((await c.post('/api/tasks/submit', { evidence: 'x' })).status, 409);
});

test('submissions: evidence/proof rules, proof is admin-only and sniffed by real bytes', async () => {
  const id = await newTask(1000, 'Proof task');
  const c = await register('prover');
  await c.req('PUT', '/api/bank', bank);
  await c.post(`/api/tasks/${id}/claim`);
  assert.equal((await c.post('/api/tasks/submit', {})).status, 400);
  const fake = await c.post('/api/tasks/submit', { proof: { name: 'x.png', data: Buffer.from('<script>alert(1)</script>padding').toString('base64') } });
  assert.equal(fake.status, 400);
  const big = await c.post('/api/tasks/submit', { proof: { name: 'big.png', data: Buffer.concat([PNG, Buffer.alloc(1.6 * 1024 * 1024)]).toString('base64') } });
  assert.equal(big.status, 400);
  const ok = await c.post('/api/tasks/submit', { notes: 'done', proof: { name: '../../evil.png', data: PNG.toString('base64') } });
  assert.equal(ok.status, 200, JSON.stringify(ok.body));
  const afterSubmit = await dash(c);
  assert.equal(afterSubmit.activeTask, null, 'submitted task must leave the active task panel');
  assert.ok(afterSubmit.submissions.some(s => s.taskTitle === 'Proof task' && s.status === 'Pending' && s.hasProof), 'submission and proof must appear in task history for admin review');
  assert.equal((await c.post('/api/tasks/submit', { evidence: 'again' })).status, 409);
  const sub = (await admin.get('/api/admin/overview')).body.submissions.find(s => s.username === 'prover');
  const detail = (await admin.get(`/api/admin/submissions/${sub.id}`)).body.submission;
  assert.equal(detail.proofName, 'evil.png');
  const file = await admin.get(detail.proofUrl);
  assert.equal(file.status, 200);
  assert.equal(file.headers.get('content-type'), 'image/png');
  assert.equal(file.headers.get('x-content-type-options'), 'nosniff');
  assert.equal((await c.get(detail.proofUrl)).status, 403);
});

test('approval pays the user and 10% referral commission; double review blocked; reject reopens task', async () => {
  const boss = await register('referrer');
  const code = (await dash(boss)).user.referralCode;
  const kid = await register('referred', { referralCode: code });
  assert.equal((await new Client().post('/api/auth/register', { username: 'badref', email: 'b@example.com', password: 'password123', referralCode: 'TP-NOPE0000' })).status, 400);
  await kid.req('PUT', '/api/bank', bank);
  const id = await newTask(1555, 'Commission');
  await kid.post(`/api/tasks/${id}/claim`);
  await kid.post('/api/tasks/submit', { evidence: 'https://example.com' });
  const sub = (await admin.get('/api/admin/overview')).body.submissions.find(s => s.username === 'referred');
  assert.equal((await admin.post(`/api/admin/submissions/${sub.id}/review`, { status: 'Approved' })).status, 200);
  assert.equal((await admin.post(`/api/admin/submissions/${sub.id}/review`, { status: 'Approved' })).status, 409);
  assert.equal((await dash(kid)).user.balance, 1555);
  const r = (await dash(boss)).user;
  assert.equal(r.balance, 155.5);
  assert.equal(r.referralEarnings, 155.5);
  assert.equal(r.referralCount, 1);

  const id2 = await newTask(500, 'Reject me');
  await kid.post(`/api/tasks/${id2}/claim`);
  await kid.post('/api/tasks/submit', { evidence: 'meh' });
  const sub2 = (await admin.get('/api/admin/overview')).body.submissions.find(s => s.taskTitle === 'Reject me');
  await admin.post(`/api/admin/submissions/${sub2.id}/review`, { status: 'Rejected' });
  assert.equal((await dash(kid)).user.balance, 1555);
  assert.ok((await dash(kid)).tasks.some(t => t.id === id2 && t.state === 'open'));
});

test('withdrawals: 10% fee, minimum, balance checks, concurrency, reject refunds', async () => {
  const c = await register('cashout');
  await fund(c, 2000);
  assert.equal((await dash(c)).user.balance, 2000);
  assert.equal((await c.post('/api/withdrawals', { ...bank, amount: 400 })).status, 400);
  assert.equal((await c.post('/api/withdrawals', { ...bank, amount: 5000 })).status, 400);
  assert.equal((await c.post('/api/withdrawals', { ...bank, amount: 10.123 })).status, 400);
  const w = await c.post('/api/withdrawals', { ...bank, amount: 1000 });
  assert.equal(w.status, 200);
  assert.equal(w.body.fee, 100); assert.equal(w.body.net, 900);
  let d = await dash(c);
  assert.equal(d.user.balance, 1000);
  assert.deepEqual([d.withdrawals[0].amount, d.withdrawals[0].fee, d.withdrawals[0].net], [1000, 100, 900]);
  assert.equal(d.withdrawals[0].bank.account, '••••6789');

  const both = await Promise.all([c.post('/api/withdrawals', { ...bank, amount: 600 }), c.post('/api/withdrawals', { ...bank, amount: 600 })]);
  assert.deepEqual(both.map(r => r.status).sort(), [200, 400]);
  assert.equal((await dash(c)).user.balance, 400);

  const ov = (await admin.get('/api/admin/overview')).body;
  const mine = ov.withdrawals.filter(x => x.username === 'cashout');
  assert.equal(mine.length, 2);
  const first = mine.find(x => x.amount === 1000);
  assert.equal(first.net, 900); assert.equal(first.bank.account, '0123456789');
  assert.equal((await admin.post(`/api/admin/withdrawals/${first.id}/complete`)).status, 200);
  assert.equal((await admin.post(`/api/admin/withdrawals/${first.id}/complete`)).status, 409);
  assert.equal((await admin.post(`/api/admin/withdrawals/${first.id}/reject`)).status, 409);
  const second = mine.find(x => x.amount === 600);
  assert.equal((await admin.post(`/api/admin/withdrawals/${second.id}/reject`)).status, 200);
  assert.equal((await dash(c)).user.balance, 1000);
  assert.equal((await admin.get('/api/admin/overview')).body.stats.feesEarned >= 100, true);
  const ledgerSum = app.db.prepare("SELECT SUM(amount_kobo) s FROM ledger WHERE user_id = (SELECT id FROM users WHERE username='cashout')").get().s;
  assert.equal(ledgerSum, 100000);
});

test('admin can edit, pause and delete tasks; deleting releases the user', async () => {
  const id = await newTask(1200, 'Manage me');
  const c = await register('manageduser');
  await c.req('PUT', '/api/bank', bank);
  await c.post(`/api/tasks/${id}/claim`);
  assert.equal((await admin.req('PATCH', `/api/admin/tasks/${id}`, { reward: 2500 })).status, 200);
  assert.equal((await dash(c)).activeTask.reward, 2500);
  assert.equal((await admin.req('DELETE', `/api/admin/tasks/${id}`)).status, 200);
  assert.equal((await dash(c)).activeTask, null);
  const id2 = await newTask(100, 'Pause me');
  await admin.req('PATCH', `/api/admin/tasks/${id2}`, { open: false });
  assert.ok(!(await dash(c)).tasks.some(t => t.id === id2));
  assert.equal((await c.post(`/api/tasks/${id2}/claim`)).status, 409);
});

test('sign-in is rate limited per IP + username', async () => {
  await register('target');
  const c = new Client();
  const codes = [];
  for (let i = 0; i < 10; i++) codes.push((await c.post('/api/auth/login', { username: 'target', password: 'wrong-password' })).status);
  assert.deepEqual(codes.slice(0, 8), Array(8).fill(401));
  assert.equal(codes[8], 429);
  const last = await c.post('/api/auth/login', { username: 'target', password: 'password123' });
  assert.equal(last.status, 429);
});

test('non-JSON and oversize bodies are rejected', async () => {
  const c = await register('oddballs');
  const res = await fetch(base + '/api/bank', { method: 'PUT', headers: { 'X-Requested-With': 'taskpay', Cookie: c.cookie, 'Content-Type': 'text/plain', 'Content-Length': '5' }, body: 'hello' });
  assert.equal(res.status, 415);
  const huge = await c.req('PUT', '/api/bank', { name: 'x'.repeat(100_000), bank: 'b', account: '0123456789' });
  assert.equal(huge.status, 413);
});
