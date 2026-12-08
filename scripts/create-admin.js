'use strict';
// Usage:  node scripts/create-admin.js
// Or non-interactively: ADMIN_USERNAME=... ADMIN_EMAIL=... ADMIN_PASSWORD=... node scripts/create-admin.js
const readline = require('readline');
const { createApp } = require('../src/app');

function ask(rl, q) { return new Promise(res => rl.question(q, res)); }

(async () => {
  let { ADMIN_USERNAME: username, ADMIN_EMAIL: email, ADMIN_PASSWORD: password } = process.env;
  if (!username || !email || !password) {
    const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
    username = username || await ask(rl, 'Admin username: ');
    email = email || await ask(rl, 'Admin email: ');
    password = password || await ask(rl, 'Admin password (12+ characters; it will be visible as you type): ');
    rl.close();
  }
  username = username.trim(); email = email.trim().toLowerCase();
  if (!/^[A-Za-z0-9_]{3,30}$/.test(username)) throw new Error('Username must be 3 to 30 letters, numbers or underscores.');
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) throw new Error('Enter a valid email address.');
  if (password.length < 12) throw new Error('Use an admin password of at least 12 characters.');
  const app = createApp({ quiet: true });
  await app.createUser({ username, email, password, role: 'admin' });
  console.log(`Admin "${username}" created. Sign in on the website with that username.`);
  await app.close();
})().catch(err => { console.error('Error:', err.message); process.exit(1); });
