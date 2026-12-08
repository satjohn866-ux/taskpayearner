# TaskPay

A real, deployable version of the TaskPay demo: users complete tasks, admins review them, users withdraw earnings (10% fee) and earn 10% on their referrals' approved tasks.

No npm packages are needed. It runs on Node.js 22.13 or newer using its built-in SQLite and crypto modules.

## Run it locally

```bash
npm run create-admin     # creates your admin login (prompts for username, email, password)
npm start                # http://localhost:3000
npm test                 # 13 end-to-end API tests
```

Admins sign in on the normal Sign in page and land on the admin dashboard.

## Put it on the internet

You need a small server (a VPS) with Node 22.13+, a domain name, and HTTPS. Serve the site only over HTTPS, because it handles passwords and bank details.

1. Copy the project to the server and run `cp .env.example .env`.
2. Generate a data key and paste it into `.env` as `DATA_KEY`:
   `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`
   **Back this key up somewhere safe, separate from the server.** Without it, stored account numbers cannot be read.
3. Run `node scripts/create-admin.js`, then run `node server.js` under a process manager (systemd, pm2), or use the included `Dockerfile` (mount a volume at `/data`).
4. Put a reverse proxy in front for HTTPS. With Caddy this is the whole config:
   ```
   yourdomain.com {
     reverse_proxy localhost:3000
   }
   ```
   Keep `COOKIE_SECURE=true` and `TRUST_PROXY=true` in `.env`.
5. Back up the `data/` folder (database and uploaded proof files) daily.

## How the money rules work

- All amounts are stored as whole kobo, so rounding never drifts.
- Approving a task credits the user's balance. If the user was referred, the referrer gets 10% of that reward at the same moment.
- A withdrawal removes the full requested amount from the balance immediately. The 10% fee is recorded on the withdrawal, and the admin sees the net amount to send. The minimum is ₦500.
- If an admin rejects a withdrawal, the full requested amount (fee included) is refunded.
- Every balance change is written to a `ledger` table for auditing.
- Payouts are still manual: the admin sends the transfer from the bank app, then clicks **Done**.

## Security built in

- Passwords are hashed with scrypt. Sign-in is rate limited and does not reveal whether a username exists.
- Sessions use random tokens (stored hashed) in HttpOnly, SameSite cookies (`__Host-` prefixed and Secure in production).
- Bank account numbers are encrypted in the database (AES-256-GCM).
- Strict Content-Security-Policy, CSRF protection, input validation and request size limits.
- Uploaded proof is checked by its real file bytes, stored outside the public folder under random names, and only admins can view it.
- Task claims, reviews and withdrawals are atomic database operations, so two people cannot claim the same task and a balance cannot be spent twice.

## Before you launch (not code)

- **Real tasks only.** Users trust that approved work gets paid. Only post tasks you have a paying client for, and keep payout times honest.
- **Privacy and terms pages.** You collect names, emails and bank details, so Nigeria's data protection law (NDPA) applies. Add a privacy policy and terms of use, and check whether you need to register with the NDPC.
- **Get legal advice** from a Nigerian lawyer on holding user balances and on the referral scheme.
- **Email.** Password reset and notification emails are not built yet (they need an email provider such as Resend or Postmark).

## Not built yet

Password reset, email verification, two-factor sign-in for admins, automatic payouts (for example Paystack transfers), and paging for very large admin lists (the admin screens show the latest 500 rows).
