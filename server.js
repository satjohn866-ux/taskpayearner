'use strict';
const { createApp } = require('./src/app');

const app = createApp();
app.start().then(port => {
  console.log(`TaskPay is running on port ${port}`);
  if (!app.cfg.production) console.log('Development mode. Set NODE_ENV=production and DATA_KEY before going live.');
});

for (const sig of ['SIGINT', 'SIGTERM']) {
  process.on(sig, () => app.close().then(() => process.exit(0)));
}
