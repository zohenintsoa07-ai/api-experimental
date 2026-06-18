// src/server.ts
import 'dotenv/config';
import { createApp, AppMode } from './app';

const MODE = (process.env['APP_MODE'] ?? 'vulnerable') as AppMode;
const PORT = parseInt(process.env['PORT'] ?? '3000', 10);

if (MODE !== 'vulnerable' && MODE !== 'secure') {
  console.error('APP_MODE doit être "vulnerable" ou "secure"');
  process.exit(1);
}

const app = createApp(MODE);

app.listen(PORT, () => {
  const banner = MODE === 'vulnerable'
    ? '⚠️  MODE VULNÉRABLE — Usage expérimental uniquement'
    : '✅  MODE SÉCURISÉ';
  console.log(`\n${banner}`);
  console.log(`API démarrée sur http://localhost:${PORT}`);
  console.log(`GET http://localhost:${PORT}/health\n`);
});
