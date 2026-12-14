import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';

const freePort = () => new Promise((resolve) => {
  const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

/** Arranca auth-bgyato con una base de datos temporal en un puerto libre de loopback. */
export async function startServer({ password }) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'auth-bgyato-test-'));
  const port = await freePort();
  const base = `http://127.0.0.1:${port}`;
  const child = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'src/index.js'], {
    cwd: path.resolve(import.meta.dirname, '../..'),
    env: {
      ...process.env, NODE_ENV: 'test', PORT: String(port), DB_FILE: path.join(dir, 'auth.db'), JWT_SECRET: 'e2e-secret',
      SUPERADMIN_USER: 'admin', SUPERADMIN_PASSWORD: password, PUBLIC_URL: base, TZ: 'UTC',
    },
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  let logs = '';
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`El servidor no arrancó:\n${logs}`)), 30_000);
    const onData = (chunk) => {
      logs += chunk;
      if (logs.includes('Escuchando')) { clearTimeout(timer); resolve(); }
    };
    child.stdout.on('data', onData);
    child.stderr.on('data', onData);
    child.on('error', reject);
    child.on('exit', (code) => reject(new Error(`El servidor terminó (${code}):\n${logs}`)));
  });
  return {
    base,
    /** Salida del servidor hasta ahora (sin SMTP, los códigos por correo se escriben aquí). */
    logs: () => logs,
    async stop() {
      if (child.exitCode === null && child.signalCode === null) {
        await new Promise((resolve) => { child.once('exit', resolve); child.kill(); });
      }
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}
