import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { base32Decode, hotp, stepAt } from '../src/modules/auth/totp.js';

/**
 * Recorrido completo del segundo factor contra el servidor real (puerto local libre y una
 * base de datos temporal). No necesita SMTP: la cuenta de prueba no tiene correo.
 */
const PASSWORD = 'Contraseña-de-prueba-1';
let server;
let base;
let dir;

const freePort = () => new Promise((resolve) => {
  const s = net.createServer().listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => resolve(port)); });
});

before(async () => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'auth-bgyato-test-'));
  const port = await freePort();
  base = `http://127.0.0.1:${port}`;
  server = spawn(process.execPath, ['--disable-warning=ExperimentalWarning', 'src/index.js'], {
    cwd: path.resolve(import.meta.dirname, '..'),
    env: {
      ...process.env, NODE_ENV: 'test', PORT: String(port), DB_FILE: path.join(dir, 'auth.db'), JWT_SECRET: 'e2e-secret',
      SUPERADMIN_USER: 'admin', SUPERADMIN_PASSWORD: PASSWORD, PUBLIC_URL: base, TZ: 'UTC',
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
    server.stdout.on('data', onData);
    server.stderr.on('data', onData);
    server.on('error', reject);
    server.on('exit', (code) => reject(new Error(`El servidor terminó (${code}):\n${logs}`)));
  });
});

after(async () => {
  if (server && server.exitCode === null && server.signalCode === null) {
    await new Promise((resolve) => {
      server.once('exit', resolve);
      server.kill();
    });
  }
  fs.rmSync(dir, { recursive: true, force: true });
});

/** Cliente con su propia cookie, como un navegador. */
function client() {
  let cookie = '';
  return {
    setCookie(value) { cookie = value; },
    async call(method, url, body) {
      const res = await fetch(base + url, {
        method,
        headers: { 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}) },
        body: body ? JSON.stringify(body) : undefined,
      });
      const set = res.headers.getSetCookie().find((c) => c.startsWith('bgyato_session='));
      if (set) cookie = set.split(';')[0];
      const text = await res.text();
      return { status: res.status, body: text ? JSON.parse(text) : null };
    },
  };
}

const login = (c) => c.call('POST', '/api/auth/login', { username: 'admin', password: PASSWORD });
let secret;
let confirmStep;
let recoveryCodes;

test('alta: pide la contraseña, entrega el QR y se confirma con el primer código', async () => {
  const c = client();
  assert.equal((await login(c)).status, 200);
  assert.equal((await c.call('POST', '/api/account/totp/setup', { password: 'otra' })).status, 400);

  const setup = await c.call('POST', '/api/account/totp/setup', { password: PASSWORD });
  assert.equal(setup.status, 200);
  assert.match(setup.body.qrSvg, /^<svg /);
  assert.match(setup.body.otpauthUri, /^otpauth:\/\/totp\//);
  secret = setup.body.secret;

  assert.equal((await c.call('POST', '/api/account/totp/confirm', { code: '000000' })).status, 400);
  confirmStep = stepAt();
  const ok = await c.call('POST', '/api/account/totp/confirm', { code: hotp(base32Decode(secret), confirmStep) });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.session.totpEnabled, true);
  assert.equal(ok.body.recoveryCodes.length, 10);
  recoveryCodes = ok.body.recoveryCodes;

  const state = await c.call('GET', '/api/account/totp');
  assert.deepEqual([state.body.enabled, state.body.recoveryCodesLeft], [true, 10]);
});

test('login: la contraseña sola ya no abre sesión', async () => {
  const c = client();
  const r = await login(c);
  assert.equal(r.status, 200);
  assert.equal(r.body.mfaRequired, true);
  assert.equal(r.body.emailFallback, false, 'sin correo no hay alternativa por correo');
  assert.equal((await c.call('GET', '/api/auth/me')).status, 401);
});

test('el token intermedio no sirve como cookie de sesión', async () => {
  const c = client();
  const { body } = await login(c);
  c.setCookie(`bgyato_session=${body.mfaToken}`);
  assert.equal((await c.call('GET', '/api/auth/me')).status, 401);
});

test('el código usado al activar no se acepta otra vez; el siguiente sí', async () => {
  const c = client();
  const { body } = await login(c);
  const key = base32Decode(secret);
  const replay = await c.call('POST', '/api/auth/mfa/verify', { mfaToken: body.mfaToken, code: hotp(key, confirmStep) });
  assert.equal(replay.status, 400);
  const next = await c.call('POST', '/api/auth/mfa/verify', { mfaToken: body.mfaToken, code: hotp(key, stepAt() + 1) });
  assert.equal(next.status, 200);
  assert.equal((await c.call('GET', '/api/auth/me')).body.user, 'admin');
});

test('código de recuperación: entra una vez y queda gastado', async () => {
  const c = client();
  const first = await login(c);
  const ok = await c.call('POST', '/api/auth/mfa/verify', { mfaToken: first.body.mfaToken, code: recoveryCodes[0].toUpperCase() });
  assert.equal(ok.status, 200);

  const again = await login(client());
  const reused = await client().call('POST', '/api/auth/mfa/verify', { mfaToken: again.body.mfaToken, code: recoveryCodes[0] });
  assert.equal(reused.status, 400);
  assert.equal((await c.call('GET', '/api/account/totp')).body.recoveryCodesLeft, 9);
});

test('sin correo confirmado no hay envío por correo', async () => {
  const { body } = await login(client());
  assert.equal((await client().call('POST', '/api/auth/mfa/email', { mfaToken: body.mfaToken })).status, 400);
});

test('un token intermedio inventado se rechaza', async () => {
  const r = await client().call('POST', '/api/auth/mfa/verify', { mfaToken: 'eyJhbGciOiJIUzI1NiJ9.e30.xxxxxxxxxx', code: '123456' });
  assert.equal(r.status, 400);
});

test('desactivar pide la contraseña y devuelve el login de un solo paso', async () => {
  const c = client();
  const { body } = await login(c);
  await c.call('POST', '/api/auth/mfa/verify', { mfaToken: body.mfaToken, code: recoveryCodes[1] });
  assert.equal((await c.call('POST', '/api/account/totp/disable', { password: 'mal' })).status, 400);
  const off = await c.call('POST', '/api/account/totp/disable', { password: PASSWORD });
  assert.equal(off.status, 200);
  assert.equal(off.body.totpEnabled, false);
  const plain = await login(client());
  assert.equal(plain.body.mfaRequired, undefined);
  assert.equal(plain.body.user, 'admin');
});
