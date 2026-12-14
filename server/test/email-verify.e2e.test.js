import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { startServer } from './support/server.js';

/**
 * Confirmar el correo desde "Mi cuenta": las apps OIDC solo reciben email_verified=true después de
 * esto. Sin SMTP en pruebas, el código sale en la consola del servidor.
 */
const PASSWORD = 'Contraseña-de-prueba-1';
let srv;
let cookie = '';

async function api(method, url, body) {
  const res = await fetch(srv.base + url, {
    method, headers: { 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}) }, body: body ? JSON.stringify(body) : undefined,
  });
  const set = res.headers.getSetCookie().find((c) => c.startsWith('bgyato_session='));
  if (set) cookie = set.split(';')[0];
  const text = await res.text();
  return { status: res.status, body: text ? JSON.parse(text) : null };
}

/** Último código enviado a `email`; espera un momento a que aparezca en la consola. */
async function codeSentTo(email) {
  const pattern = new RegExp(`Código verify_email para ${email.replace(/[.@]/g, '\\$&')}: (\\d{6})`, 'g');
  for (let i = 0; i < 50; i++) {
    const found = [...srv.logs().matchAll(pattern)].at(-1);
    if (found) return found[1];
    await new Promise((r) => setTimeout(r, 50));
  }
  throw new Error(`No llegó ningún código para ${email}`);
}

before(async () => {
  srv = await startServer({ password: PASSWORD });
  assert.equal((await api('POST', '/api/auth/login', { username: 'admin', password: PASSWORD })).status, 200);
});
after(() => srv?.stop());

test('sin correo no hay nada que confirmar', async () => {
  assert.equal((await api('POST', '/api/account/email/verify/start')).status, 400);
});

test('un correo nuevo queda sin confirmar hasta ingresar el código', async () => {
  const profile = await api('PUT', '/api/account/profile', { name: 'Admin', email: 'admin@example.test' });
  assert.equal(profile.status, 200);
  assert.equal(profile.body.emailVerified, false);

  const start = await api('POST', '/api/account/email/verify/start');
  assert.equal(start.status, 200);
  const code = await codeSentTo('admin@example.test');

  const wrong = await api('POST', '/api/account/email/verify/confirm', { challengeId: start.body.challengeId, code: code === '000000' ? '111111' : '000000' });
  assert.equal(wrong.status, 400);

  const ok = await api('POST', '/api/account/email/verify/confirm', { challengeId: start.body.challengeId, code });
  assert.equal(ok.status, 200);
  assert.equal(ok.body.emailVerified, true);
  assert.equal((await api('GET', '/api/account')).body.emailVerified, true);

  // El código ya se usó, y un correo confirmado no pide otro
  assert.equal((await api('POST', '/api/account/email/verify/confirm', { challengeId: start.body.challengeId, code })).status, 400);
  assert.equal((await api('POST', '/api/account/email/verify/start')).status, 400);
});

test('un código pedido para el correo anterior no confirma el nuevo', async () => {
  await api('PUT', '/api/account/profile', { name: 'Admin', email: 'old@example.test' });
  const start = await api('POST', '/api/account/email/verify/start');
  const code = await codeSentTo('old@example.test');
  await api('PUT', '/api/account/profile', { name: 'Admin', email: 'new@example.test' });

  const r = await api('POST', '/api/account/email/verify/confirm', { challengeId: start.body.challengeId, code });
  assert.equal(r.status, 400);
  assert.equal((await api('GET', '/api/account')).body.emailVerified, false);
});
