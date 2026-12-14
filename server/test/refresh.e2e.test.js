import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { after, before, test } from 'node:test';
import { startServer } from './support/server.js';

/** Refresh tokens rotativos contra el servidor real: emisión, rotación, reuso, revocación y scopes. */
const PASSWORD = 'Contraseña-de-prueba-1';
const REDIRECT = 'http://localhost:9999/callback';
let srv;
let cookie = '';
let confidential;
let publicApp;

async function api(method, url, body) {
  const res = await fetch(srv.base + url, {
    method, headers: { 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}) }, body: body ? JSON.stringify(body) : undefined,
  });
  const set = res.headers.getSetCookie().find((c) => c.startsWith('bgyato_session='));
  if (set) cookie = set.split(';')[0];
  const text = await res.text();
  return { status: res.status, body: text ? JSON.parse(text) : null };
}

async function token(app, params) {
  const headers = { 'Content-Type': 'application/x-www-form-urlencoded' };
  const form = new URLSearchParams(params);
  if (app.clientSecret) headers.Authorization = `Basic ${Buffer.from(`${app.clientId}:${app.clientSecret}`).toString('base64')}`;
  else form.set('client_id', app.clientId);
  const res = await fetch(`${srv.base}/oauth/token`, { method: 'POST', headers, body: form });
  return { status: res.status, body: await res.json() };
}

/** Flujo completo authorize → token con la sesión del navegador (cookie). */
async function signIn(app, scope) {
  const verifier = crypto.randomBytes(32).toString('base64url');
  const challenge = crypto.createHash('sha256').update(verifier).digest('base64url');
  const q = new URLSearchParams({
    response_type: 'code', client_id: app.clientId, redirect_uri: REDIRECT, scope, state: 's', code_challenge: challenge, code_challenge_method: 'S256',
  });
  const res = await fetch(`${srv.base}/oauth/authorize?${q}`, { headers: { Cookie: cookie }, redirect: 'manual' });
  const code = new URL(res.headers.get('location')).searchParams.get('code');
  assert.ok(code, `sin código: ${res.headers.get('location')}`);
  return token(app, { grant_type: 'authorization_code', code, redirect_uri: REDIRECT, code_verifier: verifier });
}

const refresh = (app, refreshToken, extra = {}) => token(app, { grant_type: 'refresh_token', refresh_token: refreshToken, ...extra });
const claims = (jwt) => JSON.parse(Buffer.from(jwt.split('.')[1], 'base64url').toString());

before(async () => {
  srv = await startServer({ password: PASSWORD });
  assert.equal((await api('POST', '/api/auth/login', { username: 'admin', password: PASSWORD })).status, 200);
  const base = { redirectUris: [REDIRECT], accessMode: 'all' };
  confidential = (await api('POST', '/api/apps', { ...base, name: 'App confidencial', clientType: 'confidential' })).body;
  publicApp = (await api('POST', '/api/apps', { ...base, name: 'App movil', clientType: 'public' })).body;
  assert.ok(confidential.clientSecret && publicApp.clientId);
});

after(() => srv?.stop());

test('el discovery anuncia refresh_token, offline_access y la revocación', async () => {
  const d = await (await fetch(`${srv.base}/.well-known/openid-configuration`)).json();
  assert.ok(d.grant_types_supported.includes('refresh_token'));
  assert.ok(d.scopes_supported.includes('offline_access'));
  assert.equal(d.revocation_endpoint, `${srv.base}/oauth/revoke`);
});

test('sin offline_access no hay refresh token', async () => {
  const r = await signIn(confidential, 'openid profile');
  assert.equal(r.status, 200);
  assert.equal(r.body.refresh_token, undefined);
});

test('rota en cada uso y el anterior deja de servir', async () => {
  const first = await signIn(confidential, 'openid profile offline_access');
  assert.ok(first.body.refresh_token);
  const second = await refresh(confidential, first.body.refresh_token);
  assert.equal(second.status, 200);
  assert.ok(second.body.access_token && second.body.id_token);
  assert.notEqual(second.body.refresh_token, first.body.refresh_token);
  assert.equal(claims(second.body.id_token).sub, claims(first.body.id_token).sub);
  const third = await refresh(confidential, second.body.refresh_token);
  assert.equal(third.status, 200);
});

test('reusar uno ya usado revoca toda la familia', async () => {
  const first = await signIn(confidential, 'openid offline_access');
  const second = await refresh(confidential, first.body.refresh_token);
  const reused = await refresh(confidential, first.body.refresh_token);
  assert.equal(reused.status, 400);
  assert.equal(reused.body.error, 'invalid_grant');
  // El legítimo (o el atacante) que tenía el nuevo también queda fuera.
  assert.equal((await refresh(confidential, second.body.refresh_token)).status, 400);
});

test('cliente público: refresca solo con client_id; otra app no puede usarlo', async () => {
  const first = await signIn(publicApp, 'openid offline_access');
  assert.equal((await refresh(confidential, first.body.refresh_token)).status, 400, 'de otra app');
  const ok = await refresh(publicApp, first.body.refresh_token);
  assert.equal(ok.status, 200);
});

test('/oauth/revoke invalida la familia y siempre responde 200', async () => {
  const first = await signIn(confidential, 'openid offline_access');
  const auth = { Authorization: `Basic ${Buffer.from(`${confidential.clientId}:${confidential.clientSecret}`).toString('base64')}` };
  const revoke = (tokenValue) => fetch(`${srv.base}/oauth/revoke`, {
    method: 'POST', headers: { ...auth, 'Content-Type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams({ token: tokenValue }),
  });
  assert.equal((await revoke(first.body.refresh_token)).status, 200);
  assert.equal((await revoke('no-existe')).status, 200);
  assert.equal((await refresh(confidential, first.body.refresh_token)).status, 400);
});

test('se puede pedir menos scope, no más; el refresh token conserva lo concedido', async () => {
  const first = await signIn(confidential, 'openid profile offline_access');
  const narrow = await refresh(confidential, first.body.refresh_token, { scope: 'openid' });
  assert.equal(narrow.status, 200);
  assert.equal(narrow.body.scope, 'openid');
  assert.equal(claims(narrow.body.access_token).scope, 'openid');
  assert.equal(claims(narrow.body.id_token).name, undefined, 'sin profile en esta ronda');
  const wide = await refresh(confidential, narrow.body.refresh_token, { scope: 'openid email' });
  assert.equal(wide.body.error, 'invalid_scope');
});

test('cambiar la contraseña invalida los refresh tokens', async () => {
  const first = await signIn(confidential, 'openid offline_access');
  const changed = await api('PUT', '/api/account/password', { currentPassword: PASSWORD, newPassword: `${PASSWORD}-nueva` });
  assert.equal(changed.status, 200);
  assert.equal((await refresh(confidential, first.body.refresh_token)).status, 400);
});
