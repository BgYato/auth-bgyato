import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { startServer } from './support/server.js';

/** /oauth/authorize dentro de un iframe (acceso remoto dentro de Our Devices). */
const PASSWORD = 'Contraseña-de-prueba-1';
const EMBEDDER = 'https://ourdevices.example';
const REDIRECT = 'https://remote.example/auth-oidc-callback';
let srv;
let cookie = '';
let embedded;
let restricted;

async function api(method, url, body) {
  const res = await fetch(srv.base + url, {
    method, headers: { 'Content-Type': 'application/json', ...(cookie ? { Cookie: cookie } : {}) }, body: body ? JSON.stringify(body) : undefined,
  });
  const set = res.headers.getSetCookie().find((c) => c.startsWith('bgyato_session='));
  if (set) cookie = set.split(';')[0];
  const text = await res.text();
  return { status: res.status, body: text ? JSON.parse(text) : null };
}

function authorize(app, { framed = true, withSession = true } = {}) {
  const q = new URLSearchParams({ response_type: 'code', client_id: app.clientId, redirect_uri: REDIRECT, scope: 'openid', state: 's' });
  const headers = {};
  if (framed) headers['Sec-Fetch-Dest'] = 'iframe';
  if (withSession) headers.Cookie = cookie;
  return fetch(`${srv.base}/oauth/authorize?${q}`, { headers, redirect: 'manual' });
}

before(async () => {
  srv = await startServer({ password: PASSWORD });
  assert.equal((await api('POST', '/api/auth/login', { username: 'admin', password: PASSWORD })).status, 200);
  await api('POST', '/api/apps', { name: 'Our Devices', clientType: 'public', redirectUris: [`${EMBEDDER}/auth/callback`], accessMode: 'all' });
  embedded = (await api('POST', '/api/apps', { name: 'Acceso remoto', clientType: 'confidential', redirectUris: [REDIRECT], accessMode: 'all' })).body;
  restricted = (await api('POST', '/api/apps', { name: 'Solo algunos', clientType: 'confidential', redirectUris: [REDIRECT], accessMode: 'restricted', roles: ['user'] })).body;
});

after(() => srv?.stop());

test('con sesión, enmarcado: redirige con código y solo lo pueden enmarcar las apps registradas', async () => {
  const res = await authorize(embedded);
  assert.equal(res.status, 302);
  assert.ok(new URL(res.headers.get('location')).searchParams.get('code'));
  assert.equal(res.headers.get('x-frame-options'), null);
  const csp = res.headers.get('content-security-policy');
  assert.match(csp, /frame-ancestors [^;]*https:\/\/ourdevices\.example/);
  assert.doesNotMatch(csp, /frame-ancestors[^;]*\*/);
});

test('sin sesión, enmarcado: no muestra el login, muestra un aviso que abre en otra pestaña', async () => {
  const res = await authorize(embedded, { withSession: false });
  assert.equal(res.status, 401);
  const html = await res.text();
  assert.match(html, /target="_blank"/);
  assert.match(html, /href="\/login\?continue=%2Foauth%2Fauthorize/);
  assert.doesNotMatch(html, /<form|<input|<script/);
  assert.match(res.headers.get('content-security-policy'), /frame-ancestors/);
});

test('sin acceso a la app, enmarcado: aviso en lugar de una página que el iframe no puede mostrar', async () => {
  // El superadministrador siempre tiene acceso: se prueba con un usuario normal.
  const created = await api('POST', '/api/users', { username: 'normal', name: 'Normal', password: PASSWORD, email: 'normal@example.com', mustChangePassword: false });
  assert.ok([200, 201].includes(created.status), JSON.stringify(created.body));
  const adminCookie = cookie;
  cookie = '';
  const login = await api('POST', '/api/auth/login', { username: 'normal', password: PASSWORD });
  assert.equal(login.status, 200, JSON.stringify(login.body));
  const res = await authorize(restricted);
  cookie = adminCookie;
  assert.equal(res.status, 403);
  assert.match(await res.text(), /Sin acceso/);
});

test('sin iframe todo sigue igual: login normal y X-Frame-Options DENY', async () => {
  const res = await authorize(embedded, { framed: false, withSession: false });
  assert.equal(res.status, 302);
  assert.match(res.headers.get('location'), /^\/login\?continue=/);
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
});

test('prompt=none (inicio silencioso): sin sesión o sin acceso, vuelve a la app con el error y sin pantallas', async () => {
  const silent = (app, withCookie) => fetch(`${srv.base}/oauth/authorize?${new URLSearchParams({
    response_type: 'code', client_id: app.clientId, redirect_uri: REDIRECT, scope: 'openid', state: 's', prompt: 'none',
  })}`, { headers: withCookie ? { Cookie: withCookie } : {}, redirect: 'manual' });

  const anonymous = new URL((await silent(embedded)).headers.get('location'));
  assert.equal(anonymous.origin + anonymous.pathname, REDIRECT);
  assert.equal(anonymous.searchParams.get('error'), 'login_required');

  const adminCookie = cookie;
  cookie = '';
  await api('POST', '/api/auth/login', { username: 'normal', password: PASSWORD });
  const denied = new URL((await silent(restricted, cookie)).headers.get('location'));
  cookie = adminCookie;
  assert.equal(denied.origin + denied.pathname, REDIRECT);
  assert.equal(denied.searchParams.get('error'), 'access_denied');

  const ok = new URL((await silent(embedded, cookie)).headers.get('location'));
  assert.ok(ok.searchParams.get('code'));
});
