import crypto from 'node:crypto';
import express, { Router } from 'express';
import { SignJWT, createLocalJWKSet, decodeJwt, jwtVerify } from 'jose';
import { db } from '../../db/index.js';
import { logger } from '../../lib/logger.js';
import { audit } from '../audit/audit.js';
import { clearSession, getSessionUser } from '../auth/auth.js';
import { appSettings } from '../settings/settings.js';
import { usersRepo } from '../users/users.repo.js';
import { appAccess, appsRepo, verifySecret } from './apps.repo.js';
import { jwks, SIGNING_ALG, signingKey } from './keys.js';
import { syncIfStale } from './roles-sync.js';
import { backchannelLogout, recordAppLogin } from './backchannel.js';

/**
 * Proveedor OpenID Connect (subconjunto):
 *   - Authorization Code + PKCE (S256)
 *   - id_token y access_token JWT firmados con RS256 (claves en /oauth/jwks)
 *   - userinfo, descubrimiento y cierre de sesión
 */
const log = logger('oidc');
const CODE_TTL_MS = 60_000;
const TOKEN_TTL_S = 3600;
const SCOPES = ['openid', 'profile', 'email'];

const issuer = () => appSettings.publicUrl();
const sha256b64url = (s) => crypto.createHash('sha256').update(s).digest('base64url');

function withParams(base, params) {
  const url = new URL(base);
  for (const [k, v] of Object.entries(params)) if (v != null && v !== '') url.searchParams.set(k, v);
  return url.toString();
}

/** Claims del usuario según los scopes concedidos. */
function userClaims(user, scopes, roles) {
  const claims = { sub: String(user.id) };
  if (scopes.includes('profile')) Object.assign(claims, { name: user.name || user.username, preferred_username: user.username });
  if (scopes.includes('email') && user.email) Object.assign(claims, { email: user.email, email_verified: Boolean(user.emailVerified) });
  claims.roles = roles ?? [];
  return claims;
}

/** CORS solo para orígenes registrados en alguna app (clientes públicos tipo SPA). */
function cors(req, res, next) {
  const origin = req.headers.origin;
  if (origin) {
    const allowed = appsRepo.list().some((a) => a.enabled && a.redirectUris.some((u) => new URL(u).origin === origin));
    if (allowed) {
      res.setHeader('Access-Control-Allow-Origin', origin);
      res.setHeader('Vary', 'Origin');
      res.setHeader('Access-Control-Allow-Headers', 'Authorization, Content-Type');
      res.setHeader('Access-Control-Allow-Methods', 'GET, POST, OPTIONS');
    }
  }
  if (req.method === 'OPTIONS') return res.status(204).end();
  next();
}

export const oidcRouter = Router();

oidcRouter.get('/.well-known/openid-configuration', cors, (_req, res) => {
  const iss = issuer();
  res.json({
    issuer: iss,
    authorization_endpoint: `${iss}/oauth/authorize`,
    token_endpoint: `${iss}/oauth/token`,
    userinfo_endpoint: `${iss}/oauth/userinfo`,
    jwks_uri: `${iss}/oauth/jwks`,
    end_session_endpoint: `${iss}/oauth/logout`,
    prompt_values_supported: ['none', 'login', 'create'],
    backchannel_logout_supported: true,
    backchannel_logout_session_supported: false,
    response_types_supported: ['code'],
    grant_types_supported: ['authorization_code'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: [SIGNING_ALG],
    scopes_supported: SCOPES,
    token_endpoint_auth_methods_supported: ['client_secret_basic', 'client_secret_post', 'none'],
    code_challenge_methods_supported: ['S256'],
    claims_supported: ['sub', 'iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce', 'name', 'preferred_username', 'email', 'email_verified', 'roles'],
  });
});

oidcRouter.get('/oauth/jwks', cors, (_req, res) => {
  res.setHeader('Cache-Control', 'public, max-age=300');
  res.json(jwks());
});

// ---------------- Autorización ----------------
oidcRouter.get('/oauth/authorize', async (req, res) => {
  const q = req.query;
  const app = appsRepo.getByClientId(q.client_id);
  // Sin app o redirect_uri válidos NO se redirige (evita redirecciones abiertas)
  if (!app || !app.enabled) return res.redirect(`/access-denied?reason=unknown_client`);
  if (!q.redirect_uri || !app.redirectUris.includes(String(q.redirect_uri))) return res.redirect(`/access-denied?reason=bad_redirect&app=${encodeURIComponent(app.name)}`);

  const back = (params) => res.redirect(withParams(String(q.redirect_uri), { ...params, state: q.state, iss: issuer() }));
  if (q.response_type !== 'code') return back({ error: 'unsupported_response_type' });
  const scopes = String(q.scope ?? '').split(' ').filter((s) => SCOPES.includes(s));
  if (!scopes.includes('openid')) return back({ error: 'invalid_scope', error_description: 'Falta el scope openid' });
  if (q.code_challenge && q.code_challenge_method !== 'S256') return back({ error: 'invalid_request', error_description: 'Solo se admite PKCE con S256' });
  if (app.clientType === 'public' && !q.code_challenge) return back({ error: 'invalid_request', error_description: 'PKCE es obligatorio para clientes públicos' });

  const session = await getSessionUser(req);
  if (!session || session.user.mustChangePassword) {
    if (q.prompt === 'none') return back({ error: 'login_required' });
    // prompt=create (estándar OIDC): la app pide abrir directamente el registro
    const page = q.prompt === 'create' ? '/register' : '/login';
    const cont = req.originalUrl.replace(/([?&])prompt=create(&|$)/, (_m, a, b) => (b ? a : ''));
    return res.redirect(`${page}?continue=${encodeURIComponent(cont)}`);
  }

  const { user, authTime } = session;
  const access = appAccess(user, app);
  if (!access.allowed) {
    req.user = user.username;
    audit(req, 'oauth.denied', app.name);
    return res.redirect(`/access-denied?reason=no_access&app=${encodeURIComponent(app.name)}${app.homeUrl ? `&home=${encodeURIComponent(app.homeUrl)}` : ''}`);
  }

  const code = crypto.randomBytes(32).toString('base64url');
  db.prepare(`INSERT INTO oauth_codes (code_hash, app_id, user_id, redirect_uri, scope, nonce, code_challenge, code_challenge_method, auth_time, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(sha256b64url(code), app.id, user.id, String(q.redirect_uri), scopes.join(' '), q.nonce ? String(q.nonce) : null,
      q.code_challenge ? String(q.code_challenge) : null, q.code_challenge ? 'S256' : null, authTime, Date.now() + CODE_TTL_MS);
  db.prepare('DELETE FROM oauth_codes WHERE expires_at < ?').run(Date.now() - 3600_000);
  back({ code });
});

// ---------------- Token ----------------
function clientCredentials(req) {
  const basic = /^Basic\s+(.+)$/i.exec(req.headers.authorization ?? '');
  if (basic) {
    const [id, secret = ''] = Buffer.from(basic[1], 'base64').toString('utf8').split(':');
    return { clientId: decodeURIComponent(id), clientSecret: decodeURIComponent(secret) };
  }
  return { clientId: req.body?.client_id, clientSecret: req.body?.client_secret };
}

oidcRouter.post('/oauth/token', cors, express.urlencoded({ extended: false }), express.json(), async (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.setHeader('Pragma', 'no-cache');
  const fail = (status, error, description) => res.status(status).json({ error, error_description: description });

  const { clientId, clientSecret } = clientCredentials(req);
  const app = appsRepo.getByClientId(clientId);
  if (!app || !app.enabled) return fail(401, 'invalid_client', 'Aplicación desconocida o deshabilitada');
  if (app.clientType === 'confidential' && !verifySecret(clientSecret, app.clientSecretHash)) {
    return fail(401, 'invalid_client', 'Credenciales de la aplicación inválidas');
  }
  if (req.body?.grant_type !== 'authorization_code') return fail(400, 'unsupported_grant_type', 'Solo authorization_code');

  // Consumo atómico: un código solo sirve una vez
  const row = db.prepare(`UPDATE oauth_codes SET consumed_at = ? WHERE code_hash = ? AND consumed_at IS NULL AND expires_at > ? RETURNING *`)
    .get(Date.now(), sha256b64url(String(req.body.code ?? '')), Date.now());
  if (!row || row.app_id !== app.id) return fail(400, 'invalid_grant', 'Código inválido, expirado o ya usado');
  if (row.redirect_uri !== req.body.redirect_uri) return fail(400, 'invalid_grant', 'redirect_uri no coincide');
  if (row.code_challenge) {
    const verifier = String(req.body.code_verifier ?? '');
    if (!verifier || sha256b64url(verifier) !== row.code_challenge) return fail(400, 'invalid_grant', 'code_verifier inválido');
  }

  const user = usersRepo.get(row.user_id);
  const access = appAccess(user, app);
  if (!access.allowed) return fail(400, 'invalid_grant', 'El usuario no tiene acceso a esta aplicación');

  const scopes = row.scope.split(' ');
  const { key, kid } = signingKey();
  const now = Math.floor(Date.now() / 1000);
  const claims = userClaims(user, scopes, access.roles);

  const idToken = await new SignJWT({ ...claims, auth_time: row.auth_time, ...(row.nonce ? { nonce: row.nonce } : {}) })
    .setProtectedHeader({ alg: SIGNING_ALG, kid, typ: 'JWT' })
    .setIssuer(issuer()).setAudience(app.clientId).setSubject(claims.sub)
    .setIssuedAt(now).setExpirationTime(now + TOKEN_TTL_S)
    .sign(key);

  const accessToken = await new SignJWT({ scope: row.scope, client_id: app.clientId, roles: claims.roles })
    .setProtectedHeader({ alg: SIGNING_ALG, kid, typ: 'at+jwt' })
    .setIssuer(issuer()).setAudience(app.clientId).setSubject(claims.sub)
    .setJti(crypto.randomUUID()).setIssuedAt(now).setExpirationTime(now + TOKEN_TTL_S)
    .sign(key);

  appsRepo.touch(app.id);
  usersRepo.touchLogin(user.id);
  recordAppLogin(user.id, app.id);
  syncIfStale(app, 10 * 60_000); // roles nuevos de la app aparecen sin esperar al día siguiente
  audit({ user: user.username, headers: req.headers, ip: req.ip }, 'oauth.login', app.name, access.roles.length ? `roles: ${access.roles.join(', ')}` : null);
  log.info(`Token emitido para ${user.username} → ${app.name}`);

  res.json({ access_token: accessToken, token_type: 'Bearer', expires_in: TOKEN_TTL_S, id_token: idToken, scope: row.scope });
});

// ---------------- Userinfo ----------------
oidcRouter.all('/oauth/userinfo', cors, async (req, res) => {
  const token = /^Bearer\s+(.+)$/i.exec(req.headers.authorization ?? '')?.[1];
  const unauthorized = (desc) => res.status(401).set('WWW-Authenticate', `Bearer error="invalid_token", error_description="${desc}"`).json({ error: 'invalid_token', error_description: desc });
  if (!token) return unauthorized('Falta el token');
  try {
    const { payload, protectedHeader } = await jwtVerify(token, createLocalJWKSet(jwks()), { issuer: issuer() });
    if (protectedHeader.typ !== 'at+jwt') return unauthorized('No es un access token');
    const app = appsRepo.getByClientId(payload.client_id);
    const user = usersRepo.get(Number(payload.sub));
    const access = appAccess(user, app);
    if (!access.allowed) return unauthorized('Usuario sin acceso o inactivo');
    res.json(userClaims(user, String(payload.scope).split(' '), access.roles));
  } catch {
    unauthorized('Token inválido o expirado');
  }
});

// ---------------- Cierre de sesión ----------------
oidcRouter.get('/oauth/logout', async (req, res) => {
  const session = await getSessionUser(req);
  if (session) backchannelLogout(session.user.id, { reason: 'cierre de sesión', actor: { user: session.user.username, headers: req.headers, ip: req.ip } });
  let app = appsRepo.getByClientId(req.query.client_id);
  if (!app && req.query.id_token_hint) {
    try {
      app = appsRepo.getByClientId([].concat(decodeJwt(String(req.query.id_token_hint)).aud)[0]);
    } catch { /* hint inválido: se ignora */ }
  }
  clearSession(res);
  const target = String(req.query.post_logout_redirect_uri ?? '');
  if (app && target && app.postLogoutRedirectUris.includes(target)) return res.redirect(withParams(target, { state: req.query.state }));
  res.redirect('/login?logged_out=1');
});
