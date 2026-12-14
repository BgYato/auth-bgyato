import crypto from 'node:crypto';
import { SignJWT } from 'jose';
import { db, camelize } from '../../db/index.js';
import { logger } from '../../lib/logger.js';
import { audit } from '../audit/audit.js';
import { appSettings } from '../settings/settings.js';
import { SIGNING_ALG, signingKey } from './keys.js';
import { revokeUserRefreshTokens } from './refresh.js';

/**
 * OpenID Connect Back-Channel Logout 1.0
 * Cuando la cuenta de un usuario debe cerrarse (logout, desactivación, cambio de contraseña,
 * cambio de rol o de acceso…), se envía un logout_token firmado a cada app donde inició sesión,
 * servidor a servidor. La app invalida al instante las sesiones de ese `sub`.
 */
const log = logger('backchannel');
const EVENT = 'http://schemas.openid.net/event/backchannel-logout';

/** Registra que el usuario inició sesión en la app (para saber a quién avisar). */
export function recordAppLogin(userId, appId) {
  db.prepare(`INSERT INTO app_logins (user_id, app_id, last_login_at) VALUES (?, ?, ?)
    ON CONFLICT(user_id, app_id) DO UPDATE SET last_login_at = excluded.last_login_at`).run(userId, appId, Date.now());
}

async function logoutToken(app, userId) {
  const { key, kid } = signingKey();
  const now = Math.floor(Date.now() / 1000);
  return new SignJWT({ events: { [EVENT]: {} } })
    .setProtectedHeader({ alg: SIGNING_ALG, kid, typ: 'logout+jwt' })
    .setIssuer(appSettings.publicUrl())
    .setAudience(app.clientId)
    .setSubject(String(userId))
    .setIssuedAt(now)
    .setExpirationTime(now + 120)
    .setJti(crypto.randomUUID())
    .sign(key);
}

async function notify(app, userId, reason) {
  try {
    const res = await fetch(app.backchannelLogoutUri, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'User-Agent': 'auth-bgyato (back-channel logout)' },
      body: new URLSearchParams({ logout_token: await logoutToken(app, userId) }),
      redirect: 'error',
      signal: AbortSignal.timeout(5000),
    });
    const ok = res.ok;
    log[ok ? 'info' : 'warn'](`Cierre de sesión → ${app.name} (usuario ${userId}, ${reason}): HTTP ${res.status}`);
    return { app: app.name, ok, status: res.status };
  } catch (err) {
    log.warn(`Cierre de sesión → ${app.name} falló: ${err.cause?.code || err.message}`);
    return { app: app.name, ok: false, error: err.cause?.code || err.message };
  }
}

/**
 * Avisa a las apps donde el usuario inició sesión (o solo a `appId`). Nunca lanza.
 * Se ejecuta en segundo plano: no retrasa la respuesta al usuario.
 */
export function backchannelLogout(userId, { appId = null, reason = 'sesión cerrada', actor = null } = {}) {
  // Las mismas razones que cierran la sesión en la app invalidan sus refresh tokens (aunque la app no tenga URL de aviso).
  revokeUserRefreshTokens(userId, appId);
  const apps = db.prepare(`
    SELECT c.* FROM app_logins l JOIN oauth_clients c ON c.id = l.app_id
    WHERE l.user_id = ? AND c.enabled = 1 AND c.backchannel_logout_uri IS NOT NULL AND c.backchannel_logout_uri != ''
    ${appId ? 'AND c.id = ?' : ''}`).all(...(appId ? [userId, appId] : [userId])).map((r) => camelize(r));
  if (!apps.length) return Promise.resolve([]);
  return Promise.all(apps.map((a) => notify(a, userId, reason))).then((results) => {
    const failed = results.filter((r) => !r.ok);
    audit(actor, 'oauth.backchannel_logout', results.map((r) => r.app).join(', '), `${reason}${failed.length ? ` · fallaron: ${failed.map((f) => f.app).join(', ')}` : ''}`);
    return results;
  });
}

export const BACKCHANNEL_EVENT = EVENT;
