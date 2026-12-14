import crypto from 'node:crypto';
import { db, transaction } from '../../db/index.js';
import { logger } from '../../lib/logger.js';

/**
 * Refresh tokens rotativos (OAuth 2.0 Security BCP §4.14):
 *  - Opacos (aleatorios); en la BD solo su hash.
 *  - Cada uso entrega uno nuevo de la misma familia y el anterior queda usado.
 *  - Si llega uno ya usado, alguien más lo tiene: se revoca la familia completa.
 *  - Vencen tras 30 días sin uso y, como mucho, 90 días después del inicio de sesión.
 */
const log = logger('refresh');
export const IDLE_MS = 30 * 86_400_000;
export const ABSOLUTE_MS = 90 * 86_400_000;

const hash = (token) => crypto.createHash('sha256').update(String(token)).digest('base64url');

/** Emite un refresh token. Sin `family`, empieza una familia nueva (inicio de sesión). */
export function issueRefreshToken({ appId, userId, scope, authTime, sessionVersion, family = null }) {
  const token = crypto.randomBytes(32).toString('base64url');
  const now = Date.now();
  const familyId = family?.id ?? crypto.randomUUID();
  const startedAt = family?.startedAt ?? now;
  db.prepare(`INSERT INTO oauth_refresh_tokens
    (token_hash, family_id, family_started_at, app_id, user_id, scope, auth_time, session_version, created_at, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(hash(token), familyId, startedAt, appId, userId, scope, authTime ?? null, sessionVersion, now,
      Math.min(now + IDLE_MS, startedAt + ABSOLUTE_MS));
  return token;
}

const revokeFamily = (familyId) =>
  db.prepare('UPDATE oauth_refresh_tokens SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL').run(Date.now(), familyId).changes;

/**
 * Consume un refresh token de la app. Devuelve la fila si es válido, `{ reused: true, row }` si ya se
 * había usado (y revoca su familia), o null si no existe, es de otra app, venció o fue revocado.
 */
export function consumeRefreshToken(token, appId) {
  return transaction(() => {
    const row = db.prepare('SELECT * FROM oauth_refresh_tokens WHERE token_hash = ?').get(hash(token));
    if (!row || row.app_id !== appId || row.revoked_at) return null;
    if (row.used_at) {
      revokeFamily(row.family_id);
      log.warn(`Refresh token reutilizado (usuario ${row.user_id}, app ${row.app_id}): familia revocada`);
      return { reused: true, row };
    }
    if (row.expires_at <= Date.now()) return null;
    // Condición sobre used_at: dos peticiones simultáneas con el mismo token no pasan ambas.
    const r = db.prepare('UPDATE oauth_refresh_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL').run(Date.now(), row.id);
    return r.changes ? row : null;
  });
}

/** RFC 7009: revoca la familia del token si pertenece a la app. Desconocido o ajeno: no hace nada. */
export function revokeRefreshToken(token, appId) {
  const row = db.prepare('SELECT family_id, app_id FROM oauth_refresh_tokens WHERE token_hash = ?').get(hash(token));
  return row && row.app_id === appId ? revokeFamily(row.family_id) : 0;
}

/** Revoca los refresh tokens vigentes del usuario (en una app o en todas). */
export function revokeUserRefreshTokens(userId, appId = null) {
  return db.prepare(`UPDATE oauth_refresh_tokens SET revoked_at = ?
    WHERE user_id = ? AND revoked_at IS NULL ${appId ? 'AND app_id = ?' : ''}`)
    .run(Date.now(), userId, ...(appId ? [appId] : [])).changes;
}

/** Limpieza diaria: borra los vencidos o revocados hace más de un día (conserva rastro para detectar reuso). */
export const purgeRefreshTokens = () =>
  db.prepare('DELETE FROM oauth_refresh_tokens WHERE expires_at < ? OR revoked_at < ?')
    .run(Date.now() - 86_400_000, Date.now() - 86_400_000).changes;
