import crypto from 'node:crypto';
import { config } from '../../config.js';
import { db, camelize } from '../../db/index.js';
import { clientIp } from '../../lib/http.js';
import { appSettings } from '../settings/settings.js';

/**
 * Dispositivos de confianza: tras verificar el código por correo, el usuario puede
 * marcar el navegador como confiable y durante N días solo se le pide la contraseña.
 *
 * - El navegador guarda un identificador aleatorio (cookie httpOnly); en la BD solo su hash.
 * - Un mismo navegador puede ser de confianza para varios usuarios (fila por usuario).
 * - Cambiar o restablecer la contraseña, o "cerrar sesiones", revoca los dispositivos.
 */
export const DEVICE_COOKIE = 'bgyato_device';
const hash = (token) => crypto.createHash('sha256').update(token).digest('hex');

export const trustDays = () => Number(appSettings.trustedDeviceDays()) || 0;

/** "Chrome en Windows", "Safari en iPhone"… a partir del User-Agent. */
export function deviceName(ua = '') {
  const browser = /Edg\//.test(ua) ? 'Edge'
    : /OPR\/|Opera/.test(ua) ? 'Opera'
      : /Firefox\//.test(ua) ? 'Firefox'
        : /Chrome\//.test(ua) ? 'Chrome'
          : /Safari\//.test(ua) ? 'Safari' : 'Navegador';
  const os = /iPhone/.test(ua) ? 'iPhone'
    : /iPad/.test(ua) ? 'iPad'
      : /Android/.test(ua) ? 'Android'
        : /Windows/.test(ua) ? 'Windows'
          : /Mac OS X|Macintosh/.test(ua) ? 'macOS'
            : /Linux/.test(ua) ? 'Linux' : 'otro sistema';
  return `${browser} en ${os}`;
}

const cookieOptions = (maxAgeMs) => ({
  httpOnly: true,
  secure: config.cookieSecure,
  sameSite: 'lax',
  path: '/',
  ...(maxAgeMs ? { maxAge: maxAgeMs } : {}),
});

/** ¿Este navegador es de confianza para este usuario? Si lo es, registra el uso. */
export function isTrustedDevice(req, user) {
  const token = req.cookies?.[DEVICE_COOKIE];
  if (!token || !trustDays()) return false;
  const row = db.prepare('SELECT id FROM trusted_devices WHERE user_id = ? AND token_hash = ? AND expires_at > ?')
    .get(user.id, hash(token), Date.now());
  if (!row) return false;
  db.prepare('UPDATE trusted_devices SET last_used_at = ?, last_ip = ? WHERE id = ?').run(Date.now(), clientIp(req), row.id);
  return true;
}

/** Marca el navegador actual como de confianza para el usuario. */
export function trustDevice(req, res, user) {
  const days = trustDays();
  if (!days) return false;
  // Reutiliza el identificador del navegador si ya tiene uno (p. ej. de otro usuario)
  let token = req.cookies?.[DEVICE_COOKIE];
  if (!token || !/^[\w-]{40,}$/.test(token)) token = crypto.randomBytes(32).toString('base64url');
  const now = Date.now();
  const expiresAt = now + days * 86_400_000;
  db.prepare('DELETE FROM trusted_devices WHERE user_id = ? AND token_hash = ?').run(user.id, hash(token));
  db.prepare(`INSERT INTO trusted_devices (user_id, token_hash, name, last_ip, created_at, last_used_at, expires_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)`).run(user.id, hash(token), deviceName(req.headers['user-agent']), clientIp(req), now, now, expiresAt);
  // La cookie dura lo máximo configurado; cada usuario tiene su propio vencimiento en la BD
  res.cookie(DEVICE_COOKIE, token, cookieOptions(days * 86_400_000));
  return true;
}

export const devicesRepo = {
  list(userId, req) {
    const current = req?.cookies?.[DEVICE_COOKIE] ? hash(req.cookies[DEVICE_COOKIE]) : null;
    return db.prepare('SELECT * FROM trusted_devices WHERE user_id = ? AND expires_at > ? ORDER BY last_used_at DESC')
      .all(userId, Date.now())
      .map((r) => {
        const { tokenHash, ...d } = camelize(r);
        return { ...d, current: tokenHash === current };
      });
  },
  remove: (userId, id) => db.prepare('DELETE FROM trusted_devices WHERE user_id = ? AND id = ?').run(userId, id).changes,
  removeAll: (userId) => db.prepare('DELETE FROM trusted_devices WHERE user_id = ?').run(userId).changes,
  purgeExpired: () => db.prepare('DELETE FROM trusted_devices WHERE expires_at < ?').run(Date.now()).changes,
};
