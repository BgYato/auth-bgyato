import crypto from 'node:crypto';
import { config } from '../../config.js';
import { db, camelize } from '../../db/index.js';
import { clientIp } from '../../lib/http.js';
import { logger } from '../../lib/logger.js';
import { isConfigured, sendEmail } from '../email/email.js';
import { appSettings } from '../settings/settings.js';
import { deviceName } from './devices.js';

/**
 * Alertas de seguridad por correo:
 *   - inicio de sesión desde un dispositivo nuevo
 *   - varios intentos fallidos sobre una cuenta
 *   - cambios sensibles (contraseña, correo, verificación en dos pasos)
 * Además lleva el registro de dispositivos donde cada usuario ha iniciado sesión.
 */
const log = logger('alertas');
export const DEVICE_ID_COOKIE = 'bgyato_did';
const hash = (v) => crypto.createHash('sha256').update(v).digest('hex');
const fmt = (ts) => new Intl.DateTimeFormat('es', { dateStyle: 'long', timeStyle: 'short', timeZone: config.timezone }).format(ts);

function deliver(to, { subject, title, text, level = 'warning' }) {
  if (!to) return;
  const payload = {
    to: [to], subject, title, text, level, badge: 'Seguridad', kind: 'security', actor: 'alertas',
    action: { label: 'Revisar mi cuenta', url: `${appSettings.publicUrl()}/account` },
  };
  if (!isConfigured() && !config.isProd) {
    log.warn(`[DEV] SMTP no configurado. Alerta para ${to}: ${subject}`);
    return;
  }
  sendEmail(payload).catch((err) => log.error(`No se pudo enviar la alerta "${subject}" a ${to}: ${err.message}`));
}

/** Identificador estable del navegador (independiente de "dispositivo de confianza"). */
function ensureDeviceId(req, res) {
  let id = req.cookies?.[DEVICE_ID_COOKIE];
  if (!id || !/^[\w-]{40,}$/.test(id)) {
    id = crypto.randomBytes(32).toString('base64url');
    res.cookie(DEVICE_ID_COOKIE, id, { httpOnly: true, secure: config.cookieSecure, sameSite: 'lax', path: '/', maxAge: 2 * 365 * 86_400_000 });
  }
  return id;
}

// ---------------- Dispositivo nuevo ----------------
/** Registra el dispositivo del inicio de sesión y avisa si es nuevo (salvo el primero de la cuenta). */
export function trackLoginDevice(req, res, user) {
  const did = hash(ensureDeviceId(req, res));
  const ip = clientIp(req);
  const name = deviceName(req.headers['user-agent']);
  const now = Date.now();
  const existing = db.prepare('SELECT id FROM known_devices WHERE user_id = ? AND device_hash = ?').get(user.id, did);
  if (existing) {
    db.prepare('UPDATE known_devices SET last_seen_at = ?, last_ip = ?, name = ? WHERE id = ?').run(now, ip, name, existing.id);
    return false;
  }
  const isFirst = db.prepare('SELECT COUNT(*) AS n FROM known_devices WHERE user_id = ?').get(user.id).n === 0;
  db.prepare(`INSERT INTO known_devices (user_id, device_hash, name, first_ip, last_ip, first_seen_at, last_seen_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)`).run(user.id, did, name, ip, ip, now, now);
  if (!isFirst && appSettings.alertNewDevice()) {
    deliver(user.email, {
      subject: 'Nuevo inicio de sesión en tu cuenta',
      title: 'Nuevo inicio de sesión',
      text: `Hola ${user.name || user.username},\n\nSe inició sesión en tu cuenta desde un dispositivo nuevo:\n\nDispositivo: ${name}\nIP: ${ip ?? 'desconocida'}\nFecha: ${fmt(now)}\n\nSi fuiste tú, no necesitas hacer nada. Si no lo reconoces, cambia tu contraseña de inmediato y cierra las demás sesiones.`,
    });
  }
  return !isFirst;
}

export const knownDevices = {
  list(userId, req) {
    const current = req.cookies?.[DEVICE_ID_COOKIE] ? hash(req.cookies[DEVICE_ID_COOKIE]) : null;
    return db.prepare('SELECT * FROM known_devices WHERE user_id = ? ORDER BY last_seen_at DESC LIMIT 30').all(userId)
      .map((r) => {
        const { deviceHash, ...d } = camelize(r);
        return { ...d, current: deviceHash === current };
      });
  },
  remove: (userId, id) => db.prepare('DELETE FROM known_devices WHERE user_id = ? AND id = ?').run(userId, id).changes,
};

// ---------------- Intentos fallidos ----------------
const failures = new Map(); // userId → { count, firstAt, alertedAt }
const WINDOW = 15 * 60_000;
const THRESHOLD = 5;

export function recordFailedLogin(user, req) {
  const now = Date.now();
  let f = failures.get(user.id);
  if (!f || now - f.firstAt > WINDOW) f = { count: 0, firstAt: now, alertedAt: f?.alertedAt ?? 0 };
  f.count++;
  failures.set(user.id, f);
  if (f.count < THRESHOLD || now - f.alertedAt < 60 * 60_000 || !appSettings.alertFailedLogins()) return;
  f.alertedAt = now;
  const text = `Se registraron ${f.count} intentos fallidos de inicio de sesión en la cuenta "${user.username}" en los últimos minutos.\n\nÚltima IP: ${clientIp(req) ?? 'desconocida'}\nFecha: ${fmt(now)}\n\nSi no fuiste tú, alguien podría estar intentando adivinar la contraseña. Te recomendamos usar una contraseña larga y activar la verificación en dos pasos.`;
  deliver(user.email, { subject: 'Intentos fallidos de inicio de sesión', title: 'Intentos fallidos de acceso', text, level: 'error' });
  if (appSettings.alertAdminsOnFailed()) {
    const admins = db.prepare(`SELECT email FROM users WHERE role = 'superadmin' AND active = 1 AND email IS NOT NULL AND id != ?`).all(user.id);
    for (const a of admins) deliver(a.email, { subject: `Intentos fallidos sobre la cuenta ${user.username}`, title: 'Intentos fallidos de acceso', text, level: 'error' });
  }
}

export const clearFailedLogins = (userId) => failures.delete(userId);

// ---------------- Cambios sensibles ----------------
const CHANGES = {
  password_changed: { subject: 'Tu contraseña se cambió', title: 'Contraseña actualizada', text: 'La contraseña de tu cuenta se cambió y se cerraron tus demás sesiones.' },
  password_reset: { subject: 'Tu contraseña se restableció', title: 'Contraseña restablecida', text: 'La contraseña de tu cuenta se restableció con un código enviado a tu correo.' },
  password_reset_admin: { subject: 'Un administrador restableció tu contraseña', title: 'Contraseña restablecida', text: 'Un administrador restableció la contraseña de tu cuenta.' },
  email_changed: { subject: 'El correo de tu cuenta cambió', title: 'Correo actualizado', text: 'El correo de tu cuenta se cambió por otro. A partir de ahora los avisos llegarán a la nueva dirección.' },
  totp_enabled: { subject: 'Activaste la app autenticadora', title: 'App autenticadora activada', text: 'Desde ahora, al iniciar sesión se te pedirá el código de tu app autenticadora. Guarda tus códigos de recuperación en un lugar seguro.' },
  totp_disabled: { subject: 'Se desactivó la app autenticadora', title: 'App autenticadora desactivada', text: 'Se desactivó la verificación con app autenticadora en tu cuenta y se borraron sus códigos de recuperación.' },
  totp_reset_admin: { subject: 'Un administrador quitó tu app autenticadora', title: 'App autenticadora quitada', text: 'Un administrador desactivó la verificación con app autenticadora de tu cuenta. Puedes volver a activarla desde tu cuenta.' },
  recovery_code_used: { subject: 'Se usó un código de recuperación', title: 'Código de recuperación usado', text: 'Se inició sesión con uno de tus códigos de recuperación (cada uno sirve una sola vez). Si te quedan pocos, genera nuevos desde tu cuenta.' },
  otp_disabled: { subject: 'Se desactivó la verificación en dos pasos', title: 'Verificación en dos pasos desactivada', text: 'Se desactivó la verificación por código en tu cuenta: ahora basta la contraseña para entrar.' },
};

/** Aviso de cambio sensible. `to` permite avisar a una dirección distinta (p. ej. el correo anterior). */
export function accountChangeAlert(user, kind, { req = null, to = null } = {}) {
  if (!appSettings.alertAccountChanges()) return;
  const c = CHANGES[kind];
  const where = req ? `\n\nDispositivo: ${deviceName(req.headers['user-agent'])}\nIP: ${clientIp(req) ?? 'desconocida'}` : '';
  deliver(to ?? user.email, {
    subject: c.subject,
    title: c.title,
    text: `Hola ${user.name || user.username},\n\n${c.text}${where}\nFecha: ${fmt(Date.now())}\n\nSi no fuiste tú, recupera el acceso con "¿Olvidaste tu contraseña?" y revisa tu cuenta.`,
  });
}
