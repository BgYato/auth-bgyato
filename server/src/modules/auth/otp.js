import crypto from 'node:crypto';
import { config } from '../../config.js';
import { db, camelize } from '../../db/index.js';
import { HttpError } from '../../lib/http.js';
import { logger } from '../../lib/logger.js';
import { isConfigured, sendEmail } from '../email/email.js';

const log = logger('otp');
const TTL_MS = 10 * 60_000;
const MAX_ATTEMPTS = 5;
export const RESEND_COOLDOWN_S = 60;

const hashCode = (id, code) => crypto.createHash('sha256').update(`${id}:${code}`).digest('hex');
const newCode = () => String(crypto.randomInt(0, 1_000_000)).padStart(6, '0');

export function maskEmail(email) {
  if (!email) return '';
  const [user, domain] = email.split('@');
  return `${user.slice(0, 2)}${'•'.repeat(Math.max(2, user.length - 2))}@${domain}`;
}

const MESSAGES = {
  login: {
    subject: (code) => `${code} es tu código de acceso`,
    title: 'Código de acceso',
    text: (name) => `Hola ${name},\n\nUsa este código para terminar de iniciar sesión. Vence en 10 minutos.\n\nSi no fuiste tú, alguien conoce tu contraseña: cámbiala de inmediato.`,
  },
  enable_otp: {
    subject: () => 'Confirma la verificación en dos pasos',
    title: 'Activa la verificación en dos pasos',
    text: (name) => `Hola ${name},\n\nIngresa este código para confirmar tu correo y activar la verificación en dos pasos. Vence en 10 minutos.`,
  },
  verify_email: {
    subject: (code) => `${code} es tu código para confirmar tu correo`,
    title: 'Confirma tu correo',
    text: (name) => `Hola ${name},\n\nIngresa este código para confirmar que este correo es tuyo. Vence en 10 minutos.\n\nSi no fuiste tú, ignora este mensaje.`,
  },
  register: {
    subject: (code) => `${code} es tu código para crear tu cuenta`,
    title: 'Confirma tu correo',
    text: (name) => `Hola ${name},\n\nGracias por registrarte. Ingresa este código para confirmar tu correo y crear tu cuenta. Vence en 10 minutos.\n\nSi no fuiste tú, ignora este mensaje.`,
  },
  reset_password: {
    subject: (code) => `${code} es tu código para restablecer la contraseña`,
    title: 'Restablece tu contraseña',
    text: (name) => `Hola ${name},\n\nRecibimos una solicitud para restablecer tu contraseña. Usa este código; vence en 10 minutos.\n\nSi no fuiste tú, ignora este mensaje: tu contraseña no cambiará.`,
  },
};

async function deliver({ email, name, username }, code, purpose) {
  const m = MESSAGES[purpose];
  // En desarrollo sin SMTP el código se muestra en la consola del servidor
  if (!isConfigured() && !config.isProd) {
    log.warn(`[DEV] SMTP no configurado. Código ${purpose} para ${email}: ${code}`);
    return;
  }
  await sendEmail({
    to: [email],
    subject: m.subject(code),
    title: m.title,
    text: m.text(name || username || ''),
    code,
    badge: 'Seguridad',
    preheader: `Tu código es ${code}`,
    kind: 'security',
    actor: username || email,
  });
}

/**
 * Crea un reto y envía el código.
 * @param {object} o
 * @param {object|null} o.user     usuario existente (null para registro)
 * @param {string} o.email         destino del código
 * @param {string} o.purpose
 * @param {object} [o.payload]     datos pendientes (registro)
 * @param {boolean} [o.silent]     no enviar (p. ej. recuperación de un correo inexistente)
 */
export async function startChallenge({ user = null, email, name, purpose, payload = null, silent = false }) {
  if (!email) throw new HttpError(400, 'No hay un correo al cual enviar el código');
  const now = Date.now();
  db.prepare('DELETE FROM auth_challenges WHERE expires_at < ? OR (email = ? AND purpose = ? AND consumed_at IS NULL)').run(now, email, purpose);
  const id = crypto.randomBytes(24).toString('hex');
  const code = newCode();
  db.prepare(`INSERT INTO auth_challenges (id, user_id, email, purpose, code_hash, payload, expires_at, last_sent_at, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`)
    .run(id, user?.id ?? null, email, purpose, hashCode(id, code), payload ? JSON.stringify(payload) : null, now + TTL_MS, now, now);
  if (!silent) {
    try {
      await deliver({ email, name: name ?? user?.name, username: user?.username }, code, purpose);
    } catch (err) {
      db.prepare('DELETE FROM auth_challenges WHERE id = ?').run(id);
      throw new HttpError(502, `No se pudo enviar el código: ${err.message}`);
    }
  }
  return { challengeId: id, email: maskEmail(email), resendIn: RESEND_COOLDOWN_S };
}

function getActive(id, purpose) {
  const ch = camelize(db.prepare('SELECT * FROM auth_challenges WHERE id = ? AND purpose = ?').get(String(id ?? ''), purpose));
  if (!ch || ch.consumedAt || ch.expiresAt < Date.now()) {
    throw new HttpError(400, 'El código expiró o ya fue usado. Solicita uno nuevo.');
  }
  return ch;
}

/** Valida el código. Devuelve `{ userId, email, payload }` si es correcto. */
export function verifyChallenge(id, code, purpose) {
  const ch = getActive(id, purpose);
  if (ch.attempts >= MAX_ATTEMPTS) throw new HttpError(429, 'Demasiados intentos. Solicita un código nuevo.');
  const ok = crypto.timingSafeEqual(Buffer.from(hashCode(ch.id, String(code))), Buffer.from(ch.codeHash));
  if (!ok) {
    db.prepare('UPDATE auth_challenges SET attempts = attempts + 1 WHERE id = ?').run(ch.id);
    const left = MAX_ATTEMPTS - ch.attempts - 1;
    throw new HttpError(400, left > 0 ? `Código incorrecto. Te quedan ${left} intento(s).` : 'Código incorrecto. Solicita uno nuevo.', { code: 'Código incorrecto' });
  }
  db.prepare('UPDATE auth_challenges SET consumed_at = ? WHERE id = ?').run(Date.now(), ch.id);
  return { userId: ch.userId, email: ch.email, payload: ch.payload ? JSON.parse(ch.payload) : null };
}

/** Reenvía un código nuevo para el mismo reto (respetando el tiempo de espera). */
export async function resendChallenge(id, purpose, getUser) {
  const ch = getActive(id, purpose);
  const wait = Math.ceil((ch.lastSentAt + RESEND_COOLDOWN_S * 1000 - Date.now()) / 1000);
  if (wait > 0) throw new HttpError(429, `Espera ${wait}s para solicitar otro código`);
  const user = ch.userId ? getUser(ch.userId) : null;
  const payload = ch.payload ? JSON.parse(ch.payload) : {};
  const code = newCode();
  const now = Date.now();
  db.prepare('UPDATE auth_challenges SET code_hash = ?, attempts = 0, last_sent_at = ?, expires_at = ? WHERE id = ?')
    .run(hashCode(ch.id, code), now, now + TTL_MS, ch.id);
  // Retos "silenciosos" (correo inexistente) no envían nada, pero responden igual
  if (purpose !== 'reset_password' || user) {
    try {
      await deliver({ email: ch.email, name: user?.name ?? payload.name, username: user?.username ?? payload.username }, code, purpose);
    } catch (err) {
      throw new HttpError(502, `No se pudo enviar el código: ${err.message}`);
    }
  }
  return { resendIn: RESEND_COOLDOWN_S };
}
