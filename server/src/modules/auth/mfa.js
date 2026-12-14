import crypto from 'node:crypto';
import { SignJWT, jwtVerify } from 'jose';
import { config } from '../../config.js';
import { db, transaction } from '../../db/index.js';
import { HttpError } from '../../lib/http.js';
import { logger } from '../../lib/logger.js';
import { decrypt, encrypt } from '../../lib/secretbox.js';
import {
  generateRecoveryCodes, generateSecret, hashRecoveryCode, looksLikeRecoveryCode, verifyTotp,
} from './totp.js';

/**
 * Segundo factor con app autenticadora (TOTP) y sus códigos de recuperación.
 * El secreto se guarda cifrado; los códigos de recuperación, solo como hash.
 */
const log = logger('mfa');
const LABEL = 'totp-secret';
/** Tiempo para escanear el QR y confirmar el primer código. */
const PENDING_TTL_MS = 15 * 60_000;
/** Tiempo entre la contraseña correcta y el código de la app. */
const MFA_TOKEN_TTL = '5m';
// Clave propia, derivada y distinta de la de la cookie de sesión: este token nunca puede pasar por una sesión.
const secret = crypto.createHash('sha256').update(`mfa-token:${config.jwtSecret}`).digest();

export const hasTotp = (user) => Boolean(user?.totpEnabledAt && user.totpSecretEnc);

function readSecret(enc) {
  try {
    return decrypt(LABEL, enc);
  } catch {
    // Solo pasa si cambió JWT_SECRET: el usuario debe entrar con un código de recuperación o por correo.
    log.warn('No se pudo descifrar un secreto TOTP (¿cambió JWT_SECRET?)');
    return null;
  }
}

export const recoveryCodesLeft = (userId) =>
  db.prepare('SELECT COUNT(*) AS n FROM recovery_codes WHERE user_id = ? AND used_at IS NULL').get(userId).n;

function replaceRecoveryCodes(userId) {
  const codes = generateRecoveryCodes();
  const now = Date.now();
  transaction(() => {
    db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(userId);
    const insert = db.prepare('INSERT INTO recovery_codes (user_id, code_hash, created_at) VALUES (?, ?, ?)');
    for (const c of codes) insert.run(userId, hashRecoveryCode(c), now);
  });
  return codes;
}

export const mfaRepo = {
  /** Empieza (o reinicia) el alta: secreto nuevo pendiente de confirmar. */
  startSetup(userId) {
    const value = generateSecret();
    db.prepare('UPDATE users SET totp_pending_enc = ?, totp_pending_at = ? WHERE id = ?').run(encrypt(LABEL, value), Date.now(), userId);
    return value;
  },

  /** Confirma el alta con el primer código. Devuelve los códigos de recuperación (en claro, solo esta vez). */
  confirmSetup(user, code) {
    if (!user.totpPendingEnc || !user.totpPendingAt || Date.now() - user.totpPendingAt > PENDING_TTL_MS) {
      throw new HttpError(400, 'El alta venció. Vuelve a empezar para generar un código QR nuevo.');
    }
    const pending = readSecret(user.totpPendingEnc);
    const step = pending && verifyTotp(pending, code);
    if (!step) throw new HttpError(400, 'Código incorrecto. Revisa que la hora del teléfono sea automática.', { code: 'Código incorrecto' });
    db.prepare(`UPDATE users SET totp_secret_enc = totp_pending_enc, totp_enabled_at = ?, totp_last_step = ?,
      totp_pending_enc = NULL, totp_pending_at = NULL, updated_at = ? WHERE id = ?`).run(Date.now(), step, Date.now(), user.id);
    return replaceRecoveryCodes(user.id);
  },

  disable(userId) {
    transaction(() => {
      db.prepare(`UPDATE users SET totp_secret_enc = NULL, totp_enabled_at = NULL, totp_last_step = 0,
        totp_pending_enc = NULL, totp_pending_at = NULL, updated_at = ? WHERE id = ?`).run(Date.now(), userId);
      db.prepare('DELETE FROM recovery_codes WHERE user_id = ?').run(userId);
    });
  },

  regenerateRecoveryCodes: (userId) => replaceRecoveryCodes(userId),

  /**
   * Valida un código de la app (6 dígitos) o uno de recuperación.
   * @returns {'totp'|'recovery'|null}
   */
  verify(user, code) {
    const value = String(code ?? '').trim();
    if (/^\d{6}$/.test(value)) {
      const totpSecret = readSecret(user.totpSecretEnc);
      const step = totpSecret && verifyTotp(totpSecret, value, { lastStep: user.totpLastStep ?? 0 });
      if (!step) return null;
      // Condición sobre el último periodo: dos peticiones simultáneas con el mismo código no pasan ambas.
      const r = db.prepare('UPDATE users SET totp_last_step = ? WHERE id = ? AND totp_last_step < ?').run(step, user.id, step);
      return r.changes ? 'totp' : null;
    }
    if (!looksLikeRecoveryCode(value)) return null;
    const r = db.prepare('UPDATE recovery_codes SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL')
      .run(Date.now(), user.id, hashRecoveryCode(value));
    return r.changes ? 'recovery' : null;
  },
};

// ---------------- Token del paso intermedio del login ----------------
/** Prueba de que la contraseña fue correcta, para pedir después el código de la app. */
export async function issueMfaToken(user) {
  return new SignJWT({ purpose: 'mfa', ver: user.sessionVersion })
    .setProtectedHeader({ alg: 'HS256' })
    .setSubject(String(user.id))
    .setAudience('bgyato-mfa')
    .setIssuedAt()
    .setExpirationTime(MFA_TOKEN_TTL)
    .sign(secret);
}

/** Devuelve el id del usuario, o lanza si el token venció o no es válido. */
export async function readMfaToken(token, getUser) {
  try {
    const { payload } = await jwtVerify(String(token ?? ''), secret, { audience: 'bgyato-mfa' });
    const user = payload.purpose === 'mfa' ? getUser(Number(payload.sub)) : null;
    // Si la contraseña cambió entretanto (sessionVersion), el paso intermedio deja de valer.
    if (user?.active && user.sessionVersion === payload.ver) return user;
  } catch { /* token inválido o vencido */ }
  throw new HttpError(400, 'La verificación venció. Vuelve a iniciar sesión.');
}
