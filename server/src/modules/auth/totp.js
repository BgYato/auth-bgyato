import crypto from 'node:crypto';

/**
 * TOTP (RFC 6238) compatible con Google Authenticator, Microsoft Authenticator, Aegis, 1Password
 * y la extensión authenticator-extension: HMAC-SHA1, 6 dígitos, periodos de 30 s.
 */
export const PERIOD_S = 30;
export const DIGITS = 6;
/** Acepta el periodo anterior y el siguiente: relojes del teléfono algo desfasados. */
const WINDOW = 1;
const SECRET_BYTES = 20;
const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

export function base32Encode(buf) {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of buf) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      out += ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

export function base32Decode(text) {
  const clean = String(text).toUpperCase().replace(/[\s=-]/g, '');
  let bits = 0;
  let value = 0;
  const out = [];
  for (const char of clean) {
    const idx = ALPHABET.indexOf(char);
    if (idx < 0) throw new Error('Base32 inválido');
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 255);
      bits -= 8;
    }
  }
  return Buffer.from(out);
}

export const generateSecret = () => base32Encode(crypto.randomBytes(SECRET_BYTES));

export function hotp(secret, counter, digits = DIGITS) {
  const msg = Buffer.alloc(8);
  msg.writeBigUInt64BE(BigInt(counter));
  const mac = crypto.createHmac('sha1', secret).update(msg).digest();
  const offset = mac[mac.length - 1] & 0x0f;
  const bin = mac.readUInt32BE(offset) & 0x7fffffff;
  return String(bin % 10 ** digits).padStart(digits, '0');
}

export const stepAt = (timestampMs = Date.now()) => Math.floor(timestampMs / 1000 / PERIOD_S);

/**
 * Comprueba el código contra el periodo actual ± WINDOW. Devuelve el periodo que coincidió, o null.
 * `lastStep`: el último periodo ya usado; uno igual o anterior se rechaza (un código no sirve dos veces).
 */
export function verifyTotp(secretBase32, code, { timestamp = Date.now(), lastStep = 0 } = {}) {
  if (!/^\d{6}$/.test(String(code))) return null;
  const secret = base32Decode(secretBase32);
  const now = stepAt(timestamp);
  const given = Buffer.from(String(code));
  for (let step = now - WINDOW; step <= now + WINDOW; step++) {
    if (step <= lastStep) continue;
    if (crypto.timingSafeEqual(Buffer.from(hotp(secret, step)), given)) return step;
  }
  return null;
}

/** URI que leen las apps autenticadoras desde el QR. */
export function otpauthUri({ issuer, account, secret }) {
  const label = encodeURIComponent(`${issuer}:${account}`);
  const params = new URLSearchParams({ secret, issuer, algorithm: 'SHA1', digits: String(DIGITS), period: String(PERIOD_S) });
  return `otpauth://totp/${label}?${params}`;
}

// ---------------- Códigos de recuperación ----------------
// Sin 0/O ni 1/l/i para que se puedan copiar a mano sin confusiones.
const RECOVERY_ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789';
export const RECOVERY_COUNT = 10;

function randomChars(n) {
  let s = '';
  for (let i = 0; i < n; i++) s += RECOVERY_ALPHABET[crypto.randomInt(RECOVERY_ALPHABET.length)];
  return s;
}

/** "abcde-fghij": ~49 bits por código. */
export const generateRecoveryCodes = (n = RECOVERY_COUNT) => Array.from({ length: n }, () => `${randomChars(5)}-${randomChars(5)}`);

/** Normaliza lo que escribe el usuario (mayúsculas, espacios, sin guion) antes de comparar. */
export const normalizeRecoveryCode = (code) => String(code).toLowerCase().replace(/[^a-z0-9]/g, '');

export const looksLikeRecoveryCode = (code) => /^[a-z0-9]{10}$/.test(normalizeRecoveryCode(code));

export const hashRecoveryCode = (code) => crypto.createHash('sha256').update(`recovery:${normalizeRecoveryCode(code)}`).digest('hex');
