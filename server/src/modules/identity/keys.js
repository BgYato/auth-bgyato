import crypto from 'node:crypto';
import { config } from '../../config.js';
import { db } from '../../db/index.js';
import { logger } from '../../lib/logger.js';

const log = logger('identity');
const ALG = 'RS256';

/**
 * Clave RSA para firmar los tokens que reciben las aplicaciones.
 * La privada se guarda cifrada (AES-256-GCM) con una clave derivada de JWT_SECRET;
 * la pública se publica en /oauth/jwks para que las apps verifiquen los tokens.
 */
const encKey = () => crypto.createHash('sha256').update(`panel-signing-key:${config.jwtSecret}`).digest();

function encrypt(plain) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', encKey(), iv);
  const data = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  return [iv, cipher.getAuthTag(), data].map((b) => b.toString('base64')).join('.');
}

function decrypt(payload) {
  const [iv, tag, data] = payload.split('.').map((s) => Buffer.from(s, 'base64'));
  const decipher = crypto.createDecipheriv('aes-256-gcm', encKey(), iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
}

function generate() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = publicKey.export({ format: 'jwk' });
  const kid = crypto.createHash('sha256').update(jwk.n).digest('base64url').slice(0, 16);
  db.prepare('UPDATE signing_keys SET active = 0').run();
  db.prepare('INSERT INTO signing_keys (kid, alg, public_jwk, private_key_enc, active, created_at) VALUES (?, ?, ?, ?, 1, ?)')
    .run(kid, ALG, JSON.stringify({ ...jwk, kid, alg: ALG, use: 'sig' }), encrypt(privateKey.export({ type: 'pkcs8', format: 'pem' })), Date.now());
  log.info(`Nueva clave de firma generada (kid ${kid})`);
  return { kid, key: privateKey };
}

let current = null;

/** Clave privada activa para firmar. Si no existe o no se puede descifrar, genera otra. */
export function signingKey() {
  if (current) return current;
  const row = db.prepare('SELECT * FROM signing_keys WHERE active = 1 ORDER BY created_at DESC LIMIT 1').get();
  if (row) {
    try {
      current = { kid: row.kid, key: crypto.createPrivateKey(decrypt(row.private_key_enc)) };
      return current;
    } catch {
      log.warn('No se pudo descifrar la clave de firma (¿cambió JWT_SECRET?). Se genera una nueva; las apps deberán volver a iniciar sesión.');
    }
  }
  current = generate();
  return current;
}

/** Claves públicas: la activa y las anteriores de los últimos 7 días (para tokens aún vigentes). */
export function jwks() {
  signingKey();
  const since = Date.now() - 7 * 86_400_000;
  const rows = db.prepare('SELECT public_jwk FROM signing_keys WHERE active = 1 OR created_at > ? ORDER BY created_at DESC').all(since);
  return { keys: rows.map((r) => JSON.parse(r.public_jwk)) };
}

/** Rota la clave (p. ej. si sospechas que se filtró). */
export function rotateKey() {
  current = generate();
  return current.kid;
}

export const SIGNING_ALG = ALG;
