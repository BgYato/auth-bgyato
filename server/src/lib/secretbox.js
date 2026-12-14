import crypto from 'node:crypto';
import { config } from '../config.js';

/**
 * Cifrado AES-256-GCM de secretos guardados en la base de datos, con una clave derivada de
 * JWT_SECRET. `label` separa los usos (clave de firma, secretos TOTP…): cada uno tiene su clave.
 * Si JWT_SECRET cambia, lo cifrado antes deja de poder leerse.
 */
const keyFor = (label) => crypto.createHash('sha256').update(`${label}:${config.jwtSecret}`).digest();

export function encrypt(label, plain) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', keyFor(label), iv);
  const data = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  return [iv, cipher.getAuthTag(), data].map((b) => b.toString('base64')).join('.');
}

export function decrypt(label, payload) {
  const [iv, tag, data] = payload.split('.').map((s) => Buffer.from(s, 'base64'));
  const decipher = crypto.createDecipheriv('aes-256-gcm', keyFor(label), iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
}
