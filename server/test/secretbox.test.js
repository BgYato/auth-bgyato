import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { test } from 'node:test';

process.env.JWT_SECRET = 'test-secret-for-secretbox';
const { decrypt, encrypt } = await import('../src/lib/secretbox.js');

test('lee claves de firma cifradas con el formato anterior de keys.js', () => {
  // Copia literal del cifrado que tenía keys.js antes de extraer secretbox.js.
  const encKey = () => crypto.createHash('sha256').update(`panel-signing-key:${process.env.JWT_SECRET}`).digest();
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', encKey(), iv);
  const data = Buffer.concat([cipher.update('-----BEGIN PRIVATE KEY-----', 'utf8'), cipher.final()]);
  const legacy = [iv, cipher.getAuthTag(), data].map((b) => b.toString('base64')).join('.');
  assert.equal(decrypt('panel-signing-key', legacy), '-----BEGIN PRIVATE KEY-----');
});

test('cada etiqueta usa su propia clave', () => {
  const sealed = encrypt('totp-secret', 'JBSWY3DPEHPK3PXP');
  assert.equal(decrypt('totp-secret', sealed), 'JBSWY3DPEHPK3PXP');
  assert.throws(() => decrypt('panel-signing-key', sealed));
});
