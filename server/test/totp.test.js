import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  base32Decode, base32Encode, generateRecoveryCodes, generateSecret, hashRecoveryCode, hotp, looksLikeRecoveryCode,
  otpauthUri, stepAt, verifyTotp,
} from '../src/modules/auth/totp.js';

// RFC 6238, apéndice B (SHA1, 8 dígitos, clave ASCII "12345678901234567890").
const RFC_SECRET = Buffer.from('12345678901234567890');
const RFC_VECTORS = [
  [59, '94287082'], [1111111109, '07081804'], [1111111111, '14050471'],
  [1234567890, '89005924'], [2000000000, '69279037'], [20000000000, '65353130'],
];

test('hotp cumple los vectores del RFC 6238', () => {
  for (const [seconds, expected] of RFC_VECTORS) {
    assert.equal(hotp(RFC_SECRET, stepAt(seconds * 1000), 8), expected, `t=${seconds}`);
  }
});

test('base32 ida y vuelta, ignorando espacios, guiones y relleno', () => {
  const secret = generateSecret();
  assert.match(secret, /^[A-Z2-7]{32}$/);
  assert.equal(base32Encode(base32Decode(secret)), secret);
  assert.deepEqual(base32Decode('gezd gnbv-gy3t qojq===='), Buffer.from('1234567890'));
});

test('verifyTotp acepta ±1 periodo y rechaza códigos ya usados', () => {
  const secret = generateSecret();
  const key = base32Decode(secret);
  const now = Date.UTC(2026, 11, 14, 12, 0, 10);
  const step = stepAt(now);
  assert.equal(verifyTotp(secret, hotp(key, step), { timestamp: now }), step);
  assert.equal(verifyTotp(secret, hotp(key, step - 1), { timestamp: now }), step - 1);
  assert.equal(verifyTotp(secret, hotp(key, step + 1), { timestamp: now }), step + 1);
  assert.equal(verifyTotp(secret, hotp(key, step - 2), { timestamp: now }), null);
  assert.equal(verifyTotp(secret, hotp(key, step), { timestamp: now, lastStep: step }), null, 'repetido');
  assert.equal(verifyTotp(secret, 'abcdef', { timestamp: now }), null);
});

test('códigos de recuperación: formato, normalización y unicidad', () => {
  const codes = generateRecoveryCodes();
  assert.equal(codes.length, 10);
  assert.equal(new Set(codes).size, 10);
  for (const c of codes) assert.match(c, /^[a-z2-9]{5}-[a-z2-9]{5}$/);
  const [first] = codes;
  assert.ok(looksLikeRecoveryCode(` ${first.toUpperCase().replace('-', ' ')} `));
  assert.equal(hashRecoveryCode(first.toUpperCase()), hashRecoveryCode(first.replace('-', '')));
  assert.ok(!looksLikeRecoveryCode('123456'));
});

test('otpauthUri incluye emisor, cuenta y parámetros estándar', () => {
  const uri = new URL(otpauthUri({ issuer: 'Cuenta bgyato', account: 'ana@example.com', secret: 'ABC234' }));
  assert.equal(uri.protocol, 'otpauth:');
  assert.equal(uri.host, 'totp');
  assert.equal(decodeURIComponent(uri.pathname), '/Cuenta bgyato:ana@example.com');
  assert.equal(uri.searchParams.get('secret'), 'ABC234');
  assert.equal(uri.searchParams.get('issuer'), 'Cuenta bgyato');
  assert.equal(uri.searchParams.get('digits'), '6');
  assert.equal(uri.searchParams.get('period'), '30');
});
