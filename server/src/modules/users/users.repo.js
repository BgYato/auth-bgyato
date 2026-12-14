import bcrypt from 'bcryptjs';
import { z } from 'zod';
import { config } from '../../config.js';
import { db, camelize } from '../../db/index.js';
import { HttpError } from '../../lib/http.js';
import { logger } from '../../lib/logger.js';
import { optionalString } from '../../lib/validation.js';

const log = logger('users');
const BOOL_FIELDS = ['otpEnabled', 'active', 'mustChangePassword', 'emailVerified'];
const BCRYPT_ROUNDS = 12;

const COLUMNS = {
  username: 'username',
  name: 'name',
  email: 'email',
  emailVerified: 'email_verified',
  role: 'role',
  otpEnabled: 'otp_enabled',
  active: 'active',
  mustChangePassword: 'must_change_password',
};

// ---------------- Validación ----------------
export const passwordSchema = z.string().min(10, 'Mínimo 10 caracteres').max(128, 'Máximo 128 caracteres');
export const emailSchema = optionalString(z.string().email('Correo inválido').max(254).transform((v) => v.toLowerCase()));
export const usernameSchema = z.string().trim().regex(/^[a-zA-Z0-9._-]{3,40}$/, '3-40 caracteres: letras, números, punto, guion');

export const hashPassword = (plain) => bcrypt.hash(plain, BCRYPT_ROUNDS);
export const verifyPassword = (plain, hash) => bcrypt.compare(String(plain), hash);

/** Hash ficticio para igualar tiempos cuando el usuario no existe. */
const DUMMY_HASH = bcrypt.hashSync('timing-equalizer', BCRYPT_ROUNDS);
export const fakeVerify = (plain) => bcrypt.compare(String(plain), DUMMY_HASH);

// ---------------- Repositorio ----------------
const toUser = (row) => camelize(row, BOOL_FIELDS);

/** Datos seguros para enviar al cliente. */
export const publicUser = (u) => u && ({
  id: u.id,
  username: u.username,
  name: u.name,
  email: u.email,
  emailVerified: u.emailVerified,
  role: u.role,
  otpEnabled: u.otpEnabled,
  totpEnabled: Boolean(u.totpEnabledAt && u.totpSecretEnc),
  totpEnabledAt: u.totpEnabledAt ?? null,
  active: u.active,
  mustChangePassword: u.mustChangePassword,
  lastLoginAt: u.lastLoginAt,
  passwordChangedAt: u.passwordChangedAt,
  createdAt: u.createdAt,
});

function uniqueGuard(fn) {
  try {
    return fn();
  } catch (err) {
    const msg = String(err.message);
    if (msg.includes('users.username')) throw new HttpError(409, 'Ese usuario ya existe', { username: 'Ya está en uso' });
    if (msg.includes('users.email')) throw new HttpError(409, 'Ese correo ya está asignado a otro usuario', { email: 'Ya está en uso' });
    throw err;
  }
}

export const usersRepo = {
  count: () => db.prepare('SELECT COUNT(*) AS n FROM users').get().n,
  list: () => db.prepare('SELECT * FROM users ORDER BY username').all().map(toUser),
  get: (id) => toUser(db.prepare('SELECT * FROM users WHERE id = ?').get(id)),
  findForLogin: (login) => toUser(db.prepare('SELECT * FROM users WHERE username = ? OR (email IS NOT NULL AND email = ?)').get(login, login)),
  byIds: (ids) => (ids.length ? db.prepare(`SELECT * FROM users WHERE id IN (${ids.map(() => '?').join(',')})`).all(...ids).map(toUser) : []),
  countActiveAdmins: () => db.prepare(`SELECT COUNT(*) AS n FROM users WHERE role = 'superadmin' AND active = 1`).get().n,
  findByEmail: (email) => toUser(db.prepare('SELECT * FROM users WHERE email = ?').get(String(email ?? ''))),
  findByUsername: (username) => toUser(db.prepare('SELECT * FROM users WHERE username = ?').get(String(username ?? ''))),

  create({ username, name = '', email = null, role = 'user', passwordHash, otpEnabled = false, mustChangePassword = false }) {
    const now = Date.now();
    return uniqueGuard(() => Number(db.prepare(`INSERT INTO users
      (username, name, email, password_hash, role, otp_enabled, must_change_password, password_changed_at, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(username, name, email, passwordHash, role, +otpEnabled, +mustChangePassword, now, now, now).lastInsertRowid));
  },

  update(id, patch) {
    const entries = Object.entries(patch).filter(([k, v]) => k in COLUMNS && v !== undefined);
    if (!entries.length) return;
    const sets = entries.map(([k]) => `${COLUMNS[k]} = ?`).join(', ');
    const values = entries.map(([, v]) => (typeof v === 'boolean' ? +v : v));
    uniqueGuard(() => db.prepare(`UPDATE users SET ${sets}, updated_at = ? WHERE id = ?`).run(...values, Date.now(), id));
  },

  /** Cambia la contraseña e invalida todas las sesiones existentes. */
  setPassword(id, passwordHash, mustChangePassword = false) {
    const now = Date.now();
    db.prepare(`UPDATE users SET password_hash = ?, must_change_password = ?, password_changed_at = ?,
      session_version = session_version + 1, updated_at = ? WHERE id = ?`).run(passwordHash, +mustChangePassword, now, now, id);
    db.prepare('DELETE FROM trusted_devices WHERE user_id = ?').run(id);
  },

  revokeSessions: (id) => db.prepare('UPDATE users SET session_version = session_version + 1, updated_at = ? WHERE id = ?').run(Date.now(), id),
  touchLogin: (id) => db.prepare('UPDATE users SET last_login_at = ? WHERE id = ?').run(Date.now(), id),
  remove: (id) => db.prepare('DELETE FROM users WHERE id = ?').run(id),
};

/**
 * Si no hay usuarios, crea el superadministrador inicial a partir del .env.
 * Sin SUPERADMIN_PASSWORD_HASH (solo desarrollo) usa "admin" y obliga a cambiarla.
 */
export function ensureInitialAdmin() {
  if (usersRepo.count() > 0) return;
  let hash = config.superadminPasswordHash;
  let mustChange = false;
  if (!hash) {
    if (config.isProd) {
      log.error('No hay usuarios y falta SUPERADMIN_PASSWORD_HASH para crear el superadministrador inicial');
      process.exit(1);
    }
    hash = bcrypt.hashSync(config.superadminPasswordPlain || 'admin', BCRYPT_ROUNDS);
    mustChange = !process.env.SUPERADMIN_PASSWORD;
  }
  usersRepo.create({
    username: config.superadminUser, name: 'Superadministrador', email: config.superadminEmail,
    role: 'superadmin', passwordHash: hash, mustChangePassword: mustChange,
  });
  log.info(`Superadministrador inicial "${config.superadminUser}" creado${mustChange ? ' (deberá cambiar la contraseña al entrar)' : ''}`);
}
