import crypto from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const env = process.env;
const isProd = env.NODE_ENV === 'production';

let jwtSecret = env.JWT_SECRET;
if (!jwtSecret) {
  if (isProd) {
    console.error('[config] Falta JWT_SECRET');
    process.exit(1);
  }
  jwtSecret = crypto.randomBytes(32).toString('hex');
  console.warn('[config] JWT_SECRET no definido: se usa uno aleatorio (sesiones y clave de firma se pierden al reiniciar)');
}

const port = Number(env.PORT) || 3002;

export const config = {
  isProd,
  port,
  /** URL pública = emisor (issuer) OIDC. Debe ser exactamente la que usan las apps. */
  publicUrl: (env.PUBLIC_URL || `http://localhost:${port}`).replace(/\/$/, ''),
  timezone: env.TZ || Intl.DateTimeFormat().resolvedOptions().timeZone,

  // Sesión
  jwtSecret,
  sessionCookie: 'bgyato_session',
  sessionHours: Number(env.SESSION_HOURS) || 168,
  cookieSecure: env.COOKIE_SECURE ? env.COOKIE_SECURE === 'true' : isProd,

  // Superadministrador inicial (solo si la base de datos no tiene usuarios)
  superadminUser: env.SUPERADMIN_USER || 'admin',
  superadminEmail: env.SUPERADMIN_EMAIL || null,
  superadminPasswordHash: env.SUPERADMIN_PASSWORD_HASH || '',
  superadminPasswordPlain: env.SUPERADMIN_PASSWORD || (isProd ? '' : 'admin'),
  /** Emergencia: desactiva la verificación por correo si te quedas sin acceso al buzón */
  disableOtp: env.DISABLE_OTP === 'true',

  dbFile: env.DB_FILE || path.resolve(__dirname, '../data/auth.db'),
  backupKeep: Number(env.BACKUP_KEEP) || 7,

  // Correo (SMTP). En Hostinger: smtp.hostinger.com, 465 (SSL) o 587 (STARTTLS)
  smtp: {
    host: env.SMTP_HOST || '',
    port: Number(env.SMTP_PORT) || 465,
    secure: env.SMTP_SECURE ? env.SMTP_SECURE === 'true' : (Number(env.SMTP_PORT) || 465) === 465,
    user: env.SMTP_USER || '',
    pass: env.SMTP_PASS || '',
    from: env.SMTP_FROM || (env.SMTP_USER ? `Cuenta bgyato <${env.SMTP_USER}>` : ''),
    replyTo: env.SMTP_REPLY_TO || '',
  },
  mailBrand: env.MAIL_BRAND || 'bgyato',

  clientDist: path.resolve(__dirname, '../../client/dist'),
};
