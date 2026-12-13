import { z } from 'zod';
import { config } from '../../config.js';
import { db } from '../../db/index.js';
import { optionalString } from '../../lib/validation.js';

export const DEFAULT_TEMPLATE = {
  mode: 'builtin',
  customHtml: '',
  brand: config.mailBrand,
  accentColor: '#4f46e5',
  logoUrl: null,
  signature: '',
  footer: '',
};

/** Valores por defecto (el .env aporta el valor inicial; lo guardado en BD tiene prioridad). */
const DEFAULTS = {
  'app.name': 'Cuenta bgyato',
  'app.publicUrl': config.publicUrl,
  'backup.keep': config.backupKeep,
  'security.sessionHours': config.sessionHours,
  'security.requireOtp': false,
  'security.trustedDeviceDays': 30,
  'alerts.newDevice': true,
  'alerts.failedLogins': true,
  'alerts.accountChanges': true,
  'alerts.adminsOnFailed': false,
  'registration.enabled': true,
  'email.template': DEFAULT_TEMPLATE,
};

export const templateSchema = z.object({
  mode: z.enum(['builtin', 'custom']).default('builtin'),
  customHtml: z.string().max(100_000, 'Máximo 100 000 caracteres').default(''),
  brand: z.string().trim().max(60).default(''),
  accentColor: z.string().regex(/^#[0-9a-fA-F]{6}$/, 'Color hexadecimal, ej. #4f46e5'),
  logoUrl: optionalString(z.string().url('URL inválida').startsWith('https://', 'Debe empezar por https://')),
  signature: z.string().max(1000).default(''),
  footer: z.string().max(500).default(''),
}).superRefine((t, ctx) => {
  if (t.mode === 'custom' && !/\{\{\{\s*content\s*\}\}\}/.test(t.customHtml)) {
    ctx.addIssue({ code: 'custom', path: ['customHtml'], message: 'El HTML debe incluir {{{content}}}' });
  }
});

const cache = new Map();

/** Ajustes clave → valor (JSON) editables desde la UI, con caché en memoria. */
export const settings = {
  get(key, fallback = null) {
    if (cache.has(key)) return cache.get(key);
    const row = db.prepare('SELECT value FROM settings WHERE key = ?').get(key);
    const value = row ? JSON.parse(row.value) : (DEFAULTS[key] ?? fallback);
    cache.set(key, value);
    return value;
  },
  set(key, value) {
    db.prepare(`INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?)
      ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at`)
      .run(key, JSON.stringify(value), Date.now());
    cache.set(key, value);
  },
  reset(key) {
    db.prepare('DELETE FROM settings WHERE key = ?').run(key);
    cache.delete(key);
  },
};

/** Accesos tipados a los ajustes que usa el resto de la app. */
export const appSettings = {
  name: () => settings.get('app.name'),
  publicUrl: () => String(settings.get('app.publicUrl')).replace(/\/$/, ''),
  backupKeep: () => settings.get('backup.keep'),
  sessionHours: () => settings.get('security.sessionHours'),
  requireOtp: () => settings.get('security.requireOtp'),
  trustedDeviceDays: () => settings.get('security.trustedDeviceDays'),
  alertNewDevice: () => settings.get('alerts.newDevice'),
  alertFailedLogins: () => settings.get('alerts.failedLogins'),
  alertAccountChanges: () => settings.get('alerts.accountChanges'),
  alertAdminsOnFailed: () => settings.get('alerts.adminsOnFailed'),
  registrationEnabled: () => settings.get('registration.enabled'),
  emailTemplate: () => ({ ...DEFAULT_TEMPLATE, ...settings.get('email.template') }),
};
