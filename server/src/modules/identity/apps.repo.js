import crypto from 'node:crypto';
import { z } from 'zod';
import { db, camelize } from '../../db/index.js';
import { HttpError } from '../../lib/http.js';
import { optionalString } from '../../lib/validation.js';

/** URL de retorno válida: https, localhost en desarrollo o esquema nativo reverse-DNS. */
const redirectUri = z.string().trim().refine((v) => {
  try {
    const u = new URL(v);
    if (u.hash || u.username || u.password) return false;
    if (u.protocol === 'https:') return true;
    if (u.protocol === 'http:') return ['localhost', '127.0.0.1'].includes(u.hostname);
    return /^([a-z][a-z0-9-]*\.){2,}[a-z][a-z0-9+.-]*:$/i.test(u.protocol);
  } catch {
    return false;
  }
}, 'Debe ser https://, http://localhost en desarrollo o un esquema nativo reverse-DNS, sin #');

const uriList = z.union([z.string(), z.array(z.string())])
  .transform((v) => (Array.isArray(v) ? v : v.split(/[\n,]+/)).map((s) => s.trim()).filter(Boolean))
  .pipe(z.array(redirectUri));

const roleName = z.string().trim().min(1).max(40).regex(/^[\w.:-]+$/, 'Roles: solo letras, números, punto, guion y dos puntos');

/** Rol: { key, name, description, permissions? }. Se aceptan también cadenas ("admin") por compatibilidad. */
export const normalizeRole = (r) => (typeof r === 'string'
  ? { key: r.trim(), name: r.trim(), description: '', permissions: [] }
  : { key: String(r.key ?? '').trim(), name: String(r.name || r.key || '').trim(), description: String(r.description ?? '').trim(), permissions: Array.isArray(r.permissions) ? r.permissions : [] });

/** "admin, viewer" | ["admin"] | [{ key, name, description }] → lista de roles normalizada, sin claves repetidas */
const roleList = z.union([z.string(), z.array(z.union([z.string(), z.object({ key: z.string(), name: z.string().optional(), description: z.string().optional() })]))])
  .transform((v) => {
    const items = (Array.isArray(v) ? v : v.split(/[\n,]+/)).map(normalizeRole).filter((r) => r.key);
    const seen = new Set();
    return items.filter((r) => !seen.has(r.key) && seen.add(r.key));
  })
  .pipe(z.array(z.object({
    key: roleName,
    name: z.string().max(60, 'Nombre de rol: máximo 60 caracteres'),
    description: z.string().max(300),
    permissions: z.array(z.string()),
  })).max(30));

export const roleKeys = (app) => (app.roles ?? []).map((r) => r.key);

export const appSchema = z.object({
  name: z.string().trim().min(1, 'Requerido').max(60),
  description: z.string().trim().max(200).default(''),
  clientType: z.enum(['confidential', 'public']).default('confidential'),
  redirectUris: uriList.refine((l) => l.length > 0, 'Indica al menos una URL de retorno'),
  postLogoutRedirectUris: uriList.default([]),
  homeUrl: optionalString(z.string().url('URL inválida')),
  accessMode: z.enum(['all', 'restricted']).default('restricted'),
  /** Roles definidos a mano (si la app no publica manifiesto). Vacío = la app no usa roles. */
  roles: roleList.default([]),
  /** Marca que se muestra en el login cuando el usuario llega desde esta app */
  brandColor: optionalString(z.string().regex(/^#[0-9a-fA-F]{6}$/, 'Color hexadecimal, ej. #0d9488')),
  logoUrl: optionalString(z.string().trim().refine((v) => { try { const u = new URL(v); return u.protocol === 'https:' || (u.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(u.hostname)); } catch { return false; } }, 'https:// (o http://localhost en desarrollo)')),
  tagline: z.string().trim().max(120).default(''),
  /** OIDC Back-Channel Logout: URL donde la app recibe el aviso de cierre de sesión */
  backchannelLogoutUri: optionalString(redirectUri),
  /** URL pública donde la app publica sus roles y permisos (bgyato-roles/v1). */
  rolesManifestUrl: optionalString(z.string().url('URL inválida').refine((u) => /^https?:\/\//.test(u), 'Debe ser http(s)')),
  defaultRole: z.string().trim().max(40).default(''),
  allowRegistration: z.boolean().default(false),
  enabled: z.boolean().default(true),
}).superRefine((a, ctx) => {
  const hasNativeRedirect = a.redirectUris.some((uri) => {
    const protocol = new URL(uri).protocol;
    return protocol !== 'http:' && protocol !== 'https:';
  });
  if (hasNativeRedirect && a.clientType !== 'public') {
    ctx.addIssue({
      code: 'custom',
      path: ['clientType'],
      message: 'Los redirect URI nativos requieren un cliente público con PKCE.',
    });
  }
  if (!a.rolesManifestUrl && a.roles.length && a.defaultRole && !a.roles.some((r) => r.key === a.defaultRole)) {
    ctx.addIssue({ code: 'custom', path: ['defaultRole'], message: 'Debe ser uno de los roles de la aplicación' });
  }
});

/** Valida que el rol asignado exista en la app (si la app declara sus roles). */
export function assertRoleForApp(app, role) {
  if (role && app.roles.length && !roleKeys(app).includes(role)) {
    const valid = app.roles.map((r) => (r.name && r.name !== r.key ? `${r.name} (${r.key})` : r.key)).join(', ');
    throw new HttpError(400, `"${role}" no es un rol de ${app.name}. Roles válidos: ${valid}`, { role: 'Rol no válido para esta aplicación' });
  }
}

export const roleSchema = z.string().trim().max(40).regex(/^[\w.:-]*$/, 'Solo letras, números, punto, guion y dos puntos');

const toApp = (row) => {
  const a = camelize(row, ['enabled', 'allowRegistration']);
  if (!a) return null;
  a.redirectUris = JSON.parse(a.redirectUris);
  a.postLogoutRedirectUris = JSON.parse(a.postLogoutRedirectUris);
  a.roles = JSON.parse(a.roles ?? '[]').map(normalizeRole);
  a.permissions = JSON.parse(a.permissions ?? '[]');
  return a;
};

/** Sin el hash del secreto. */
export const publicApp = ({ clientSecretHash, ...a }) => ({ ...a, hasSecret: Boolean(clientSecretHash) });

export const hashSecret = (s) => crypto.createHash('sha256').update(s).digest('hex');
export function verifySecret(secret, hash) {
  if (!secret || !hash) return false;
  return crypto.timingSafeEqual(Buffer.from(hashSecret(String(secret))), Buffer.from(hash));
}
const newSecret = () => crypto.randomBytes(32).toString('base64url');

function slug(name) {
  const base = name.normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 30) || 'app';
  return `${base}-${crypto.randomBytes(3).toString('hex')}`;
}

export const appsRepo = {
  list: () => db.prepare(`
    SELECT c.*, (SELECT COUNT(*) FROM user_app_access a WHERE a.app_id = c.id) AS users_count
    FROM oauth_clients c ORDER BY c.name`).all().map(toApp),
  get: (id) => toApp(db.prepare('SELECT * FROM oauth_clients WHERE id = ?').get(id)),
  getByClientId: (clientId) => toApp(db.prepare('SELECT * FROM oauth_clients WHERE client_id = ?').get(String(clientId ?? ''))),

  /** Devuelve `{ id, clientSecret }`. El secreto solo se muestra una vez. */
  create(data) {
    const now = Date.now();
    const secret = data.clientType === 'confidential' ? newSecret() : null;
    const r = db.prepare(`INSERT INTO oauth_clients
      (client_id, name, description, client_type, client_secret_hash, redirect_uris, post_logout_redirect_uris, home_url, access_mode, roles, default_role, allow_registration, enabled, roles_manifest_url, roles_source, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
      .run(slug(data.name), data.name, data.description, data.clientType, secret ? hashSecret(secret) : null,
        JSON.stringify(data.redirectUris), JSON.stringify(data.postLogoutRedirectUris), data.homeUrl ?? null,
        data.accessMode, JSON.stringify(data.rolesManifestUrl ? [] : data.roles ?? []), data.rolesManifestUrl ? '' : data.defaultRole,
        +data.allowRegistration, +data.enabled, data.rolesManifestUrl ?? null, data.rolesManifestUrl ? 'manifest' : 'manual', now, now);
    const id = Number(r.lastInsertRowid);
    appsRepo.setBranding(id, data);
    return { id, clientSecret: secret };
  },

  update(id, data) {
    const app = appsRepo.get(id);
    // Cambiar a confidencial requiere un secreto; a pública lo elimina
    let secretHash = app.clientSecretHash;
    let clientSecret = null;
    if (data.clientType === 'confidential' && !secretHash) {
      clientSecret = newSecret();
      secretHash = hashSecret(clientSecret);
    }
    if (data.clientType === 'public') secretHash = null;
    const fromManifest = Boolean(data.rolesManifestUrl);
    // Con manifiesto los roles los fija la sincronización; solo se elige el rol por defecto entre los existentes
    const roles = fromManifest ? app.roles : (data.roles ?? []);
    const defaultRole = fromManifest && data.defaultRole && !roles.some((r) => r.key === data.defaultRole) ? app.defaultRole : data.defaultRole;
    db.prepare(`UPDATE oauth_clients SET name = ?, description = ?, client_type = ?, client_secret_hash = ?, redirect_uris = ?,
      post_logout_redirect_uris = ?, home_url = ?, access_mode = ?, roles = ?, permissions = ?, default_role = ?, allow_registration = ?, enabled = ?,
      roles_manifest_url = ?, roles_source = ?, roles_sync_error = CASE WHEN ? THEN roles_sync_error ELSE NULL END, updated_at = ? WHERE id = ?`)
      .run(data.name, data.description, data.clientType, secretHash, JSON.stringify(data.redirectUris), JSON.stringify(data.postLogoutRedirectUris),
        data.homeUrl ?? null, data.accessMode, JSON.stringify(roles), JSON.stringify(fromManifest ? app.permissions : []), defaultRole,
        +data.allowRegistration, +data.enabled, data.rolesManifestUrl ?? null, fromManifest ? 'manifest' : 'manual', fromManifest ? 1 : 0, Date.now(), id);
    appsRepo.setBranding(id, data);
    return { clientSecret };
  },

  setBranding(id, data) {
    db.prepare('UPDATE oauth_clients SET brand_color = ?, logo_url = ?, tagline = ?, backchannel_logout_uri = ? WHERE id = ?')
      .run(data.brandColor ?? null, data.logoUrl ?? null, data.tagline ?? '', data.backchannelLogoutUri ?? null, id);
  },

  rotateSecret(id) {
    const secret = newSecret();
    db.prepare('UPDATE oauth_clients SET client_secret_hash = ?, updated_at = ? WHERE id = ?').run(hashSecret(secret), Date.now(), id);
    return secret;
  },

  remove: (id) => db.prepare('DELETE FROM oauth_clients WHERE id = ?').run(id),
  touch: (id) => db.prepare('UPDATE oauth_clients SET last_used_at = ? WHERE id = ?').run(Date.now(), id),

  // ---- Accesos usuario ↔ aplicación ----
  accessForApp: (appId) => db.prepare(`
    SELECT a.user_id, a.role, a.created_at, u.username, u.name, u.email, u.active
    FROM user_app_access a JOIN users u ON u.id = a.user_id WHERE a.app_id = ? ORDER BY u.username`).all(appId).map((r) => camelize(r, ['active'])),

  accessForUser: (userId) => db.prepare('SELECT app_id, role FROM user_app_access WHERE user_id = ?').all(userId).map((r) => camelize(r)),

  getAccess: (userId, appId) => camelize(db.prepare('SELECT * FROM user_app_access WHERE user_id = ? AND app_id = ?').get(userId, appId)),

  setAccess(userId, appId, role) {
    db.prepare(`INSERT INTO user_app_access (user_id, app_id, role, created_at) VALUES (?, ?, ?, ?)
      ON CONFLICT(user_id, app_id) DO UPDATE SET role = excluded.role`).run(userId, appId, role, Date.now());
  },

  removeAccess: (userId, appId) => db.prepare('DELETE FROM user_app_access WHERE user_id = ? AND app_id = ?').run(userId, appId),

  /** Reemplaza todos los accesos de un usuario. */
  replaceUserAccess(userId, entries) {
    db.prepare('DELETE FROM user_app_access WHERE user_id = ?').run(userId);
    const stmt = db.prepare('INSERT INTO user_app_access (user_id, app_id, role, created_at) VALUES (?, ?, ?, ?)');
    for (const e of entries) stmt.run(userId, e.appId, e.role, Date.now());
  },
};

/**
 * ¿Puede este usuario entrar a esta app y con qué roles?
 *   - superadmin: entra a todas, con rol "superadmin" (+ el rol asignado si lo hay)
 *   - asignación explícita > modo "todos los usuarios" > denegado
 * Devuelve { allowed, role (principal), roles (lista para el token) }.
 */
export function appAccess(user, app) {
  if (!user?.active || !app?.enabled) return { allowed: false };
  const explicit = appsRepo.getAccess(user.id, app.id);
  const assigned = explicit ? (explicit.role || app.defaultRole) : (app.accessMode === 'all' ? app.defaultRole : null);
  if (user.role === 'superadmin') {
    const roles = ['superadmin', ...(assigned && assigned !== 'superadmin' ? [assigned] : [])];
    return { allowed: true, role: 'superadmin', roles };
  }
  if (assigned === null) return { allowed: false };
  return { allowed: true, role: assigned, roles: assigned ? [assigned] : [] };
}

export function assertApp(id) {
  const app = appsRepo.get(id);
  if (!app) throw new HttpError(404, 'Aplicación no encontrada');
  return app;
}
