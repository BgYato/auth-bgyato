import { z } from 'zod';
import { db } from '../../db/index.js';
import { HttpError } from '../../lib/http.js';
import { logger } from '../../lib/logger.js';
import { appsRepo } from './apps.repo.js';

/**
 * Sincroniza los roles y permisos que una aplicación publica en su manifiesto:
 *
 *   GET <roles_manifest_url> →
 *   {
 *     "schema": "bgyato-roles/v1",
 *     "defaultRole": "viewer",
 *     "permissions": [{ "key": "services.manage", "group": "Servicios", "name": "Gestionar servicios", "description": "…" }],
 *     "roles": [{ "key": "admin", "name": "Administrador", "description": "…", "permissions": ["services.manage", …] }]
 *   }
 *
 * La app es la dueña de sus roles: en auth-bgyato quedan de solo lectura.
 */
const log = logger('roles');
const MAX_BYTES = 256 * 1024;
const key = z.string().trim().min(1).max(60).regex(/^[\w.:-]+$/, 'clave inválida');

const manifestSchema = z.object({
  schema: z.string().optional(),
  app: z.string().optional(),
  defaultRole: z.string().nullable().optional(),
  permissions: z.array(z.object({
    key,
    name: z.string().trim().min(1).max(80),
    description: z.string().trim().max(300).default(''),
    group: z.string().trim().max(40).default('General'),
  })).max(200).default([]),
  roles: z.array(z.object({
    key,
    name: z.string().trim().min(1).max(60),
    description: z.string().trim().max(300).default(''),
    permissions: z.array(key).max(200).default([]),
  })).min(1, 'El manifiesto no define roles').max(30),
}).superRefine((m, ctx) => {
  const roleKeys = new Set();
  for (const r of m.roles) {
    if (roleKeys.has(r.key)) ctx.addIssue({ code: 'custom', message: `Rol duplicado: ${r.key}` });
    roleKeys.add(r.key);
  }
  if (m.permissions.length) {
    const known = new Set(m.permissions.map((p) => p.key));
    for (const r of m.roles) for (const p of r.permissions) {
      if (!known.has(p)) ctx.addIssue({ code: 'custom', message: `El rol "${r.key}" usa el permiso desconocido "${p}"` });
    }
  }
  if (m.defaultRole && !roleKeys.has(m.defaultRole)) ctx.addIssue({ code: 'custom', message: `defaultRole "${m.defaultRole}" no es un rol del manifiesto` });
});

async function fetchManifest(url) {
  let res;
  try {
    res = await fetch(url, {
      headers: { Accept: 'application/json', 'User-Agent': 'auth-bgyato (sincronización de roles)' },
      redirect: 'error',
      signal: AbortSignal.timeout(8000),
    });
  } catch (err) {
    throw new Error(err.name === 'TimeoutError' ? 'la app no respondió a tiempo' : `no se pudo conectar (${err.cause?.code || err.message})`);
  }
  if (!res.ok) throw new Error(`la app respondió HTTP ${res.status}`);
  if (!/json/i.test(res.headers.get('content-type') ?? '')) {
    throw new Error('esa URL no devuelve JSON (¿la ruta es correcta? suele ser /api/auth/roles-manifest)');
  }
  const text = await res.text();
  if (text.length > MAX_BYTES) throw new Error('el manifiesto es demasiado grande');
  let json;
  try {
    json = JSON.parse(text);
  } catch {
    throw new Error('la respuesta no es JSON válido');
  }
  const parsed = manifestSchema.safeParse(json);
  if (!parsed.success) throw new Error(`manifiesto inválido: ${parsed.error.issues.map((i) => i.message).slice(0, 3).join('; ')}`);
  return parsed.data;
}

/** Descarga, valida y guarda los roles de una app. Lanza HttpError 502 si falla. */
export async function syncRoles(app) {
  if (!app.rolesManifestUrl) throw new HttpError(400, 'La aplicación no tiene URL de manifiesto de roles');
  try {
    const m = await fetchManifest(app.rolesManifestUrl);
    const keys = new Set(m.roles.map((r) => r.key));
    const defaultRole = m.defaultRole ?? (keys.has(app.defaultRole) ? app.defaultRole : '');
    db.prepare(`UPDATE oauth_clients SET roles = ?, permissions = ?, default_role = ?, roles_source = 'manifest',
      roles_synced_at = ?, roles_sync_error = NULL, updated_at = ? WHERE id = ?`)
      .run(JSON.stringify(m.roles), JSON.stringify(m.permissions), defaultRole, Date.now(), Date.now(), app.id);
    // Accesos asignados con un rol que la app ya no define
    const orphans = appsRepo.accessForApp(app.id).filter((a) => a.role && !keys.has(a.role));
    log.info(`Roles de "${app.name}" sincronizados: ${m.roles.length} roles, ${m.permissions.length} permisos`);
    return { roles: m.roles.length, permissions: m.permissions.length, orphans: orphans.map((o) => ({ username: o.username, role: o.role })) };
  } catch (err) {
    db.prepare('UPDATE oauth_clients SET roles_sync_error = ? WHERE id = ?').run(String(err.message).slice(0, 300), app.id);
    log.warn(`No se pudieron sincronizar los roles de "${app.name}": ${err.message}`);
    throw new HttpError(502, `No se pudieron sincronizar los roles: ${err.message}`);
  }
}

/** Sincroniza todas las apps con manifiesto (mantenimiento diario). Nunca lanza. */
export async function syncAllRoles() {
  for (const app of appsRepo.list().filter((a) => a.enabled && a.rolesManifestUrl)) {
    await syncRoles(app).catch(() => {});
  }
}

/** Resincroniza en segundo plano si la última sincronización tiene más de `maxAgeMs`. Nunca lanza ni bloquea. */
const inFlight = new Set();
export function syncIfStale(app, maxAgeMs) {
  if (!app?.rolesManifestUrl || !app.enabled || inFlight.has(app.id)) return;
  if (app.rolesSyncedAt && Date.now() - app.rolesSyncedAt < maxAgeMs) return;
  inFlight.add(app.id);
  syncRoles(app).catch(() => {}).finally(() => inFlight.delete(app.id));
}
