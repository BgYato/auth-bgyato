import { Router } from 'express';
import { z } from 'zod';
import { HttpError, parseId, validate } from '../../lib/http.js';
import { audit } from '../audit/audit.js';
import { appSettings } from '../settings/settings.js';
import { usersRepo } from '../users/users.repo.js';
import { appAccess, appSchema, appsRepo, assertApp, assertRoleForApp, publicApp, roleSchema } from './apps.repo.js';
import { syncIfStale, syncRoles } from './roles-sync.js';
import { backchannelLogout } from './backchannel.js';

/** Intenta sincronizar roles tras guardar; devuelve el error (si hubo) sin fallar la petición. */
async function trySync(app) {
  if (!app.rolesManifestUrl) return { syncError: null };
  try {
    return { sync: await syncRoles(app), syncError: null };
  } catch (err) {
    return { syncError: err.message };
  }
}

/** Datos que necesita la otra app para integrarse. */
const integration = (app) => {
  const iss = appSettings.publicUrl();
  return {
    issuer: iss,
    discoveryUrl: `${iss}/.well-known/openid-configuration`,
    clientId: app.clientId,
    redirectUri: app.redirectUris[0] ?? null,
  };
};

// ---------------- Portal: apps del usuario actual (cualquier rol) ----------------
export const myAppsRouter = Router();

myAppsRouter.get('/', (req, res) => {
  const apps = appsRepo.list()
    .map((app) => ({ app, access: appAccess(req.account, app) }))
    .filter(({ access }) => access.allowed)
    .map(({ app, access }) => ({
      id: app.id, name: app.name, description: app.description, homeUrl: app.homeUrl, role: access.role, brandColor: app.brandColor ?? null,
      roles: access.roles.map((k) => (k === 'superadmin' ? 'Superadministrador' : app.roles.find((r) => r.key === k)?.name ?? k)),
    }));
  res.json(apps);
});

// ---------------- Administración (solo admin) ----------------
export const appsRouter = Router();

appsRouter.get('/', (_req, res) => {
  const apps = appsRepo.list();
  for (const a of apps) syncIfStale(a, 5 * 60_000);
  res.json(apps.map(publicApp));
});

appsRouter.get('/:id', (req, res) => {
  const app = assertApp(parseId(req.params.id));
  res.json({ ...publicApp(app), integration: integration(app), access: appsRepo.accessForApp(app.id) });
});

appsRouter.post('/', async (req, res) => {
  const data = validate(appSchema, req.body);
  const { id, clientSecret } = appsRepo.create(data);
  const sync = await trySync(appsRepo.get(id));
  const app = appsRepo.get(id);
  audit(req, 'app.create', app.name, app.clientId);
  res.status(201).json({ ...publicApp(app), integration: integration(app), clientSecret, ...sync });
});

appsRouter.put('/:id', async (req, res) => {
  const id = parseId(req.params.id);
  assertApp(id);
  const data = validate(appSchema, req.body);
  const { clientSecret } = appsRepo.update(id, data);
  const sync = await trySync(appsRepo.get(id));
  const app = appsRepo.get(id);
  audit(req, 'app.update', app.name);
  res.json({ ...publicApp(app), integration: integration(app), clientSecret, ...sync });
});

appsRouter.post('/:id/rotate-secret', (req, res) => {
  const app = assertApp(parseId(req.params.id));
  if (app.clientType !== 'confidential') throw new HttpError(400, 'Las aplicaciones públicas no usan secreto');
  const clientSecret = appsRepo.rotateSecret(app.id);
  audit(req, 'app.secret_rotated', app.name);
  res.json({ clientSecret });
});

appsRouter.delete('/:id', (req, res) => {
  const app = assertApp(parseId(req.params.id));
  appsRepo.remove(app.id);
  audit(req, 'app.delete', app.name);
  res.status(204).end();
});

appsRouter.post('/:id/roles/sync', async (req, res) => {
  const app = assertApp(parseId(req.params.id));
  const result = await syncRoles(app);
  audit(req, 'app.roles_synced', app.name, `${result.roles} roles, ${result.permissions} permisos`);
  res.json({ ...publicApp(appsRepo.get(app.id)), result });
});

appsRouter.put('/:id/access/:userId', (req, res) => {
  const app = assertApp(parseId(req.params.id));
  const user = usersRepo.get(parseId(req.params.userId));
  if (!user) throw new HttpError(404, 'Usuario no encontrado');
  const { role } = validate(z.object({ role: roleSchema.default('') }), req.body ?? {});
  assertRoleForApp(app, role);
  const before = appsRepo.getAccess(user.id, app.id);
  appsRepo.setAccess(user.id, app.id, role);
  if (before && before.role !== role) backchannelLogout(user.id, { appId: app.id, reason: 'cambio de rol', actor: req });
  audit(req, 'app.access_granted', app.name, `${user.username}${role ? ` (${role})` : ''}`);
  res.json(appsRepo.accessForApp(app.id));
});

appsRouter.delete('/:id/access/:userId', (req, res) => {
  const app = assertApp(parseId(req.params.id));
  const user = usersRepo.get(parseId(req.params.userId));
  if (!user) throw new HttpError(404, 'Usuario no encontrado');
  appsRepo.removeAccess(user.id, app.id);
  backchannelLogout(user.id, { appId: app.id, reason: 'acceso retirado', actor: req });
  audit(req, 'app.access_revoked', app.name, user.username);
  res.json(appsRepo.accessForApp(app.id));
});
