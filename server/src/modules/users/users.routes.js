import { Router } from 'express';
import { z } from 'zod';
import { HttpError, notFound, parseId, validate } from '../../lib/http.js';
import { audit } from '../audit/audit.js';
import { devicesRepo } from '../auth/devices.js';
import { accountChangeAlert } from '../auth/alerts.js';
import { hasTotp, mfaRepo } from '../auth/mfa.js';
import { backchannelLogout } from '../identity/backchannel.js';
import { appsRepo, assertRoleForApp, roleSchema } from '../identity/apps.repo.js';
import { emailSchema, hashPassword, passwordSchema, publicUser, usernameSchema, usersRepo } from './users.repo.js';

/** Administración de usuarios (solo superadmin). */
export const usersRouter = Router();

const role = z.enum(['superadmin', 'user']);

/** Accesos a aplicaciones: [{ appId, role }] */
const appsAccess = z.array(z.object({ appId: z.number().int().positive(), role: roleSchema.default('') })).optional();

const withApps = (u) => ({ ...publicUser(u), apps: appsRepo.accessForUser(u.id) });

function validateApps(apps) {
  if (!apps) return;
  const byId = new Map(appsRepo.list().map((a) => [a.id, a]));
  for (const e of apps) if (byId.has(e.appId)) assertRoleForApp(byId.get(e.appId), e.role);
}

function saveApps(userId, apps) {
  if (!apps) return;
  const byId = new Map(appsRepo.list().map((a) => [a.id, a]));
  const entries = apps.filter((a) => byId.has(a.appId));
  for (const e of entries) assertRoleForApp(byId.get(e.appId), e.role);
  appsRepo.replaceUserAccess(userId, entries);
}

const createSchema = z.object({
  username: usernameSchema,
  name: z.string().trim().max(80).default(''),
  email: emailSchema,
  role: role.default('user'),
  password: passwordSchema,
  mustChangePassword: z.boolean().default(true),
  otpEnabled: z.boolean().default(false),
  apps: appsAccess,
});

const updateSchema = z.object({
  name: z.string().trim().max(80).default(''),
  email: emailSchema,
  role,
  active: z.boolean(),
  otpEnabled: z.boolean(),
  apps: appsAccess,
});

function getOr404(id) {
  const user = usersRepo.get(id);
  if (!user) throw notFound('Usuario');
  return user;
}

usersRouter.get('/', (_req, res) => res.json(usersRepo.list().map(withApps)));

usersRouter.post('/', async (req, res) => {
  const data = validate(createSchema, req.body);
  if (data.otpEnabled && !data.email) throw new HttpError(400, 'Hay campos con errores', { email: 'Requerido para la verificación por correo' });
  const { password, apps, ...rest } = data;
  validateApps(apps);
  const id = usersRepo.create({ ...rest, passwordHash: await hashPassword(password) });
  saveApps(id, apps);
  audit(req, 'user.create', data.username, `rol: ${data.role}`);
  res.status(201).json(withApps(usersRepo.get(id)));
});

usersRouter.put('/:id', (req, res) => {
  const id = parseId(req.params.id);
  const target = getOr404(id);
  const data = validate(updateSchema, req.body);
  if (data.otpEnabled && !data.email) throw new HttpError(400, 'Hay campos con errores', { email: 'Requerido para la verificación por correo' });

  const losesAdmin = target.role === 'superadmin' && target.active && (data.role !== 'superadmin' || !data.active);
  if (losesAdmin && usersRepo.countActiveAdmins() <= 1) throw new HttpError(400, 'Debe quedar al menos un superadministrador activo');
  if (id === req.account.id && !data.active) throw new HttpError(400, 'No puedes desactivar tu propio usuario');

  const { apps, ...fields } = data;
  validateApps(apps);
  const accessBefore = new Map(appsRepo.accessForUser(id).map((a) => [a.appId, a.role]));
  const emailChanged = (fields.email ?? null) !== (target.email ?? null);
  usersRepo.update(id, { ...fields, ...(emailChanged ? { emailVerified: false } : {}) });
  saveApps(id, apps);
  if (!data.active || data.role !== target.role) {
    usersRepo.revokeSessions(id);
    backchannelLogout(id, { reason: !data.active ? 'usuario desactivado' : 'cambio de tipo de usuario', actor: req });
  } else if (apps) {
    // Apps a las que se le quitó el acceso o se le cambió el rol: cerrar su sesión allí
    const after = new Map(apps.map((a) => [a.appId, a.role]));
    for (const [appId, role] of accessBefore) {
      if (!after.has(appId) || after.get(appId) !== role) backchannelLogout(id, { appId, reason: after.has(appId) ? 'cambio de rol' : 'acceso retirado', actor: req });
    }
  }
  if (!data.active) devicesRepo.removeAll(id);
  audit(req, 'user.update', target.username, `rol: ${data.role}, ${data.active ? 'activo' : 'inactivo'}`);
  res.json(withApps(usersRepo.get(id)));
});

usersRouter.post('/:id/reset-password', async (req, res) => {
  const id = parseId(req.params.id);
  const target = getOr404(id);
  const { password, mustChangePassword } = validate(z.object({
    password: passwordSchema,
    mustChangePassword: z.boolean().default(true),
  }), req.body);
  usersRepo.setPassword(id, await hashPassword(password), mustChangePassword);
  backchannelLogout(id, { reason: 'contraseña restablecida por un administrador', actor: req });
  accountChangeAlert(target, 'password_reset_admin');
  audit(req, 'user.password_reset', target.username);
  res.json(withApps(usersRepo.get(id)));
});

/** Para quien perdió el teléfono y sus códigos de recuperación. */
usersRouter.post('/:id/totp/reset', (req, res) => {
  const target = getOr404(parseId(req.params.id));
  if (!hasTotp(target)) throw new HttpError(400, 'Este usuario no tiene app autenticadora');
  mfaRepo.disable(target.id);
  accountChangeAlert(target, 'totp_reset_admin');
  audit(req, 'user.totp_reset', target.username);
  res.json(withApps(usersRepo.get(target.id)));
});

usersRouter.post('/:id/revoke-sessions', (req, res) => {
  const target = getOr404(parseId(req.params.id));
  usersRepo.revokeSessions(target.id);
  backchannelLogout(target.id, { reason: 'un administrador cerró sus sesiones', actor: req });
  const devices = devicesRepo.removeAll(target.id);
  audit(req, 'user.sessions_revoked', target.username, devices ? `y ${devices} dispositivo(s) de confianza` : null);
  res.json({ ok: true });
});

usersRouter.delete('/:id', (req, res) => {
  const id = parseId(req.params.id);
  const target = getOr404(id);
  if (id === req.account.id) throw new HttpError(400, 'No puedes eliminar tu propio usuario');
  if (target.role === 'superadmin' && target.active && usersRepo.countActiveAdmins() <= 1) {
    throw new HttpError(400, 'Debe quedar al menos un superadministrador activo');
  }
  backchannelLogout(id, { reason: 'usuario eliminado', actor: req }); // consulta sus apps antes de borrar
  usersRepo.remove(id);
  audit(req, 'user.delete', target.username);
  res.status(204).end();
});
