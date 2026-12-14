import { Router } from 'express';
import { z } from 'zod';
import { HttpError, parseId, validate } from '../../lib/http.js';
import { audit } from '../audit/audit.js';
import { issueSession, sessionInfo } from '../auth/auth.js';
import { devicesRepo, trustDays } from '../auth/devices.js';
import { accountChangeAlert, knownDevices } from '../auth/alerts.js';
import { backchannelLogout } from '../identity/backchannel.js';
import { resendChallenge, startChallenge, verifyChallenge } from '../auth/otp.js';
import { hasTotp, mfaRepo, recoveryCodesLeft } from '../auth/mfa.js';
import { otpauthUri } from '../auth/totp.js';
import { qrSvg } from '../../lib/qrsvg.js';
import { appSettings } from '../settings/settings.js';
import { emailSchema, hashPassword, passwordSchema, publicUser, usersRepo, verifyPassword } from './users.repo.js';

/** Gestión de la cuenta propia (cualquier rol). */
export const accountRouter = Router();

accountRouter.get('/', (req, res) => res.json(publicUser(req.account)));

accountRouter.put('/profile', (req, res) => {
  const data = validate(z.object({
    name: z.string().trim().max(80).default(''),
    email: emailSchema,
  }), req.body);
  const emailChanged = (data.email ?? null) !== (req.account.email ?? null);
  // Si cambia el correo, la verificación en dos pasos debe confirmarse de nuevo
  usersRepo.update(req.account.id, { ...data, ...(emailChanged ? { otpEnabled: false, emailVerified: false } : {}) });
  if (emailChanged && req.account.email) accountChangeAlert(req.account, 'email_changed', { req, to: req.account.email }); // aviso al correo ANTERIOR
  audit(req, 'account.profile', req.user, emailChanged ? `correo: ${data.email ?? '(ninguno)'}` : null);
  res.json(sessionInfo(usersRepo.get(req.account.id)));
});

accountRouter.put('/password', async (req, res) => {
  const { currentPassword, newPassword } = validate(z.object({
    currentPassword: z.string().min(1, 'Requerido'),
    newPassword: passwordSchema,
  }), req.body);
  if (!(await verifyPassword(currentPassword, req.account.passwordHash))) {
    throw new HttpError(400, 'La contraseña actual no es correcta', { currentPassword: 'Incorrecta' });
  }
  if (currentPassword === newPassword) throw new HttpError(400, 'La nueva contraseña debe ser distinta', { newPassword: 'Debe ser distinta a la actual' });
  if (newPassword.toLowerCase().includes(req.account.username.toLowerCase())) {
    throw new HttpError(400, 'La contraseña no puede contener tu usuario', { newPassword: 'No puede contener tu usuario' });
  }
  usersRepo.setPassword(req.account.id, await hashPassword(newPassword), false);
  const fresh = usersRepo.get(req.account.id);
  await issueSession(res, fresh); // las demás sesiones quedan invalidadas
  backchannelLogout(req.account.id, { reason: 'contraseña cambiada', actor: req });
  accountChangeAlert(fresh, 'password_changed', { req });
  audit(req, 'account.password');
  res.json(sessionInfo(fresh));
});

// ---- Confirmar el correo ----
// Las apps conectadas (OIDC) solo confían en un correo verificado: sin esto, una cuenta creada por un
// administrador o con el correo cambiado no tenía cómo confirmarlo sin activar la verificación en dos pasos.
accountRouter.post('/email/verify/start', async (req, res) => {
  if (!req.account.email) throw new HttpError(400, 'Primero agrega un correo a tu perfil');
  if (req.account.emailVerified) throw new HttpError(400, 'Tu correo ya está confirmado');
  res.json(await startChallenge({ user: req.account, email: req.account.email, purpose: 'verify_email' }));
});

accountRouter.post('/email/verify/resend', async (req, res) => {
  const { challengeId } = validate(z.object({ challengeId: z.string().min(10) }), req.body);
  res.json(await resendChallenge(challengeId, 'verify_email', usersRepo.get));
});

accountRouter.post('/email/verify/confirm', (req, res) => {
  const { challengeId, code } = validate(z.object({
    challengeId: z.string().min(10),
    code: z.string().trim().regex(/^\d{6}$/, 'El código tiene 6 dígitos'),
  }), req.body);
  const { userId, email } = verifyChallenge(challengeId, code, 'verify_email');
  if (userId !== req.account.id) throw new HttpError(400, 'Código no válido para esta cuenta');
  // Si el correo cambió mientras tanto, el código confirmaba el anterior
  if (email !== req.account.email) throw new HttpError(400, 'El correo cambió: pide un código nuevo');
  usersRepo.update(req.account.id, { emailVerified: true });
  audit(req, 'account.email_verified');
  res.json(sessionInfo(usersRepo.get(req.account.id)));
});

// ---- Verificación en dos pasos por correo ----
accountRouter.post('/otp/start', async (req, res) => {
  if (!req.account.email) throw new HttpError(400, 'Primero agrega un correo a tu perfil');
  res.json(await startChallenge({ user: req.account, email: req.account.email, purpose: 'enable_otp' }));
});

accountRouter.post('/otp/resend', async (req, res) => {
  const { challengeId } = validate(z.object({ challengeId: z.string().min(10) }), req.body);
  res.json(await resendChallenge(challengeId, 'enable_otp', usersRepo.get));
});

accountRouter.post('/otp/confirm', (req, res) => {
  const { challengeId, code } = validate(z.object({
    challengeId: z.string().min(10),
    code: z.string().trim().regex(/^\d{6}$/, 'El código tiene 6 dígitos'),
  }), req.body);
  const { userId } = verifyChallenge(challengeId, code, 'enable_otp');
  if (userId !== req.account.id) throw new HttpError(400, 'Código no válido para esta cuenta');
  // El código llegó al buzón: el correo queda verificado
  usersRepo.update(req.account.id, { otpEnabled: true, emailVerified: true });
  audit(req, 'account.otp_enabled');
  res.json(sessionInfo(usersRepo.get(req.account.id)));
});

accountRouter.post('/otp/disable', async (req, res) => {
  const { password } = validate(z.object({ password: z.string().min(1, 'Requerido') }), req.body);
  if (!(await verifyPassword(password, req.account.passwordHash))) throw new HttpError(400, 'Contraseña incorrecta', { password: 'Incorrecta' });
  usersRepo.update(req.account.id, { otpEnabled: false });
  accountChangeAlert(req.account, 'otp_disabled', { req });
  audit(req, 'account.otp_disabled');
  res.json(sessionInfo(usersRepo.get(req.account.id)));
});

// ---- App autenticadora (TOTP) ----
async function checkPassword(req, password) {
  if (!(await verifyPassword(password, req.account.passwordHash))) {
    throw new HttpError(400, 'Contraseña incorrecta', { password: 'Incorrecta' });
  }
}
const passwordBody = z.object({ password: z.string().min(1, 'Requerido') });

accountRouter.get('/totp', (req, res) => {
  res.json({
    enabled: hasTotp(req.account),
    enabledAt: req.account.totpEnabledAt ?? null,
    recoveryCodesLeft: hasTotp(req.account) ? recoveryCodesLeft(req.account.id) : 0,
  });
});

/** Paso 1: genera el secreto y el QR. Pide la contraseña para que una sesión robada no pueda enrolar otro teléfono. */
accountRouter.post('/totp/setup', async (req, res) => {
  const { password } = validate(passwordBody, req.body);
  await checkPassword(req, password);
  if (hasTotp(req.account)) throw new HttpError(400, 'La app autenticadora ya está activa. Desactívala primero para cambiar de teléfono.');
  const secret = mfaRepo.startSetup(req.account.id);
  const uri = otpauthUri({ issuer: appSettings.name(), account: req.account.email || req.account.username, secret });
  res.json({ secret, otpauthUri: uri, qrSvg: qrSvg(uri) });
});

/** Paso 2: el primer código confirma que el teléfono quedó bien configurado. */
accountRouter.post('/totp/confirm', (req, res) => {
  const { code } = validate(z.object({ code: z.string().trim().regex(/^\d{6}$/, 'El código tiene 6 dígitos') }), req.body);
  const recoveryCodes = mfaRepo.confirmSetup(req.account, code);
  const fresh = usersRepo.get(req.account.id);
  accountChangeAlert(fresh, 'totp_enabled', { req });
  audit(req, 'account.totp_enabled');
  res.json({ session: sessionInfo(fresh), recoveryCodes });
});

accountRouter.post('/totp/disable', async (req, res) => {
  const { password } = validate(passwordBody, req.body);
  await checkPassword(req, password);
  if (!hasTotp(req.account)) throw new HttpError(400, 'La app autenticadora no está activa');
  mfaRepo.disable(req.account.id);
  accountChangeAlert(req.account, 'totp_disabled', { req });
  audit(req, 'account.totp_disabled');
  res.json(sessionInfo(usersRepo.get(req.account.id)));
});

/** Códigos nuevos: los anteriores dejan de servir. */
accountRouter.post('/totp/recovery-codes', async (req, res) => {
  const { password } = validate(passwordBody, req.body);
  await checkPassword(req, password);
  if (!hasTotp(req.account)) throw new HttpError(400, 'La app autenticadora no está activa');
  const recoveryCodes = mfaRepo.regenerateRecoveryCodes(req.account.id);
  audit(req, 'account.recovery_codes_regenerated');
  res.json({ recoveryCodes });
});

accountRouter.post('/sessions/revoke', async (req, res) => {
  usersRepo.revokeSessions(req.account.id);
  await issueSession(res, usersRepo.get(req.account.id)); // mantiene la sesión actual
  backchannelLogout(req.account.id, { reason: 'el usuario cerró sus sesiones', actor: req });
  audit(req, 'account.sessions_revoked');
  res.json({ ok: true });
});

// ---- Dispositivos de confianza ----
accountRouter.get('/devices', (req, res) => {
  res.json({ trustDays: trustDays(), devices: devicesRepo.list(req.account.id, req) });
});

accountRouter.delete('/devices/:id', (req, res) => {
  if (!devicesRepo.remove(req.account.id, parseId(req.params.id))) throw new HttpError(404, 'Dispositivo no encontrado');
  audit(req, 'account.device_revoked');
  res.json({ trustDays: trustDays(), devices: devicesRepo.list(req.account.id, req) });
});

accountRouter.delete('/devices', (req, res) => {
  const n = devicesRepo.removeAll(req.account.id);
  audit(req, 'account.device_revoked', null, `${n} dispositivo(s)`);
  res.json({ trustDays: trustDays(), devices: [] });
});

// ---- Dispositivos donde se ha iniciado sesión ----
accountRouter.get('/known-devices', (req, res) => res.json(knownDevices.list(req.account.id, req)));

accountRouter.delete('/known-devices/:id', (req, res) => {
  if (!knownDevices.remove(req.account.id, parseId(req.params.id))) throw new HttpError(404, 'Dispositivo no encontrado');
  res.json(knownDevices.list(req.account.id, req));
});
