import { Router } from 'express';
import { SignJWT, jwtVerify } from 'jose';
import { z } from 'zod';
import { config } from '../../config.js';
import { HttpError, clientIp, validate } from '../../lib/http.js';
import { audit } from '../audit/audit.js';
import { appAccess, appsRepo } from '../identity/apps.repo.js';
import { appSettings } from '../settings/settings.js';
import {
  emailSchema, fakeVerify, hashPassword, passwordSchema, publicUser, usernameSchema, usersRepo, verifyPassword,
} from '../users/users.repo.js';
import { isTrustedDevice, trustDays, trustDevice } from './devices.js';
import { accountChangeAlert, clearFailedLogins, recordFailedLogin, trackLoginDevice } from './alerts.js';
import { backchannelLogout } from '../identity/backchannel.js';
import { resendChallenge, startChallenge, verifyChallenge } from './otp.js';
import { hasTotp, issueMfaToken, mfaRepo, readMfaToken } from './mfa.js';

const COOKIE_NAME = config.sessionCookie;
const secret = new TextEncoder().encode(config.jwtSecret);

// ---------------- Limitador de intentos (memoria, por IP y acción) ----------------
const attempts = new Map();
const MAX_ATTEMPTS = 5;
const WINDOW_MS = 15 * 60 * 1000;

function checkRateLimit(key) {
  const entry = attempts.get(key);
  if (entry && entry.resetAt > Date.now() && entry.count >= MAX_ATTEMPTS) {
    throw new HttpError(429, 'Demasiados intentos. Intenta de nuevo en 15 minutos.');
  }
}

function registerFailure(key) {
  const now = Date.now();
  const entry = attempts.get(key);
  if (!entry || entry.resetAt < now) attempts.set(key, { count: 1, resetAt: now + WINDOW_MS });
  else entry.count++;
}

// ---------------- Sesión ----------------
// "lax": la cookie viaja al volver desde una app (flujo OIDC) pero no en POST de otros sitios
const cookieOptions = (hours) => ({
  httpOnly: true,
  secure: config.cookieSecure,
  sameSite: 'lax',
  path: '/',
  ...(hours ? { maxAge: hours * 3600 * 1000 } : {}),
});

/** Emite la cookie de sesión. `ver` permite invalidar todas las sesiones del usuario. */
export async function issueSession(res, user) {
  const hours = appSettings.sessionHours();
  const token = await new SignJWT({ ver: user.sessionVersion })
    .setSubject(String(user.id))
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuedAt()
    .setExpirationTime(`${hours}h`)
    .sign(secret);
  res.cookie(COOKIE_NAME, token, cookieOptions(hours));
}

/** Usuario de la sesión actual (o null). `authTime` = momento del inicio de sesión. */
export async function getSessionUser(req) {
  const token = req.cookies?.[COOKIE_NAME];
  if (!token) return null;
  try {
    const { payload } = await jwtVerify(token, secret);
    if (payload.purpose || payload.aud) return null; // solo tokens de sesión, nunca otros JWT
    const user = usersRepo.get(Number(payload.sub));
    if (!user || !user.active || user.sessionVersion !== payload.ver) return null;
    return { user, authTime: payload.iat };
  } catch {
    return null;
  }
}

export function clearSession(res) {
  res.clearCookie(COOKIE_NAME, cookieOptions());
}

export async function requireAuth(req, _res, next) {
  const session = await getSessionUser(req);
  if (!session) return next(new HttpError(401, 'Sesión inválida o expirada'));
  req.account = session.user;
  req.user = session.user.username;
  req.role = session.user.role;
  next();
}

export const requireSuperadmin = (req, _res, next) =>
  next(req.role === 'superadmin' ? undefined : new HttpError(403, 'Requiere rol de superadministrador'));

/** Si el usuario debe cambiar su contraseña, solo puede usar /account. */
export function accessGuard(req, _res, next) {
  const ownAccount = req.path.startsWith('/account') || req.path === '/apps/mine';
  if (req.account.mustChangePassword && !ownAccount) {
    return next(new HttpError(403, 'Debes cambiar tu contraseña antes de continuar'));
  }
  next();
}

export function sessionInfo(user) {
  return {
    ...publicUser(user),
    user: user.username,
    appName: appSettings.name(),
    timezone: config.timezone,
    publicUrl: appSettings.publicUrl(),
  };
}

/** Alternativa a la app autenticadora: código al correo, si es un correo confirmado. */
const emailFallback = (user) => !config.disableOtp && Boolean(user.email) && Boolean(user.emailVerified);

const needsOtp = (user) => !config.disableOtp && Boolean(user.email) && (user.otpEnabled || appSettings.requireOtp());

async function completeLogin(req, res, user, how = null) {
  usersRepo.touchLogin(user.id);
  clearFailedLogins(user.id);
  trackLoginDevice(req, res, user);
  await issueSession(res, user);
  req.user = user.username;
  audit(req, 'auth.login', null, how);
  res.json(sessionInfo(user));
}

/** App desde la que se inició el flujo (si el login viene de /oauth/authorize). */
function appFromContinue(cont) {
  if (typeof cont !== 'string' || !cont.startsWith('/oauth/authorize?')) return null;
  const clientId = new URLSearchParams(cont.split('?')[1]).get('client_id');
  const app = appsRepo.getByClientId(clientId);
  return app?.enabled ? app : null;
}

// ---------------- Rutas públicas ----------------
export const authRouter = Router();

authRouter.get('/info', (req, res) => {
  const app = req.query.client_id ? appsRepo.getByClientId(req.query.client_id) : null;
  res.json({
    appName: appSettings.name(),
    continueTo: app?.enabled ? app.name : null,
    // Marca de la app de origen para personalizar el login
    brand: app?.enabled ? { name: app.name, color: app.brandColor ?? null, logoUrl: app.logoUrl ?? null, tagline: app.tagline || null } : null,
    registrationEnabled: appSettings.registrationEnabled(),
  });
});

authRouter.post('/login', async (req, res) => {
  const key = `login:${clientIp(req)}`;
  checkRateLimit(key);
  const { username = '', password = '' } = req.body ?? {};
  const user = usersRepo.findForLogin(String(username).trim());
  const ok = user && user.active ? await verifyPassword(password, user.passwordHash) : await fakeVerify(password);
  if (!ok) {
    registerFailure(key);
    if (user?.active) recordFailedLogin(user, req);
    audit(req, 'auth.login_failed', String(username).slice(0, 80));
    throw new HttpError(401, 'Usuario o contraseña incorrectos');
  }
  attempts.delete(key);

  // La app autenticadora tiene prioridad sobre el código por correo.
  if (hasTotp(user)) {
    if (isTrustedDevice(req, user)) return completeLogin(req, res, user, 'dispositivo de confianza');
    audit(req, 'auth.mfa_required', user.username);
    return res.json({
      mfaRequired: true, method: 'totp', mfaToken: await issueMfaToken(user), emailFallback: emailFallback(user), trustDays: trustDays(),
    });
  }

  if (needsOtp(user)) {
    if (isTrustedDevice(req, user)) return completeLogin(req, res, user, 'dispositivo de confianza');
    const challenge = await startChallenge({ user, email: user.email, purpose: 'login' });
    audit(req, 'auth.otp_sent', user.username);
    return res.json({ otpRequired: true, ...challenge, trustDays: trustDays() });
  }
  await completeLogin(req, res, user);
});

const codeSchema = z.object({
  challengeId: z.string().min(10),
  code: z.string().trim().regex(/^\d{6}$/, 'El código tiene 6 dígitos'),
});

authRouter.post('/otp/verify', async (req, res) => {
  const key = `otp:${clientIp(req)}`;
  checkRateLimit(key);
  const { challengeId, code, trustDevice: trust } = validate(codeSchema.extend({ trustDevice: z.boolean().default(false) }), req.body);
  let result;
  try {
    result = verifyChallenge(challengeId, code, 'login');
  } catch (err) {
    registerFailure(key);
    audit(req, 'auth.otp_failed', null, err.message);
    throw err;
  }
  const user = usersRepo.get(result.userId);
  if (!user?.active) throw new HttpError(401, 'Usuario inactivo');
  if (!user.emailVerified) usersRepo.update(user.id, { emailVerified: true }); // el código llegó a su buzón
  attempts.delete(key);
  if (trust && trustDevice(req, res, user)) audit(req, 'auth.device_trusted', user.username, `${trustDays()} días`);
  await completeLogin(req, res, user, 'con verificación por correo');
});

authRouter.post('/otp/resend', async (req, res) => {
  const { challengeId } = validate(z.object({ challengeId: z.string().min(10) }), req.body);
  res.json(await resendChallenge(challengeId, 'login', usersRepo.get));
});

// ---------------- App autenticadora (TOTP) ----------------
authRouter.post('/mfa/verify', async (req, res) => {
  const ipKey = `mfa:${clientIp(req)}`;
  checkRateLimit(ipKey);
  const data = validate(z.object({
    mfaToken: z.string().min(10),
    code: z.string().trim().min(6, 'Escribe el código').max(32),
    trustDevice: z.boolean().default(false),
  }), req.body);
  const user = await readMfaToken(data.mfaToken, usersRepo.get);
  if (!hasTotp(user)) throw new HttpError(400, 'La verificación venció. Vuelve a iniciar sesión.');
  // También por cuenta: adivinar el código desde muchas IPs no da más intentos.
  const userKey = `mfa-user:${user.id}`;
  checkRateLimit(userKey);

  const method = mfaRepo.verify(user, data.code);
  if (!method) {
    registerFailure(ipKey);
    registerFailure(userKey);
    recordFailedLogin(user, req);
    audit(req, 'auth.mfa_failed', user.username);
    throw new HttpError(400, 'Código incorrecto', { code: 'Código incorrecto' });
  }
  attempts.delete(ipKey);
  attempts.delete(userKey);
  if (method === 'recovery') accountChangeAlert(user, 'recovery_code_used', { req });
  if (data.trustDevice && trustDevice(req, res, user)) audit(req, 'auth.device_trusted', user.username, `${trustDays()} días`);
  await completeLogin(req, res, user, method === 'recovery' ? 'con código de recuperación' : 'con app autenticadora');
});

/** Sin el teléfono a mano: código al correo confirmado, por el flujo de /otp/verify. */
authRouter.post('/mfa/email', async (req, res) => {
  const key = `mfa-email:${clientIp(req)}`;
  checkRateLimit(key);
  registerFailure(key); // antispam: cuenta cada envío
  const { mfaToken } = validate(z.object({ mfaToken: z.string().min(10) }), req.body);
  const user = await readMfaToken(mfaToken, usersRepo.get);
  if (!emailFallback(user)) throw new HttpError(400, 'Tu cuenta no tiene un correo confirmado para recibir el código');
  const challenge = await startChallenge({ user, email: user.email, purpose: 'login' });
  audit(req, 'auth.otp_sent', user.username, 'alternativa a la app autenticadora');
  res.json({ otpRequired: true, ...challenge, trustDays: trustDays() });
});

// ---------------- Registro público ----------------
const registerSchema = z.object({
  name: z.string().trim().min(1, 'Requerido').max(80),
  username: usernameSchema,
  email: z.string().trim().toLowerCase().email('Correo inválido').max(254),
  password: passwordSchema,
  continue: z.string().optional(),
});

authRouter.post('/register', async (req, res) => {
  if (!appSettings.registrationEnabled()) throw new HttpError(403, 'El registro de cuentas está cerrado');
  const key = `register:${clientIp(req)}`;
  checkRateLimit(key);
  const data = validate(registerSchema, req.body);
  if (data.password.toLowerCase().includes(data.username.toLowerCase())) {
    throw new HttpError(400, 'Hay campos con errores', { password: 'No puede contener tu usuario' });
  }
  if (usersRepo.findByUsername(data.username)) throw new HttpError(409, 'Hay campos con errores', { username: 'Ese usuario ya existe' });
  if (usersRepo.findByEmail(data.email)) {
    throw new HttpError(409, 'Hay campos con errores', { email: 'Ya existe una cuenta con ese correo. Inicia sesión o recupera tu contraseña.' });
  }
  registerFailure(key); // cuenta los intentos de registro por IP (antispam)
  const app = appFromContinue(data.continue);
  const challenge = await startChallenge({
    email: data.email,
    name: data.name,
    purpose: 'register',
    payload: { name: data.name, username: data.username, email: data.email, passwordHash: await hashPassword(data.password), appId: app?.id ?? null },
  });
  res.json(challenge);
});

authRouter.post('/register/verify', async (req, res) => {
  const { challengeId, code } = validate(codeSchema, req.body);
  const { payload } = verifyChallenge(challengeId, code, 'register');
  // Puede haber cambiado entre el envío del código y su confirmación
  if (usersRepo.findByUsername(payload.username)) throw new HttpError(409, 'Ese usuario ya fue registrado. Elige otro.');
  if (usersRepo.findByEmail(payload.email)) throw new HttpError(409, 'Ya existe una cuenta con ese correo.');
  const id = usersRepo.create({
    username: payload.username, name: payload.name, email: payload.email, role: 'user', passwordHash: payload.passwordHash,
  });
  usersRepo.update(id, { emailVerified: true });
  // Si se registró desde una app que lo permite, obtiene acceso con el rol por defecto
  const app = payload.appId ? appsRepo.get(payload.appId) : null;
  if (app?.enabled && app.allowRegistration) appsRepo.setAccess(id, app.id, app.defaultRole);
  const user = usersRepo.get(id);
  req.user = user.username;
  audit(req, 'auth.register', user.username, app ? `desde ${app.name}` : null);
  await completeLogin(req, res, user, 'tras registrarse');
});

authRouter.post('/register/resend', async (req, res) => {
  const { challengeId } = validate(z.object({ challengeId: z.string().min(10) }), req.body);
  res.json(await resendChallenge(challengeId, 'register', usersRepo.get));
});

// ---------------- Recuperar contraseña ----------------
authRouter.post('/password/forgot', async (req, res) => {
  const key = `forgot:${clientIp(req)}`;
  checkRateLimit(key);
  registerFailure(key);
  const { email } = validate(z.object({ email: z.string().trim().toLowerCase().email('Correo inválido') }), req.body);
  const user = usersRepo.findByEmail(email);
  // Siempre la misma respuesta: no revelamos si el correo existe
  const challenge = await startChallenge({
    user: user?.active ? user : null,
    email,
    purpose: 'reset_password',
    silent: !user?.active,
  });
  if (user?.active) audit(req, 'auth.password_reset_requested', user.username);
  res.json(challenge);
});

authRouter.post('/password/reset', async (req, res) => {
  const key = `reset:${clientIp(req)}`;
  checkRateLimit(key);
  const data = validate(codeSchema.extend({ password: passwordSchema }), req.body);
  let result;
  try {
    result = verifyChallenge(data.challengeId, data.code, 'reset_password');
  } catch (err) {
    registerFailure(key);
    throw err;
  }
  const user = result.userId ? usersRepo.get(result.userId) : null;
  if (!user?.active) throw new HttpError(400, 'Código incorrecto. Solicita uno nuevo.');
  if (data.password.toLowerCase().includes(user.username.toLowerCase())) {
    throw new HttpError(400, 'Hay campos con errores', { password: 'No puede contener tu usuario' });
  }
  usersRepo.setPassword(user.id, await hashPassword(data.password), false); // cierra todas sus sesiones
  usersRepo.update(user.id, { emailVerified: true });
  backchannelLogout(user.id, { reason: 'contraseña restablecida', actor: req });
  accountChangeAlert(user, 'password_reset', { req });
  req.user = user.username;
  audit(req, 'auth.password_reset', user.username);
  res.json({ ok: true });
});

authRouter.post('/password/resend', async (req, res) => {
  const { challengeId } = validate(z.object({ challengeId: z.string().min(10) }), req.body);
  res.json(await resendChallenge(challengeId, 'reset_password', usersRepo.get));
});

authRouter.post('/logout', async (req, res) => {
  const session = await getSessionUser(req);
  if (session) backchannelLogout(session.user.id, { reason: 'cierre de sesión', actor: req });
  clearSession(res);
  res.json({ ok: true });
});

authRouter.get('/me', requireAuth, (req, res) => res.json(sessionInfo(req.account)));

export { appAccess };
