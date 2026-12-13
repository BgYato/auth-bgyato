import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import cookieParser from 'cookie-parser';
import { config } from './config.js';
import { db } from './db/index.js';
import { errorHandler, HttpError } from './lib/http.js';
import { logger } from './lib/logger.js';
import { startMaintenance } from './lib/maintenance.js';
import { auditRouter } from './modules/audit/audit.js';
import { accessGuard, authRouter, requireAuth, requireSuperadmin } from './modules/auth/auth.js';
import { emailRouter } from './modules/email/email.js';
import { appsRouter, myAppsRouter } from './modules/identity/apps.routes.js';
import { signingKey } from './modules/identity/keys.js';
import { oidcRouter } from './modules/identity/oidc.routes.js';
import { appSettings } from './modules/settings/settings.js';
import { settingsRouter } from './modules/settings/settings.routes.js';
import { accountRouter } from './modules/users/account.routes.js';
import { ensureInitialAdmin } from './modules/users/users.repo.js';
import { usersRouter } from './modules/users/users.routes.js';

const log = logger('server');

ensureInitialAdmin();
signingKey(); // genera la clave de firma al primer arranque

const app = express();
app.set('trust proxy', 'loopback, uniquelocal'); // cloudflared / red de docker
app.disable('x-powered-by');
app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'same-origin');
  next();
});
app.use(express.json({ limit: '50kb' }));
app.use(cookieParser());

// ---- Públicas ----
app.get('/api/health', (_req, res) => res.json({ ok: true }));
app.use('/api/auth', authRouter);

// ---- Con sesión ----
const api = express.Router();
api.use(requireAuth);
api.use(accessGuard);
api.use('/account', accountRouter);
api.use('/apps/mine', myAppsRouter);
// ---- Solo superadministrador ----
api.use('/users', requireSuperadmin, usersRouter);
api.use('/apps', requireSuperadmin, appsRouter);
api.use('/settings', requireSuperadmin, settingsRouter);
api.use('/email', requireSuperadmin, emailRouter);
api.use('/audit', requireSuperadmin, auditRouter);
app.use('/api', api);
app.use('/api', (_req, _res, next) => next(new HttpError(404, 'Ruta no encontrada')));

// ---- OpenID Connect ----
app.use(oidcRouter);
app.use(errorHandler);

// ---- Frontend compilado ----
if (fs.existsSync(config.clientDist)) {
  app.use(express.static(config.clientDist, { index: false, maxAge: '7d', immutable: true }));
  app.get('/{*splat}', (_req, res) => {
    res.setHeader('Cache-Control', 'no-cache');
    res.sendFile(path.join(config.clientDist, 'index.html'));
  });
}

const server = app.listen(config.port, () => {
  log.info(`Escuchando en http://localhost:${config.port} · emisor OIDC: ${appSettings.publicUrl()}`);
  startMaintenance();
});

function shutdown(signal) {
  log.info(`${signal} recibido, cerrando…`);
  server.close(() => {
    db.close();
    process.exit(0);
  });
  setTimeout(() => process.exit(0), 5000).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);
