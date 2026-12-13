import { Router } from 'express';
import { z } from 'zod';
import { config } from '../../config.js';
import { validate } from '../../lib/http.js';
import { audit } from '../audit/audit.js';
import { isConfigured } from '../email/email.js';
import { BUILTIN_LAYOUT, TEMPLATE_VARIABLES } from '../email/template.js';
import { rotateKey } from '../identity/keys.js';
import { appSettings, DEFAULT_TEMPLATE, settings, templateSchema } from './settings.js';

const generalSchema = z.object({
  appName: z.string().trim().min(1, 'Requerido').max(40),
  publicUrl: z.string().trim().url('URL inválida'),
  backupKeep: z.coerce.number().int().min(1).max(90),
});

const securitySchema = z.object({
  sessionHours: z.coerce.number().int().min(1).max(2160),
  requireOtp: z.boolean(),
  trustedDeviceDays: z.coerce.number().int().min(0).max(365),
  registrationEnabled: z.boolean(),
  alertNewDevice: z.boolean().default(true),
  alertFailedLogins: z.boolean().default(true),
  alertAccountChanges: z.boolean().default(true),
  alertAdminsOnFailed: z.boolean().default(false),
});

function snapshot() {
  return {
    general: {
      appName: appSettings.name(),
      publicUrl: appSettings.publicUrl(),
      backupKeep: appSettings.backupKeep(),
    },
    security: {
      sessionHours: appSettings.sessionHours(),
      requireOtp: appSettings.requireOtp(),
      trustedDeviceDays: appSettings.trustedDeviceDays(),
      registrationEnabled: appSettings.registrationEnabled(),
      alertNewDevice: appSettings.alertNewDevice(),
      alertFailedLogins: appSettings.alertFailedLogins(),
      alertAccountChanges: appSettings.alertAccountChanges(),
      alertAdminsOnFailed: appSettings.alertAdminsOnFailed(),
      otpDisabledByEnv: config.disableOtp,
      smtpConfigured: isConfigured(),
    },
    email: {
      template: appSettings.emailTemplate(),
      defaultTemplate: DEFAULT_TEMPLATE,
      builtinHtml: BUILTIN_LAYOUT,
      variables: TEMPLATE_VARIABLES,
    },
    system: {
      timezone: config.timezone,
      environment: config.isProd ? 'producción' : 'desarrollo',
      issuer: appSettings.publicUrl(),
      dbFile: config.dbFile,
      node: process.version,
    },
  };
}

export const settingsRouter = Router();

settingsRouter.get('/', (_req, res) => res.json(snapshot()));

settingsRouter.put('/general', (req, res) => {
  const d = validate(generalSchema, req.body);
  settings.set('app.name', d.appName);
  settings.set('app.publicUrl', d.publicUrl.replace(/\/$/, ''));
  settings.set('backup.keep', d.backupKeep);
  audit(req, 'settings.general');
  res.json(snapshot());
});

settingsRouter.put('/security', (req, res) => {
  const d = validate(securitySchema, req.body);
  settings.set('security.sessionHours', d.sessionHours);
  settings.set('security.requireOtp', d.requireOtp);
  settings.set('security.trustedDeviceDays', d.trustedDeviceDays);
  settings.set('registration.enabled', d.registrationEnabled);
  settings.set('alerts.newDevice', d.alertNewDevice);
  settings.set('alerts.failedLogins', d.alertFailedLogins);
  settings.set('alerts.accountChanges', d.alertAccountChanges);
  settings.set('alerts.adminsOnFailed', d.alertAdminsOnFailed);
  audit(req, 'settings.security', null, `sesión ${d.sessionHours} h, OTP obligatorio: ${d.requireOtp ? 'sí' : 'no'}, confianza ${d.trustedDeviceDays} días, registro: ${d.registrationEnabled ? 'abierto' : 'cerrado'}`);
  res.json(snapshot());
});

settingsRouter.put('/email/template', (req, res) => {
  settings.set('email.template', validate(templateSchema, req.body));
  audit(req, 'settings.email_template');
  res.json(snapshot());
});

settingsRouter.delete('/email/template', (req, res) => {
  settings.reset('email.template');
  audit(req, 'settings.email_template', null, 'restablecida');
  res.json(snapshot());
});

settingsRouter.post('/signing-key/rotate', (req, res) => {
  const kid = rotateKey();
  audit(req, 'identity.key_rotated', kid);
  res.json({ kid });
});
