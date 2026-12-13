import { Router } from 'express';
import nodemailer from 'nodemailer';
import { z } from 'zod';
import { config } from '../../config.js';
import { db, camelize } from '../../db/index.js';
import { HttpError, validate } from '../../lib/http.js';
import { logger } from '../../lib/logger.js';
import { audit } from '../audit/audit.js';
import { appSettings, templateSchema } from '../settings/settings.js';
import { renderEmail } from './template.js';

const log = logger('email');
const EMAIL_RE = /^[^\s@,;]+@[^\s@,;]+\.[^\s@,;]+$/;

/** "a@x.com, b@y.com" | ["a@x.com"] → ["a@x.com", ...] (sin duplicados) */
export function parseEmails(value) {
  const list = Array.isArray(value) ? value : String(value ?? '').split(/[,;\s]+/);
  return [...new Set(list.map((s) => String(s).trim().toLowerCase()).filter(Boolean))];
}

export const emailListSchema = z
  .union([z.string(), z.array(z.string())])
  .transform(parseEmails)
  .refine((list) => list.every((e) => EMAIL_RE.test(e)), 'Hay direcciones de correo inválidas');

export const isConfigured = () => Boolean(config.smtp.host && config.smtp.user && config.smtp.pass);

let transporter = null;
function getTransport() {
  if (!isConfigured()) throw new HttpError(503, 'El correo no está configurado (variables SMTP_* en .env)');
  transporter ??= nodemailer.createTransport({
    host: config.smtp.host,
    port: config.smtp.port,
    secure: config.smtp.secure,
    auth: { user: config.smtp.user, pass: config.smtp.pass },
    connectionTimeout: 15_000,
    greetingTimeout: 10_000,
    socketTimeout: 30_000,
  });
  return transporter;
}

const insertLog = db.prepare(`INSERT INTO email_log (sent_at, kind, recipients, cc, subject, status, error, message_id, actor)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`);

/**
 * Envía un correo con la plantilla del panel y lo registra en el historial.
 * Si `to` está vacío se usan los destinatarios predeterminados.
 */
export async function sendEmail({ to, cc = [], subject, title, text, level = 'info', code = null, action = null, badge, preheader, kind = 'security', actor = 'sistema' }) {
  const recipients = parseEmails(to);
  const ccList = parseEmails(cc);
  if (!recipients.length) throw new HttpError(400, 'No hay destinatarios');

  const transport = getTransport();
  try {
    const info = await transport.sendMail({
      from: config.smtp.from,
      replyTo: config.smtp.replyTo || undefined,
      to: recipients,
      cc: ccList.length ? ccList : undefined,
      subject,
      text: [text, code && `Código: ${code}`, action?.url && `${action.label ?? 'Abrir'}: ${action.url}`].filter(Boolean).join('\n\n'),
      html: renderEmail({ title: title ?? subject, text, level, code, action, badge, preheader }),
    });
    insertLog.run(Date.now(), kind, recipients.join(', '), ccList.join(', ') || null, subject, 'sent', null, info.messageId ?? null, actor);
    log.info(`Enviado "${subject}" → ${recipients.join(', ')}`);
    return { messageId: info.messageId, recipients };
  } catch (err) {
    const message = err.response || err.message;
    insertLog.run(Date.now(), kind, recipients.join(', '), ccList.join(', ') || null, subject, 'failed', String(message).slice(0, 500), null, actor);
    log.error(`Fallo enviando "${subject}": ${message}`);
    throw new HttpError(502, `El servidor SMTP rechazó el envío: ${message}`);
  }
}

// ---------------- Rutas ----------------
export const emailRouter = Router();

emailRouter.get('/', (_req, res) => {
  res.json({
    configured: isConfigured(),
    host: config.smtp.host || null,
    port: config.smtp.port,
    secure: config.smtp.secure,
    user: config.smtp.user || null,
    from: config.smtp.from || null,
    replyTo: config.smtp.replyTo || null,
  });
});

emailRouter.post('/verify', async (req, res) => {
  try {
    await getTransport().verify();
  } catch (err) {
    if (err instanceof HttpError) throw err;
    throw new HttpError(502, `No se pudo conectar: ${err.response || err.message}`);
  }
  audit(req, 'email.verify', config.smtp.host);
  res.json({ ok: true });
});


emailRouter.post('/preview', (req, res) => {
  const { subject, title, body, text, level = 'info', code = null, template, badge, actionLabel, actionUrl } = req.body ?? {};
  const action = actionUrl && /^https?:\/\//.test(actionUrl) ? { label: actionLabel, url: actionUrl } : (req.body?.action ?? null);
  const parsed = template ? templateSchema.safeParse(template) : null;
  res.json({
    html: renderEmail({
      title: title || subject || '(Sin asunto)',
      text: text ?? body ?? '',
      level: ['info', 'success', 'warning', 'error'].includes(level) ? level : 'info',
      code: code ? String(code).slice(0, 12) : null,
      action,
      badge: badge ? String(badge).slice(0, 30) : undefined,
      template: parsed?.success ? parsed.data : appSettings.emailTemplate(),
    }),
  });
});

emailRouter.post('/test', async (req, res) => {
  const { to } = validate(z.object({ to: emailListSchema.default([]) }), req.body ?? {});
  const recipients = to.length ? to : [req.account.email].filter(Boolean);
  if (!recipients.length) throw new HttpError(400, 'Agrega un correo a tu cuenta o indica un destinatario');
  const result = await sendEmail({
    to: recipients,
    subject: 'Correo de prueba',
    title: 'Correo de prueba',
    text: 'Si lees esto, la configuración SMTP y la plantilla funcionan correctamente.',
    level: 'success',
    badge: 'Prueba',
    action: { label: 'Ir a mi cuenta', url: `${appSettings.publicUrl()}/account` },
    kind: 'test',
    actor: req.user,
  });
  audit(req, 'email.test', result.recipients.join(', '));
  res.json(result);
});

emailRouter.get('/log', (req, res) => {
  const limit = Math.min(Number(req.query.limit) || 50, 200);
  res.json(db.prepare('SELECT * FROM email_log ORDER BY id DESC LIMIT ?').all(limit).map((r) => camelize(r)));
});
