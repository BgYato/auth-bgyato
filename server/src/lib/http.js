import { logger } from './logger.js';

const log = logger('http');

export class HttpError extends Error {
  constructor(status, message, details) {
    super(message);
    this.status = status;
    this.details = details;
  }
}

export const notFound = (what = 'Recurso') => new HttpError(404, `${what} no encontrado`);

/** Valida `data` con un esquema zod; lanza 400 con errores por campo si falla. */
export function validate(schema, data) {
  const result = schema.safeParse(data);
  if (!result.success) {
    const fields = {};
    for (const issue of result.error.issues) {
      const key = issue.path.join('.') || '_';
      fields[key] ??= issue.message;
    }
    throw new HttpError(400, 'Hay campos con errores', fields);
  }
  return result.data;
}

export function parseId(value) {
  const id = Number(value);
  if (!Number.isInteger(id) || id <= 0) throw new HttpError(400, 'ID inválido');
  return id;
}

export function clientIp(req) {
  // Detrás de Cloudflare Tunnel la IP real del visitante llega en este header
  return req.headers['cf-connecting-ip'] || req.ip;
}

// eslint-disable-next-line no-unused-vars
export function errorHandler(err, req, res, _next) {
  if (err instanceof HttpError) {
    return res.status(err.status).json({ error: err.message, fields: err.details });
  }
  if (err?.type === 'entity.parse.failed') {
    return res.status(400).json({ error: 'JSON inválido' });
  }
  log.error(`${req.method} ${req.originalUrl}: ${err?.stack || err}`);
  res.status(500).json({ error: 'Error interno del servidor' });
}
