import { z } from 'zod';

/** String opcional: '' / null / undefined se normalizan a null. */
export const optionalString = (schema = z.string()) =>
  z.preprocess((v) => (v === '' || v == null ? null : typeof v === 'string' ? v.trim() : v), schema.nullable());

export const bool = (def) => z.boolean().default(def);

export const name = z.string().trim().min(1, 'Requerido').max(80, 'Máximo 80 caracteres');
