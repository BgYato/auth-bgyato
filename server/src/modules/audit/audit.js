import { Router } from 'express';
import { db, camelize } from '../../db/index.js';
import { clientIp } from '../../lib/http.js';

const insertStmt = db.prepare('INSERT INTO audit_log (at, actor, action, target, detail, ip) VALUES (?, ?, ?, ?, ?, ?)');

/**
 * Registra una acción en la bitácora.
 * @param {object|null} req  request de express (null = acción del sistema)
 */
export function audit(req, action, target = null, detail = null) {
  const actor = req ? (req.user ?? 'anónimo') : 'sistema';
  const ip = req ? clientIp(req) : null;
  insertStmt.run(Date.now(), actor, action, target, detail == null ? null : String(detail).slice(0, 2000), ip);
}

export const auditRouter = Router();

auditRouter.get('/', (req, res) => {
  const limit = Math.min(Number(req.query.limit) || 100, 500);
  const before = Number(req.query.before) || Number.MAX_SAFE_INTEGER;
  const rows = db.prepare('SELECT * FROM audit_log WHERE id < ? ORDER BY id DESC LIMIT ?').all(before, limit);
  res.json(rows.map((r) => camelize(r)));
});
