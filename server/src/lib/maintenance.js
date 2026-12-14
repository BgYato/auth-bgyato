import fs from 'node:fs';
import path from 'node:path';
import { config } from '../config.js';
import { db } from '../db/index.js';
import { purgeRefreshTokens } from '../modules/identity/refresh.js';
import { syncAllRoles } from '../modules/identity/roles-sync.js';
import { appSettings } from '../modules/settings/settings.js';
import { logger } from './logger.js';

const log = logger('mantenimiento');
const DAY = 86_400_000;

/** Copia consistente de la BD (VACUUM INTO) en <dir de datos>/backups; conserva las últimas N. */
export function backupDatabase() {
  const dir = path.join(path.dirname(config.dbFile), 'backups');
  fs.mkdirSync(dir, { recursive: true });
  const file = path.join(dir, `auth-${new Date().toISOString().slice(0, 10)}.db`);
  fs.rmSync(file, { force: true });
  db.exec(`VACUUM INTO '${file.replaceAll("'", "''")}'`);
  const backups = fs.readdirSync(dir).filter((f) => /^auth-\d{4}-\d{2}-\d{2}\.db$/.test(f)).sort();
  for (const old of backups.slice(0, -appSettings.backupKeep())) fs.rmSync(path.join(dir, old));
  log.info(`Respaldo creado: ${file}`);
}

function run() {
  const now = Date.now();
  const ch = db.prepare('DELETE FROM auth_challenges WHERE expires_at < ?').run(now - DAY).changes;
  const codes = db.prepare('DELETE FROM oauth_codes WHERE expires_at < ?').run(now - DAY).changes;
  const audits = db.prepare('DELETE FROM audit_log WHERE at < ?').run(now - 365 * DAY).changes;
  const mails = db.prepare('DELETE FROM email_log WHERE sent_at < ?').run(now - 90 * DAY).changes;
  db.prepare('DELETE FROM trusted_devices WHERE expires_at < ?').run(now);
  const refresh = purgeRefreshTokens();
  db.exec('PRAGMA optimize');
  try {
    backupDatabase();
  } catch (err) {
    log.error(`Respaldo fallido: ${err.message}`);
  }
  syncAllRoles().catch(() => {});
  log.info(`Limpieza: ${ch} códigos, ${codes} autorizaciones, ${refresh} refresh tokens, ${audits} auditorías y ${mails} registros de correo antiguos`);
}

/** Primera ejecución a los 5 minutos de arrancar y luego cada 24 h. */
export function startMaintenance() {
  setTimeout(() => {
    run();
    setInterval(run, DAY).unref();
  }, 5 * 60_000).unref();
}
