// Importa usuarios, aplicaciones y accesos desde la base de datos del panel de control
// (la versión que tenía la identidad integrada). La base del panel se abre en SOLO LECTURA.
// Uso: npm run import-panel -- ../panel-servicios/server/data/panel.db
import fs from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { db, transaction } from '../src/db/index.js';
import { appsRepo } from '../src/modules/identity/apps.repo.js';

const source = process.argv[2];
if (!source || !fs.existsSync(source)) {
  console.error('Uso: npm run import-panel -- <ruta a panel.db>');
  process.exit(1);
}
const panel = new DatabaseSync(source, { readOnly: true });
const has = (t) => panel.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?").get(t);
if (!has('users')) {
  console.error('✖ Esa base de datos no tiene tabla de usuarios.');
  process.exit(1);
}

const cols = new Set(panel.prepare('PRAGMA table_info(users)').all().map((c) => c.name));
const users = panel.prepare('SELECT * FROM users').all();
const apps = has('oauth_clients') ? panel.prepare('SELECT * FROM oauth_clients').all() : [];
const access = has('user_app_access') ? panel.prepare('SELECT * FROM user_app_access').all() : [];

// El superadmin "de fábrica" (nunca usado) se reemplaza por los usuarios importados
const fresh = db.prepare('SELECT * FROM users').all();
const onlyBootstrap = fresh.length === 1 && fresh[0].must_change_password === 1 && fresh[0].last_login_at == null;

const report = { users: 0, skipped: [], apps: 0, access: 0 };
transaction(() => {
  if (onlyBootstrap) db.prepare('DELETE FROM users WHERE id = ?').run(fresh[0].id);
  const userMap = new Map();
  const insertUser = db.prepare(`INSERT INTO users (username, name, email, email_verified, password_hash, role, otp_enabled, active,
    must_change_password, last_login_at, password_changed_at, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`);
  for (const u of users) {
    const exists = db.prepare('SELECT id FROM users WHERE username = ? OR (email IS NOT NULL AND email = ?)').get(u.username, u.email ?? '');
    if (exists) { report.skipped.push(u.username); userMap.set(u.id, exists.id); continue; }
    const r = insertUser.run(
      u.username, u.name ?? '', u.email ?? null, cols.has('email_verified') ? u.email_verified : 0, u.password_hash,
      u.role === 'admin' ? 'superadmin' : 'user', u.otp_enabled ?? 0, u.active ?? 1, u.must_change_password ?? 0,
      u.last_login_at ?? null, u.password_changed_at ?? null, u.created_at, Date.now(),
    );
    userMap.set(u.id, Number(r.lastInsertRowid));
    report.users++;
  }
  const appMap = new Map();
  for (const a of apps) {
    if (appsRepo.getByClientId(a.client_id)) continue;
    const r = db.prepare(`INSERT INTO oauth_clients (client_id, name, description, client_type, client_secret_hash, redirect_uris,
      post_logout_redirect_uris, home_url, access_mode, default_role, allow_registration, enabled, last_used_at, created_at, updated_at)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, ?)`)
      .run(a.client_id, a.name, a.description, a.client_type, a.client_secret_hash, a.redirect_uris, a.post_logout_redirect_uris,
        a.home_url, a.access_mode, a.default_role, a.enabled, a.last_used_at, a.created_at, Date.now());
    appMap.set(a.id, Number(r.lastInsertRowid));
    report.apps++;
  }
  for (const x of access) {
    const uid = userMap.get(x.user_id); const aid = appMap.get(x.app_id);
    if (!uid || !aid) continue;
    appsRepo.setAccess(uid, aid, x.role);
    report.access++;
  }
});

console.log(`✔ Importados: ${report.users} usuario(s), ${report.apps} aplicación(es), ${report.access} acceso(s).`);
if (report.skipped.length) console.log(`  Omitidos (ya existían): ${report.skipped.join(', ')}`);
console.log('  Los administradores del panel quedaron como superadministradores. Las contraseñas no cambian.');
