/**
 * Migraciones del esquema. NUNCA modifiques una migración ya aplicada:
 * agrega una nueva con el siguiente número de versión.
 * Todas las fechas se guardan como epoch en milisegundos (INTEGER).
 */
export const migrations = [
  {
    version: 1,
    name: 'esquema inicial del proveedor de identidad',
    sql: `
      -- Usuarios. role: 'superadmin' (administra todo y entra a todas las apps) | 'user'
      CREATE TABLE users (
        id                   INTEGER PRIMARY KEY AUTOINCREMENT,
        username             TEXT    NOT NULL UNIQUE COLLATE NOCASE,
        name                 TEXT    NOT NULL DEFAULT '',
        email                TEXT    UNIQUE COLLATE NOCASE,
        email_verified       INTEGER NOT NULL DEFAULT 0,
        password_hash        TEXT    NOT NULL,
        role                 TEXT    NOT NULL DEFAULT 'user' CHECK (role IN ('superadmin', 'user')),
        otp_enabled          INTEGER NOT NULL DEFAULT 0,
        active               INTEGER NOT NULL DEFAULT 1,
        must_change_password INTEGER NOT NULL DEFAULT 0,
        session_version      INTEGER NOT NULL DEFAULT 1,
        last_login_at        INTEGER,
        password_changed_at  INTEGER,
        created_at           INTEGER NOT NULL,
        updated_at           INTEGER NOT NULL
      );

      -- Códigos por correo: login (OTP), activar OTP, registro y recuperación de contraseña
      CREATE TABLE auth_challenges (
        id            TEXT    PRIMARY KEY,
        user_id       INTEGER REFERENCES users(id) ON DELETE CASCADE,
        email         TEXT    NOT NULL,
        purpose       TEXT    NOT NULL CHECK (purpose IN ('login', 'enable_otp', 'register', 'reset_password')),
        code_hash     TEXT    NOT NULL,
        payload       TEXT,
        attempts      INTEGER NOT NULL DEFAULT 0,
        expires_at    INTEGER NOT NULL,
        last_sent_at  INTEGER NOT NULL,
        consumed_at   INTEGER,
        created_at    INTEGER NOT NULL
      );
      CREATE INDEX idx_challenges_user ON auth_challenges(user_id);

      -- Aplicaciones (clientes OpenID Connect)
      CREATE TABLE oauth_clients (
        id                         INTEGER PRIMARY KEY AUTOINCREMENT,
        client_id                  TEXT    NOT NULL UNIQUE,
        name                       TEXT    NOT NULL,
        description                TEXT    NOT NULL DEFAULT '',
        client_type                TEXT    NOT NULL CHECK (client_type IN ('confidential', 'public')),
        client_secret_hash         TEXT,
        redirect_uris              TEXT    NOT NULL DEFAULT '[]',
        post_logout_redirect_uris  TEXT    NOT NULL DEFAULT '[]',
        home_url                   TEXT,
        access_mode                TEXT    NOT NULL DEFAULT 'restricted' CHECK (access_mode IN ('all', 'restricted')),
        default_role               TEXT    NOT NULL DEFAULT '',
        allow_registration         INTEGER NOT NULL DEFAULT 0,
        enabled                    INTEGER NOT NULL DEFAULT 1,
        last_used_at               INTEGER,
        created_at                 INTEGER NOT NULL,
        updated_at                 INTEGER NOT NULL
      );

      CREATE TABLE user_app_access (
        user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        app_id      INTEGER NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
        role        TEXT    NOT NULL DEFAULT '',
        created_at  INTEGER NOT NULL,
        PRIMARY KEY (user_id, app_id)
      );
      CREATE INDEX idx_access_app ON user_app_access(app_id);

      CREATE TABLE oauth_codes (
        code_hash              TEXT    PRIMARY KEY,
        app_id                 INTEGER NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
        user_id                INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        redirect_uri           TEXT    NOT NULL,
        scope                  TEXT    NOT NULL,
        nonce                  TEXT,
        code_challenge         TEXT,
        code_challenge_method  TEXT,
        auth_time              INTEGER NOT NULL,
        expires_at             INTEGER NOT NULL,
        consumed_at            INTEGER
      );

      CREATE TABLE signing_keys (
        kid              TEXT    PRIMARY KEY,
        alg              TEXT    NOT NULL,
        public_jwk       TEXT    NOT NULL,
        private_key_enc  TEXT    NOT NULL,
        active           INTEGER NOT NULL DEFAULT 1,
        created_at       INTEGER NOT NULL
      );

      CREATE TABLE settings (
        key         TEXT    PRIMARY KEY,
        value       TEXT    NOT NULL,
        updated_at  INTEGER NOT NULL
      );

      CREATE TABLE audit_log (
        id      INTEGER PRIMARY KEY,
        at      INTEGER NOT NULL,
        actor   TEXT    NOT NULL,
        action  TEXT    NOT NULL,
        target  TEXT,
        detail  TEXT,
        ip      TEXT
      );
      CREATE INDEX idx_audit_at ON audit_log(at DESC);

      CREATE TABLE email_log (
        id          INTEGER PRIMARY KEY,
        sent_at     INTEGER NOT NULL,
        kind        TEXT    NOT NULL CHECK (kind IN ('security', 'test')),
        recipients  TEXT    NOT NULL,
        cc          TEXT,
        subject     TEXT    NOT NULL,
        status      TEXT    NOT NULL CHECK (status IN ('sent', 'failed')),
        error       TEXT,
        message_id  TEXT,
        actor       TEXT    NOT NULL
      );
      CREATE INDEX idx_email_log_at ON email_log(sent_at DESC);
    `,
  },
  {
    version: 2,
    name: 'dispositivos de confianza (omitir el código por correo)',
    sql: `
      CREATE TABLE trusted_devices (
        id            INTEGER PRIMARY KEY,
        user_id       INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        token_hash    TEXT    NOT NULL,
        name          TEXT    NOT NULL,
        last_ip       TEXT,
        created_at    INTEGER NOT NULL,
        last_used_at  INTEGER NOT NULL,
        expires_at    INTEGER NOT NULL,
        UNIQUE (user_id, token_hash)
      );
      CREATE INDEX idx_trusted_devices_user ON trusted_devices(user_id);
    `,
  },
  {
    version: 3,
    name: 'roles declarados por aplicación',
    sql: `
      ALTER TABLE oauth_clients ADD COLUMN roles TEXT NOT NULL DEFAULT '[]';
    `,
  },
  {
    version: 4,
    name: 'roles publicados por la app (manifiesto) y catálogo de permisos',
    sql: `
      ALTER TABLE oauth_clients ADD COLUMN roles_manifest_url TEXT;
      ALTER TABLE oauth_clients ADD COLUMN roles_source TEXT NOT NULL DEFAULT 'manual';
      ALTER TABLE oauth_clients ADD COLUMN roles_synced_at INTEGER;
      ALTER TABLE oauth_clients ADD COLUMN roles_sync_error TEXT;
      ALTER TABLE oauth_clients ADD COLUMN permissions TEXT NOT NULL DEFAULT '[]';
    `,
  },
  {
    version: 5,
    name: 'marca por app, cierre de sesión por canal trasero y dispositivos conocidos',
    sql: `
      ALTER TABLE oauth_clients ADD COLUMN brand_color TEXT;
      ALTER TABLE oauth_clients ADD COLUMN logo_url TEXT;
      ALTER TABLE oauth_clients ADD COLUMN tagline TEXT NOT NULL DEFAULT '';
      ALTER TABLE oauth_clients ADD COLUMN backchannel_logout_uri TEXT;

      -- Apps donde cada usuario inició sesión (a quién avisar al cerrar su sesión)
      CREATE TABLE app_logins (
        user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        app_id         INTEGER NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
        last_login_at  INTEGER NOT NULL,
        PRIMARY KEY (user_id, app_id)
      );

      -- Navegadores donde cada usuario ha iniciado sesión (alertas de dispositivo nuevo)
      CREATE TABLE known_devices (
        id             INTEGER PRIMARY KEY,
        user_id        INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        device_hash    TEXT    NOT NULL,
        name           TEXT    NOT NULL,
        first_ip       TEXT,
        last_ip        TEXT,
        first_seen_at  INTEGER NOT NULL,
        last_seen_at   INTEGER NOT NULL,
        UNIQUE (user_id, device_hash)
      );
      CREATE INDEX idx_known_devices_user ON known_devices(user_id);
    `,
  },
  {
    version: 6,
    name: 'verificación con app autenticadora (TOTP) y códigos de recuperación',
    sql: `
      -- Secreto TOTP cifrado (lib/secretbox.js). pending: alta sin confirmar todavía.
      ALTER TABLE users ADD COLUMN totp_secret_enc TEXT;
      ALTER TABLE users ADD COLUMN totp_enabled_at INTEGER;
      -- Último periodo de 30 s aceptado: un mismo código no sirve dos veces.
      ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE users ADD COLUMN totp_pending_enc TEXT;
      ALTER TABLE users ADD COLUMN totp_pending_at INTEGER;

      -- Códigos de un solo uso para entrar si se pierde el teléfono (solo su hash).
      CREATE TABLE recovery_codes (
        id          INTEGER PRIMARY KEY,
        user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        code_hash   TEXT    NOT NULL,
        used_at     INTEGER,
        created_at  INTEGER NOT NULL
      );
      CREATE INDEX idx_recovery_codes_user ON recovery_codes(user_id);
    `,
  },
  {
    version: 7,
    name: 'refresh tokens rotativos (offline_access)',
    sql: `
      -- Cada uso entrega uno nuevo de la misma familia y marca el anterior como usado.
      -- Presentar uno ya usado = posible robo: se revoca la familia entera.
      CREATE TABLE oauth_refresh_tokens (
        id                INTEGER PRIMARY KEY,
        token_hash        TEXT    NOT NULL UNIQUE,
        family_id         TEXT    NOT NULL,
        family_started_at INTEGER NOT NULL,
        app_id            INTEGER NOT NULL REFERENCES oauth_clients(id) ON DELETE CASCADE,
        user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
        scope             TEXT    NOT NULL,
        auth_time         INTEGER,
        -- users.session_version al emitirlo: cambiar la contraseña o cerrar sesiones lo invalida.
        session_version   INTEGER NOT NULL,
        created_at        INTEGER NOT NULL,
        expires_at        INTEGER NOT NULL,
        used_at           INTEGER,
        revoked_at        INTEGER
      );
      CREATE INDEX idx_refresh_family ON oauth_refresh_tokens(family_id);
      CREATE INDEX idx_refresh_user ON oauth_refresh_tokens(user_id, app_id);
    `,
  },
  {
    version: 8,
    name: 'códigos para confirmar el correo desde Mi cuenta',
    sql: `
      -- SQLite no permite cambiar un CHECK: se recrea la tabla con el propósito verify_email.
      CREATE TABLE auth_challenges_new (
        id            TEXT    PRIMARY KEY,
        user_id       INTEGER REFERENCES users(id) ON DELETE CASCADE,
        email         TEXT    NOT NULL,
        purpose       TEXT    NOT NULL CHECK (purpose IN ('login', 'enable_otp', 'register', 'reset_password', 'verify_email')),
        code_hash     TEXT    NOT NULL,
        payload       TEXT,
        attempts      INTEGER NOT NULL DEFAULT 0,
        expires_at    INTEGER NOT NULL,
        last_sent_at  INTEGER NOT NULL,
        consumed_at   INTEGER,
        created_at    INTEGER NOT NULL
      );
      INSERT INTO auth_challenges_new SELECT id, user_id, email, purpose, code_hash, payload, attempts, expires_at, last_sent_at, consumed_at, created_at FROM auth_challenges;
      DROP TABLE auth_challenges;
      ALTER TABLE auth_challenges_new RENAME TO auth_challenges;
      CREATE INDEX idx_challenges_user ON auth_challenges(user_id);
    `,
  },
];
