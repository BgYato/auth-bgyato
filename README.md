# auth-bgyato · Cuenta bgyato

Proveedor de identidad (**OpenID Connect**) para todos mis proyectos: una sola cuenta
por persona para entrar a *Our Devices*, *Our Projects*, el *Panel de control* y lo que venga.

- Login con contraseña + **código por correo** (verificación en dos pasos opcional u obligatoria).
- **App autenticadora (TOTP):** Google/Microsoft Authenticator, Aegis, 1Password… con **códigos de
  recuperación** de un solo uso. Tiene prioridad sobre el código por correo, que queda como alternativa.
- **Dispositivos de confianza:** al ingresar el código puedes marcar el navegador y durante N días
  solo se pide la contraseña (configurable en *Seguridad y registro*; 0 = desactivado).
- **Registro público** de cuentas con verificación del correo, y **recuperación de contraseña**.
- **Inicio de sesión único (SSO):** si ya entraste a una app, las demás no vuelven a pedir la contraseña.
- **Superadministrador:** administra este servicio y entra a **todas** las apps con el rol `superadmin`.
- **Aplicaciones:** registro de clientes OIDC, quién puede entrar y con qué rol (claim `roles`).
- Portal **Mis aplicaciones**, perfil, contraseña, 2FA y cierre de sesiones para cada usuario.
- **Login con la marca de cada app:** al llegar desde una app, login, registro y recuperación muestran su logo,
  color y mensaje (configurable en *Aplicaciones → Editar → Marca*), con "Inicio de sesión seguro con Cuenta bgyato".
- **Alertas de seguridad por correo:** dispositivo nuevo, varios intentos fallidos (opcional copia a superadmins)
  y cambios sensibles (contraseña, correo —aviso al anterior—, 2FA desactivada). Cada usuario ve sus
  *Dispositivos recientes* en Perfil y seguridad.
- **Cierre de sesión en las apps (OIDC Back-Channel Logout):** al desactivar a alguien, cambiar su contraseña,
  su rol o su acceso, o cuando cierra sesión, se avisa a cada app donde entró y esta cierra su sesión al instante.
- Plantillas de correo (diseño predefinido o HTML propio), auditoría y respaldo diario de la BD (SQLite).

```
                 ┌───────────────────────────┐
                 │ auth-bgyato               │  auth.bgyato.com (público)
                 │ usuarios · apps · roles   │
                 └─────────────┬─────────────┘
              OpenID Connect   │  (todas las apps son clientes iguales)
     ┌──────────────┬──────────┴────────┬──────────────────┐
     ▼              ▼                   ▼                  ▼
 Our Devices    Our Projects     Panel de control     (próximos)
```

## Desarrollo local

```bash
npm run install:all
cp .env.example .env      # ya creado en este equipo
npm run dev               # API en :3002 · interfaz en http://localhost:5174
```

- El **emisor (issuer)** en desarrollo es `http://localhost:5174`: Vite reenvía `/api`, `/oauth`
  y `/.well-known` al servidor (3002), así el login y OIDC viven en el mismo origen.
- Sin SMTP configurado, los códigos se imprimen en la consola del servidor.
- Si la base de datos está vacía se crea `admin / admin` (obliga a cambiarla al entrar).

### Scripts

| Comando | Para qué |
|---|---|
| `npm run hash-password` | hash bcrypt para `SUPERADMIN_PASSWORD_HASH` |
| `npm run create-app -- --name "Our Devices" --redirect https://devices.bgyato.com/auth/callback [--logout URL] [--home URL] [--access all\|restricted] [--roles admin,operador] [--role operador] [--registration] [--public]` | registrar una app desde la terminal (imprime `client_id` y secreto) |
| `npm run import-panel -- ../panel-servicios/server/data/panel.db` | importar usuarios/apps de la versión anterior del panel (solo lectura) |
| `npm run recover-superadmin` | restablecer localmente la contraseña de un superadministrador activo sin usar su correo |
| `npm test` (en `server/`) | pruebas: TOTP (vectores del RFC 6238), cifrado de secretos y el login con app autenticadora de punta a punta |

### Recuperar un superadministrador sin acceso al correo

Este procedimiento requiere acceso a la máquina que ejecuta Docker. No borra usuarios ni aplicaciones:
restablece la contraseña de una cuenta superadministradora activa, invalida sus sesiones, elimina sus
dispositivos de confianza y quita su app autenticadora (por si también se perdió el teléfono). Hazlo solo en tu propia instalación y conserva el volumen de datos.

Con el contenedor iniciado, desde PowerShell en la carpeta del proyecto:

```powershell
docker compose build auth
docker compose stop auth
docker cp auth-bgyato:/data/auth.db .\auth.db.before-recovery.bak
docker compose run --rm --no-deps auth node scripts/recover-superadmin.js
docker compose up -d auth
```

El comando te pide el usuario de la cuenta y la contraseña nueva de forma oculta. La copia de respaldo
queda en el directorio actual; guárdala de forma segura y elimínala cuando ya no la necesites. Si la
copia falla, no continúes con el restablecimiento. Para desarrollo local, ejecuta `npm run recover-superadmin`
desde `server/`; toma la ruta de base de datos configurada en `.env` o la predeterminada.

## Conectar una aplicación

1. **Aplicaciones → Registrar aplicación**: nombre, URL de retorno (`https://devices.bgyato.com/auth/callback`),
   quién puede entrar (asignados o todos), **los roles que entiende la app** (p. ej. `admin, operador, viewer`)
   y el rol por defecto. Al asignar usuarios, el rol se elige de esa lista (no se puede asignar uno que la app no conozca). Activa *"Quien se registre desde esta app obtiene acceso"*
   si quieres que la app ofrezca "Crear cuenta".
   Para una app móvil pública que use PKCE, registra también sus URI nativas reverse-DNS exactas (por ejemplo
   `com.bgyato.ourdevicesmobile://oidc/callback` y `com.bgyato.ourdevicesmobile://oidc/logout`).
2. Copia el `client_id` y las variables de la pantalla *Integración*. Solo los clientes confidenciales usan un secreto; nunca incluyas uno en una SPA o app móvil.
3. En la app usa cualquier librería OIDC con *Authorization Code + PKCE*:

```js
// Node + Express + openid-client v6
import * as oidc from 'openid-client';
const config = await oidc.discovery(new URL(process.env.OIDC_ISSUER), process.env.OIDC_CLIENT_ID, process.env.OIDC_CLIENT_SECRET);

app.get('/login', async (req, res) => {
  const verifier = oidc.randomPKCECodeVerifier();
  req.session.oidc = { verifier, state: oidc.randomState(), nonce: oidc.randomNonce() };
  const url = oidc.buildAuthorizationUrl(config, {
    redirect_uri: process.env.OIDC_REDIRECT_URI, scope: 'openid profile email',
    state: req.session.oidc.state, nonce: req.session.oidc.nonce,
    code_challenge: await oidc.calculatePKCECodeChallenge(verifier), code_challenge_method: 'S256',
    // prompt: 'create',   ← para el botón "Crear cuenta" de la app
  });
  res.redirect(url.href);
});

app.get('/auth/callback', async (req, res) => {
  const { verifier, state, nonce } = req.session.oidc;
  const tokens = await oidc.authorizationCodeGrant(config, new URL(req.originalUrl, process.env.OIDC_REDIRECT_URI), {
    pkceCodeVerifier: verifier, expectedState: state, expectedNonce: nonce,
  });
  req.session.user = tokens.claims();   // { sub, name, preferred_username, email, roles: ['operador'] }
  res.redirect('/');
});
```

- **Sesiones largas (web que llama a su API con el access token, apps móviles y de escritorio):** agrega
  `offline_access` al `scope` y recibirás un `refresh_token`. Cámbialo por tokens nuevos antes de que venza el
  access token (1 h) con `grant_type=refresh_token` en `/oauth/token`. **Cada uso devuelve un refresh token
  nuevo: guarda siempre el último**; si se presenta uno ya usado, auth cierra esa sesión entera por seguridad.
  Duran 30 días sin uso (90 como máximo) y se invalidan al cerrar sesión, cambiar la contraseña, quitar el
  acceso o desactivar al usuario. Para cerrar sesión desde la app, revócalo en `/oauth/revoke`.
- Guarda en la base de datos de **tu app** solo lo propio (dispositivos, proyectos…) ligado a `sub`,
  el identificador estable del usuario. Nada de contraseñas.
- `roles` incluye `superadmin` cuando eres tú: úsalo para darte acceso total en cada app.
- Cerrar sesión: `${OIDC_ISSUER}/oauth/logout?client_id=…&post_logout_redirect_uri=…` (registrada en la app).
- Para proteger una API con el `access_token`: `jwtVerify(token, createRemoteJWKSet(new URL(issuer + '/oauth/jwks')), { issuer, audience: clientId })`.

### Roles y permisos de cada app

Al registrar la app eliges de dónde salen sus roles:

| Opción | Cuándo usarla |
|---|---|
| **Los publica la app** (recomendado) | La app expone un manifiesto JSON público; auth-bgyato lo sincroniza al guardar, con *Sincronizar ahora* y cada día. Los roles quedan de solo lectura. |
| **Definirlos aquí** | La app no publica manifiesto: defines clave, nombre y descripción de cada rol. |
| **Sin roles** | La app no los usa: los usuarios con acceso entran sin rol y la app decide. |

Formato del manifiesto (`bgyato-roles/v1`), p. ej. en `GET /api/auth/roles-manifest`:

```json
{
  "schema": "bgyato-roles/v1",
  "defaultRole": "viewer",
  "permissions": [
    { "key": "devices.manage", "group": "Dispositivos", "name": "Gestionar dispositivos", "description": "Crear, editar y dar de baja equipos." }
  ],
  "roles": [
    { "key": "admin",  "name": "Administrador", "description": "Acceso total.", "permissions": ["devices.manage"] },
    { "key": "viewer", "name": "Lector",        "description": "Solo consulta.", "permissions": [] }
  ]
}
```

El token solo lleva la **clave** del rol (`roles: ["viewer"]`); la app traduce rol → permisos con su propio
código, el mismo que genera el manifiesto (así nunca se contradicen). Ejemplo completo: el panel de control
(`panel-servicios/server/src/modules/auth/permissions.js`).

### Cierre de sesión por canal trasero

Registra en la app su **URL de cierre de sesión por canal trasero** (p. ej. `https://devices.bgyato.com/api/auth/backchannel-logout`).
auth-bgyato le envía un `POST` con `logout_token` (JWT RS256, `typ: logout+jwt`, `sub` = usuario,
evento `http://schemas.openid.net/event/backchannel-logout`). La app lo verifica con `/oauth/jwks`
(issuer y audience = su `client_id`) y cierra las sesiones de ese `sub`. La plantilla `bgyato-app-template`
y el panel ya lo implementan. Si usas Cloudflare Access en la app, deja esa ruta en *Bypass*.

### Apps dentro de un iframe

Una app puede mostrar otra en un iframe (Our Devices muestra el acceso remoto de MeshCentral) aunque la
de dentro inicie sesión con Cuenta bgyato. Cuando el navegador indica que `/oauth/authorize` se carga en un
iframe (`Sec-Fetch-Dest: iframe`):

- **Con sesión**, redirige con el código como siempre, y esa respuesta solo la pueden enmarcar los orígenes
  web de las apps activas (`frame-ancestors`, a partir de sus URL de retorno y de inicio).
- **Sin sesión**, nunca muestra el login enmarcado (clickjacking): muestra un aviso con un enlace que abre el
  login en una pestaña nueva. **Sin acceso a la app**, muestra el aviso "Sin acceso".

El resto de páginas sigue con `X-Frame-Options: DENY`.

| Endpoint | Ruta |
|---|---|
| Descubrimiento | `/.well-known/openid-configuration` |
| Autorización | `/oauth/authorize` (code + PKCE S256; `prompt=none\|create`) |
| Token | `/oauth/token` |
| Userinfo | `/oauth/userinfo` |
| Claves públicas | `/oauth/jwks` (RS256) |
| Cierre de sesión | `/oauth/logout` (front-channel) + back-channel a las apps registradas |

## Despliegue (Docker + Cloudflare Tunnel)

```bash
cp .env.example .env
# En .env: configura PUBLIC_URL=https://auth.bgyato.com, JWT_SECRET, SMTP_* y SUPERADMIN_*.
```

Si ya tenías desplegado el contenedor anterior, detén y elimina solo ese
contenedor antes del primer `up` con el nombre nuevo. No elimines el volumen:

```bash
docker stop bgyato-auth
docker rm bgyato-auth
```

Después inicia el servicio:

```bash
docker compose up -d --build
```

Usa el mismo túnel de Cloudflare si ya tienes uno. El contenedor independiente
y las rutas para ambos proyectos están documentados en
[`cloudflare-tunnel`](../cloudflare-tunnel/README.md). En Public Hostnames,
configura `auth.bgyato.com` → `HTTP` → `auth-bgyato:3002`.

- Este servicio **es público** (login y registro): **no** le pongas Cloudflare Access.
  Sí al panel de control.
- `PUBLIC_URL` es el issuer: si cambia, todas las apps deben actualizar `OIDC_ISSUER`.
- La clave de firma se guarda cifrada con `JWT_SECRET`; si cambias el secreto se genera una nueva
  y los usuarios deberán iniciar sesión otra vez.
- Datos en el volumen `bgyato-auth_auth-data` (`/data/auth.db` + `/data/backups/`),
  conservado con ese nombre para que el cambio de nombre del proyecto no cree una BD vacía.

## Seguridad

- Contraseñas bcrypt (mín. 10 caracteres, no pueden contener el usuario).
- Códigos de 6 dígitos: vencen en 10 min, máx. 5 intentos, reenvío cada 60 s, un solo uso.
- Límite de intentos por IP en login, registro y recuperación. La recuperación no revela si un correo existe.
- Sesión en cookie `httpOnly` + `SameSite=Lax`; cambiar contraseña o desactivar a alguien cierra sus sesiones.
- Dispositivos de confianza: cookie `httpOnly` con un identificador aleatorio (en la BD solo su hash), vencen a los N días
  y se eliminan al cambiar/restablecer la contraseña, al desactivar al usuario o con "Cerrar sesiones" desde Usuarios.
  Cada usuario los ve y los quita en *Perfil y seguridad*. La contraseña se sigue pidiendo siempre.
- Tokens RS256 de 1 h, PKCE obligatorio en clientes públicos, URLs de retorno exactas (https o localhost).
- Refresh tokens (solo con `offline_access`): opacos, guardados como hash, rotan en cada uso y su reuso revoca
  toda la familia; atados a la app, a la versión de sesión del usuario y a su acceso vigente.
- App autenticadora (TOTP, RFC 6238: SHA-1, 6 dígitos, 30 s, tolerancia de ±30 s):
  - El secreto se guarda cifrado (AES-256-GCM, clave derivada de `JWT_SECRET`; si cambias
    `JWT_SECRET`, cada usuario debe entrar con un código de recuperación o por correo y volver a configurarla).
  - Configurarla, desactivarla o generar códigos nuevos pide la contraseña; un código ya aceptado no se acepta otra vez.
  - 10 códigos de recuperación de un solo uso (solo su hash en la BD); usar uno avisa por correo.
  - Entre la contraseña y el código, el navegador solo recibe un token de 5 min firmado con otra clave: no sirve como sesión.
  - Límite de intentos por IP y por cuenta. Un superadministrador puede quitarla a un usuario desde *Usuarios*.
- `DISABLE_OTP=true` en `.env` desactiva la verificación por correo (emergencia). No afecta a la app autenticadora:
  para eso están los códigos de recuperación o `npm run recover-superadmin`.
