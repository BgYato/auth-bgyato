// Registra una aplicación (cliente OIDC) desde la terminal.
// Uso:
//   npm run create-app -- --name "Panel de control" \
//     --redirect http://localhost:5173/api/auth/callback \
//     --logout http://localhost:5173/login --home http://localhost:5173/ \
//     [--access restricted|all] [--roles admin,viewer | --manifest URL] [--role viewer] [--registration] [--public] [--json]
import { parseArgs } from 'node:util';
import { appSchema, appsRepo } from '../src/modules/identity/apps.repo.js';
import { syncRoles } from '../src/modules/identity/roles-sync.js';
import { appSettings } from '../src/modules/settings/settings.js';

const { values } = parseArgs({
  options: {
    name: { type: 'string' },
    description: { type: 'string', default: '' },
    redirect: { type: 'string', multiple: true, default: [] },
    logout: { type: 'string', multiple: true, default: [] },
    home: { type: 'string' },
    access: { type: 'string', default: 'restricted' },
    role: { type: 'string', default: '' },
    roles: { type: 'string', default: '' },
    manifest: { type: 'string' },
    registration: { type: 'boolean', default: false },
    public: { type: 'boolean', default: false },
    json: { type: 'boolean', default: false },
  },
});

const parsed = appSchema.safeParse({
  name: values.name,
  description: values.description,
  clientType: values.public ? 'public' : 'confidential',
  redirectUris: values.redirect,
  postLogoutRedirectUris: values.logout,
  homeUrl: values.home ?? null,
  accessMode: values.access,
  roles: values.roles,
  rolesManifestUrl: values.manifest ?? null,
  defaultRole: values.role,
  allowRegistration: values.registration,
});
if (!parsed.success) {
  for (const i of parsed.error.issues) console.error(`✖ ${i.path.join('.') || 'datos'}: ${i.message}`);
  process.exit(1);
}
if (appsRepo.list().some((a) => a.name.toLowerCase() === parsed.data.name.toLowerCase())) {
  console.error(`✖ Ya existe una aplicación llamada "${parsed.data.name}". Gestiónala desde la interfaz.`);
  process.exit(1);
}

const { id, clientSecret } = appsRepo.create(parsed.data);
if (parsed.data.rolesManifestUrl) {
  await syncRoles(appsRepo.get(id)).then((r) => !values.json && console.log(`✔ Roles sincronizados: ${r.roles} roles, ${r.permissions} permisos`)).catch((e) => console.error(`⚠ ${e.message}`));
}
const app = appsRepo.get(id);
const out = { issuer: appSettings.publicUrl(), clientId: app.clientId, clientSecret };
if (values.json) {
  console.log(JSON.stringify(out));
} else {
  console.log(`\n✔ Aplicación "${app.name}" registrada\n`);
  console.log(`AUTH_ISSUER=${out.issuer}`);
  console.log(`AUTH_CLIENT_ID=${out.clientId}`);
  if (clientSecret) console.log(`AUTH_CLIENT_SECRET=${clientSecret}`);
  console.log('\nGuarda el secreto ahora: no se vuelve a mostrar.\n');
}
