import { useState } from 'react';
import { AppWindow, Check, Copy, ExternalLink, KeyRound, Pencil, Plus, RefreshCw, ShieldCheck, Trash2, TriangleAlert, UserMinus, UserPlus, Users } from 'lucide-react';
import { api } from '../api/client.js';
import Modal from '../components/Modal.jsx';
import { Card, EmptyState, ErrorState, Field, Loading, PageHeader, RoleSelect, Segmented, Spinner, StatusBadge, Toggle } from '../components/ui.jsx';
import { useFeedback } from '../context/FeedbackContext.jsx';
import { useAction, useResource } from '../hooks/useResource.js';
import { timeAgo } from '../lib/format.js';

const EMPTY = {
  name: '', description: '', clientType: 'confidential', redirectUris: '', postLogoutRedirectUris: '',
  homeUrl: '', accessMode: 'restricted', defaultRole: '', allowRegistration: false, enabled: true,
  brandColor: '', logoUrl: '', tagline: '', backchannelLogoutUri: '',
};

function useCopy(feedback) {
  return (text, label = 'Copiado') => navigator.clipboard?.writeText(text).then(() => feedback.toast(label));
}

function CopyRow({ label, value, secret, onCopy }) {
  return (
    <div className="copy-row">
      <span className="copy-label">{label}</span>
      <code className={`code ${secret ? 'code-secret' : ''}`}>{value}</code>
      <button className="icon-btn" title="Copiar" onClick={() => onCopy(value, `${label} copiado`)}><Copy size={15} /></button>
    </div>
  );
}

/** Credenciales y variables para configurar la otra aplicación. */
function IntegrationCard({ app, secret, onCopy }) {
  const env = [
    `OIDC_ISSUER=${app.integration.issuer}`,
    `OIDC_CLIENT_ID=${app.clientId}`,
    app.clientType === 'confidential' ? `OIDC_CLIENT_SECRET=${secret ?? '<el secreto que guardaste>'}` : null,
    `OIDC_REDIRECT_URI=${app.integration.redirectUri ?? ''}`,
    'OIDC_SCOPES=openid profile email',
  ].filter(Boolean).join('\n');

  return (
    <div className="stack-sm">
      {secret && (
        <div className="alert alert-warning">
          <KeyRound size={16} />
          <span>Copia el <strong>secreto</strong> ahora: por seguridad no se volverá a mostrar. Si lo pierdes, genera uno nuevo.</span>
        </div>
      )}
      <CopyRow label="Client ID" value={app.clientId} onCopy={onCopy} />
      {secret && <CopyRow label="Client secret" value={secret} secret onCopy={onCopy} />}
      <CopyRow label="Discovery" value={app.integration.discoveryUrl} onCopy={onCopy} />
      <div>
        <div className="toolbar">
          <span className="field-label">Variables para el <code>.env</code> de la aplicación</span>
          <button className="btn btn-sm" onClick={() => onCopy(env, 'Variables copiadas')}><Copy size={14} /> Copiar</button>
        </div>
        <pre className="code block text-sm">{env}</pre>
      </div>
    </div>
  );
}

/** Editor de roles definidos a mano: clave técnica + nombre y descripción en español. */
function ManualRolesEditor({ roles, onChange, error }) {
  const update = (i, k, v) => onChange(roles.map((r, j) => (j === i ? { ...r, [k]: v } : r)));
  return (
    <div className="stack-sm">
      {roles.length === 0 && <p className="text-muted text-sm">Aún no hay roles. Agrega los que entiende tu aplicación.</p>}
      {roles.map((r, i) => (
        <div key={i} className="role-row">
          <input className="input mono" placeholder="clave (p. ej. operador)" value={r.key} onChange={(e) => update(i, 'key', e.target.value)} aria-label="Clave del rol" />
          <input className="input" placeholder="Nombre visible (p. ej. Operador)" value={r.name} onChange={(e) => update(i, 'name', e.target.value)} aria-label="Nombre del rol" />
          <input className="input" placeholder="Qué puede hacer (opcional)" value={r.description} onChange={(e) => update(i, 'description', e.target.value)} aria-label="Descripción del rol" />
          <button type="button" className="icon-btn icon-btn-danger" title="Quitar rol" onClick={() => onChange(roles.filter((_, j) => j !== i))}><Trash2 size={16} /></button>
        </div>
      ))}
      {error && <span className="field-error">{error}</span>}
      <div><button type="button" className="btn btn-sm" onClick={() => onChange([...roles, { key: '', name: '', description: '' }])}><Plus size={14} /> Agregar rol</button></div>
    </div>
  );
}

const ROLE_MODES = [
  { value: 'manifest', label: 'Los publica la app' },
  { value: 'manual', label: 'Definirlos aquí' },
  { value: 'none', label: 'Sin roles' },
];

function AppFormModal({ app, onClose, onSaved }) {
  const editing = Boolean(app);
  const [form, setForm] = useState(app
    ? {
      ...EMPTY, ...app, homeUrl: app.homeUrl ?? '', brandColor: app.brandColor ?? '', logoUrl: app.logoUrl ?? '', tagline: app.tagline ?? '', backchannelLogoutUri: app.backchannelLogoutUri ?? '',
      rolesMode: app.rolesManifestUrl ? 'manifest' : app.roles?.length ? 'manual' : 'none',
      rolesManifestUrl: app.rolesManifestUrl ?? '',
      roles: (app.roles ?? []).map(({ key, name, description }) => ({ key, name, description })),
      redirectUris: app.redirectUris.join('\n'), postLogoutRedirectUris: app.postLogoutRedirectUris.join('\n'),
    }
    : { ...EMPTY, rolesMode: 'none', rolesManifestUrl: '', roles: [] });
  const [errors, setErrors] = useState({});
  const [saving, setSaving] = useState(false);
  const set = (k) => (v) => setForm((f) => ({ ...f, [k]: v?.target ? v.target.value : v }));
  const err = (prefix) => Object.entries(errors).find(([k]) => k === prefix || k.startsWith(`${prefix}.`))?.[1];

  // Roles disponibles para elegir el rol por defecto
  const availableRoles = form.rolesMode === 'manual'
    ? form.roles.filter((r) => r.key.trim()).map((r) => ({ key: r.key.trim(), name: r.name || r.key }))
    : form.rolesMode === 'manifest' ? (app?.rolesManifestUrl === form.rolesManifestUrl ? app.roles : []) : [];

  async function submit(e) {
    e.preventDefault();
    setSaving(true);
    setErrors({});
    const body = {
      name: form.name, description: form.description, clientType: form.clientType,
      redirectUris: form.redirectUris, postLogoutRedirectUris: form.postLogoutRedirectUris,
      homeUrl: form.homeUrl, accessMode: form.accessMode, allowRegistration: form.allowRegistration, enabled: form.enabled,
      brandColor: form.brandColor, logoUrl: form.logoUrl, tagline: form.tagline, backchannelLogoutUri: form.backchannelLogoutUri,
      rolesManifestUrl: form.rolesMode === 'manifest' ? form.rolesManifestUrl : null,
      roles: form.rolesMode === 'manual' ? form.roles.filter((r) => r.key.trim() || r.name.trim()) : [],
      defaultRole: form.rolesMode === 'none' ? '' : form.defaultRole,
    };
    try {
      onSaved(editing ? await api.put(`/apps/${app.id}`, body) : await api.post('/apps', body));
    } catch (error) {
      setErrors({ ...error.fields, _form: Object.keys(error.fields ?? {}).length ? null : error.message });
      setSaving(false);
    }
  }

  return (
    <Modal
      title={editing ? `Editar ${app.name}` : 'Registrar aplicación'}
      subtitle="Un proyecto que delega el inicio de sesión en tu cuenta bgyato (OpenID Connect)."
      size="lg"
      onClose={onClose}
      footer={(
        <>
          <button className="btn" onClick={onClose}>Cancelar</button>
          <button className="btn btn-primary" form="app-form" disabled={saving}>{saving && <Spinner />} {editing ? 'Guardar' : 'Registrar'}</button>
        </>
      )}
    >
      <form id="app-form" className="form" onSubmit={submit}>
        {errors._form && <div className="alert alert-error">{errors._form}</div>}
        <div className="form-grid">
          <Field label="Nombre" error={errors.name}>
            <input className="input" value={form.name} onChange={set('name')} placeholder="Gestión de dispositivos" autoFocus />
          </Field>
          <Field label="URL de inicio" error={errors.homeUrl} hint="Para el portal Mis aplicaciones">
            <input className="input" value={form.homeUrl} onChange={set('homeUrl')} placeholder="https://dispositivos.bgyato.com" />
          </Field>
          <Field label="Descripción" error={errors.description} className="span-2">
            <input className="input" value={form.description} onChange={set('description')} />
          </Field>
        </div>

        <fieldset>
          <legend>Tipo de aplicación</legend>
          <Segmented
            value={form.clientType}
            onChange={set('clientType')}
            options={[{ value: 'confidential', label: 'Con backend (confidencial)' }, { value: 'public', label: 'Solo frontend / móvil (pública)' }]}
          />
          <p className="field-hint">
            {form.clientType === 'confidential'
              ? 'Tiene servidor propio que guarda un secreto (Node, Python, PHP…). Recomendado.'
              : 'SPA o app móvil sin servidor: no usa secreto y PKCE es obligatorio.'}
          </p>
        </fieldset>

        <Field label="URLs de retorno (redirect URI)" error={err('redirectUris')} hint="Una por línea. HTTPS para web; las apps nativas públicas pueden usar un esquema reverse-DNS.">
          <textarea className="input mono" rows={3} value={form.redirectUris} onChange={set('redirectUris')} placeholder={'https://dispositivos.bgyato.com/oidc/callback\ncom.bgyato.ourdevicesmobile://oidc/callback'} />
        </Field>
        <Field label="URLs tras cerrar sesión (opcional)" error={err('postLogoutRedirectUris')} hint="Una por línea">
          <textarea className="input mono" rows={2} value={form.postLogoutRedirectUris} onChange={set('postLogoutRedirectUris')} placeholder="https://dispositivos.bgyato.com/" />
        </Field>
        <Field label="URL de cierre de sesión por canal trasero (recomendado)" error={errors.backchannelLogoutUri}
          hint="La Cuenta bgyato avisa aquí (servidor a servidor) cuando hay que cerrar la sesión de un usuario: lo desactivas, cambia su contraseña o su rol, o cierra sesión.">
          <input className="input mono" value={form.backchannelLogoutUri} onChange={set('backchannelLogoutUri')} placeholder="https://dispositivos.bgyato.com/api/auth/backchannel-logout" />
        </Field>

        <fieldset>
          <legend>Marca en el inicio de sesión</legend>
          <p className="field-hint">Cuando alguien llega desde esta app, el login, el registro y la recuperación muestran su logo y su color.</p>
          <div className="brand-editor">
            <div className="form-grid">
              <Field label="Color" error={errors.brandColor}>
                <div className="input-group">
                  <input type="color" className="color-input" value={/^#[0-9a-f]{6}$/i.test(form.brandColor) ? form.brandColor : '#7c3aed'} onChange={set('brandColor')} />
                  <input className="input mono" value={form.brandColor} onChange={set('brandColor')} placeholder="#0d9488" />
                </div>
              </Field>
              <Field label="Logo (opcional)" error={errors.logoUrl} hint="URL https de una imagen; si no, se usa la inicial">
                <input className="input" value={form.logoUrl} onChange={set('logoUrl')} placeholder="https://devices.bgyato.com/logo.svg" />
              </Field>
              <Field label="Mensaje (opcional)" error={errors.tagline} className="span-2">
                <input className="input" value={form.tagline} onChange={set('tagline')} placeholder="Gestiona tus equipos desde cualquier lugar" maxLength={120} />
              </Field>
            </div>
            <div className="brand-preview" style={/^#[0-9a-f]{6}$/i.test(form.brandColor) ? { '--bp': form.brandColor } : undefined}>
              {form.logoUrl ? <img src={form.logoUrl} alt="" /> : <div className="brand-preview-tile">{(form.name || 'A')[0].toUpperCase()}</div>}
              <strong>{form.name || 'Tu aplicación'}</strong>
              <span>{form.tagline || 'Inicia sesión con tu Cuenta bgyato para continuar'}</span>
              <div className="brand-preview-btn">Iniciar sesión</div>
            </div>
          </div>
        </fieldset>

        <fieldset>
          <legend>Roles y permisos</legend>
          <Segmented value={form.rolesMode} onChange={set('rolesMode')} options={ROLE_MODES} />
          {form.rolesMode === 'manifest' && (
            <Field label="URL del manifiesto de roles" error={errors.rolesManifestUrl}
              hint="La app publica sus roles y permisos en español (formato bgyato-roles/v1). Se sincronizan al guardar y cada día.">
              <input className="input mono" value={form.rolesManifestUrl} onChange={set('rolesManifestUrl')} placeholder="https://panel.bgyato.com/api/auth/roles-manifest" />
            </Field>
          )}
          {form.rolesMode === 'manual' && <ManualRolesEditor roles={form.roles} onChange={set('roles')} error={err('roles')} />}
          {form.rolesMode === 'none' && (
            <p className="field-hint">La app no usa roles: los usuarios con acceso entran sin rol y la app decide qué mostrarles.</p>
          )}
        </fieldset>

        <fieldset>
          <legend>Acceso</legend>
          <div className="form-grid">
            <Field label="Quién puede entrar">
              <select className="input" value={form.accessMode} onChange={set('accessMode')}>
                <option value="restricted">Solo usuarios asignados</option>
                <option value="all">Todos los usuarios activos</option>
              </select>
            </Field>
            {form.rolesMode !== 'none' && (
              <Field label="Rol por defecto" error={errors.defaultRole}
                hint={form.rolesMode === 'manifest' && !availableRoles.length ? 'Lo indica el manifiesto; podrás cambiarlo tras sincronizar.' : 'Para usuarios asignados sin rol propio'}>
                <RoleSelect app={{ roles: availableRoles, defaultRole: '' }} value={form.defaultRole} onChange={set('defaultRole')} className="input" disabled={!availableRoles.length} />
              </Field>
            )}
          </div>
          <Toggle
            checked={form.allowRegistration}
            onChange={set('allowRegistration')}
            label="Quien se registre desde esta app obtiene acceso"
            description="Con el rol por defecto. La app abre el registro enviando prompt=create."
          />
        </fieldset>
        <Toggle checked={form.enabled} onChange={set('enabled')} label="Aplicación habilitada" description="Si la deshabilitas, nadie podrá iniciar sesión en ella" />
      </form>
    </Modal>
  );
}

/** Vista presentable de los roles de una app y sus permisos agrupados. */
function RolesModal({ app: initial, onClose, onChanged, feedback }) {
  const [app, setApp] = useState(initial);
  const { busy, run } = useAction(feedback);
  const permByKey = new Map((app.permissions ?? []).map((p) => [p.key, p]));

  async function sync() {
    const r = await run('sync', () => api.post(`/apps/${app.id}/roles/sync`));
    if (!r) return;
    setApp(r);
    onChanged();
    const orphans = r.result.orphans;
    feedback.toast(orphans.length
      ? `Sincronizado. Atención: ${orphans.map((o) => `${o.username} (${o.role})`).join(', ')} tiene(n) un rol que la app ya no define`
      : `Sincronizado: ${r.result.roles} roles y ${r.result.permissions} permisos`, orphans.length ? 'error' : 'success');
  }

  const grouped = (keys) => {
    const groups = new Map();
    for (const k of keys) {
      const p = permByKey.get(k) ?? { key: k, name: k, group: 'Otros' };
      if (!groups.has(p.group)) groups.set(p.group, []);
      groups.get(p.group).push(p);
    }
    return [...groups.entries()];
  };

  return (
    <Modal
      title={`Roles y permisos · ${app.name}`}
      subtitle={app.rolesManifestUrl
        ? <>Publicados por la app{app.rolesSyncedAt ? ` · sincronizados ${timeAgo(app.rolesSyncedAt)}` : ''}</>
        : app.roles.length ? 'Definidos manualmente en Cuenta bgyato' : 'Esta aplicación no usa roles'}
      size="xl"
      onClose={onClose}
      footer={app.rolesManifestUrl && (
        <>
          <span className="text-muted text-sm mono truncate ml-auto-left">{app.rolesManifestUrl}</span>
          <button className="btn" onClick={sync} disabled={busy === 'sync'}>{busy === 'sync' ? <Spinner /> : <RefreshCw size={16} />} Sincronizar ahora</button>
        </>
      )}
    >
      {app.rolesSyncError && <div className="alert alert-error"><span>Última sincronización fallida: {app.rolesSyncError}</span></div>}
      {!app.roles.length ? (
        <EmptyState icon={ShieldCheck} title="Sin roles" description="Los usuarios con acceso entran sin rol; la aplicación decide qué pueden hacer." />
      ) : (
        <div className="roles-grid">
          {app.roles.map((r) => (
            <article key={r.key} className={`role-card ${r.key === app.defaultRole ? 'is-default' : ''}`}>
              <header>
                <div className="role-avatar">{(r.name || r.key)[0].toUpperCase()}</div>
                <div className="min-w-0">
                  <h3>{r.name}</h3>
                  <code className="text-sm text-muted">{r.key}</code>
                </div>
                {r.key === app.defaultRole && <span className="tag tag-accent">por defecto</span>}
              </header>
              {r.description && <p className="text-muted text-sm">{r.description}</p>}
              {app.permissions?.length > 0 && (
                r.permissions.length ? (
                  <div className="perm-groups">
                    {grouped(r.permissions).map(([group, perms]) => (
                      <div key={group} className="perm-group">
                        <span className="perm-group-title">{group}</span>
                        <ul>
                          {perms.map((p) => (
                            <li key={p.key} title={p.description || p.key}><Check size={13} /> {p.name}</li>
                          ))}
                        </ul>
                      </div>
                    ))}
                  </div>
                ) : <p className="text-sm text-muted perm-none">Solo consulta: sin permisos de modificación.</p>
              )}
            </article>
          ))}
        </div>
      )}
      {app.permissions?.length > 0 && (
        <details className="perm-catalog">
          <summary>Catálogo completo de permisos ({app.permissions.length})</summary>
          <table className="table">
            <thead><tr><th>Permiso</th><th>Grupo</th><th className="hide-sm">Descripción</th></tr></thead>
            <tbody>
              {app.permissions.map((p) => (
                <tr key={p.key}>
                  <td><strong>{p.name}</strong><div className="text-muted text-sm mono">{p.key}</div></td>
                  <td className="text-sm">{p.group}</td>
                  <td className="hide-sm text-sm text-muted">{p.description}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </details>
      )}
    </Modal>
  );
}

function AccessModal({ app, users, onClose, feedback }) {
  const { data, reload } = useResource(`/apps/${app.id}`);
  const [userId, setUserId] = useState('');
  const [role, setRole] = useState('');
  const { busy, run } = useAction(feedback);
  const assigned = new Set((data?.access ?? []).map((a) => a.userId));

  async function grant(e) {
    e.preventDefault();
    if (!userId) return;
    if ((await run('grant', () => api.put(`/apps/${app.id}/access/${userId}`, { role }), 'Acceso concedido')) !== undefined) {
      setUserId('');
      setRole('');
      reload();
    }
  }

  async function updateRole(uid, newRole) {
    await run(`role-${uid}`, () => api.put(`/apps/${app.id}/access/${uid}`, { role: newRole }), 'Rol actualizado');
    reload();
  }

  async function revoke(a) {
    const ok = await feedback.confirm({ title: 'Quitar acceso', message: `${a.username} ya no podrá iniciar sesión en ${app.name}.`, confirmLabel: 'Quitar', danger: true });
    if (ok && (await run(`rm-${a.userId}`, () => api.del(`/apps/${app.id}/access/${a.userId}`), 'Acceso retirado')) !== undefined) reload();
  }

  return (
    <Modal title={`Usuarios · ${app.name}`} subtitle={app.accessMode === 'all' ? 'Abierta a todos los usuarios activos; aquí asignas roles específicos.' : 'Solo los usuarios de esta lista pueden entrar.'} size="lg" onClose={onClose}>
      <form className="input-group" onSubmit={grant}>
        <select className="input" value={userId} onChange={(e) => setUserId(e.target.value)}>
          <option value="">Selecciona un usuario…</option>
          {users.filter((u) => !assigned.has(u.id)).map((u) => <option key={u.id} value={u.id}>{u.name || u.username} (@{u.username})</option>)}
        </select>
        <RoleSelect app={app} value={role} onChange={setRole} className="input role-input" aria-label="Rol" />
        <button className="btn btn-primary" disabled={!userId || busy === 'grant'}>{busy === 'grant' ? <Spinner /> : <UserPlus size={16} />} Agregar</button>
      </form>
      {!data ? <Loading /> : data.access.length === 0 ? (
        <EmptyState icon={Users} title="Sin usuarios asignados" description={app.accessMode === 'all' ? 'Todos los usuarios activos entran con el rol por defecto.' : 'Agrega usuarios para que puedan iniciar sesión.'} />
      ) : (
        <ul className="list list-bordered">
          {data.access.map((a) => (
            <li key={a.userId}>
              <div className="cell-main">
                <div className="avatar avatar-light">{(a.name || a.username)[0].toUpperCase()}</div>
                <div className="min-w-0">
                  <span className="link-strong">{a.name || a.username}</span>
                  {!a.active && <span className="tag">inactivo</span>}
                  <div className="text-muted text-sm">@{a.username}{a.email ? ` · ${a.email}` : ''}</div>
                </div>
              </div>
              <div className="row-actions">
                {app.roles?.length ? (
                  <RoleSelect app={app} value={a.role} onChange={(v) => updateRole(a.userId, v)} aria-label="Rol" />
                ) : (
                  <input
                    className="input input-sm mono role-input"
                    defaultValue={a.role}
                    placeholder={app.defaultRole || 'rol'}
                    onBlur={(e) => e.target.value !== a.role && updateRole(a.userId, e.target.value)}
                    aria-label="Rol"
                  />
                )}
                <button className="icon-btn icon-btn-danger" title="Quitar acceso" onClick={() => revoke(a)}><UserMinus size={16} /></button>
              </div>
            </li>
          ))}
        </ul>
      )}
    </Modal>
  );
}

export default function AppsPage() {
  const feedback = useFeedback();
  const copy = useCopy(feedback);
  const { run } = useAction(feedback);
  const { data, error, loading, reload } = useResource('/apps');
  const { data: users } = useResource('/users');
  const [editing, setEditing] = useState(null);
  const [credentials, setCredentials] = useState(null); // { app, secret }
  const [access, setAccess] = useState(null);
  const [rolesFor, setRolesFor] = useState(null);

  async function showIntegration(app) {
    const full = await run('int', () => api.get(`/apps/${app.id}`));
    if (full) setCredentials({ app: full, secret: null });
  }

  async function rotate(app) {
    const ok = await feedback.confirm({
      title: 'Generar nuevo secreto',
      message: `El secreto actual de ${app.name} dejará de funcionar de inmediato. Tendrás que actualizarlo en la aplicación.`,
      confirmLabel: 'Generar', danger: true,
    });
    if (!ok) return;
    const r = await run('rotate', () => api.post(`/apps/${app.id}/rotate-secret`));
    if (r) setCredentials({ app: await api.get(`/apps/${app.id}`), secret: r.clientSecret });
  }

  async function remove(app) {
    const ok = await feedback.confirm({ title: 'Eliminar aplicación', message: `Nadie podrá volver a iniciar sesión en ${app.name} con el panel.`, confirmLabel: 'Eliminar', danger: true });
    if (ok && (await run('del', () => api.del(`/apps/${app.id}`), 'Aplicación eliminada')) !== undefined) reload();
  }

  if (loading && !data) return <Loading />;
  if (error && !data) return <ErrorState error={error} onRetry={reload} />;

  return (
    <>
      <PageHeader
        title="Aplicaciones"
        description="Tus proyectos que inician sesión con la cuenta bgyato (OpenID Connect). Los superadministradores entran a todas."
        actions={<button className="btn btn-primary" onClick={() => setEditing('new')}><Plus size={16} /> Registrar aplicación</button>}
      />

      {data.length === 0 ? (
        <Card>
          <EmptyState
            icon={AppWindow}
            title="Aún no hay aplicaciones conectadas"
            description="Registra un proyecto (p. ej. Our Devices) para que sus usuarios inicien sesión con su cuenta bgyato."
            action={<button className="btn btn-primary" onClick={() => setEditing('new')}><Plus size={16} /> Registrar aplicación</button>}
          />
        </Card>
      ) : (
        <div className="app-grid">
          {data.map((app) => (
            <article key={app.id} className={`card app-card ${app.enabled ? '' : 'row-muted'}`}>
              <div className="app-card-head">
                <div className="app-icon" style={app.brandColor ? { background: app.brandColor } : undefined}>{app.name[0].toUpperCase()}</div>
                <div className="min-w-0">
                  <h3 className="truncate">{app.name}</h3>
                  <div className="text-muted text-sm mono truncate">{app.clientId}</div>
                </div>
                {app.enabled ? <StatusBadge status="up" label="Activa" /> : <StatusBadge status="paused" label="Deshabilitada" />}
              </div>
              {app.description && <p className="text-muted text-sm">{app.description}</p>}
              <dl className="kv text-sm">
                <dt>Tipo</dt><dd>{app.clientType === 'confidential' ? 'Con backend' : 'Pública (PKCE)'}</dd>
                <dt>Acceso</dt><dd>{app.accessMode === 'all' ? 'Todos los usuarios' : `${app.usersCount} usuario(s) asignado(s)`}{app.allowRegistration ? ' · registro abierto' : ''}</dd>
                <dt>Roles</dt><dd>
                  {app.roles?.length
                    ? <span className="mini-chips">{app.roles.map((r) => <span key={r.key} className={`tag ${r.key === app.defaultRole ? 'tag-accent' : ''}`} title={r.key === app.defaultRole ? 'Rol por defecto' : r.description || r.key}>{r.name}</span>)}</span>
                    : <span className="text-muted">sin roles</span>}
                  {app.rolesManifestUrl && (app.rolesSyncError
                    ? <div className="text-sm field-error"><TriangleAlert size={12} /> sincronización fallida</div>
                    : <div className="text-sm text-muted">publicados por la app{app.rolesSyncedAt ? ` · ${timeAgo(app.rolesSyncedAt)}` : ''}</div>)}
                </dd>
                <dt>Último uso</dt><dd>{app.lastUsedAt ? timeAgo(app.lastUsedAt) : 'Nunca'}</dd>
              </dl>
              <div className="app-card-actions">
                <button className="btn btn-sm" onClick={() => setAccess(app)}><Users size={14} /> Usuarios</button>
                <button className="btn btn-sm" onClick={() => setRolesFor(app)}><ShieldCheck size={14} /> Roles</button>
                <button className="btn btn-sm" onClick={() => showIntegration(app)}><KeyRound size={14} /> Integración</button>
                <div className="ml-auto row-actions">
                  {app.homeUrl && <a className="icon-btn" href={app.homeUrl} target="_blank" rel="noreferrer" title="Abrir"><ExternalLink size={16} /></a>}
                  <button className="icon-btn" title="Editar" onClick={() => setEditing(app)}><Pencil size={16} /></button>
                  <button className="icon-btn icon-btn-danger" title="Eliminar" onClick={() => remove(app)}><Trash2 size={16} /></button>
                </div>
              </div>
            </article>
          ))}
        </div>
      )}

      {editing && (
        <AppFormModal
          app={editing === 'new' ? null : editing}
          onClose={() => setEditing(null)}
          onSaved={(saved) => {
            setEditing(null);
            reload();
            feedback.toast(editing === 'new' ? 'Aplicación registrada' : 'Cambios guardados');
            if (saved.syncError) feedback.toast(saved.syncError, 'error');
            else if (saved.sync) feedback.toast(`Roles sincronizados: ${saved.sync.roles} roles, ${saved.sync.permissions} permisos`);
            if (saved.clientSecret || editing === 'new') setCredentials({ app: saved, secret: saved.clientSecret });
          }}
        />
      )}

      {credentials && (
        <Modal
          title={`Integración · ${credentials.app.name}`}
          subtitle="Configura tu aplicación con estos datos (cualquier librería OpenID Connect sirve)."
          size="lg"
          onClose={() => setCredentials(null)}
          footer={(
            <>
              {credentials.app.clientType === 'confidential' && !credentials.secret && (
                <button className="btn btn-danger-ghost" onClick={() => rotate(credentials.app)}><KeyRound size={16} /> Generar nuevo secreto</button>
              )}
              <button className="btn btn-primary" onClick={() => setCredentials(null)}>Listo</button>
            </>
          )}
        >
          <IntegrationCard app={credentials.app} secret={credentials.secret} onCopy={copy} />
        </Modal>
      )}

      {rolesFor && <RolesModal app={rolesFor} feedback={feedback} onChanged={reload} onClose={() => setRolesFor(null)} />}
      {access && <AccessModal app={access} users={users ?? []} feedback={feedback} onClose={() => { setAccess(null); reload(); }} />}
    </>
  );
}
