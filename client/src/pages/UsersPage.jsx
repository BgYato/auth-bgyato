import { useState } from 'react';
import { AppWindow, KeyRound, LogOut, Pencil, Plus, Search, ShieldCheck, Trash2, UserRound } from 'lucide-react';
import { api } from '../api/client.js';
import Modal from '../components/Modal.jsx';
import { PasswordStrength } from '../components/PasswordForm.jsx';
import { Card, EmptyState, ErrorState, Field, Loading, PageHeader, RoleSelect, Spinner, StatusBadge, Toggle, roleLabel } from '../components/ui.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { useFeedback } from '../context/FeedbackContext.jsx';
import { useMemo } from 'react';
import { useAction, useResource } from '../hooks/useResource.js';
import { timeAgo } from '../lib/format.js';

export const ROLES = { superadmin: 'Superadministrador', user: 'Usuario' };

/** Selección de aplicaciones a las que puede entrar el usuario, con su rol en cada una. */
function AppsAccessEditor({ apps, value, onChange }) {
  const byId = new Map(value.map((a) => [a.appId, a]));
  const toggle = (app, on) => onChange(on ? [...value, { appId: app.id, role: app.defaultRole }] : value.filter((a) => a.appId !== app.id));
  const setRole = (appId, role) => onChange(value.map((a) => (a.appId === appId ? { ...a, role } : a)));
  if (!apps.length) return <p className="text-muted text-sm">Aún no hay aplicaciones registradas (sección Aplicaciones).</p>;
  return (
    <div className="check-list">
      {apps.map((app) => {
        const entry = byId.get(app.id);
        return (
          <div key={app.id} className="check check-row">
            <label className="check-main">
              <input type="checkbox" checked={Boolean(entry)} onChange={(e) => toggle(app, e.target.checked)} />
              <span className="min-w-0">
                <span className="link-strong">{app.name}</span>
                {app.accessMode === 'all' && !entry && <span className="text-muted text-sm"> · abierta a todos</span>}
              </span>
            </label>
            {entry && <RoleSelect app={app} value={entry.role} onChange={(v) => setRole(app.id, v)} aria-label={`Rol en ${app.name}`} />}
          </div>
        );
      })}
    </div>
  );
}

function UserFormModal({ user, apps, onClose, onSaved }) {
  const editing = Boolean(user);
  const [form, setForm] = useState(user
    ? { name: user.name, email: user.email ?? '', role: user.role, active: user.active, otpEnabled: user.otpEnabled, apps: user.apps ?? [] }
    : { username: '', name: '', email: '', role: 'user', password: '', mustChangePassword: true, otpEnabled: false, apps: [] });
  const [errors, setErrors] = useState({});
  const [saving, setSaving] = useState(false);
  const set = (k) => (v) => setForm((f) => ({ ...f, [k]: v?.target ? v.target.value : v }));

  async function submit(e) {
    e.preventDefault();
    setSaving(true);
    setErrors({});
    try {
      onSaved(editing ? await api.put(`/users/${user.id}`, form) : await api.post('/users', form));
    } catch (err) {
      setErrors({ ...err.fields, _form: Object.keys(err.fields ?? {}).length ? null : err.message });
      setSaving(false);
    }
  }

  return (
    <Modal
      title={editing ? `Editar ${user.username}` : 'Nuevo usuario'}
      size="lg"
      onClose={onClose}
      footer={(
        <>
          <button className="btn" onClick={onClose}>Cancelar</button>
          <button className="btn btn-primary" form="user-form" disabled={saving}>{saving && <Spinner />} Guardar</button>
        </>
      )}
    >
      <form id="user-form" className="form" onSubmit={submit}>
        {errors._form && <div className="alert alert-error">{errors._form}</div>}
        <div className="form-grid">
          {!editing && (
            <Field label="Usuario" error={errors.username}>
              <input className="input" value={form.username} onChange={set('username')} autoFocus autoComplete="off" />
            </Field>
          )}
          <Field label="Nombre" error={errors.name}>
            <input className="input" value={form.name} onChange={set('name')} />
          </Field>
          <Field label="Correo" error={errors.email} className={editing ? '' : 'span-2'} hint="Necesario para la verificación por correo">
            <input className="input" type="email" value={form.email} onChange={set('email')} />
          </Field>
          <Field label="Rol" error={errors.role}>
            <select className="input" value={form.role} onChange={set('role')}>
              <option value="user">Usuario — entra a las apps que tenga asignadas</option>
              <option value="superadmin">Superadministrador — administra todo y entra a todas las apps</option>
            </select>
          </Field>
        </div>
        {!editing && (
          <>
            <Field label="Contraseña temporal" error={errors.password}>
              <input className="input" type="password" value={form.password} onChange={set('password')} autoComplete="new-password" />
            </Field>
            <PasswordStrength password={form.password} />
            <Toggle checked={form.mustChangePassword} onChange={set('mustChangePassword')} label="Pedir cambio de contraseña al entrar" />
          </>
        )}
        <fieldset>
          <legend>Acceso a aplicaciones</legend>
          <AppsAccessEditor apps={apps} value={form.apps} onChange={set('apps')} />
          <p className="field-hint">El rol se envía a la aplicación en el token (claim <code>roles</code>). Cada app define sus roles en <em>Aplicaciones</em>.</p>
        </fieldset>
        <Toggle checked={form.otpEnabled} onChange={set('otpEnabled')} label="Verificación por correo" description="Pide un código enviado a su correo al iniciar sesión" />
        {editing && <Toggle checked={form.active} onChange={set('active')} label="Usuario activo" description="Si lo desactivas, se cierran sus sesiones" />}
      </form>
    </Modal>
  );
}

function ResetPasswordModal({ user, onClose, onDone }) {
  const [password, setPassword] = useState('');
  const [mustChangePassword, setMust] = useState(true);
  const [error, setError] = useState(null);
  const [saving, setSaving] = useState(false);

  async function submit(e) {
    e.preventDefault();
    setSaving(true);
    try {
      await api.post(`/users/${user.id}/reset-password`, { password, mustChangePassword });
      onDone();
    } catch (err) {
      setError(err.fields?.password ?? err.message);
      setSaving(false);
    }
  }

  return (
    <Modal
      title={`Restablecer contraseña · ${user.username}`}
      size="sm"
      onClose={onClose}
      footer={(
        <>
          <button className="btn" onClick={onClose}>Cancelar</button>
          <button className="btn btn-primary" form="reset-form" disabled={saving}>{saving && <Spinner />} Restablecer</button>
        </>
      )}
    >
      <form id="reset-form" className="form" onSubmit={submit}>
        <Field label="Nueva contraseña" error={error}>
          <input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus autoComplete="new-password" />
        </Field>
        <PasswordStrength password={password} />
        <Toggle checked={mustChangePassword} onChange={setMust} label="Pedir cambio al entrar" />
        <p className="text-muted text-sm">Se cerrarán todas las sesiones abiertas de este usuario.</p>
      </form>
    </Modal>
  );
}

export default function UsersPage() {
  const feedback = useFeedback();
  const { session: account } = useAuth();
  const { data, error, loading, reload } = useResource('/users');
  const { data: apps } = useResource('/apps');
  const { run } = useAction(feedback);
  const [editing, setEditing] = useState(null);
  const [resetting, setResetting] = useState(null);
  const [query, setQuery] = useState('');
  const appById = useMemo(() => new Map((apps ?? []).map((a) => [a.id, a])), [apps]);
  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return (data ?? []).filter((u) => !q || `${u.username} ${u.name} ${u.email ?? ''}`.toLowerCase().includes(q));
  }, [data, query]);

  async function remove(u) {
    const ok = await feedback.confirm({ title: 'Eliminar usuario', message: `Se eliminará "${u.username}". Su actividad pasada se conserva en la bitácora.`, confirmLabel: 'Eliminar', danger: true });
    if (ok && (await run('del', () => api.del(`/users/${u.id}`), 'Usuario eliminado')) !== undefined) reload();
  }

  async function revoke(u) {
    const ok = await feedback.confirm({ title: 'Cerrar sesiones', message: `Se cerrarán todas las sesiones abiertas de "${u.username}".`, confirmLabel: 'Cerrar sesiones' });
    if (ok) run('revoke', () => api.post(`/users/${u.id}/revoke-sessions`), 'Sesiones cerradas');
  }

  async function resetTotp(u) {
    const ok = await feedback.confirm({
      title: 'Quitar app autenticadora',
      message: `${u.username} podrá entrar sin el código de su app (con contraseña, y código por correo si lo tiene activo). Úsalo solo si perdió su teléfono y sus códigos de recuperación. Se le avisará por correo.`,
      confirmLabel: 'Quitar',
      danger: true,
    });
    if (ok && await run(`totp-${u.id}`, () => api.post(`/users/${u.id}/totp/reset`), 'App autenticadora quitada')) reload();
  }

  if (loading && !data) return <Loading />;
  if (error && !data) return <ErrorState error={error} onRetry={reload} />;

  return (
    <>
      <PageHeader
        title="Usuarios"
        description="Una sola cuenta por persona para todas tus aplicaciones."
        actions={(
          <>
            <div className="search">
              <Search size={16} />
              <input className="input" placeholder="Buscar usuario…" value={query} onChange={(e) => setQuery(e.target.value)} />
            </div>
            <button className="btn btn-primary" onClick={() => setEditing('new')}><Plus size={16} /> Nuevo usuario</button>
          </>
        )}
      />
      <Card padded={false}>
        {filtered.length === 0 ? <EmptyState icon={UserRound} title="Sin resultados" /> : (
          <div className="table-wrap">
            <table className="table table-hover table-fixed">
              <thead>
                <tr><th>Usuario</th><th className="col-ports hide-sm">Tipo</th><th className="col-image hide-md">Aplicaciones</th><th className="col-state hide-md">Seguridad</th><th className="col-uptime hide-sm">Último acceso</th><th className="actions-col col-actions-4" /></tr>
              </thead>
              <tbody>
                {filtered.map((u) => (
                  <tr key={u.id} className={u.active ? '' : 'row-muted'}>
                    <td>
                      <div className="cell-main">
                        <div className="avatar avatar-light">{(u.name || u.username)[0].toUpperCase()}</div>
                        <div className="min-w-0">
                          <span className="link-strong">{u.name || u.username}</span>
                          {u.id === account.id && <span className="tag tag-accent">tú</span>}
                          {!u.active && <span className="tag">inactivo</span>}
                          <div className="text-muted text-sm truncate">@{u.username}{u.email ? ` · ${u.email}` : ''}</div>
                        </div>
                      </div>
                    </td>
                    <td className="hide-sm text-sm">{ROLES[u.role]}</td>
                    <td className="hide-md">
                      {u.role === 'superadmin' ? <span className="tag tag-accent">todas</span> : u.apps.length ? (
                        <div className="mini-chips">
                          {u.apps.map((a) => (
                            <span key={a.appId} className="tag" title={a.role ? `Rol: ${a.role}` : undefined}>
                              <AppWindow size={11} /> {appById.get(a.appId)?.name ?? `#${a.appId}`}{a.role ? ` · ${roleLabel(appById.get(a.appId), a.role)}` : ''}
                            </span>
                          ))}
                        </div>
                      ) : <span className="text-muted text-sm">—</span>}
                    </td>
                    <td className="hide-md">
                      {u.totpEnabled ? <StatusBadge status="up" label="App autenticadora" />
                        : u.otpEnabled ? <StatusBadge status="up" label="Código por correo" /> : <StatusBadge status="paused" label="Solo contraseña" />}
                      {u.totpEnabled && <div><button className="link-btn text-sm" onClick={() => resetTotp(u)}>Quitar app autenticadora</button></div>}
                      {u.mustChangePassword && <div className="text-sm text-muted">Debe cambiar contraseña</div>}
                    </td>
                    <td className="hide-sm text-sm text-muted">{u.lastLoginAt ? timeAgo(u.lastLoginAt) : 'Nunca'}</td>
                    <td className="actions-col">
                      <div className="row-actions">
                        <button className="icon-btn" title="Editar" onClick={() => setEditing(u)}><Pencil size={16} /></button>
                        <button className="icon-btn" title="Restablecer contraseña" onClick={() => setResetting(u)}><KeyRound size={16} /></button>
                        <button className="icon-btn" title="Cerrar sus sesiones" onClick={() => revoke(u)}><LogOut size={16} /></button>
                        {u.id !== account.id && <button className="icon-btn icon-btn-danger" title="Eliminar" onClick={() => remove(u)}><Trash2 size={16} /></button>}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <div className="alert alert-info">
        <ShieldCheck size={16} />
        <span>
          <strong>Superadministrador</strong>: administra este servicio y entra a <em>todas</em> las aplicaciones con el rol <code>superadmin</code>.
          {' '}<strong>Usuario</strong>: entra a las aplicaciones asignadas (o abiertas a todos) y gestiona su propia cuenta.
        </span>
      </div>

      {editing && (
        <UserFormModal
          user={editing === 'new' ? null : editing}
          apps={apps ?? []}
          onClose={() => setEditing(null)}
          onSaved={() => { feedback.toast(editing === 'new' ? 'Usuario creado' : 'Usuario actualizado'); setEditing(null); reload(); }}
        />
      )}
      {resetting && (
        <ResetPasswordModal
          user={resetting}
          onClose={() => setResetting(null)}
          onDone={() => { feedback.toast('Contraseña restablecida'); setResetting(null); reload(); }}
        />
      )}
    </>
  );
}
