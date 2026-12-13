import { useEffect, useState } from 'react';
import { Laptop, LogOut, MailCheck, MonitorSmartphone, ShieldCheck, ShieldOff, Smartphone, Trash2 } from 'lucide-react';
import { api } from '../../api/client.js';
import Modal from '../../components/Modal.jsx';
import OtpInput from '../../components/OtpInput.jsx';
import PasswordForm from '../../components/PasswordForm.jsx';
import { Card, Field, Spinner, StatusBadge } from '../../components/ui.jsx';
import { useAction } from '../../hooks/useResource.js';
import { formatDateTime, timeAgo } from '../../lib/format.js';

function ProfileCard({ session, setSession, feedback }) {
  const [form, setForm] = useState({ name: session.name ?? '', email: session.email ?? '' });
  const [errors, setErrors] = useState({});
  const [saving, setSaving] = useState(false);

  async function submit(e) {
    e.preventDefault();
    if (session.otpEnabled && form.email !== (session.email ?? '')) {
      const ok = await feedback.confirm({
        title: 'Cambiar correo',
        message: 'Al cambiar el correo se desactiva la verificación en dos pasos hasta que confirmes el nuevo.',
        confirmLabel: 'Continuar',
      });
      if (!ok) return;
    }
    setSaving(true);
    setErrors({});
    try {
      setSession(await api.put('/account/profile', form));
      feedback.toast('Perfil actualizado');
    } catch (err) {
      setErrors(err.fields ?? {});
      feedback.toast(err.message, 'error');
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card title="Perfil">
      <form className="form form-narrow" onSubmit={submit}>
        <Field label="Usuario"><input className="input" value={session.username} disabled /></Field>
        <Field label="Nombre" error={errors.name}>
          <input className="input" value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} />
        </Field>
        <Field label="Correo" error={errors.email} hint="Para recibir códigos de acceso y correos de prueba">
          <input className="input" type="email" value={form.email} onChange={(e) => setForm({ ...form, email: e.target.value })} />
        </Field>
        <div><button className="btn btn-primary" disabled={saving}>{saving && <Spinner />} Guardar perfil</button></div>
      </form>
    </Card>
  );
}

function TwoFactorCard({ session, setSession, feedback, policyRequired }) {
  const [challenge, setChallenge] = useState(null);
  const [code, setCode] = useState('');
  const [error, setError] = useState('');
  const [disabling, setDisabling] = useState(false);
  const [password, setPassword] = useState('');
  const { busy, run } = useAction(feedback);

  async function start() {
    const r = await run('start', () => api.post('/account/otp/start'));
    if (r) { setChallenge(r); setCode(''); setError(''); }
  }

  async function confirm(value = code) {
    if (value.length !== 6) return;
    try {
      setSession(await api.post('/account/otp/confirm', { challengeId: challenge.challengeId, code: value }));
      setChallenge(null);
      feedback.toast('Verificación en dos pasos activada');
    } catch (err) {
      setError(err.message);
      setCode('');
    }
  }

  async function disable(e) {
    e.preventDefault();
    try {
      setSession(await api.post('/account/otp/disable', { password }));
      setDisabling(false);
      setPassword('');
      feedback.toast('Verificación en dos pasos desactivada');
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <Card title="Verificación en dos pasos">
      <div className="twofa">
        <div className={`twofa-icon ${session.otpEnabled ? 'on' : ''}`}>{session.otpEnabled ? <ShieldCheck size={22} /> : <ShieldOff size={22} />}</div>
        <div className="min-w-0">
          <div className="title-with-badge">
            <strong>Código por correo</strong>
            {session.otpEnabled ? <StatusBadge status="up" label="Activa" /> : <StatusBadge status="paused" label="Inactiva" />}
          </div>
          <p className="text-muted text-sm">
            Además de tu contraseña, se te pedirá un código de 6 dígitos enviado a {session.email ? <strong>{session.email}</strong> : 'tu correo'}.
            {policyRequired && ' La política del panel la exige para todos los usuarios con correo.'}
          </p>
        </div>
        <div>
          {session.otpEnabled ? (
            <button className="btn btn-danger-ghost" onClick={() => { setDisabling(true); setError(''); }}>Desactivar</button>
          ) : (
            <button className="btn btn-primary" onClick={start} disabled={!session.email || busy === 'start'}>
              {busy === 'start' ? <Spinner /> : <MailCheck size={16} />} Activar
            </button>
          )}
        </div>
      </div>
      {!session.email && <p className="field-hint">Agrega un correo en tu perfil para poder activarla.</p>}

      {challenge && (
        <Modal title="Confirma tu correo" size="sm" onClose={() => setChallenge(null)}>
          <div className="form">
            <p className="text-muted">Ingresa el código de 6 dígitos que enviamos a <strong>{challenge.email}</strong>.</p>
            {error && <div className="alert alert-error">{error}</div>}
            <OtpInput value={code} onChange={setCode} onComplete={confirm} />
            <button className="btn btn-primary btn-block" onClick={() => confirm()} disabled={code.length !== 6}>Confirmar</button>
          </div>
        </Modal>
      )}

      {disabling && (
        <Modal
          title="Desactivar verificación"
          size="sm"
          onClose={() => setDisabling(false)}
          footer={(
            <>
              <button className="btn" onClick={() => setDisabling(false)}>Cancelar</button>
              <button className="btn btn-danger" form="disable-otp">Desactivar</button>
            </>
          )}
        >
          <form id="disable-otp" className="form" onSubmit={disable}>
            {error && <div className="alert alert-error">{error}</div>}
            <Field label="Confirma con tu contraseña">
              <input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus autoComplete="current-password" />
            </Field>
          </form>
        </Modal>
      )}
    </Card>
  );
}

/** Navegadores donde la cuenta ha iniciado sesión (alertas de dispositivo nuevo). */
function KnownDevicesCard({ feedback }) {
  const [devices, setDevices] = useState(null);
  useEffect(() => { api.get('/account/known-devices').then(setDevices).catch(() => setDevices([])); }, []);

  async function forget(d) {
    const ok = await feedback.confirm({ title: 'Olvidar dispositivo', message: `La próxima vez que se inicie sesión desde ${d.name} recibirás una alerta de dispositivo nuevo.`, confirmLabel: 'Olvidar' });
    if (!ok) return;
    try {
      setDevices(await api.del(`/account/known-devices/${d.id}`));
    } catch (err) {
      feedback.toast(err.message, 'error');
    }
  }

  const icon = (name) => (/iPhone|Android/.test(name) ? Smartphone : /iPad/.test(name) ? MonitorSmartphone : Laptop);
  return (
    <Card title="Dispositivos recientes" padded={false}>
      <p className="text-muted text-sm card-note">Dónde se ha iniciado sesión con tu cuenta. Si no reconoces alguno, cambia tu contraseña y cierra las demás sesiones.</p>
      {!devices ? <div className="card-body"><Spinner /></div> : devices.length === 0 ? (
        <p className="text-muted text-sm card-note">Aún no hay registros.</p>
      ) : (
        <ul className="list device-list">
          {devices.map((d) => {
            const Icon = icon(d.name);
            return (
              <li key={d.id}>
                <div className="cell-main">
                  <div className="device-icon"><Icon size={18} /></div>
                  <div className="min-w-0">
                    <span className="link-strong">{d.name}</span>
                    {d.current && <span className="tag tag-accent">este dispositivo</span>}
                    <div className="text-muted text-sm">Último acceso {timeAgo(d.lastSeenAt)}{d.lastIp ? ` · IP ${d.lastIp}` : ''} · primera vez {formatDateTime(d.firstSeenAt)}</div>
                  </div>
                </div>
                {!d.current && <button className="icon-btn" title="Olvidar" onClick={() => forget(d)}><Trash2 size={16} /></button>}
              </li>
            );
          })}
        </ul>
      )}
    </Card>
  );
}

/** Navegadores donde el usuario eligió no volver a ingresar el código por correo. */
function TrustedDevicesCard({ session, feedback }) {
  const [data, setData] = useState(null);
  const { busy, run } = useAction(feedback);

  useEffect(() => { api.get('/account/devices').then(setData).catch(() => {}); }, []);

  async function remove(d) {
    const ok = await feedback.confirm({
      title: 'Quitar dispositivo',
      message: `${d.name}${d.current ? ' (este dispositivo)' : ''} volverá a pedir el código por correo al iniciar sesión.`,
      confirmLabel: 'Quitar',
    });
    if (!ok) return;
    const r = await run(`rm-${d.id}`, () => api.del(`/account/devices/${d.id}`), 'Dispositivo eliminado');
    if (r) setData(r);
  }

  async function removeAll() {
    const ok = await feedback.confirm({ title: 'Quitar todos', message: 'Todos tus dispositivos volverán a pedir el código por correo.', confirmLabel: 'Quitar todos', danger: true });
    if (!ok) return;
    const r = await run('all', () => api.del('/account/devices'), 'Dispositivos eliminados');
    if (r) setData(r);
  }

  const icon = (name) => (/iPhone|Android/.test(name) ? Smartphone : /iPad/.test(name) ? MonitorSmartphone : Laptop);

  return (
    <Card
      title="Dispositivos de confianza"
      actions={data?.devices.length > 0 && <button className="btn btn-sm btn-danger-ghost" onClick={removeAll} disabled={busy === 'all'}>Quitar todos</button>}
      padded={false}
    >
      {!data ? <div className="card-body"><Spinner /></div> : (
        <>
          <p className="text-muted text-sm card-note">
            {!session.otpEnabled && !data.devices.length
              ? 'Cuando la verificación por correo esté activa, podrás marcar navegadores como de confianza al ingresar el código.'
              : data.trustDays
                ? `En estos navegadores solo se pide la contraseña durante ${data.trustDays} días desde que los marcaste. Cambiar la contraseña los elimina todos.`
                : 'Los dispositivos de confianza están desactivados por el administrador.'}
          </p>
          {data.devices.length > 0 && (
            <ul className="list device-list">
              {data.devices.map((d) => {
                const Icon = icon(d.name);
                return (
                  <li key={d.id}>
                    <div className="cell-main">
                      <div className="device-icon"><Icon size={18} /></div>
                      <div className="min-w-0">
                        <span className="link-strong">{d.name}</span>
                        {d.current && <span className="tag tag-accent">este dispositivo</span>}
                        <div className="text-muted text-sm">
                          Último uso {timeAgo(d.lastUsedAt)}{d.lastIp ? ` · IP ${d.lastIp}` : ''} · vence {formatDateTime(d.expiresAt)}
                        </div>
                      </div>
                    </div>
                    <button className="icon-btn icon-btn-danger" title="Quitar" onClick={() => remove(d)} disabled={busy === `rm-${d.id}`}>
                      {busy === `rm-${d.id}` ? <Spinner /> : <Trash2 size={16} />}
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </>
      )}
    </Card>
  );
}

export default function AccountSettings({ session, setSession, feedback, policyRequired }) {
  const { busy, run } = useAction(feedback);

  async function revokeAll() {
    const ok = await feedback.confirm({
      title: 'Cerrar las demás sesiones',
      message: 'Se cerrará tu sesión en todos los demás navegadores y dispositivos. Esta sesión se mantiene.',
      confirmLabel: 'Cerrar sesiones',
    });
    if (ok) run('revoke', () => api.post('/account/sessions/revoke'), 'Las demás sesiones fueron cerradas');
  }

  return (
    <div className="settings-grid">
      <ProfileCard session={session} setSession={setSession} feedback={feedback} />
      <TwoFactorCard session={session} setSession={setSession} feedback={feedback} policyRequired={policyRequired} />
      <Card title="Contraseña">
        <p className="text-muted text-sm">Último cambio: {formatDateTime(session.passwordChangedAt)}. Al cambiarla se cierran tus demás sesiones.</p>
        <PasswordForm onDone={(s) => { setSession(s); feedback.toast('Contraseña actualizada'); }} />
      </Card>
      <KnownDevicesCard feedback={feedback} />
      <TrustedDevicesCard session={session} feedback={feedback} />
      <Card title="Sesiones">
        <p className="text-muted text-sm">
          Último acceso: {formatDateTime(session.lastLoginAt)}. Si crees que alguien más tiene acceso a tu cuenta, cierra las demás sesiones y cambia tu contraseña.
        </p>
        <div>
          <button className="btn" onClick={revokeAll} disabled={busy === 'revoke'}>
            {busy === 'revoke' ? <Spinner /> : <LogOut size={16} />} Cerrar las demás sesiones
          </button>
        </div>
      </Card>
    </div>
  );
}
