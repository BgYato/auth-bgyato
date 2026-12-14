import { useEffect, useState } from 'react';
import { Copy, Download, KeyRound, Laptop, LogOut, MailCheck, MonitorSmartphone, ShieldCheck, ShieldOff, Smartphone, Trash2 } from 'lucide-react';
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
      {session.email && form.email === session.email && (
        <EmailVerification session={session} setSession={setSession} feedback={feedback} />
      )}
    </Card>
  );
}

/**
 * Las apps conectadas solo usan un correo confirmado (p. ej. Our Devices para enviar alertas).
 * Un correo puesto por un administrador o recién cambiado queda sin confirmar hasta ingresar un código.
 */
function EmailVerification({ session, setSession, feedback }) {
  const [challenge, setChallenge] = useState(null);
  const [code, setCode] = useState('');
  const [error, setError] = useState('');
  const { busy, run } = useAction(feedback);

  async function start() {
    const r = await run('verify', () => api.post('/account/email/verify/start'));
    if (r) { setChallenge(r); setCode(''); setError(''); }
  }

  async function resend() {
    const r = await run('resend', () => api.post('/account/email/verify/resend', { challengeId: challenge.challengeId }));
    if (r) { setChallenge(r); setError(''); feedback.toast('Código reenviado'); }
  }

  async function confirm(value = code) {
    if (value.length !== 6) return;
    try {
      setSession(await api.post('/account/email/verify/confirm', { challengeId: challenge.challengeId, code: value }));
      setChallenge(null);
      feedback.toast('Correo confirmado');
    } catch (err) {
      setError(err.message);
      setCode('');
    }
  }

  return (
    <div className="title-with-badge" style={{ marginTop: '0.75rem' }}>
      {session.emailVerified ? (
        <StatusBadge status="up" label="Correo confirmado" />
      ) : (
        <>
          <StatusBadge status="paused" label="Correo sin confirmar" />
          <button type="button" className="btn btn-sm" onClick={start} disabled={busy === 'verify'}>
            {busy === 'verify' ? <Spinner /> : <MailCheck size={16} />} Confirmar correo
          </button>
          <span className="text-muted text-sm">Las apps conectadas no usan un correo sin confirmar.</span>
        </>
      )}

      {challenge && (
        <Modal title="Confirma tu correo" size="sm" onClose={() => setChallenge(null)}>
          <div className="form">
            <p className="text-muted">Ingresa el código de 6 dígitos que enviamos a <strong>{challenge.email}</strong>.</p>
            {error && <div className="alert alert-error">{error}</div>}
            <OtpInput value={code} onChange={setCode} onComplete={confirm} />
            <button className="btn btn-primary btn-block" onClick={() => confirm()} disabled={code.length !== 6}>Confirmar</button>
            <button type="button" className="btn btn-block" onClick={resend} disabled={busy === 'resend'}>
              {busy === 'resend' && <Spinner />} Reenviar código
            </button>
          </div>
        </Modal>
      )}
    </div>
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

/** Pide la contraseña antes de una acción sensible sobre la app autenticadora. */
function PasswordModal({ title, message, confirmLabel, danger, onConfirm, onClose }) {
  const [password, setPassword] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  async function submit(e) {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      await onConfirm(password);
    } catch (err) {
      setError(err.message);
      setLoading(false);
    }
  }

  return (
    <Modal
      title={title}
      size="sm"
      onClose={onClose}
      footer={(
        <>
          <button className="btn" onClick={onClose}>Cancelar</button>
          <button className={`btn ${danger ? 'btn-danger' : 'btn-primary'}`} form="totp-password" disabled={loading || !password}>
            {loading && <Spinner />} {confirmLabel}
          </button>
        </>
      )}
    >
      <form id="totp-password" className="form" onSubmit={submit}>
        {message && <p className="text-muted">{message}</p>}
        {error && <div className="alert alert-error">{error}</div>}
        <Field label="Confirma con tu contraseña">
          <input className="input" type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus autoComplete="current-password" />
        </Field>
      </form>
    </Modal>
  );
}

/** Se muestran una sola vez: el servidor solo guarda su hash. */
function RecoveryCodesModal({ codes, onClose, feedback }) {
  const text = codes.join('\n');
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      feedback.toast('Códigos copiados');
    } catch {
      feedback.toast('No se pudo copiar: selecciónalos y cópialos a mano', 'error');
    }
  }
  function download() {
    const blob = new Blob([`Códigos de recuperación de tu Cuenta bgyato\nCada uno sirve una sola vez.\n\n${text}\n`], { type: 'text/plain' });
    const url = URL.createObjectURL(blob);
    const a = Object.assign(document.createElement('a'), { href: url, download: 'codigos-recuperacion-bgyato.txt' });
    a.click();
    URL.revokeObjectURL(url);
  }
  return (
    <Modal
      title="Guarda tus códigos de recuperación"
      size="sm"
      onClose={onClose}
      footer={<button className="btn btn-primary" onClick={onClose}>Ya los guardé</button>}
    >
      <div className="form">
        <p className="text-muted">
          Si pierdes el teléfono, entra con uno de estos códigos. Cada uno sirve <strong>una sola vez</strong> y
          {' '}<strong>no volverás a verlos</strong>: guárdalos en un gestor de contraseñas o imprímelos.
        </p>
        <ul className="recovery-codes">{codes.map((c) => <li key={c}><code>{c}</code></li>)}</ul>
        <div className="btn-row">
          <button className="btn btn-sm" onClick={copy}><Copy size={14} /> Copiar</button>
          <button className="btn btn-sm" onClick={download}><Download size={14} /> Descargar .txt</button>
        </div>
      </div>
    </Modal>
  );
}

/** Alta guiada: contraseña → QR y clave → primer código → códigos de recuperación. */
function TotpSetupModal({ onDone, onClose }) {
  const [setup, setSetup] = useState(null);
  const [code, setCode] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);

  if (!setup) {
    return (
      <PasswordModal
        title="Configurar app autenticadora"
        message="Necesitas una app como Google Authenticator, Microsoft Authenticator, Aegis o 1Password."
        confirmLabel="Continuar"
        onConfirm={async (password) => setSetup(await api.post('/account/totp/setup', { password }))}
        onClose={onClose}
      />
    );
  }

  async function confirm(value = code) {
    if (value.length !== 6 || loading) return;
    setError('');
    setLoading(true);
    try {
      onDone(await api.post('/account/totp/confirm', { code: value }));
    } catch (err) {
      setError(err.message);
      setCode('');
      setLoading(false);
    }
  }

  return (
    <Modal title="Escanea el código QR" size="sm" onClose={onClose}>
      <div className="form">
        <p className="text-muted">En tu app autenticadora, agrega una cuenta y escanea este código.</p>
        <img className="totp-qr" alt="Código QR para la app autenticadora" src={`data:image/svg+xml;utf8,${encodeURIComponent(setup.qrSvg)}`} />
        <details className="text-sm">
          <summary className="text-muted">¿No puedes escanearlo? Escribe la clave a mano</summary>
          <code className="totp-secret">{setup.secret.match(/.{1,4}/g).join(' ')}</code>
          <p className="text-muted">Tipo: basada en el tiempo · 6 dígitos · 30 segundos.</p>
        </details>
        <p className="text-muted">Luego escribe el código de 6 dígitos que muestra la app:</p>
        {error && <div className="alert alert-error">{error}</div>}
        <OtpInput value={code} onChange={setCode} onComplete={confirm} disabled={loading} autoFocus={false} />
        <button className="btn btn-primary btn-block" onClick={() => confirm()} disabled={loading || code.length !== 6}>
          {loading && <Spinner />} Activar
        </button>
      </div>
    </Modal>
  );
}

function AuthenticatorCard({ session, setSession, feedback }) {
  const [info, setInfo] = useState(null);
  const [modal, setModal] = useState(null); // 'setup' | 'disable' | 'regenerate'
  const [codes, setCodes] = useState(null);

  const load = () => api.get('/account/totp').then(setInfo).catch(() => setInfo({ enabled: false, recoveryCodesLeft: 0 }));
  useEffect(() => { load(); }, [session.totpEnabled]);

  const enabled = session.totpEnabled;
  const left = info?.recoveryCodesLeft ?? 0;

  return (
    <Card title="App autenticadora">
      <div className="twofa">
        <div className={`twofa-icon ${enabled ? 'on' : ''}`}>{enabled ? <ShieldCheck size={22} /> : <Smartphone size={22} />}</div>
        <div className="min-w-0">
          <div className="title-with-badge">
            <strong>Código de una app en tu teléfono</strong>
            {enabled ? <StatusBadge status="up" label="Activa" /> : <StatusBadge status="paused" label="Inactiva" />}
          </div>
          <p className="text-muted text-sm">
            {enabled
              ? <>Activa desde {formatDateTime(session.totpEnabledAt)}. Tiene prioridad sobre el código por correo, que queda como alternativa si no tienes el teléfono.</>
              : 'Funciona sin internet ni correo: más seguro que el código por correo y no depende de que el correo llegue.'}
          </p>
          {enabled && info && (
            <p className={`text-sm ${left <= 3 ? 'text-danger' : 'text-muted'}`}>
              <KeyRound size={13} /> {left} código(s) de recuperación sin usar{left <= 3 ? ': genera nuevos' : ''}.
            </p>
          )}
        </div>
        <div className="btn-col">
          {enabled ? (
            <>
              <button className="btn btn-sm" onClick={() => setModal('regenerate')}>Nuevos códigos</button>
              <button className="btn btn-sm btn-danger-ghost" onClick={() => setModal('disable')}>Desactivar</button>
            </>
          ) : (
            <button className="btn btn-primary" onClick={() => setModal('setup')}><Smartphone size={16} /> Configurar</button>
          )}
        </div>
      </div>

      {modal === 'setup' && (
        <TotpSetupModal
          onClose={() => setModal(null)}
          onDone={({ session: fresh, recoveryCodes }) => { setModal(null); setSession(fresh); setCodes(recoveryCodes); feedback.toast('App autenticadora activada'); }}
        />
      )}
      {modal === 'regenerate' && (
        <PasswordModal
          title="Generar códigos nuevos"
          message="Los códigos de recuperación anteriores dejarán de funcionar."
          confirmLabel="Generar"
          onClose={() => setModal(null)}
          onConfirm={async (password) => {
            const r = await api.post('/account/totp/recovery-codes', { password });
            setModal(null);
            setCodes(r.recoveryCodes);
            load();
          }}
        />
      )}
      {modal === 'disable' && (
        <PasswordModal
          title="Desactivar app autenticadora"
          message="Se borrarán también tus códigos de recuperación."
          confirmLabel="Desactivar"
          danger
          onClose={() => setModal(null)}
          onConfirm={async (password) => {
            setSession(await api.post('/account/totp/disable', { password }));
            setModal(null);
            feedback.toast('App autenticadora desactivada');
          }}
        />
      )}
      {codes && <RecoveryCodesModal codes={codes} feedback={feedback} onClose={() => { setCodes(null); load(); }} />}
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
      message: `${d.name}${d.current ? ' (este dispositivo)' : ''} volverá a pedir el código de verificación al iniciar sesión.`,
      confirmLabel: 'Quitar',
    });
    if (!ok) return;
    const r = await run(`rm-${d.id}`, () => api.del(`/account/devices/${d.id}`), 'Dispositivo eliminado');
    if (r) setData(r);
  }

  async function removeAll() {
    const ok = await feedback.confirm({ title: 'Quitar todos', message: 'Todos tus dispositivos volverán a pedir el código de verificación.', confirmLabel: 'Quitar todos', danger: true });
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
            {!session.otpEnabled && !session.totpEnabled && !data.devices.length
              ? 'Cuando actives la verificación en dos pasos, podrás marcar navegadores como de confianza al ingresar el código.'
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
      <AuthenticatorCard session={session} setSession={setSession} feedback={feedback} />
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
