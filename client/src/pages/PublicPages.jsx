import { useEffect, useState } from 'react';
import { ArrowLeft, CircleAlert, Fingerprint, KeyRound, MailCheck, UserPlus } from 'lucide-react';
import { api } from '../api/client.js';
import OtpInput from '../components/OtpInput.jsx';
import { PasswordStrength } from '../components/PasswordForm.jsx';
import { Field, Spinner } from '../components/ui.jsx';
import { useAuth } from '../context/AuthContext.jsx';

// ---------------- utilidades compartidas ----------------
export const searchParams = () => new URLSearchParams(window.location.search);

/** Conserva ?continue=… (flujo OIDC) al moverse entre login, registro y recuperación. */
export function withContinue(path) {
  const c = searchParams().get('continue');
  return c ? `${path}?continue=${encodeURIComponent(c)}` : path;
}

function clientIdFromContinue() {
  const c = searchParams().get('continue');
  if (!c?.startsWith('/oauth/authorize?')) return null;
  return new URLSearchParams(c.split('?')[1]).get('client_id');
}

/** Nombre del servicio, app de destino (con su marca) y si el registro está abierto. Se consulta una sola vez. */
const DEFAULT_INFO = { appName: 'Cuenta bgyato', continueTo: null, brand: null, registrationEnabled: false, loaded: false };
let infoPromise = null;
export function useAuthInfo() {
  const [info, setInfo] = useState(DEFAULT_INFO);
  useEffect(() => {
    if (!infoPromise) {
      const cid = clientIdFromContinue();
      infoPromise = api.get(`/auth/info${cid ? `?client_id=${encodeURIComponent(cid)}` : ''}`).catch(() => DEFAULT_INFO);
    }
    let alive = true;
    infoPromise.then((i) => alive && setInfo({ ...i, loaded: true }));
    return () => { alive = false; };
  }, []);
  return info;
}

/** Variables CSS para teñir la pantalla con el color de la app. */
function brandStyle(color) {
  if (!color) return undefined;
  return {
    '--primary': color,
    '--primary-hover': `color-mix(in srgb, ${color} 82%, black)`,
    '--primary-soft': `color-mix(in srgb, ${color} 12%, transparent)`,
    '--focus': `color-mix(in srgb, ${color} 30%, transparent)`,
  };
}

function BrandMark({ brand }) {
  const [broken, setBroken] = useState(false);
  if (brand.logoUrl && !broken) {
    return <img className="app-brand-logo" src={brand.logoUrl} alt={brand.name} onError={() => setBroken(true)} />;
  }
  return <div className="app-brand-tile" style={{ background: brand.color ?? undefined }}>{brand.name[0].toUpperCase()}</div>;
}

export function useCountdown(seconds) {
  const [left, setLeft] = useState(seconds);
  useEffect(() => {
    if (left <= 0) return undefined;
    const id = setTimeout(() => setLeft((s) => s - 1), 1000);
    return () => clearTimeout(id);
  }, [left]);
  return [left, setLeft];
}

export function AuthCard({ icon: Icon = Fingerprint, title, subtitle, children, danger }) {
  const { brand, loaded } = useAuthInfo();
  // Si venimos desde una app, esperamos su marca para no mostrar un parpadeo de colores
  if (!loaded && clientIdFromContinue()) return <div className="login-page" />;
  return (
    <div className={`login-page ${brand ? 'is-branded' : ''}`} style={brandStyle(brand?.color)}>
      <div className="login-card">
        <div className="login-brand">
          {brand && !danger ? <BrandMark brand={brand} /> : (
            <div className={`brand-logo brand-logo-lg ${danger ? 'brand-logo-danger' : ''}`}><Icon size={24} /></div>
          )}
          <h1>{title}</h1>
          {subtitle && <p className="text-muted">{subtitle}</p>}
        </div>
        {children}
      </div>
      {brand && (
        <p className="secured-by"><Fingerprint size={14} /> Inicio de sesión seguro con <strong>Cuenta bgyato</strong></p>
      )}
    </div>
  );
}

/** Paso de código de 6 dígitos (verificación por correo). */
export function CodeStep({ challenge, onVerify, resendPath, onBack, submitLabel = 'Verificar', extra = null, options = null, disabled = false }) {
  const [code, setCode] = useState('');
  const [error, setError] = useState('');
  const [info, setInfo] = useState('');
  const [loading, setLoading] = useState(false);
  const [left, setLeft] = useCountdown(challenge.resendIn ?? 60);

  async function submit(value = code) {
    if (value.length !== 6 || loading || disabled) return;
    setError('');
    setLoading(true);
    try {
      await onVerify(value);
    } catch (err) {
      setError(err.message);
      setCode('');
      setLoading(false);
    }
  }

  async function resend() {
    setError('');
    try {
      const r = await api.post(resendPath, { challengeId: challenge.challengeId });
      setLeft(r.resendIn);
      setInfo('Te enviamos un código nuevo.');
    } catch (err) {
      setError(err.message);
    }
  }

  return (
    <form className="form" onSubmit={(e) => { e.preventDefault(); submit(); }}>
      {error && <div className="alert alert-error"><CircleAlert size={16} />{error}</div>}
      {info && !error && <div className="alert alert-success">{info}</div>}
      {options}
      <OtpInput value={code} onChange={setCode} onComplete={extra ? undefined : submit} disabled={loading} />
      {extra}
      <button className="btn btn-primary btn-block" disabled={loading || code.length !== 6 || disabled}>
        {loading && <Spinner />} {submitLabel}
      </button>
      <div className="login-links">
        <button type="button" className="link-btn" onClick={onBack}><ArrowLeft size={14} /> Volver</button>
        <button type="button" className="link-btn" onClick={resend} disabled={left > 0}>
          {left > 0 ? `Reenviar código (${left}s)` : 'Reenviar código'}
        </button>
      </div>
    </form>
  );
}

// ---------------- Crear cuenta ----------------
export function RegisterPage() {
  const info = useAuthInfo();
  const { setSession } = useAuth();
  const [form, setForm] = useState({ name: '', username: '', email: '', password: '' });
  const [errors, setErrors] = useState({});
  const [loading, setLoading] = useState(false);
  const [challenge, setChallenge] = useState(null);
  const set = (k) => (e) => setForm((f) => ({ ...f, [k]: e.target.value }));

  async function submit(e) {
    e.preventDefault();
    setErrors({});
    setLoading(true);
    try {
      setChallenge(await api.post('/auth/register', { ...form, continue: searchParams().get('continue') ?? undefined }));
    } catch (err) {
      setErrors({ ...err.fields, _form: Object.keys(err.fields ?? {}).length ? null : err.message });
    } finally {
      setLoading(false);
    }
  }

  if (!info.registrationEnabled && !challenge) {
    return (
      <AuthCard icon={UserPlus} title="Registro cerrado" subtitle="Por ahora no se pueden crear cuentas nuevas. Pide a un administrador que te cree una.">
        <a className="btn btn-primary btn-block" href={withContinue('/login')}>Volver a iniciar sesión</a>
      </AuthCard>
    );
  }

  if (challenge) {
    return (
      <AuthCard icon={MailCheck} title="Confirma tu correo" subtitle={<>Enviamos un código de 6 dígitos a <strong>{challenge.email}</strong>.</>}>
        <CodeStep
          challenge={challenge}
          resendPath="/auth/register/resend"
          submitLabel="Crear mi cuenta"
          onBack={() => setChallenge(null)}
          onVerify={async (code) => setSession(await api.post('/auth/register/verify', { challengeId: challenge.challengeId, code }))}
        />
      </AuthCard>
    );
  }

  return (
    <AuthCard
      icon={UserPlus}
      title="Crea tu cuenta"
      subtitle={info.continueTo ? <>Una sola cuenta para <strong>{info.continueTo}</strong> y el resto de tus aplicaciones.</> : 'Una sola cuenta para todas tus aplicaciones.'}
    >
      <form className="form" onSubmit={submit} noValidate>
        {errors._form && <div className="alert alert-error"><CircleAlert size={16} />{errors._form}</div>}
        <Field label="Nombre" error={errors.name}>
          <input className="input" value={form.name} onChange={set('name')} autoComplete="name" autoFocus />
        </Field>
        <div className="form-grid">
          <Field label="Usuario" error={errors.username}>
            <input className="input" value={form.username} onChange={set('username')} autoComplete="username" />
          </Field>
          <Field label="Correo" error={errors.email}>
            <input className="input" type="email" value={form.email} onChange={set('email')} autoComplete="email" />
          </Field>
        </div>
        <Field label="Contraseña" error={errors.password}>
          <input className="input" type="password" value={form.password} onChange={set('password')} autoComplete="new-password" />
        </Field>
        <PasswordStrength password={form.password} />
        <button className="btn btn-primary btn-block" disabled={loading}>{loading && <Spinner />} Continuar</button>
        <p className="text-center text-sm text-muted">¿Ya tienes cuenta? <a className="link" href={withContinue('/login')}>Inicia sesión</a></p>
      </form>
    </AuthCard>
  );
}

// ---------------- Recuperar contraseña ----------------
export function ForgotPasswordPage() {
  const [email, setEmail] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [challenge, setChallenge] = useState(null);
  const [password, setPassword] = useState('');
  const [done, setDone] = useState(false);
  const [pwError, setPwError] = useState('');

  async function request(e) {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      setChallenge(await api.post('/auth/password/forgot', { email }));
    } catch (err) {
      setError(err.fields?.email ?? err.message);
    } finally {
      setLoading(false);
    }
  }

  if (done) {
    return (
      <AuthCard icon={KeyRound} title="Contraseña actualizada" subtitle="Ya puedes iniciar sesión con tu nueva contraseña. Cerramos tus sesiones abiertas por seguridad.">
        <a className="btn btn-primary btn-block" href={withContinue('/login')}>Iniciar sesión</a>
      </AuthCard>
    );
  }

  if (challenge) {
    return (
      <AuthCard icon={KeyRound} title="Crea una nueva contraseña" subtitle={<>Si <strong>{email}</strong> tiene una cuenta, le enviamos un código de 6 dígitos.</>}>
        <CodeStep
          challenge={challenge}
          resendPath="/auth/password/resend"
          submitLabel="Cambiar contraseña"
          disabled={password.length < 10}
          onBack={() => setChallenge(null)}
          extra={(
            <>
              <Field label="Nueva contraseña" error={pwError}>
                <input className="input" type="password" value={password} onChange={(e) => { setPassword(e.target.value); setPwError(''); }} autoComplete="new-password" />
              </Field>
              <PasswordStrength password={password} />
            </>
          )}
          onVerify={async (code) => {
            try {
              await api.post('/auth/password/reset', { challengeId: challenge.challengeId, code, password });
              setDone(true);
            } catch (err) {
              if (err.fields?.password) setPwError(err.fields.password);
              throw err;
            }
          }}
        />
      </AuthCard>
    );
  }

  return (
    <AuthCard icon={KeyRound} title="¿Olvidaste tu contraseña?" subtitle="Escribe el correo de tu cuenta y te enviaremos un código para crear una nueva.">
      <form className="form" onSubmit={request} noValidate>
        {error && <div className="alert alert-error"><CircleAlert size={16} />{error}</div>}
        <Field label="Correo">
          <input className="input" type="email" value={email} onChange={(e) => setEmail(e.target.value)} autoComplete="email" autoFocus />
        </Field>
        <button className="btn btn-primary btn-block" disabled={loading || !email}>{loading && <Spinner />} Enviar código</button>
        <p className="text-center text-sm"><a className="link" href={withContinue('/login')}>Volver a iniciar sesión</a></p>
      </form>
    </AuthCard>
  );
}
