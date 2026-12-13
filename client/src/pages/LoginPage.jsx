import { useState } from 'react';
import { CircleAlert, MailCheck } from 'lucide-react';
import { Field, Spinner } from '../components/ui.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { AuthCard, CodeStep, searchParams, useAuthInfo, withContinue } from './PublicPages.jsx';

export default function LoginPage() {
  const { login, verifyOtp } = useAuth();
  const info = useAuthInfo();
  const [form, setForm] = useState({ username: '', password: '' });
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [challenge, setChallenge] = useState(null);
  const [trust, setTrust] = useState(false);
  const loggedOut = searchParams().has('logged_out');

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const otp = await login(form.username, form.password);
      if (otp) {
        setChallenge(otp);
        setLoading(false);
      }
    } catch (err) {
      setError(err.message);
      setLoading(false);
    }
  }

  if (challenge) {
    return (
      <AuthCard icon={MailCheck} title="Revisa tu correo" subtitle={<>Enviamos un código de 6 dígitos a <strong>{challenge.email}</strong>. Vence en 10 minutos.</>}>
        <CodeStep
          challenge={challenge}
          resendPath="/auth/otp/resend"
          onBack={() => { setChallenge(null); setForm((f) => ({ ...f, password: '' })); }}
          onVerify={(code) => verifyOtp(challenge.challengeId, code, trust)}
          options={challenge.trustDays > 0 && (
            <label className="trust-check">
              <input type="checkbox" checked={trust} onChange={(e) => setTrust(e.target.checked)} />
              <span>
                <strong>Confiar en este dispositivo</strong>
                <span className="text-muted text-sm">No volveremos a pedirte el código aquí durante {challenge.trustDays} días. No lo uses en equipos compartidos.</span>
              </span>
            </label>
          )}
        />
      </AuthCard>
    );
  }

  return (
    <AuthCard
      title={info.brand ? info.brand.name : info.appName}
      subtitle={info.brand
        ? (info.brand.tagline || <>Inicia sesión con tu <strong>Cuenta bgyato</strong> para continuar</>)
        : 'Inicia sesión con tu cuenta'}
    >
      <form className="form" onSubmit={handleSubmit}>
        {error && <div className="alert alert-error"><CircleAlert size={16} />{error}</div>}
        {loggedOut && !error && <div className="alert alert-success">Cerraste sesión correctamente.</div>}
        <Field label="Usuario o correo">
          <input
            className="input"
            value={form.username}
            onChange={(e) => setForm({ ...form, username: e.target.value })}
            autoComplete="username"
            autoFocus
            required
          />
        </Field>
        <Field label={<span className="label-row">Contraseña <a className="link" href={withContinue('/forgot-password')}>¿La olvidaste?</a></span>}>
          <input
            className="input"
            type="password"
            value={form.password}
            onChange={(e) => setForm({ ...form, password: e.target.value })}
            autoComplete="current-password"
            required
          />
        </Field>
        <button className="btn btn-primary btn-block" disabled={loading}>
          {loading && <Spinner />} Iniciar sesión
        </button>
        {info.registrationEnabled && (
          <p className="text-center text-sm text-muted">¿No tienes cuenta? <a className="link" href={withContinue('/register')}>Crea una</a></p>
        )}
      </form>
    </AuthCard>
  );
}
