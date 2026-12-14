import { useState } from 'react';
import { ArrowLeft, CircleAlert, MailCheck, Smartphone } from 'lucide-react';
import { api } from '../api/client.js';
import OtpInput from '../components/OtpInput.jsx';
import { Field, Spinner } from '../components/ui.jsx';
import { useAuth } from '../context/AuthContext.jsx';
import { AuthCard, CodeStep, searchParams, useAuthInfo, withContinue } from './PublicPages.jsx';

export default function LoginPage() {
  const { login, verifyOtp, verifyMfa } = useAuth();
  const info = useAuthInfo();
  const [form, setForm] = useState({ username: '', password: '' });
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const [challenge, setChallenge] = useState(null);
  const [mfa, setMfa] = useState(null);
  const [trust, setTrust] = useState(false);
  const loggedOut = searchParams().has('logged_out');

  async function handleSubmit(e) {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      const step = await login(form.username, form.password);
      if (step) {
        if (step.mfaRequired) setMfa(step);
        else setChallenge(step);
        setLoading(false);
      }
    } catch (err) {
      setError(err.message);
      setLoading(false);
    }
  }

  const backToPassword = () => { setChallenge(null); setMfa(null); setForm((f) => ({ ...f, password: '' })); };
  const trustOption = (days) => days > 0 && (
    <label className="trust-check">
      <input type="checkbox" checked={trust} onChange={(e) => setTrust(e.target.checked)} />
      <span>
        <strong>Confiar en este dispositivo</strong>
        <span className="text-muted text-sm">No volveremos a pedirte el código aquí durante {days} días. No lo uses en equipos compartidos.</span>
      </span>
    </label>
  );

  if (mfa && !challenge) {
    return (
      <TotpStep
        mfa={mfa}
        trustOption={trustOption(mfa.trustDays)}
        onVerify={(code) => verifyMfa(mfa.mfaToken, code, trust)}
        onEmail={async () => setChallenge(await api.post('/auth/mfa/email', { mfaToken: mfa.mfaToken }))}
        onBack={backToPassword}
      />
    );
  }

  if (challenge) {
    return (
      <AuthCard icon={MailCheck} title="Revisa tu correo" subtitle={<>Enviamos un código de 6 dígitos a <strong>{challenge.email}</strong>. Vence en 10 minutos.</>}>
        <CodeStep
          challenge={challenge}
          resendPath="/auth/otp/resend"
          onBack={backToPassword}
          onVerify={(code) => verifyOtp(challenge.challengeId, code, trust)}
          options={trustOption(challenge.trustDays)}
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

/** Segundo paso con la app autenticadora; alternativas: código de recuperación o código por correo. */
function TotpStep({ mfa, trustOption, onVerify, onEmail, onBack }) {
  const [useRecovery, setUseRecovery] = useState(false);
  const [code, setCode] = useState('');
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(false);
  const ready = useRecovery ? code.replace(/[^a-z0-9]/gi, '').length === 10 : code.length === 6;

  async function submit(value = code) {
    if (loading) return;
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

  async function sendEmail() {
    setError('');
    setLoading(true);
    try {
      await onEmail();
    } catch (err) {
      setError(err.message);
      setLoading(false);
    }
  }

  const switchMode = () => { setUseRecovery(!useRecovery); setCode(''); setError(''); };

  return (
    <AuthCard
      icon={Smartphone}
      title="Verificación en dos pasos"
      subtitle={useRecovery
        ? 'Escribe uno de tus códigos de recuperación. Cada uno sirve una sola vez.'
        : 'Abre tu app autenticadora y escribe el código de 6 dígitos de tu Cuenta bgyato.'}
    >
      <form className="form" onSubmit={(e) => { e.preventDefault(); if (ready) submit(); }}>
        {error && <div className="alert alert-error"><CircleAlert size={16} />{error}</div>}
        {trustOption}
        {useRecovery ? (
          <Field label="Código de recuperación">
            <input
              className="input"
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder="xxxxx-xxxxx"
              autoComplete="one-time-code"
              autoCapitalize="none"
              spellCheck={false}
              autoFocus
            />
          </Field>
        ) : (
          <OtpInput value={code} onChange={setCode} onComplete={submit} disabled={loading} />
        )}
        <button className="btn btn-primary btn-block" disabled={loading || !ready}>
          {loading && <Spinner />} Verificar
        </button>
        <div className="login-links">
          <button type="button" className="link-btn" onClick={onBack}><ArrowLeft size={14} /> Volver</button>
          <button type="button" className="link-btn" onClick={switchMode}>
            {useRecovery ? 'Usar la app autenticadora' : 'Usar un código de recuperación'}
          </button>
        </div>
        {mfa.emailFallback && (
          <p className="text-center text-sm">
            <button type="button" className="link-btn" onClick={sendEmail} disabled={loading}>
              <MailCheck size={14} /> No tengo el teléfono: enviar un código a mi correo
            </button>
          </p>
        )}
      </form>
    </AuthCard>
  );
}
