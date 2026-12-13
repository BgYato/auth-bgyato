import { ShieldX } from 'lucide-react';
import { useAuth } from '../context/AuthContext.jsx';

const REASONS = {
  no_access: (app) => `Tu usuario no tiene acceso a ${app ?? 'esta aplicación'}. Pide a un administrador que te lo conceda.`,
  bad_redirect: (app) => `${app ?? 'La aplicación'} intentó volver a una dirección no autorizada. Revisa las URLs de retorno registradas.`,
  unknown_client: () => 'La aplicación que te envió aquí no está registrada o está deshabilitada.',
};

/** Se muestra cuando una aplicación externa no puede completar el inicio de sesión. */
export default function AccessDeniedPage() {
  const { session, logout } = useAuth();
  const params = new URLSearchParams(window.location.search);
  const reason = REASONS[params.get('reason')] ?? REASONS.no_access;
  const app = params.get('app');
  const home = params.get('home');
  const safeHome = home && /^https?:\/\//.test(home) ? home : null;

  return (
    <div className="login-page">
      <div className="login-card">
        <div className="login-brand">
          <div className="brand-logo brand-logo-lg brand-logo-danger"><ShieldX size={24} /></div>
          <h1>Acceso no permitido</h1>
          <p className="text-muted">{reason(app)}</p>
          {session && <p className="text-muted text-sm">Sesión iniciada como <strong>{session.username}</strong>.</p>}
        </div>
        <div className="stack-sm">
          {safeHome && <a className="btn btn-block" href={safeHome}>Volver a {app}</a>}
          {session && <button className="btn btn-block" onClick={logout}>Entrar con otra cuenta</button>}
          <a className="btn btn-primary btn-block" href="/my-apps">Ir a mi cuenta</a>
        </div>
      </div>
    </div>
  );
}
