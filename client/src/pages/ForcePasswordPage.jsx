import { KeyRound } from 'lucide-react';
import PasswordForm from '../components/PasswordForm.jsx';
import { useAuth } from '../context/AuthContext.jsx';

/** Se muestra cuando el usuario entra con una contraseña temporal o por defecto. */
export default function ForcePasswordPage() {
  const { session, setSession, logout } = useAuth();
  return (
    <div className="login-page">
      <div className="login-card">
        <div className="login-brand">
          <div className="brand-logo brand-logo-lg"><KeyRound size={24} /></div>
          <h1>Crea una contraseña nueva</h1>
          <p className="text-muted">
            Hola <strong>{session.name || session.username}</strong>, por seguridad debes cambiar la contraseña temporal antes de continuar.
          </p>
        </div>
        <PasswordForm onDone={setSession} submitLabel="Guardar y continuar" />
        <div className="login-links">
          <button type="button" className="link-btn" onClick={logout}>Cerrar sesión</button>
        </div>
      </div>
    </div>
  );
}
