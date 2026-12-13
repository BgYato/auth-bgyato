import { useEffect } from 'react';
import { Navigate, Route, Routes, useLocation } from 'react-router-dom';
import Layout from './components/Layout.jsx';
import { Loading } from './components/ui.jsx';
import { useAuth } from './context/AuthContext.jsx';
import AccessDeniedPage from './pages/AccessDeniedPage.jsx';
import ActivityPage from './pages/ActivityPage.jsx';
import AppsPage from './pages/AppsPage.jsx';
import ForcePasswordPage from './pages/ForcePasswordPage.jsx';
import LoginPage from './pages/LoginPage.jsx';
import MyAppsPage from './pages/MyAppsPage.jsx';
import { ForgotPasswordPage, RegisterPage } from './pages/PublicPages.jsx';
import UsersPage from './pages/UsersPage.jsx';
import {
  AccountPage, EmailSettingsPage, GeneralSettingsPage, SecuritySettingsPage, TemplatesSettingsPage,
} from './pages/settings/SettingsPage.jsx';

/** Destino tras iniciar sesión: solo se acepta continuar un flujo OIDC de este servicio. */
export function continueTarget() {
  const target = new URLSearchParams(window.location.search).get('continue');
  return target && target.startsWith('/oauth/authorize?') ? target : null;
}

/** Con sesión iniciada en /login o /register: continúa hacia la app que lo pidió o a "Mis aplicaciones". */
function AfterLogin() {
  const target = continueTarget();
  useEffect(() => {
    if (target) window.location.replace(target);
  }, [target]);
  return target ? <div className="fullscreen"><Loading /></div> : <Navigate to="/my-apps" replace />;
}

function SuperadminOnly({ children }) {
  const { session } = useAuth();
  return session.role === 'superadmin' ? children : <Navigate to="/my-apps" replace />;
}

const PUBLIC = { '/register': RegisterPage, '/forgot-password': ForgotPasswordPage };

export default function App() {
  const { session } = useAuth();
  const location = useLocation();

  if (session === undefined) return <div className="fullscreen"><Loading /></div>;
  if (location.pathname === '/access-denied') return <AccessDeniedPage />;
  if (!session) {
    const Page = PUBLIC[location.pathname] ?? LoginPage;
    return <Page />;
  }
  if (session.mustChangePassword) return <ForcePasswordPage />;

  return (
    <Routes>
      <Route path="login" element={<AfterLogin />} />
      <Route path="register" element={<AfterLogin />} />
      <Route path="forgot-password" element={<Navigate to="/account" replace />} />
      <Route element={<Layout />}>
        <Route index element={<Navigate to="/my-apps" replace />} />
        <Route path="my-apps" element={<MyAppsPage />} />
        <Route path="account" element={<AccountPage />} />
        <Route path="users" element={<SuperadminOnly><UsersPage /></SuperadminOnly>} />
        <Route path="apps" element={<SuperadminOnly><AppsPage /></SuperadminOnly>} />
        <Route path="activity" element={<SuperadminOnly><ActivityPage /></SuperadminOnly>} />
        <Route path="settings" element={<Navigate to="/settings/general" replace />} />
        <Route path="settings/general" element={<SuperadminOnly><GeneralSettingsPage /></SuperadminOnly>} />
        <Route path="settings/security" element={<SuperadminOnly><SecuritySettingsPage /></SuperadminOnly>} />
        <Route path="settings/email" element={<SuperadminOnly><EmailSettingsPage /></SuperadminOnly>} />
        <Route path="settings/templates" element={<SuperadminOnly><TemplatesSettingsPage /></SuperadminOnly>} />
        <Route path="*" element={<Navigate to="/my-apps" replace />} />
      </Route>
    </Routes>
  );
}
