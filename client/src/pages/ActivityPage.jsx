import { ScrollText } from 'lucide-react';
import { EmptyState, ErrorState, Loading, PageHeader } from '../components/ui.jsx';
import { useResource } from '../hooks/useResource.js';
import { formatDateTime } from '../lib/format.js';

const ACTIONS = {
  'auth.login': 'Inicio de sesión',
  'auth.register': 'Cuenta creada',
  'oauth.backchannel_logout': 'Sesión cerrada en aplicaciones',
  'auth.device_trusted': 'Dispositivo marcado como de confianza',
  'account.device_revoked': 'Dispositivo de confianza eliminado',
  'auth.password_reset_requested': 'Recuperación de contraseña solicitada',
  'auth.password_reset': 'Contraseña restablecida',
  'auth.login_failed': 'Intento de acceso fallido',
  'service.create': 'Servicio creado',
  'service.update': 'Servicio actualizado',
  'service.delete': 'Servicio eliminado',
  'service.down': 'Servicio caído',
  'service.recovered': 'Servicio recuperado',
  'service.token_regenerated': 'Token de heartbeat regenerado',
  'container.start': 'Contenedor iniciado',
  'container.stop': 'Contenedor detenido',
  'container.restart': 'Contenedor reiniciado',
  'container.auto_restart': 'Reinicio automático',
  'task.create': 'Tarea creada',
  'task.update': 'Tarea actualizada',
  'task.delete': 'Tarea eliminada',
  'task.run': 'Tarea ejecutada manualmente',
  'channel.create': 'Canal creado',
  'channel.update': 'Canal actualizado',
  'channel.delete': 'Canal eliminado',
  'email.send': 'Correo enviado',
  'email.settings': 'Destinatarios predeterminados actualizados',
  'email.verify': 'Conexión SMTP verificada',
  'email.test': 'Correo de prueba enviado',
  'auth.otp_sent': 'Código de acceso enviado',
  'auth.otp_failed': 'Código de acceso incorrecto',
  'account.profile': 'Perfil actualizado',
  'account.password': 'Contraseña cambiada',
  'account.otp_enabled': 'Verificación en dos pasos activada',
  'account.otp_disabled': 'Verificación en dos pasos desactivada',
  'account.sessions_revoked': 'Sesiones cerradas',
  'user.create': 'Usuario creado',
  'user.update': 'Usuario actualizado',
  'user.delete': 'Usuario eliminado',
  'user.password_reset': 'Contraseña restablecida',
  'user.sessions_revoked': 'Sesiones de usuario cerradas',
  'settings.general': 'Configuración general actualizada',
  'settings.security': 'Política de seguridad actualizada',
  'settings.email_template': 'Plantilla de correo actualizada',
  'app.create': 'Aplicación registrada',
  'app.update': 'Aplicación actualizada',
  'app.delete': 'Aplicación eliminada',
  'app.secret_rotated': 'Secreto de aplicación regenerado',
  'app.access_granted': 'Acceso a aplicación concedido',
  'app.access_revoked': 'Acceso a aplicación retirado',
  'oauth.login': 'Inicio de sesión en aplicación',
  'oauth.denied': 'Acceso a aplicación denegado',
  'identity.key_rotated': 'Clave de firma rotada',
};

const tone = (action) => {
  if (['auth.login_failed', 'auth.otp_failed', 'service.down', 'oauth.denied'].includes(action)) return 'danger';
  if (action === 'service.recovered') return 'success';
  if (action.startsWith('container.')) return 'warning';
  return '';
};

export default function ActivityPage() {
  const { data, error, loading, reload } = useResource('/audit?limit=200', { interval: 30_000 });

  if (loading && !data) return <Loading />;
  if (error && !data) return <ErrorState error={error} onRetry={reload} />;

  return (
    <>
      <PageHeader title="Actividad" description="Registro de acciones de usuarios y eventos del sistema (últimos 200)." />
      <section className="card table-card">
        {data.length === 0 ? <EmptyState icon={ScrollText} title="Sin actividad registrada" /> : (
          <div className="table-wrap">
            <table className="table">
              <thead><tr><th>Fecha</th><th>Evento</th><th>Objetivo</th><th className="hide-sm">Actor</th><th className="hide-md">IP</th></tr></thead>
              <tbody>
                {data.map((a) => (
                  <tr key={a.id}>
                    <td className="nowrap text-sm">{formatDateTime(a.at)}</td>
                    <td><span className={`event event-${tone(a.action)}`}>{ACTIONS[a.action] ?? a.action}</span></td>
                    <td>
                      <span>{a.target ?? '—'}</span>
                      {a.detail && <div className="text-muted text-sm">{a.detail}</div>}
                    </td>
                    <td className="hide-sm text-sm">{a.actor}</td>
                    <td className="hide-md text-sm mono text-muted">{a.ip ?? '—'}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
