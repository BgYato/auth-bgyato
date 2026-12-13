import { useEffect, useState } from 'react';
import { api } from '../../api/client.js';
import { Card, ErrorState, Field, Loading, PageHeader, Spinner, Toggle } from '../../components/ui.jsx';
import { useAuth } from '../../context/AuthContext.jsx';
import { useFeedback } from '../../context/FeedbackContext.jsx';
import { useResource } from '../../hooks/useResource.js';
import AccountSettings from './AccountSettings.jsx';
import { SmtpStatus, TemplateEditor } from './EmailSettings.jsx';

/** Carga /settings y resuelve estados de carga/error de forma uniforme. */
function SettingsShell({ title, description, children }) {
  const { data, error, loading, reload, setData } = useResource('/settings');
  let body;
  if (loading && !data) body = <Loading />;
  else if (error && !data) body = <ErrorState error={error} onRetry={reload} />;
  else body = children({ data, setData });
  return (
    <>
      <PageHeader title={title} description={description} />
      {body}
    </>
  );
}

/** Formulario genérico que guarda una sección de ajustes. */
function useSectionForm(initial, endpoint, onSaved, feedback) {
  const [form, setForm] = useState(initial);
  const [errors, setErrors] = useState({});
  const [saving, setSaving] = useState(false);
  useEffect(() => setForm(initial), [initial]);
  const dirty = JSON.stringify(form) !== JSON.stringify(initial);

  async function save(e) {
    e?.preventDefault();
    setSaving(true);
    setErrors({});
    try {
      onSaved(await api.put(endpoint, form));
      feedback.toast('Configuración guardada');
    } catch (err) {
      setErrors(err.fields ?? {});
      feedback.toast(err.message, 'error');
    } finally {
      setSaving(false);
    }
  }
  const set = (k) => (v) => setForm((f) => ({ ...f, [k]: v?.target ? v.target.value : v }));
  return { form, set, errors, saving, dirty, save };
}

function GeneralForm({ data, setData }) {
  const feedback = useFeedback();
  const { refresh } = useAuth();
  const { form, set, errors, saving, dirty, save } = useSectionForm(data.general, '/settings/general', (s) => { setData(s); refresh(); }, feedback);
  async function rotate() {
    const ok = await feedback.confirm({
      title: 'Rotar clave de firma',
      message: 'Se generará una nueva clave para firmar los tokens. Los tokens vigentes siguen siendo válidos unos días; úsalo si sospechas que la clave se filtró.',
      confirmLabel: 'Rotar', danger: true,
    });
    if (!ok) return;
    try {
      const r = await api.post('/settings/signing-key/rotate');
      feedback.toast(`Nueva clave: ${r.kid}`);
    } catch (err) {
      feedback.toast(err.message, 'error');
    }
  }
  return (
    <div className="settings-grid">
      <Card title="Servicio de cuentas">
        <form className="form form-narrow" onSubmit={save}>
          <Field label="Nombre" error={errors.appName} hint="Aparece en el login, el registro y los correos">
            <input className="input" value={form.appName} onChange={set('appName')} />
          </Field>
          <Field label="URL pública (emisor OIDC)" error={errors.publicUrl} hint="Exactamente la URL que configuran tus aplicaciones como issuer">
            <input className="input mono" value={form.publicUrl} onChange={set('publicUrl')} placeholder="https://auth.tudominio.com" />
          </Field>
          <Field label="Respaldos diarios a conservar" error={errors.backupKeep}>
            <input className="input" type="number" value={form.backupKeep} onChange={set('backupKeep')} />
          </Field>
          <div><button className="btn btn-primary" disabled={!dirty || saving}>{saving && <Spinner />} Guardar cambios</button></div>
        </form>
      </Card>
      <Card title="Sistema" padded={false}>
        <dl className="details details-compact">
          <dt>Entorno</dt><dd>{data.system.environment}</dd>
          <dt>Emisor OIDC</dt><dd className="mono text-sm">{data.system.issuer}</dd>
          <dt>Descubrimiento</dt><dd className="mono text-sm">{data.system.issuer}/.well-known/openid-configuration</dd>
          <dt>Zona horaria</dt><dd>{data.system.timezone}</dd>
          <dt>Base de datos</dt><dd className="mono text-sm">{data.system.dbFile}</dd>
          <dt>Clave de firma</dt><dd><button className="btn btn-sm btn-danger-ghost" onClick={rotate}>Rotar clave</button></dd>
        </dl>
      </Card>
    </div>
  );
}

function SecurityForm({ data, setData }) {
  const feedback = useFeedback();
  // data.security es una referencia estable; el backend ignora los campos de solo lectura
  const { form, set, errors, saving, dirty, save } = useSectionForm(data.security, '/settings/security', setData, feedback);
  const canOtp = data.security.smtpConfigured || data.system.environment === 'desarrollo';
  return (
    <div className="settings-grid">
      <Card title="Políticas de acceso">
        <form className="form form-narrow" onSubmit={save}>
          <Field label="Duración de la sesión (horas)" error={errors.sessionHours} hint="Se aplica a los nuevos inicios de sesión">
            <input className="input" type="number" value={form.sessionHours} onChange={set('sessionHours')} />
          </Field>
          <Toggle
            checked={form.requireOtp}
            onChange={set('requireOtp')}
            label="Exigir código por correo a todos los usuarios"
            description={canOtp ? 'Aplica a los usuarios con correo al entrar a cualquiera de tus aplicaciones.' : 'Requiere configurar el SMTP primero.'}
          />
          <Field label="Dispositivos de confianza (días)" error={errors.trustedDeviceDays} hint="Tras verificar el código, el usuario puede omitirlo en ese navegador durante estos días. 0 = desactivado.">
            <input className="input" type="number" min="0" max="365" value={form.trustedDeviceDays} onChange={set('trustedDeviceDays')} />
          </Field>
          <Toggle
            checked={form.registrationEnabled}
            onChange={set('registrationEnabled')}
            label="Permitir crear cuentas"
            description="Muestra “Crear cuenta” en el login. Las cuentas nuevas entran a las apps que lo permitan o que estén abiertas a todos."
          />
          {data.security.otpDisabledByEnv && (
            <div className="alert alert-warning">La verificación por correo está desactivada por la variable DISABLE_OTP del servidor.</div>
          )}
          <div><button className="btn btn-primary" disabled={!dirty || saving || (form.requireOtp && !canOtp)}>{saving && <Spinner />} Guardar cambios</button></div>
        </form>
      </Card>
      <Card title="Alertas de seguridad por correo">
        <form className="form form-narrow" onSubmit={save}>
          <Toggle checked={form.alertNewDevice} onChange={set('alertNewDevice')} label="Inicio de sesión desde un dispositivo nuevo" description="Avisa al usuario con el navegador, la IP y la fecha." />
          <Toggle checked={form.alertFailedLogins} onChange={set('alertFailedLogins')} label="Varios intentos fallidos" description="5 contraseñas incorrectas en 15 minutos (como máximo un aviso por hora)." />
          <Toggle checked={form.alertAdminsOnFailed} onChange={set('alertAdminsOnFailed')} label="Copiar a los superadministradores" description="También reciben el aviso de intentos fallidos sobre cualquier cuenta." />
          <Toggle checked={form.alertAccountChanges} onChange={set('alertAccountChanges')} label="Cambios en la cuenta" description="Contraseña cambiada o restablecida, correo cambiado (aviso al anterior) y 2FA desactivada." />
          <div><button className="btn btn-primary" disabled={!dirty || saving}>{saving && <Spinner />} Guardar cambios</button></div>
        </form>
      </Card>
      <Card title="Recomendaciones">
        <ul className="tips">
          <li><strong>Activa la verificación en dos pasos</strong> en Mi cuenta.</li>
          <li><strong>Este servicio es público</strong> (login y registro): no pongas Cloudflare Access delante, pero sí delante del panel de control.</li>
          <li><strong>Usa un buzón dedicado</strong> para el SMTP (p. ej. cuentas@tudominio.com).</li>
          <li>Si pierdes acceso al correo, define <code>DISABLE_OTP=true</code> en el <code>.env</code> y reinicia.</li>
        </ul>
      </Card>
    </div>
  );
}

export function GeneralSettingsPage() {
  return <SettingsShell title="General" description="Identidad del panel y parámetros de funcionamiento.">{(p) => <GeneralForm {...p} />}</SettingsShell>;
}

export function SecuritySettingsPage() {
  return <SettingsShell title="Seguridad y registro" description="Sesiones, verificación en dos pasos y creación de cuentas.">{(p) => <SecurityForm {...p} />}</SettingsShell>;
}

export function EmailSettingsPage() {
  const feedback = useFeedback();
  const { session } = useAuth();
  return (
    <>
      <PageHeader title="Correo (SMTP)" description="Servidor con el que se envían los códigos de acceso, registro y recuperación." />
      <div className="settings-grid"><SmtpStatus feedback={feedback} account={session} /></div>
    </>
  );
}

export function TemplatesSettingsPage() {
  const feedback = useFeedback();
  return (
    <SettingsShell title="Plantillas de correo" description="Diseño de los correos que envía el servicio de cuentas: códigos de acceso, registro y recuperación.">
      {({ data, setData }) => (
        <TemplateEditor
          template={data.email.template}
          defaultTemplate={data.email.defaultTemplate}
          builtinHtml={data.email.builtinHtml}
          variables={data.email.variables}
          onSaved={setData}
          feedback={feedback}
        />
      )}
    </SettingsShell>
  );
}

export function AccountPage() {
  const feedback = useFeedback();
  const { session, setSession } = useAuth();
  return (
    <>
      <PageHeader title="Perfil y seguridad" description="Tu cuenta bgyato: sirve para iniciar sesión en todas tus aplicaciones." />
      <AccountSettings session={session} setSession={setSession} feedback={feedback} />
    </>
  );
}
