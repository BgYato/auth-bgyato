import { useState } from 'react';
import { Check, X } from 'lucide-react';
import { api } from '../api/client.js';
import { Field, Spinner } from './ui.jsx';

const RULES = [
  ['Al menos 10 caracteres', (p) => p.length >= 10],
  ['Mayúsculas y minúsculas', (p) => /[a-z]/.test(p) && /[A-Z]/.test(p)],
  ['Al menos un número o símbolo', (p) => /[\d\W_]/.test(p)],
];

export function PasswordStrength({ password }) {
  return (
    <ul className="pw-rules">
      {RULES.map(([label, test]) => {
        const ok = test(password);
        return (
          <li key={label} className={ok ? 'ok' : ''}>
            {ok ? <Check size={13} /> : <X size={13} />} {label}
          </li>
        );
      })}
    </ul>
  );
}

/** Formulario de cambio de la contraseña propia. */
export default function PasswordForm({ onDone, submitLabel = 'Cambiar contraseña' }) {
  const [form, setForm] = useState({ currentPassword: '', newPassword: '', confirm: '' });
  const [errors, setErrors] = useState({});
  const [saving, setSaving] = useState(false);
  const set = (k) => (e) => setForm((f) => ({ ...f, [k]: e.target.value }));

  async function submit(e) {
    e.preventDefault();
    if (form.newPassword !== form.confirm) return setErrors({ confirm: 'No coincide con la nueva contraseña' });
    setErrors({});
    setSaving(true);
    try {
      const session = await api.put('/account/password', { currentPassword: form.currentPassword, newPassword: form.newPassword });
      setForm({ currentPassword: '', newPassword: '', confirm: '' });
      onDone(session);
    } catch (err) {
      setErrors({ ...err.fields, _form: Object.keys(err.fields ?? {}).length ? null : err.message });
    } finally {
      setSaving(false);
    }
  }

  return (
    <form className="form form-narrow" onSubmit={submit}>
      {errors._form && <div className="alert alert-error">{errors._form}</div>}
      <Field label="Contraseña actual" error={errors.currentPassword}>
        <input className="input" type="password" autoComplete="current-password" value={form.currentPassword} onChange={set('currentPassword')} required />
      </Field>
      <Field label="Nueva contraseña" error={errors.newPassword}>
        <input className="input" type="password" autoComplete="new-password" value={form.newPassword} onChange={set('newPassword')} required />
      </Field>
      <PasswordStrength password={form.newPassword} />
      <Field label="Confirmar nueva contraseña" error={errors.confirm}>
        <input className="input" type="password" autoComplete="new-password" value={form.confirm} onChange={set('confirm')} required />
      </Field>
      <div>
        <button className="btn btn-primary" disabled={saving}>{saving && <Spinner />} {submitLabel}</button>
      </div>
    </form>
  );
}
