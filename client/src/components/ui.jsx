import { CircleAlert, LoaderCircle } from 'lucide-react';
import { formatTime, formatLatency } from '../lib/format.js';

export const STATUS_LABEL = { up: 'Operativo', down: 'Caído', pending: 'Pendiente', paused: 'Pausado' };

export function StatusBadge({ status, label }) {
  return (
    <span className={`badge badge-${status}`}>
      <span className="badge-dot" />
      {label ?? STATUS_LABEL[status] ?? status}
    </span>
  );
}

export function PageHeader({ title, description, actions, back }) {
  return (
    <div className="page-header">
      <div>
        {back}
        <h1>{title}</h1>
        {description && <p className="text-muted">{description}</p>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </div>
  );
}

export function Card({ title, actions, children, className = '', padded = true }) {
  return (
    <section className={`card ${className}`}>
      {(title || actions) && (
        <header className="card-header">
          {title && <h2>{title}</h2>}
          {actions && <div className="card-actions">{actions}</div>}
        </header>
      )}
      <div className={padded ? 'card-body' : ''}>{children}</div>
    </section>
  );
}

export function Spinner({ size = 16 }) {
  return <LoaderCircle size={size} className="spin" aria-label="Cargando" />;
}

export function Loading() {
  return <div className="state"><Spinner size={22} /><span>Cargando…</span></div>;
}

export function ErrorState({ error, onRetry }) {
  return (
    <div className="state state-error">
      <CircleAlert size={22} />
      <span>{error?.message ?? 'Error inesperado'}</span>
      {onRetry && <button className="btn btn-sm" onClick={onRetry}>Reintentar</button>}
    </div>
  );
}

export function EmptyState({ icon: Icon, title, description, action }) {
  return (
    <div className="empty">
      {Icon && <div className="empty-icon"><Icon size={26} /></div>}
      <h3>{title}</h3>
      {description && <p className="text-muted">{description}</p>}
      {action}
    </div>
  );
}

export function Field({ label, error, hint, children, className = '', as: Tag = 'label' }) {
  return (
    <Tag className={`field ${error ? 'has-error' : ''} ${className}`}>
      {label && <span className="field-label">{label}</span>}
      {children}
      {error ? <span className="field-error">{error}</span> : hint && <span className="field-hint">{hint}</span>}
    </Tag>
  );
}

export function Toggle({ checked, onChange, label, description }) {
  return (
    <label className="toggle">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <span className="toggle-track"><span className="toggle-thumb" /></span>
      <span>
        <span className="toggle-label">{label}</span>
        {description && <span className="field-hint">{description}</span>}
      </span>
    </label>
  );
}

export function Segmented({ value, onChange, options }) {
  return (
    <div className="segmented" role="radiogroup">
      {options.map((o) => (
        <button
          type="button"
          key={o.value}
          role="radio"
          aria-checked={value === o.value}
          className={value === o.value ? 'active' : ''}
          onClick={() => onChange(o.value)}
        >
          {o.icon && <o.icon size={15} />}
          {o.label}
        </button>
      ))}
    </div>
  );
}

/** Barras con el resultado de los últimos chequeos. */
export function UptimeBars({ history, slots = 45 }) {
  const padded = [...Array(Math.max(0, slots - history.length)).fill(null), ...history.slice(-slots)];
  return (
    <div className="uptime-bars" aria-label="Historial reciente">
      {padded.map((h, i) => (
        <span
          key={h ? h.t : `e${i}`}
          className={`ub ${h ? `ub-${h.status}` : 'ub-empty'}`}
          title={h ? `${formatTime(h.t)} · ${STATUS_LABEL[h.status]}${h.latency != null ? ` · ${formatLatency(h.latency)}` : ''}` : 'Sin datos'}
        />
      ))}
    </div>
  );
}

export function Stat({ label, value, hint, tone, icon: Icon }) {
  return (
    <div className={`stat ${tone ? `stat-${tone}` : ''}`}>
      <div className="stat-top">
        <span className="stat-label">{label}</span>
        {Icon && <Icon size={18} className="stat-icon" />}
      </div>
      <div className="stat-value">{value}</div>
      {hint && <div className="stat-hint">{hint}</div>}
    </div>
  );
}

/**
 * Selector de rol para una app: lista si la app declara sus roles, texto libre si no.
 * `value` vacío = usa el rol por defecto de la app.
 */
export function RoleSelect({ app, value, onChange, className = 'input input-sm role-input', ...rest }) {
  if (app.roles?.length) {
    const label = (k) => app.roles.find((r) => (r.key ?? r) === k)?.name ?? k;
    return (
      <select className={className} value={value} onChange={(e) => onChange(e.target.value)} {...rest}>
        <option value="">{app.defaultRole ? `Por defecto (${label(app.defaultRole)})` : 'Sin rol'}</option>
        {app.roles.map((r) => <option key={r.key ?? r} value={r.key ?? r}>{r.name ?? r}</option>)}
      </select>
    );
  }
  return <input className={`${className} mono`} value={value} placeholder={app.defaultRole || 'rol (opcional)'} onChange={(e) => onChange(e.target.value)} {...rest} />;
}

/** Nombre legible de un rol de una app ("viewer" → "Lector"). */
export const roleLabel = (app, key) => (key === 'superadmin' ? 'Superadministrador' : app?.roles?.find((r) => r.key === key)?.name ?? key);
