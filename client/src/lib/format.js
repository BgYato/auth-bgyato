const rtf = new Intl.RelativeTimeFormat('es', { numeric: 'auto' });
const dtf = new Intl.DateTimeFormat('es', { dateStyle: 'medium', timeStyle: 'short' });
const tf = new Intl.DateTimeFormat('es', { hour: '2-digit', minute: '2-digit' });

export function timeAgo(ts) {
  if (!ts) return '—';
  const diff = (ts - Date.now()) / 1000;
  const abs = Math.abs(diff);
  if (abs < 45) return diff < 0 ? 'justo ahora' : 'en unos segundos';
  if (abs < 3600) return rtf.format(Math.round(diff / 60), 'minute');
  if (abs < 86400) return rtf.format(Math.round(diff / 3600), 'hour');
  return rtf.format(Math.round(diff / 86400), 'day');
}

export const formatDateTime = (ts) => (ts ? dtf.format(new Date(ts)) : '—');
export const formatTime = (ts) => (ts ? tf.format(new Date(ts)) : '—');

export function formatDuration(ms) {
  if (ms == null) return '—';
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s} s`;
  if (s < 3600) return `${Math.floor(s / 60)} min`;
  const h = Math.floor(s / 3600);
  if (h < 24) return `${h} h ${Math.floor((s % 3600) / 60)} min`;
  return `${Math.floor(h / 24)} d ${h % 24} h`;
}

export const formatUptime = (u) => (u == null ? '—' : `${Number(u).toFixed(u >= 99.995 ? 0 : 2)}%`);
export const formatLatency = (l) => (l == null ? '—' : `${Math.round(l)} ms`);

export function slugify(text) {
  return text
    .normalize('NFD')
    .replace(/[̀-ͯ]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 60);
}

const DAYS = ['domingo', 'lunes', 'martes', 'miércoles', 'jueves', 'viernes', 'sábado'];

/** Describe en español las expresiones cron más comunes; si no la reconoce devuelve null. */
export function describeCron(expr) {
  const parts = expr?.trim().split(/\s+/);
  if (!parts || parts.length !== 5) return null;
  const [min, hour, dom, mon, dow] = parts;
  const time = /^\d+$/.test(min) && /^\d+$/.test(hour) ? `${hour.padStart(2, '0')}:${min.padStart(2, '0')}` : null;
  let m;
  if (expr.trim() === '* * * * *') return 'Cada minuto';
  if ((m = /^\*\/(\d+)$/.exec(min)) && hour === '*' && dom === '*' && mon === '*' && dow === '*') return `Cada ${m[1]} minutos`;
  if (/^\d+$/.test(min) && hour === '*' && dom === '*' && mon === '*' && dow === '*') return `Cada hora, al minuto ${min}`;
  if (/^\d+$/.test(min) && (m = /^\*\/(\d+)$/.exec(hour)) && dom === '*' && mon === '*' && dow === '*') return `Cada ${m[1]} horas`;
  if (time && dom === '*' && mon === '*' && dow === '*') return `Todos los días a las ${time}`;
  if (time && dom === '*' && mon === '*' && dow === '1-5') return `De lunes a viernes a las ${time}`;
  if (time && dom === '*' && mon === '*' && /^\d$/.test(dow)) return `Cada ${DAYS[Number(dow) % 7]} a las ${time}`;
  if (time && /^\d+$/.test(dom) && mon === '*' && dow === '*') return `El día ${dom} de cada mes a las ${time}`;
  return null;
}

export const CRON_PRESETS = [
  { label: 'Cada 5 minutos', value: '*/5 * * * *' },
  { label: 'Cada 15 minutos', value: '*/15 * * * *' },
  { label: 'Cada hora', value: '0 * * * *' },
  { label: 'Cada 6 horas', value: '0 */6 * * *' },
  { label: 'Diario 08:00', value: '0 8 * * *' },
  { label: 'Diario 03:00', value: '0 3 * * *' },
  { label: 'Lunes a viernes 08:00', value: '0 8 * * 1-5' },
  { label: 'Domingos 04:00', value: '0 4 * * 0' },
];
