import { appSettings } from '../settings/settings.js';

/**
 * Motor de plantillas mínimo:
 *   {{variable}}    → texto escapado
 *   {{{variable}}}  → HTML ya generado por el panel (contenido, botón, firma…)
 */
const escape = (s) => String(s ?? '')
  .replaceAll('&', '&amp;')
  .replaceAll('<', '&lt;')
  .replaceAll('>', '&gt;')
  .replaceAll('"', '&quot;')
  .replaceAll("'", '&#39;');

export const fill = (tpl, vars) =>
  tpl.replace(/\{\{\{\s*(\w+)\s*\}\}\}|\{\{\s*(\w+)\s*\}\}/g, (_, raw, esc) => (raw ? String(vars[raw] ?? '') : escape(vars[esc])));

/** Variables disponibles para el HTML personalizado (se muestran en la UI). */
export const TEMPLATE_VARIABLES = [
  ['{{title}}', 'Título del correo'],
  ['{{preheader}}', 'Texto de vista previa en la bandeja de entrada'],
  ['{{badge}}', 'Etiqueta de estado (Alerta, Resuelto, Seguridad…)'],
  ['{{levelColor}}', 'Color según el nivel (rojo, verde, ámbar o acento)'],
  ['{{accentColor}}', 'Color de acento configurado'],
  ['{{brand}}', 'Marca / nombre en el encabezado'],
  ['{{{brandBlock}}}', 'Logo (si hay) o nombre de la marca'],
  ['{{{content}}}', 'Cuerpo del mensaje (obligatorio)'],
  ['{{{button}}}', 'Botón de acción (vacío si no aplica)'],
  ['{{{signature}}}', 'Firma configurada'],
  ['{{{footer}}}', 'Pie de página configurado'],
  ['{{appName}}', 'Nombre del panel'],
  ['{{publicUrl}}', 'URL pública del panel'],
  ['{{host}}', 'Dominio del panel'],
  ['{{year}}', 'Año actual'],
];

const LEVELS = {
  info: { color: null, badge: 'Información' },
  success: { color: '#12b76a', badge: 'Todo en orden' },
  warning: { color: '#f79009', badge: 'Atención' },
  error: { color: '#f04438', badge: 'Alerta' },
};

const linkify = (html, color) =>
  html.replace(/https?:\/\/[^\s<]+/g, (url) => `<a href="${url}" style="color:${color};text-decoration:underline;word-break:break-all;">${url}</a>`);

/** Texto plano → HTML seguro: párrafos, saltos de línea y enlaces. */
export function textToHtml(text, color = '#4f46e5', style = 'margin:0 0 16px;') {
  const clean = String(text ?? '').trim();
  if (!clean) return '';
  return clean
    .split(/\n{2,}/)
    .map((p) => `<p style="${style}">${linkify(escape(p), color).replaceAll('\n', '<br>')}</p>`)
    .join('');
}

/** Diseño predefinido. También sirve como punto de partida del HTML personalizado. */
export const BUILTIN_LAYOUT = `<!doctype html>
<html lang="es" xmlns="http://www.w3.org/1999/xhtml">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <meta name="color-scheme" content="light">
  <meta name="supported-color-schemes" content="light">
  <title>{{title}}</title>
</head>
<body style="margin:0;padding:0;background-color:#eef0f4;-webkit-text-size-adjust:100%;">
  <!-- Texto que muestran los clientes de correo junto al asunto -->
  <div style="display:none;max-height:0;overflow:hidden;opacity:0;color:transparent;">{{preheader}}&#847;&zwnj;&nbsp;&#847;&zwnj;&nbsp;&#847;&zwnj;&nbsp;</div>

  <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="background-color:#eef0f4;">
    <tr>
      <td align="center" style="padding:36px 16px;">
        <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="max-width:600px;">

          <!-- Encabezado -->
          <tr>
            <td style="padding:0 4px 20px;">{{{brandBlock}}}</td>
          </tr>

          <!-- Tarjeta -->
          <tr>
            <td style="background-color:#ffffff;border-radius:14px;border:1px solid #e3e6ec;overflow:hidden;">
              <table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0">
                <tr><td style="height:5px;line-height:5px;font-size:0;background-color:{{levelColor}};border-radius:14px 14px 0 0;">&nbsp;</td></tr>
                <tr>
                  <td style="padding:32px 40px 8px;font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;">
                    <span style="display:inline-block;padding:4px 10px;border-radius:999px;background-color:#f2f4f7;color:{{levelColor}};font-size:11px;font-weight:700;letter-spacing:.08em;text-transform:uppercase;">{{badge}}</span>
                    <h1 style="margin:16px 0 0;font-size:24px;line-height:32px;font-weight:700;color:#101828;letter-spacing:-.01em;">{{title}}</h1>
                  </td>
                </tr>
                <tr>
                  <td style="padding:20px 40px 8px;font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:15px;line-height:25px;color:#344054;">
                    {{{content}}}
                    {{{button}}}
                  </td>
                </tr>
                <tr>
                  <td style="padding:8px 40px 32px;font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:14px;line-height:22px;color:#475467;">
                    {{{signature}}}
                  </td>
                </tr>
              </table>
            </td>
          </tr>

          <!-- Pie -->
          <tr>
            <td style="padding:24px 8px 0;font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;font-size:12px;line-height:19px;color:#667085;text-align:center;">
              {{{footer}}}
              <p style="margin:0;">Enviado por {{appName}} · <a href="{{publicUrl}}" style="color:#667085;text-decoration:underline;">{{host}}</a></p>
              <p style="margin:4px 0 0;color:#98a2b3;">© {{year}} {{brand}}</p>
            </td>
          </tr>

        </table>
      </td>
    </tr>
  </table>
</body>
</html>`;

/**
 * Renderiza un correo.
 * @param {object} o
 * @param {string} o.title
 * @param {string} o.text           cuerpo en texto plano
 * @param {'info'|'success'|'warning'|'error'} [o.level]
 * @param {string} [o.badge]        etiqueta (por defecto según el nivel)
 * @param {string} [o.code]         código destacado (OTP)
 * @param {{label:string,url:string}} [o.action]  botón principal
 * @param {string} [o.preheader]
 * @param {object} [o.template]     plantilla a usar (por defecto la guardada)
 */
export function renderEmail({ title, text, level = 'info', badge, code = null, action = null, preheader, template = appSettings.emailTemplate() }) {
  const accent = /^#[0-9a-f]{6}$/i.test(template.accentColor) ? template.accentColor : '#4f46e5';
  const lvl = LEVELS[level] ?? LEVELS.info;
  const levelColor = lvl.color ?? accent;
  const publicUrl = appSettings.publicUrl();
  const brand = template.brand || appSettings.name();
  const font = "font-family:-apple-system,'Segoe UI',Roboto,Helvetica,Arial,sans-serif;";

  const brandBlock = template.logoUrl
    ? `<img src="${escape(template.logoUrl)}" alt="${escape(brand)}" height="36" style="display:block;height:36px;max-width:220px;border:0;outline:none;">`
    : `<span style="${font}font-size:18px;font-weight:800;letter-spacing:-.01em;color:#101828;"><span style="display:inline-block;width:10px;height:10px;border-radius:3px;background-color:${accent};margin-right:8px;vertical-align:1px;"></span>${escape(brand)}</span>`;

  const codeBlock = code
    ? `<table role="presentation" width="100%" cellpadding="0" cellspacing="0" border="0" style="margin:8px 0 20px;"><tr><td align="center" style="padding:20px;border-radius:12px;background-color:#f5f7fa;border:1px dashed #cfd4dc;font-family:'SFMono-Regular',Menlo,Consolas,monospace;font-size:34px;line-height:40px;letter-spacing:12px;font-weight:700;color:#101828;">${escape(code)}</td></tr></table>`
    : '';

  const button = action?.url
    ? `<table role="presentation" cellpadding="0" cellspacing="0" border="0" style="margin:8px 0 16px;"><tr><td style="border-radius:10px;background-color:${accent};"><a href="${escape(action.url)}" style="display:inline-block;padding:13px 24px;${font}font-size:15px;font-weight:600;color:#ffffff;text-decoration:none;border-radius:10px;">${escape(action.label || 'Abrir')} &rarr;</a></td></tr></table>`
    : '';

  const vars = {
    title,
    preheader: preheader ?? String(text ?? '').replace(/\s+/g, ' ').trim().slice(0, 140),
    badge: badge ?? lvl.badge,
    levelColor,
    accentColor: accent,
    brand,
    brandBlock,
    content: textToHtml(text, accent) + codeBlock,
    button,
    signature: template.signature ? `<div style="border-top:1px solid #eaecf0;padding-top:18px;">${textToHtml(template.signature, accent, 'margin:0 0 4px;')}</div>` : '',
    footer: template.footer ? textToHtml(template.footer, '#667085', 'margin:0 0 8px;') : '',
    appName: appSettings.name(),
    publicUrl,
    host: publicUrl.replace(/^https?:\/\//, ''),
    year: new Date().getFullYear(),
  };

  const layout = template.mode === 'custom' && template.customHtml ? template.customHtml : BUILTIN_LAYOUT;
  return fill(layout, vars);
}
