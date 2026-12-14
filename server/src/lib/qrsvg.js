import { encodeQr } from './qrencode.js';

/** QR en SVG (módulos oscuros como un solo path), con la zona de silencio de 4 módulos. */
export function qrSvg(text) {
  const modules = encodeQr(text);
  const size = modules.length + 8;
  let d = '';
  modules.forEach((row, y) => row.forEach((dark, x) => { if (dark) d += `M${x + 4} ${y + 4}h1v1h-1z`; }));
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 ${size} ${size}" shape-rendering="crispEdges">`
    + `<rect width="${size}" height="${size}" fill="#fff"/><path d="${d}" fill="#000"/></svg>`;
}
