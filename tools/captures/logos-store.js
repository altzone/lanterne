// Images de la fiche du Microsoft Store, dessinées à partir du même tracé
// que l'icône de l'application (build/appicon.png) :
//
//   logo-720x1080.png    « Poster art » 2:3
//   logo-1080x1080.png   « Box art » 1:1
//   vignette-300.png     icône de vignette d'application 1:1
//   vignette-150.png, vignette-71.png
//
// Usage, depuis la racine du dépôt (Playwright et son Chromium installés) :
//
//   node tools/captures/logos-store.js docs/store
//
// Le nom écrit sur les deux logos est celui réservé dans le Partner Center.
const { chromium } = require('playwright');

const NAME = process.env.LANTERNE_STORE_NAME || 'Lan-terne';

// La lanterne, dans un repère de 24 × 24 ; son centre visuel est (12, 11.9)
// et elle occupe 22,5 unités de haut, trait compris.
const glyph = (cx, cy, height) => {
  const s = height / 22.5;
  return `<g transform="translate(${cx} ${cy}) scale(${s}) translate(-12 -11.9)" fill="none" stroke="#f5a524" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round">
    <path d="M9 3.5h6"/>
    <path d="M12 1.6v1.9"/>
    <path d="M8 6.2h8l1.6 3.2v7.2L16 19.8H8l-1.6-3.2V9.4L8 6.2Z"/>
    <path d="M12 9.6c1.5 1.5 2.1 2.7 2.1 3.9a2.1 2.1 0 0 1-4.2 0c0-1.2.6-2.4 2.1-3.9Z" fill="#f5a524" stroke="none"/>
    <path d="M9 22.2h6"/>
  </g>`;
};

// Fond plein cadre : le dégradé de l'icône et sa lueur, centrée sur la flamme.
const page = (w, h, { cx, cy, height, glow, label }) => `<!doctype html><html><head><meta charset="utf-8"><style>
  html, body { margin: 0; background: #12161e; }
  svg { display: block; }
  text { font-family: "Inter Display", "Inter", "Segoe UI", sans-serif; font-weight: 600; fill: #eef0f4; letter-spacing: -0.02em; }
</style></head><body>
<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="${h}" viewBox="0 0 ${w} ${h}">
  <defs>
    <linearGradient id="bg" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#232a38"/><stop offset="1" stop-color="#12161e"/>
    </linearGradient>
    <radialGradient id="glow" gradientUnits="userSpaceOnUse" cx="${cx}" cy="${cy + height * 0.07}" r="${glow}">
      <stop offset="0" stop-color="#f5a524" stop-opacity="0.34"/><stop offset="1" stop-color="#f5a524" stop-opacity="0"/>
    </radialGradient>
  </defs>
  <rect width="${w}" height="${h}" fill="url(#bg)"/>
  <rect width="${w}" height="${h}" fill="url(#glow)"/>
  ${glyph(cx, cy, height)}
  ${label ? `<text x="${w / 2}" y="${label.y}" font-size="${label.size}" text-anchor="middle">${NAME}</text>` : ''}
</svg></body></html>`;

const tile = (n) => ({ w: n, h: n, cx: n / 2, cy: n / 2, height: n * 0.66, glow: n * 0.5 });

const IMAGES = {
  'logo-720x1080': { w: 720, h: 1080, cx: 360, cy: 438, height: 440, glow: 430, label: { y: 868, size: 96 } },
  'logo-1080x1080': { w: 1080, h: 1080, cx: 540, cy: 432, height: 500, glow: 500, label: { y: 916, size: 118 } },
  'vignette-300': tile(300),
  'vignette-150': tile(150),
  'vignette-71': tile(71),
};

(async () => {
  const outDir = process.argv[2];
  if (!outDir) {
    console.error('usage : node tools/captures/logos-store.js <dossier de sortie>');
    process.exit(2);
  }
  const browser = await chromium.launch();
  for (const [name, d] of Object.entries(IMAGES)) {
    // Échelle 1 : le Store attend ces tailles au pixel près.
    const ctx = await browser.newContext({ viewport: { width: d.w, height: d.h }, deviceScaleFactor: 1 });
    const p = await ctx.newPage();
    await p.setContent(page(d.w, d.h, d));
    await p.evaluate(() => document.fonts.ready);
    await p.screenshot({ path: `${outDir}/${name}.png` });
    await ctx.close();
  }
  await browser.close();
})();
