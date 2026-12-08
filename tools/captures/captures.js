// Captures d'écran de Lanterne sur le réseau de démonstration, dans une
// langue donnée. Ce sont elles qui illustrent le README (docs/img/fr et
// docs/img/en).
//
// Le réseau de démonstration est fictif : aucune capture ne montre un vrai
// appareil. Ne jamais photographier un vrai scan pour la documentation.
//
// Préparation, depuis la racine du dépôt :
//
//   cd frontend && npm install && npm run build && cd ..
//   go run ./cmd/lanterne-dev -demo -data <dossier vide>
//
// Puis, dans un autre terminal (Playwright et son Chromium installés) :
//
//   node tools/captures/captures.js <dossier de sortie> fr
//   node tools/captures/captures.js <dossier de sortie> en
//
// La langue de l'interface suit celle du navigateur ; le thème suit le
// réglage clair ou sombre du système. Les images sortent en 2720 × 1640
// (fenêtre de 1360 × 820, échelle 2).
const { chromium } = require('playwright');

const BASE = process.env.LANTERNE_URL || 'http://127.0.0.1:8765/';

(async () => {
  const [outDir, lang] = process.argv.slice(2);
  if (!outDir) {
    console.error('usage : node tools/captures/captures.js <dossier de sortie> [fr|en]');
    process.exit(2);
  }
  const L = lang === 'en'
    ? { locale: 'en-US', topo: 'Topology', shares: 'Shares', tools: 'Tools', plan: 'Address plan', terminal: 'Terminal', routing: 'Routing' }
    : { locale: 'fr-FR', topo: 'Topologie', shares: 'Partages', tools: 'Outils', plan: "Plan d'adressage", terminal: 'Terminal', routing: 'Routage' };
  const browser = await chromium.launch();
  const errors = [];

  // Une fenêtre neuve, dans le thème demandé ('dark' ou 'light').
  const open = async (scheme) => {
    const ctx = await browser.newContext({
      viewport: { width: 1360, height: 820 },
      deviceScaleFactor: 2,
      colorScheme: scheme,
      locale: L.locale,
    });
    const page = await ctx.newPage();
    page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
    page.on('pageerror', (e) => errors.push('PAGEERROR ' + e.message));
    await page.goto(BASE);
    await page.waitForSelector('.app', { timeout: 10000 });
    await page.waitForTimeout(800);
    return page;
  };
  // Une ligne de la liste des appareils, un onglet de la fiche, une entrée
  // du menu de gauche.
  const row = (page, name) => page.locator('.trow', { hasText: name }).first();
  const tab = (page, label) => page.locator('.tabs button', { hasText: label }).first();
  const nav = (page, label) => page.locator('.nav-item', { hasText: label }).first();
  const shot = async (page, name) => {
    await page.waitForTimeout(350);
    await page.screenshot({ path: `${outDir}/${name}.png` });
  };

  let page = await open('dark');
  await shot(page, 'appareils');
  await row(page, 'iPhone-de-Marie').click();
  await shot(page, 'mac-privee');
  await row(page, 'gw-bureau').click();
  await page.waitForTimeout(200);
  await tab(page, 'Internet').click();
  await shot(page, 'passerelle');
  await tab(page, L.routing).click();
  await shot(page, 'routage');
  await row(page, 'SRV-AD01').click();
  await page.waitForTimeout(200);
  await tab(page, 'SSL').click();
  await shot(page, 'tls');
  await nav(page, L.topo).click();
  await shot(page, 'topologie');
  await nav(page, L.tools).click();
  await page.locator('.tool-item', { hasText: L.plan }).click();
  await page.waitForTimeout(600);
  await shot(page, 'outils');
  // Terminal : session de démonstration, ouverte depuis le formulaire.
  await nav(page, L.terminal).click();
  await page.fill('.term-host-field input', '192.168.1.1');
  await page.fill('.term-form input[placeholder="admin"]', 'admin');
  await page.click('.term-submit .btn-primary');
  await page.waitForSelector('.term-host .xterm');
  await page.waitForTimeout(400);
  for (const cmd of ['uname -a', 'ip a', 'df -h']) {
    await page.keyboard.type(cmd + '\r', { delay: 12 });
    await page.waitForTimeout(150);
  }
  await page.waitForTimeout(500);
  await shot(page, 'terminal');

  page = await open('light');
  await nav(page, L.shares).click();
  await shot(page, 'partages');

  await browser.close();
  if (errors.length > 0) {
    console.error('erreurs dans la page :', JSON.stringify(errors));
    process.exit(1);
  }
})();
