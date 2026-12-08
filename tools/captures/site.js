// Captures d'écran du site web (site/), prises sur le réseau de démonstration.
// Même recette que captures.js, qui reste réservé aux images du README.
//
// Le réseau de démonstration est fictif : aucune capture ne montre un vrai
// appareil. Ne jamais photographier un vrai scan, et toujours lancer
// lanterne-dev avec -demo et -data vers un dossier vide.
//
// Attention à la barre du haut : elle affiche les cartes réseau de la machine
// qui sert l'application. Lancer lanterne-dev là où il n'y a rien de privé à
// montrer (conteneur, ou espace réseau isolé avec une carte factice) :
//
//   unshare -n bash -c 'ip link set lo up; ip link add Ethernet type dummy;
//     ip addr add 192.168.1.100/24 dev Ethernet; ip link set Ethernet up;
//     go run ./cmd/lanterne-dev -demo -data <dossier vide> & ... '
//
// Préparation, depuis la racine du dépôt :
//
//   cd frontend && npm install && npm run build && cd ..
//   go run ./cmd/lanterne-dev -demo -data <dossier vide>
//
// Puis (Playwright et son Chromium installés hors du dépôt, Pillow pour Python) :
//
//   node tools/captures/site.js <dossier de travail>
//   python3 tools/captures/variantes.py <dossier de travail> site/img
//
// Le premier écrit les captures brutes (échelle 2) dans <dossier de
// travail>/fr et /en ; le second en tire les variantes allégées du site.
// Les deux se relancent tels quels après un changement de l'interface.
const { chromium } = require('playwright');
const fs = require('fs');

const BASE = process.env.LANTERNE_URL || 'http://127.0.0.1:8765/';

(async () => {
  const [outDir] = process.argv.slice(2);
  if (!outDir) {
    console.error('usage : node tools/captures/site.js <dossier de travail>');
    process.exit(2);
  }
  const browser = await chromium.launch();
  const errors = [];

  for (const [lang, locale] of [['fr', 'fr-FR'], ['en', 'en-US']]) {
    const dir = `${outDir}/${lang}`;
    fs.mkdirSync(dir, { recursive: true });

    const open = async (scheme) => {
      const ctx = await browser.newContext({
        viewport: { width: 1360, height: 820 },
        deviceScaleFactor: 2,
        colorScheme: scheme,
        locale,
      });
      const page = await ctx.newPage();
      page.on('console', (m) => { if (m.type() === 'error') errors.push(m.text()); });
      page.on('pageerror', (e) => errors.push('PAGEERROR ' + e.message));
      await page.goto(BASE);
      await page.waitForSelector('.app', { timeout: 10000 });
      await page.waitForTimeout(800);
      return page;
    };
    const row = (page, name) => page.locator('.trow', { hasText: name }).first();
    const tab = (page, label) => page.locator('.tabs button', { hasText: label }).first();
    // Le menu de gauche, par rang : son ordre ne dépend pas de la langue.
    const NAV = { appareils: 0, topologie: 1, decouverte: 2, certificats: 3, partages: 4, historique: 5, outils: 6, terminal: 7, surveillance: 8 };
    const L = lang === 'en' ? { plan: 'Address plan', routing: 'Routing' } : { plan: "Plan d'adressage", routing: 'Routage' };
    const nav = (page, key) => page.locator('.nav-item').nth(NAV[key]);
    // La fenêtre entière.
    const shot = async (page, name) => {
      await page.mouse.move(700, 815); // pas d'infobulle ni de survol en travers
      await page.waitForTimeout(350);
      await page.screenshot({ path: `${dir}/${name}.png` });
    };
    // Le panneau de la fiche seul : il reste lisible à sa taille réelle, sur
    // un téléphone comme dans une colonne, là où la fenêtre entière ne le
    // serait pas.
    const shotFiche = async (page, name) => {
      await page.mouse.move(700, 815);
      await page.waitForTimeout(350);
      await page.locator('.detail').screenshot({ path: `${dir}/${name.replace('-clair', '')}-panneau${name.endsWith('-clair') ? '-clair' : ''}.png` });
    };

    // Tout est pris deux fois : en sombre (<nom>.png) et en clair
    // (<nom>-clair.png). Le site montre la capture du thème affiché.
    for (const [scheme, suffix] of [['dark', ''], ['light', '-clair']]) {
      const page = await open(scheme);
      await shot(page, 'appareils' + suffix);
      await row(page, 'SRV-AD01').click();
      await shotFiche(page, 'fiche' + suffix);
      await tab(page, 'Services').click();
      await shotFiche(page, 'services' + suffix);
      await tab(page, 'SSL').click();
      await shotFiche(page, 'tls' + suffix);
      await row(page, 'iPhone-de-Marie').click();
      await page.waitForTimeout(200);
      await page.locator('.tabs button').first().click(); // la fiche garde l'onglet précédent
      await shotFiche(page, 'mac-privee' + suffix);
      await row(page, 'gw-bureau').click();
      await page.waitForTimeout(200);
      await tab(page, 'Internet').click();
      await shotFiche(page, 'passerelle' + suffix);
      await tab(page, L.routing).click();
      await shotFiche(page, 'routage' + suffix);
      // Boîte à outils : le plan d'adressage du réseau de démonstration.
      await nav(page, 'outils').click();
      await page.locator('.tool-item', { hasText: L.plan }).click();
      await page.waitForTimeout(600);
      await shot(page, 'outils' + suffix);
      // Terminal : session de démonstration (aucune connexion réelle).
      await nav(page, 'terminal').click();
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
      await shot(page, 'terminal' + suffix);
      for (const key of ['topologie', 'decouverte', 'certificats', 'partages', 'surveillance']) {
        await nav(page, key).click();
        await shot(page, key + suffix);
      }
      await page.context().close();
    }
  }

  await browser.close();
  if (errors.length > 0) {
    console.error('erreurs dans la page :', JSON.stringify(errors));
    process.exit(1);
  }
})();
