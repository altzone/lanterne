// Confort uniquement : tout le contenu et tous les liens fonctionnent sans ce fichier.

// ─────────────────────────────────────────────────────────────────────────────
// MICROSOFT STORE — le seul endroit à modifier quand la fiche sera publiée.
// Collez son adresse entre les guillemets : le bouton « Microsoft Store »
// apparaît alors sur les deux pages d'accueil, devant le téléchargement direct.
// Laissez vide tant que la certification n'est pas terminée.
// Pour le badge officiel : déposez-le dans site/assets/ (jamais chargé depuis
// Microsoft) et remplacez le texte du lien [data-store] des deux index.html
// par l'image.
const STORE_URL = '';
// ─────────────────────────────────────────────────────────────────────────────

(function () {
  'use strict';
  var root = document.documentElement;

  // Microsoft Store
  if (STORE_URL) {
    document.querySelectorAll('[data-store]').forEach(function (a) {
      a.href = STORE_URL;
      a.hidden = false;
    });
    document.querySelectorAll('[data-store-note]').forEach(function (e) { e.hidden = false; });
    // Le téléchargement direct passe au second plan.
    document.querySelectorAll('[data-direct]').forEach(function (a) { a.classList.remove('btn-primary'); });
  }

  // Thème : le site suit le réglage du système. Le bouton force l'autre thème ;
  // revenir au thème du système efface ce choix, et le site suit de nouveau le
  // système. Le choix est gardé dans le navigateur (localStorage), il n'est
  // envoyé nulle part.
  var sysLight = window.matchMedia('(prefers-color-scheme: light)');
  var forced = function () {
    var t = root.getAttribute('data-theme');
    return t === 'light' || t === 'dark' ? t : null;
  };
  var theme = function () { return forced() || (sysLight.matches ? 'light' : 'dark'); };
  var btn = document.querySelector('.theme');
  // Les captures suivent le thème affiché : la variante claire est choisie par
  // une requête média, que l'on force quand le bouton contredit le système.
  var apply = function () {
    var f = forced();
    var media = f === 'light' ? 'all' : f === 'dark' ? 'not all' : '(prefers-color-scheme: light)';
    document.querySelectorAll('source[data-theme-light]').forEach(function (s) { s.media = media; });
    var light = theme() === 'light';
    document.querySelectorAll('a.shot[data-light]').forEach(function (a) {
      if (!a.dataset.dark) a.dataset.dark = a.getAttribute('href');
      a.setAttribute('href', light ? a.dataset.light : a.dataset.dark);
    });
    if (btn) btn.textContent = light ? btn.dataset.dark : btn.dataset.light;
  };
  apply();
  sysLight.addEventListener('change', apply);
  if (btn) {
    btn.hidden = false;
    btn.addEventListener('click', function () {
      var next = theme() === 'dark' ? 'light' : 'dark';
      var same = next === (sysLight.matches ? 'light' : 'dark');
      try {
        if (same) localStorage.removeItem('theme'); else localStorage.setItem('theme', next);
      } catch (e) { /* navigation privée */ }
      if (same) root.removeAttribute('data-theme'); else root.setAttribute('data-theme', next);
      apply();
    });
  }

  // Agrandir une capture sur place ; sans JavaScript, le lien ouvre l'image.
  if (window.HTMLDialogElement) {
    var dlg = document.createElement('dialog');
    dlg.className = 'zoom';
    var close = root.lang === 'fr' ? 'Fermer' : 'Close';
    dlg.innerHTML = '<form method="dialog"><button>' + close + '</button></form><img alt="">';
    document.body.appendChild(dlg);
    var big = dlg.querySelector('img');
    dlg.addEventListener('click', function (e) { if (e.target === dlg || e.target === big) dlg.close(); });
    document.querySelectorAll('a.shot').forEach(function (a) {
      a.addEventListener('click', function (e) {
        if (e.ctrlKey || e.metaKey || e.shiftKey) return;
        e.preventDefault();
        big.src = a.href;
        big.alt = a.querySelector('img').alt;
        dlg.showModal();
      });
    });
  }
})();
