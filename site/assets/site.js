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

  // Thème : suit le système, le bouton force l'autre. Le choix est gardé dans
  // le navigateur (localStorage), il n'est envoyé nulle part.
  var btn = document.querySelector('.theme');
  if (btn) {
    var dark = function () {
      var t = root.getAttribute('data-theme');
      return t ? t === 'dark' : !window.matchMedia('(prefers-color-scheme: light)').matches;
    };
    var label = function () { btn.textContent = dark() ? btn.dataset.light : btn.dataset.dark; };
    btn.hidden = false;
    label();
    btn.addEventListener('click', function () {
      var next = dark() ? 'light' : 'dark';
      root.setAttribute('data-theme', next);
      try { localStorage.setItem('theme', next); } catch (e) { /* navigation privée */ }
      label();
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
