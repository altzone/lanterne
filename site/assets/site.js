// Confort uniquement : tout le contenu et tous les liens fonctionnent sans ce fichier.

(function () {
  'use strict';
  var root = document.documentElement;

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

  // Plan d'adressage de l'accroche : survoler une case affiche l'appareil.
  var cells = document.querySelector('.plan .cells');
  var readout = document.querySelector('.plan .readout');
  if (cells && readout) {
    var hot = null;
    var esc = function (s) { var d = document.createElement('span'); d.textContent = s; return d.innerHTML; };
    var show = function (c) {
      if (hot) hot.classList.remove('hot');
      hot = c;
      if (!c) { readout.innerHTML = readout.dataset.idle; return; }
      c.classList.add('hot');
      var t = c.dataset.t ? '<span>' + esc(c.dataset.t) + '</span>' : '';
      readout.innerHTML = '<span class="ip">' + esc(c.dataset.ip) + '</span><strong>' + esc(c.dataset.n) + '</strong>' + t;
    };
    cells.addEventListener('pointerover', function (e) {
      var c = e.target.closest('.c[data-ip]');
      if (c) show(c);
    });
    cells.addEventListener('pointerleave', function () { show(null); });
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
