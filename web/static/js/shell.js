// Frame of both panels: side menu on phones, icon rail, drop-down menus,
// accent colour. The nonced inline scripts of the layouts hold the rest.
(function () {
  'use strict';
  var root = document.documentElement;

  // --- Side menu as a drawer (below lg) ---
  var side = document.getElementById('hpg-side');
  var backdrop = document.getElementById('nav-backdrop');
  var wide = window.matchMedia('(min-width: 1024px)');
  var opener = null;
  function setNav(open) {
    if (!side || !backdrop) return;
    side.classList.toggle('hidden', !open);
    side.classList.toggle('flex', open);
    backdrop.classList.toggle('hidden', !open);
    document.body.classList.toggle('overflow-hidden', open);
    document.querySelectorAll('[data-nav-toggle]').forEach(function (b) { b.setAttribute('aria-expanded', String(open)); });
    if (open) {
      var first = side.querySelector('a[href], summary, button');
      if (first) first.focus();
    } else if (opener) {
      opener.focus();
      opener = null;
    }
  }
  function navOpen() { return !!side && side.classList.contains('flex'); }
  document.querySelectorAll('[data-nav-toggle]').forEach(function (b) {
    b.addEventListener('click', function () { opener = b; setNav(true); });
  });
  document.querySelectorAll('[data-nav-close]').forEach(function (b) {
    b.addEventListener('click', function () { setNav(false); });
  });
  // The desktop layout shows the same element, so drop the drawer state.
  wide.addEventListener('change', function () { if (navOpen()) { opener = null; setNav(false); } });
  document.addEventListener('keydown', function (e) {
    if (!navOpen()) return;
    if (e.key === 'Escape') { setNav(false); return; }
    if (e.key !== 'Tab') return;
    var f = Array.prototype.filter.call(side.querySelectorAll('a[href], summary, button'), function (el) { return el.offsetParent; });
    if (!f.length) return;
    var edge = e.shiftKey ? f[0] : f[f.length - 1];
    if (document.activeElement === edge) { e.preventDefault(); (e.shiftKey ? f[f.length - 1] : f[0]).focus(); }
  });

  // --- Icon rail (lg and up) ---
  document.querySelectorAll('[data-rail-toggle]').forEach(function (b) {
    function sync() {
      var on = root.classList.contains('hpg-rail');
      b.setAttribute('aria-expanded', String(!on));
      b.title = on ? b.dataset.railExpand : '';
    }
    b.addEventListener('click', function () {
      var on = root.classList.toggle('hpg-rail');
      try { localStorage.setItem('hpg-rail', on ? '1' : '0'); } catch (e) { /* private mode */ }
      sync();
    });
    sync();
  });

  // --- <details data-menu>: one open at a time, closed by Escape or a click outside ---
  function closeMenus(except) {
    document.querySelectorAll('details[data-menu][open]').forEach(function (d) { if (d !== except) d.open = false; });
  }
  document.addEventListener('click', function (e) {
    // Controls drawn by select.js live in <body>, so they count as inside.
    if (e.target.closest && e.target.closest('.hpg-popover')) return;
    closeMenus(e.target.closest ? e.target.closest('details[data-menu]') : null);
  });
  document.addEventListener('keydown', function (e) {
    if (e.key !== 'Escape') return;
    var d = document.querySelector('details[data-menu][open]');
    if (!d) return;
    d.open = false;
    d.querySelector('summary').focus();
  });

  // --- <span data-num="12345">: grouped digits in the page language ---
  function formatNumbers() {
    document.querySelectorAll('[data-num]').forEach(function (e) {
      var n = Number(e.dataset.num);
      if (!isNaN(n)) e.textContent = n.toLocaleString(root.lang || 'en');
    });
  }
  formatNumbers();
  document.addEventListener('hpg:swapped', formatNumbers);

  // --- Accent colour ---
  function remember(slug) {
    root.dataset.theme = slug;
    try { localStorage.setItem('ui_theme', slug); } catch (e) { /* private mode */ }
  }
  // Admin panel: a link that also sets the cookie.
  document.querySelectorAll('[data-palette-pick]').forEach(function (a) {
    a.addEventListener('click', function () { remember(a.dataset.palettePick); });
  });
  // Client panel: saved in the background.
  document.querySelectorAll('[data-palette]').forEach(function (b) {
    b.addEventListener('click', function () {
      remember(b.dataset.palette);
      fetch('/app/settings/theme', {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'X-CSRF-Token': document.querySelector('meta[name=csrf-token]').content },
        body: 'theme=' + encodeURIComponent(b.dataset.palette)
      }).catch(function () {});
    });
  });
})();
