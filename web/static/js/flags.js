/* Country flags: hpgFlag('PL') -> <img>, or null for anything but a two-letter
   code. Mirrors the Go template func "flag"; keep the markup in sync. */
(function () {
  'use strict';

  window.hpgFlagURL = function (cc) {
    cc = String(cc == null ? '' : cc).trim().toUpperCase();
    return /^[A-Z]{2}$/.test(cc) ? '/static/img/flags/' + cc + '.svg' : '';
  };

  window.hpgFlag = function (cc) {
    var url = window.hpgFlagURL(cc);
    if (!url) return null;
    var img = document.createElement('img');
    img.className = 'hpg-flag';
    img.alt = '';
    img.loading = 'lazy';
    img.width = 18;
    img.height = 12;
    img.src = url;
    return img;
  };

  function isFlag(el) { return el && el.classList && el.classList.contains('hpg-flag'); }

  // error does not bubble, so listen in the capture phase.
  document.addEventListener('error', function (e) {
    if (isFlag(e.target)) e.target.hidden = true;
  }, true);

  // Images of the initial HTML may have failed before this script ran.
  document.querySelectorAll('img.hpg-flag').forEach(function (img) {
    if (img.complete && !img.naturalWidth && img.currentSrc) img.hidden = true;
  });
})();
