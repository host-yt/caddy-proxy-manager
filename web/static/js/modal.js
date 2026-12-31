/* Focus handling for the confirm and prompt dialogs. Returns a release function. */
window.hpgDialog = function (box, initial, cancel) {
  'use strict';
  var opener = document.activeElement;
  function onKey(e) {
    if (e.key === 'Escape') {
      // A sheet or menu behind the dialog must stay open.
      e.preventDefault();
      e.stopImmediatePropagation();
      cancel();
    } else if (e.key === 'Tab') {
      var items = Array.from(box.querySelectorAll('input, button'));
      var i = items.indexOf(document.activeElement);
      var next = i < 0 ? 0 : (i + (e.shiftKey ? -1 : 1) + items.length) % items.length;
      e.preventDefault();
      items[next].focus();
    }
  }
  window.addEventListener('keydown', onKey, true);
  initial.focus();
  return function () {
    window.removeEventListener('keydown', onKey, true);
    if (opener && opener.isConnected && opener.focus) opener.focus();
  };
};
