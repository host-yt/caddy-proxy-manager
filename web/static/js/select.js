/* Custom dropdown for every single <select>. The native select stays in place as
   the trigger, so validation, disabled, form reset and .value keep working; only
   its popup is replaced. All listeners are delegated: selects added later need
   no init call. Opt out with data-native. */
(function () {
  'use strict';

  var SEARCH_ABOVE = 5;
  var sel = null;      // select whose popup is open
  var pop, list, input, empty;
  var rows = [];       // [{opt, el}] currently shown, enabled only
  var active = -1;
  var touch = false;
  var typed = '', typedAt = 0;

  function text(key, fallback) { return document.body.dataset[key] || fallback; }

  function norm(s) {
    // NFD does not split the Polish l with stroke.
    return String(s || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/\u0142/g, 'l');
  }

  function eligible(el) {
    return !!el && el.tagName === 'SELECT' && !el.multiple && el.size <= 1 &&
      !el.hasAttribute('data-native') && !el.matches(':disabled');
  }

  function group(o) { return o.parentNode && o.parentNode.tagName === 'OPTGROUP' ? o.parentNode : null; }
  function label(o) { return (o.label || o.text).trim(); }
  function off(o) { var g = group(o); return o.disabled || !!(g && g.disabled); }
  function visible(o) {
    var g = group(o);
    return !o.hidden && o.style.display !== 'none' && !(g && g.hidden);
  }
  function options() { return Array.from(sel.options).filter(visible); }

  // Lower is better, -1 is no match.
  function score(o, q) {
    var l = norm(label(o)), v = norm(o.value), g = group(o), i;
    if (l.indexOf(q) === 0) return 0;
    if (v === q) return 1;
    for (i = l.indexOf(q); i > 0; i = l.indexOf(q, i + 1)) {
      if (!/[a-z0-9]/.test(l[i - 1])) return 1;
    }
    if (l.indexOf(q) > 0 || v.indexOf(q) >= 0 || (g && norm(g.label).indexOf(q) >= 0)) return 2;
    return -1;
  }

  function el(tag, cls, role) {
    var n = document.createElement(tag);
    if (cls) n.className = cls;
    if (role) n.setAttribute('role', role);
    return n;
  }

  function build() {
    pop = el('div', 'hpg-popover');
    pop.hidden = true;
    input = el('input', 'hpg-popover-search', 'combobox');
    input.type = 'text';
    input.autocomplete = 'off';
    input.spellcheck = false;
    input.setAttribute('aria-autocomplete', 'list');
    input.setAttribute('aria-expanded', 'true');
    input.setAttribute('aria-controls', 'hpg-select-list');
    list = el('div', 'hpg-popover-list', 'listbox');
    list.id = 'hpg-select-list';
    list.tabIndex = -1;
    empty = el('div', 'hpg-popover-empty', 'status');
    pop.append(input, list, empty);

    input.addEventListener('input', function () { render(input.value); place(); });
    pop.addEventListener('keydown', onPopupKey);
    pop.addEventListener('mousemove', function (e) {
      var i = indexAt(e.target);
      if (i >= 0 && i !== active) setActive(i, false);
    });
    // Page code treats clicks outside its panels as "close"; the popup lives in
    // <body>, so its clicks must not reach those handlers.
    pop.addEventListener('click', function (e) {
      e.stopPropagation();
      var i = indexAt(e.target);
      if (i >= 0) pick(rows[i].opt);
    });
    pop.addEventListener('focusout', function (e) {
      if (sel && e.relatedTarget && !pop.contains(e.relatedTarget)) close(false);
    });
    document.body.appendChild(pop);
  }

  function indexAt(target) {
    var o = target.closest('.hpg-option');
    return o ? rows.findIndex(function (r) { return r.el === o; }) : -1;
  }

  function optionEl(o, n, sub) {
    var d = el('div', 'hpg-option', 'option');
    d.id = 'hpg-select-opt-' + n;
    d.setAttribute('aria-selected', o.selected ? 'true' : 'false');
    var flag = sel.hasAttribute('data-flags') && window.hpgFlag && window.hpgFlag(o.value);
    if (flag) d.appendChild(flag);
    var t = el('span', 'hpg-option-label');
    t.textContent = label(o) || '\u00a0';
    d.appendChild(t);
    if (sub) {
      var s = el('span', 'hpg-option-sub');
      s.textContent = sub;
      d.appendChild(s);
    }
    if (off(o)) d.setAttribute('aria-disabled', 'true');
    else rows.push({ opt: o, el: d });
    return d;
  }

  function render(query) {
    var q = norm(query).trim(), opts = options(), lastGroup = null, box = list, n = 0;
    rows = [];
    list.textContent = '';
    if (q) {
      opts = opts.map(function (o, i) { return { o: o, i: i, s: score(o, q) }; })
        .filter(function (m) { return m.s >= 0; })
        .sort(function (a, b) { return a.s - b.s || a.i - b.i; })
        .map(function (m) { return m.o; });
      opts.forEach(function (o) { list.appendChild(optionEl(o, n++, group(o) ? group(o).label : '')); });
    } else {
      opts.forEach(function (o) {
        var g = group(o);
        if (g !== lastGroup) {
          lastGroup = g;
          box = list;
          if (g) {
            box = el('div', '', 'group');
            box.setAttribute('aria-label', g.label);
            var h = el('div', 'hpg-option-group', 'presentation');
            h.textContent = g.label;
            box.appendChild(h);
            list.appendChild(box);
          }
        }
        box.appendChild(optionEl(o, n++, ''));
      });
    }
    empty.textContent = opts.length ? '' : text('uiNoResults', 'No results');
    empty.hidden = opts.length > 0;
    var cur = q ? 0 : rows.findIndex(function (r) { return r.opt.selected; });
    setActive(rows.length ? Math.max(cur, 0) : -1, true);
  }

  function setActive(i, scroll) {
    if (rows[active]) rows[active].el.classList.remove('is-active');
    active = i;
    var r = rows[i], holder = input.hidden ? list : input;
    if (!r) { holder.removeAttribute('aria-activedescendant'); return; }
    r.el.classList.add('is-active');
    holder.setAttribute('aria-activedescendant', r.el.id);
    if (!scroll) return;
    // scrollIntoView could also scroll the page and move the trigger away.
    var a = r.el.getBoundingClientRect(), b = list.getBoundingClientRect();
    if (a.top < b.top) list.scrollTop -= b.top - a.top + 4;
    else if (a.bottom > b.bottom) list.scrollTop += a.bottom - b.bottom + 4;
  }

  function place() {
    if (!sel) return;
    var r = sel.getBoundingClientRect(), vh = window.innerHeight, vw = document.documentElement.clientWidth;
    if (!sel.isConnected || !r.width || r.bottom < 0 || r.top > vh) { close(false); return; }
    var below = vh - r.bottom - 12, above = r.top - 12;
    var up = below < 220 && above > below;
    pop.style.minWidth = Math.min(r.width, vw - 16) + 'px';
    pop.style.maxHeight = Math.max(120, Math.min(340, up ? above : below)) + 'px';
    pop.style.top = up ? 'auto' : r.bottom + 4 + 'px';
    pop.style.bottom = up ? vh - r.top + 4 + 'px' : 'auto';
    pop.style.left = Math.max(8, Math.min(r.left, vw - pop.offsetWidth - 8)) + 'px';
  }

  function open(target, query) {
    if (!pop) build();
    if (sel) close(false);
    sel = target;
    var name = sel.getAttribute('aria-label') ||
      (sel.labels && sel.labels[0] && sel.labels[0].textContent.trim().split('\n')[0]) || sel.title || sel.name || '';
    var search = options().length > SEARCH_ABOVE;
    input.hidden = !search;
    input.value = search ? query || '' : '';
    input.placeholder = text('uiSearch', 'Search...');
    input.setAttribute('aria-label', name || input.placeholder);
    list.setAttribute('aria-label', name || input.placeholder);
    sel.setAttribute('aria-expanded', 'true');
    pop.hidden = false;
    list.scrollTop = 0;
    render(input.value);
    place();
    if (!sel) return;
    // Now that the height is known, bring the selected option into view.
    setActive(active, true);
    (search ? input : list).focus({ preventScroll: true });
    if (!search && query) typeahead(query);
  }

  function close(refocus) {
    if (!sel) return;
    var s = sel;
    sel = null;          // first: hiding a focused node fires focusout
    s.setAttribute('aria-expanded', 'false');
    if (refocus) s.focus({ preventScroll: true });
    pop.hidden = true;
    list.textContent = '';
    rows = [];
    active = -1;
  }

  function pick(o) {
    var s = sel;
    close(true);
    // The options may have been replaced while the popup was open.
    if (o.closest('select') !== s || s.selectedIndex === o.index) return;
    s.selectedIndex = o.index;
    s.dispatchEvent(new Event('input', { bubbles: true }));
    s.dispatchEvent(new Event('change', { bubbles: true }));
  }

  function typeahead(ch) {
    var now = Date.now();
    typed = now - typedAt > 700 ? ch : typed + ch;
    typedAt = now;
    var q = norm(typed);
    var i = rows.findIndex(function (r) { return norm(label(r.opt)).indexOf(q) === 0; });
    if (i >= 0) setActive(i, true);
  }

  function printable(e) {
    return e.key.length === 1 && e.key !== ' ' && !e.ctrlKey && !e.metaKey && !e.altKey;
  }

  function onPopupKey(e) {
    if (e.isComposing) return;
    if (e.ctrlKey || e.metaKey) return;
    // Escape must not also close a sheet or menu behind the popup.
    e.stopPropagation();
    var last = rows.length - 1;
    switch (e.key) {
      case 'ArrowDown': if (last >= 0) setActive(active >= last ? 0 : active + 1, true); break;
      case 'ArrowUp':
        if (e.altKey) { close(true); break; }
        if (last >= 0) setActive(active <= 0 ? last : active - 1, true);
        break;
      case 'PageDown': if (last >= 0) setActive(Math.min(last, active + 8), true); break;
      case 'PageUp': if (last >= 0) setActive(Math.max(0, active - 8), true); break;
      case 'Home': if (last >= 0) setActive(0, true); break;
      case 'End': if (last >= 0) setActive(last, true); break;
      case 'Enter': if (rows[active]) pick(rows[active].opt); break;
      case 'Escape': close(true); break;
      // Focus goes back first, so the browser tabs on from the select.
      case 'Tab': close(true); return;
      case ' ':
        if (!input.hidden) return;
        if (rows[active]) pick(rows[active].opt);
        break;
      default:
        if (!input.hidden) { if (e.target !== input) input.focus(); return; }
        if (!printable(e)) return;
        typeahead(e.key);
    }
    e.preventDefault();
  }

  // Touch users get the native picker, which is better on a phone.
  document.addEventListener('pointerdown', function (e) { touch = e.pointerType === 'touch'; }, true);

  document.addEventListener('mousedown', function (e) {
    var t = e.target, was = sel;
    if (was) {
      if (pop.contains(t)) {
        if (t !== input && t !== list) e.preventDefault();   // keep focus in the search box
        return;
      }
      close(false);
      if (t === was) { e.preventDefault(); was.focus({ preventScroll: true }); return; }
    }
    if (t.tagName === 'OPTION') t = t.closest('select');
    if (e.button !== 0 || touch || matchMedia('(pointer: coarse)').matches || !eligible(t)) return;
    e.preventDefault();
    t.focus({ preventScroll: true });
    open(t, '');
  }, true);

  document.addEventListener('keydown', function (e) {
    if (sel || e.isComposing || e.ctrlKey || e.metaKey || !eligible(e.target)) return;
    var opens = e.key === 'Enter' || e.key === ' ' || e.key === 'ArrowDown' || e.key === 'ArrowUp' || e.key === 'F4';
    if (!opens && !printable(e)) return;
    e.preventDefault();
    e.stopPropagation();
    open(e.target, opens ? '' : e.key);
  }, true);

  window.addEventListener('scroll', function (e) {
    if (sel && !(e.target.nodeType === 1 && pop.contains(e.target))) place();
  }, true);
  window.addEventListener('resize', place);
  document.addEventListener('hpg:before-swap', function (e) {
    if (sel && e.detail && e.detail.region && e.detail.region.contains(sel)) close(false);
  });
  document.addEventListener('htmx:afterSwap', function () { if (sel && !sel.isConnected) close(false); });

  // Flag on the closed trigger, drawn as a CSS background of the select itself.
  function paint(s) {
    var o = s.selectedOptions[0];
    var url = o && window.hpgFlagURL ? window.hpgFlagURL(o.value) : '';
    s.classList.toggle('hpg-has-flag', !!url);
    if (url) s.style.setProperty('--hpg-flag', 'url("' + url + '")');
    else s.style.removeProperty('--hpg-flag');
  }
  function paintAll() { document.querySelectorAll('select[data-flags]').forEach(paint); }
  document.addEventListener('change', function (e) {
    if (e.target.matches && e.target.matches('select[data-flags]')) paint(e.target);
  }, true);
  // reset fires before the values change.
  document.addEventListener('reset', function () { setTimeout(paintAll, 0); });
  document.addEventListener('hpg:swapped', paintAll);
  document.addEventListener('htmx:afterSwap', paintAll);
  window.addEventListener('pageshow', paintAll);
  // For code that sets .value on, or inserts, a data-flags select.
  window.hpgSelectRefresh = paintAll;
  paintAll();
})();
