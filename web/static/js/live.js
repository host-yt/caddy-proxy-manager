/* Lists that filter while typing.
   Server mode: <form method="GET" data-live="#region[,#other]"> refetches the page
   and swaps the regions. Client mode: <input data-filter-rows="#tbody"> hides rows. */
(function () {
  'use strict';

  var DEBOUNCE = 300;
  var states = {};     // per data-live value: {timer, ctrl, url}
  var live;            // shared aria-live element

  function text(key, fallback) { return document.body.dataset[key] || fallback; }

  function norm(s) {
    // NFD does not split the Polish l with stroke.
    return String(s || '').toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/\u0142/g, 'l');
  }

  function announce(msg) {
    if (!live) {
      live = document.createElement('div');
      live.className = 'sr-only';
      live.setAttribute('aria-live', 'polite');
      document.body.appendChild(live);
    }
    live.textContent = '';
    setTimeout(function () { live.textContent = msg; }, 60);
  }

  // ── Server mode ───────────────────────────────────────────────────────
  function liveForm(el) {
    var f = el && (el.tagName === 'FORM' ? el : el.form);
    return f && f.hasAttribute('data-live') && (f.getAttribute('method') || 'get').toLowerCase() === 'get' ? f : null;
  }

  function buildURL(form, submitter) {
    // getAttribute: a field named "action" would shadow form.action.
    var url = new URL(form.getAttribute('action') || location.pathname, location.href);
    var q = new URLSearchParams();
    new FormData(form).forEach(function (v, k) {
      if (typeof v === 'string' && v !== '' && k !== 'page') q.append(k, v);
    });
    if (submitter && submitter.name && submitter.value) q.append(submitter.name, submitter.value);
    url.search = q.toString();
    url.hash = location.hash;
    return url;
  }

  function regionsOf(form, root) {
    return form.getAttribute('data-live').split(',').map(function (s) { return root.querySelector(s.trim()); });
  }

  function busy(regions, on) {
    regions.forEach(function (r) {
      if (!r) return;
      if (on) r.setAttribute('aria-busy', 'true'); else r.removeAttribute('aria-busy');
    });
  }

  function swap(region, fresh) {
    document.dispatchEvent(new CustomEvent('hpg:before-swap', { detail: { region: region } }));
    fresh.querySelectorAll('script').forEach(function (s) { s.remove(); });
    region.replaceChildren.apply(region, Array.from(fresh.childNodes));
    // Same task as the swap: a row with only hx-confirm would otherwise submit unasked.
    if (window.htmx) window.htmx.process(region);
    document.dispatchEvent(new CustomEvent('hpg:swapped', { detail: { region: region } }));
  }

  function run(form, force, submitter) {
    var key = form.getAttribute('data-live');
    var st = states[key] || (states[key] = { url: location.href });
    clearTimeout(st.timer);
    var url = buildURL(form, submitter);
    // Blur after typing fires change as well; do not fetch the same list twice.
    if (!force && url.href === st.url) return;
    var regions = regionsOf(form, document);
    if (url.origin !== location.origin || regions.indexOf(null) >= 0) { location.assign(url.href); return; }
    if (st.ctrl) st.ctrl.abort();
    var ctrl = st.ctrl = new AbortController();
    st.url = url.href;
    busy(regions, true);
    fetch(url.href, { signal: ctrl.signal, credentials: 'same-origin', headers: { Accept: 'text/html' } })
      .then(function (res) {
        var moved = res.redirected && new URL(res.url).pathname !== url.pathname;
        if (!res.ok || moved) return null;
        return res.text();
      })
      .then(function (html) {
        if (st.ctrl !== ctrl) return;      // a newer search took over
        var fresh = html === null ? [null] : regionsOf(form, new DOMParser().parseFromString(html, 'text/html'));
        if (fresh.indexOf(null) >= 0) {
          // The target may be a download, which leaves this page open.
          st.ctrl = null;
          busy(regions, false);
          location.assign(url.href);
          return;
        }
        regions.forEach(function (r, i) { swap(r, fresh[i]); });
        history.replaceState(history.state, '', url.href);
        st.ctrl = null;
        busy(regions, false);
        announce(text('uiUpdated', 'List updated'));
      })
      .catch(function (err) {
        if (st.ctrl !== ctrl) return;
        st.ctrl = null;
        st.url = null;                     // let the same search be retried
        busy(regions, false);
        if (err && err.name === 'AbortError') return;
        var msg = text('uiLoadFailed', 'Loading failed. Reload the page and try again.');
        if (window.hpgToast) window.hpgToast(msg, 'error'); else announce(msg);
      });
  }

  function later(form) {
    var key = form.getAttribute('data-live');
    var st = states[key] || (states[key] = { url: location.href });
    clearTimeout(st.timer);
    st.timer = setTimeout(function () { if (form.isConnected) run(form, false); }, DEBOUNCE);
  }

  function typing(el) {
    return el.tagName === 'TEXTAREA' ||
      (el.tagName === 'INPUT' && /^(text|search|number|email|url|tel|password)$/.test(el.type));
  }

  function onInput(e) {
    var t = e.target;
    if (!t.matches || (e.type === 'input' && e.isComposing)) return;
    if (t.matches('[data-filter-rows]')) { filterRows(t); return; }
    var f = liveForm(t);
    if (f && typing(t) && !t.hasAttribute('data-live-change')) later(f);
  }
  document.addEventListener('input', onInput);
  // Browsers disagree on whether the last input event is still "composing".
  document.addEventListener('compositionend', onInput);

  document.addEventListener('change', function (e) {
    var f = !e.target.matches || e.target.matches('[data-filter-rows]') ? null : liveForm(e.target);
    if (f) run(f, false);
  });

  document.addEventListener('submit', function (e) {
    var f = liveForm(e.target), s = e.submitter;
    // Buttons that go elsewhere (export, new tab) keep their normal behaviour.
    if (!f || e.defaultPrevented || (s && (s.hasAttribute('formaction') || s.hasAttribute('formtarget') || s.hasAttribute('formmethod')))) return;
    e.preventDefault();
    run(f, true, s);
  });

  // reset fires before the values change.
  document.addEventListener('reset', function (e) {
    var f = liveForm(e.target);
    if (f) setTimeout(function () { run(f, false); }, 0);
  });

  // ── Client mode ───────────────────────────────────────────────────────
  // Only rows this filter hid are shown again, so closed edit rows stay closed.
  function setHidden(row, hide) {
    if (hide && !row.hidden) {
      row.hidden = true;
      row.setAttribute('data-filter-hid', '');
      row.querySelectorAll('input[type=checkbox]:checked').forEach(function (c) {
        c.checked = false;
        c.dispatchEvent(new Event('change', { bubbles: true }));
      });
    } else if (!hide && row.hasAttribute('data-filter-hid')) {
      row.hidden = false;
      row.removeAttribute('data-filter-hid');
    }
  }

  function filterRows(input) {
    var body = document.querySelector(input.getAttribute('data-filter-rows'));
    if (!body) return;
    var terms = norm(input.value).split(/\s+/).filter(Boolean);
    var shown = 0, total = 0, followers = [], misses = {};
    Array.from(body.children).forEach(function (row) {
      if (row.hasAttribute('data-filter-skip')) return;
      if (row.hasAttribute('data-filter-with')) { followers.push(row); return; }
      var hay = norm(row.hasAttribute('data-filter-text') ? row.getAttribute('data-filter-text') : row.textContent);
      var ok = terms.every(function (t) { return hay.indexOf(t) >= 0; });
      total++;
      if (ok) shown++; else if (row.id) misses[row.id] = true;
      setHidden(row, !ok);
    });
    followers.forEach(function (row) { setHidden(row, misses[row.getAttribute('data-filter-with')] === true); });

    var none = body.querySelector(':scope > .hpg-filter-empty');
    if (total && !shown) {
      if (!none) {
        none = document.createElement(body.tagName === 'TBODY' ? 'tr' : 'div');
        none.className = 'hpg-filter-empty';
        none.setAttribute('data-filter-skip', '');
        var cell = none;
        if (body.tagName === 'TBODY') {
          cell = document.createElement('td');
          cell.colSpan = 100;
          none.appendChild(cell);
        }
        cell.textContent = text('uiNoResults', 'No results');
        body.appendChild(none);
        announce(cell.textContent);
      }
    } else if (none) none.remove();

    var count = input.getAttribute('data-filter-count');
    count = count && document.querySelector(count);
    if (count) count.textContent = shown + '/' + total;
  }

  function refilter() { document.querySelectorAll('[data-filter-rows]').forEach(filterRows); }

  // Enter in a client filter inside a form must not submit that form.
  document.addEventListener('keydown', function (e) {
    if (e.key === 'Enter' && e.target.matches && e.target.matches('[data-filter-rows]')) e.preventDefault();
  });
  document.addEventListener('hpg:swapped', refilter);
  // The browser may restore a typed filter after back or reload.
  window.addEventListener('pageshow', refilter);
})();
