const assert = require('node:assert/strict');
const test = require('node:test');
const fs = require('node:fs');
const vm = require('node:vm');

test('a theme picked in another tab applies here', () => {
  const store = {}, on = {};
  let dark = false;
  const listen = (type, fn) => { on[type] = fn; };
  const document = {
    documentElement: {classList: {toggle: (_, v) => { dark = v; }, contains: () => dark}},
    querySelectorAll: () => [],
    addEventListener: () => {},
  };
  vm.runInNewContext(fs.readFileSync(require.resolve('../internal/view/theme.js'), 'utf8'), {
    document,
    localStorage: {getItem: k => store[k] ?? null},
    window: {matchMedia: () => ({matches: true, addEventListener: () => {}}), addEventListener: listen},
  });
  assert.equal(dark, true);
  store.theme = 'light';
  on.storage({key: 'other'});
  assert.equal(dark, true);
  on.storage({key: 'theme'});
  assert.equal(dark, false);
  delete store.theme;
  on.storage({key: null});
  assert.equal(dark, true);
});
