const assert = require('node:assert/strict');
const test = require('node:test');
const fs = require('node:fs');
const vm = require('node:vm');

test('assistant links stay on the panel', () => {
  const window = {};
  vm.runInNewContext(fs.readFileSync(require.resolve('../web/static/js/mdlite.js'), 'utf8'), {window});
  for (const href of ['//example.invalid', '/\\example.invalid', '/\t/example.invalid',
                      '/\r/example.invalid', 'https://example.invalid', 'http://example.invalid']) {
    assert.equal(window.mdlite('[x](' + href + ')'), '<p>x</p>');
  }
  assert.match(window.mdlite('[x](/admin/routes)'), /<a href="\/admin\/routes"/);
});
