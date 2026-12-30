const assert = require('node:assert/strict');
const test = require('node:test');
const fs = require('node:fs');
const vm = require('node:vm');
const {setImmediate: flush} = require('node:timers/promises');

const template = fs.readFileSync(require.resolve('../internal/view/auth/login.html.tmpl'), 'utf8');
const script = [...template.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script[^>]*>/gi)]
  .find(match => match[1].includes('passkey-login-btn'))[1];

function login({password = true, cancel = false, offline = false, userHandle = null, respond} = {}) {
  const options = {publicKey: {challenge: 'YQ'}};
  const source = script.replace(/{{if .PasskeyRequest}}([\s\S]*?){{else}}([\s\S]*?){{end}}/,
    (_, embedded, discoverable) => password
      ? embedded.replace('{{.PasskeyRequest}}', JSON.stringify(options)) : discoverable);
  const button = {addEventListener(_, fn) { this.click = fn; }};
  const restart = {hidden: true, focus() {}};
  const elements = {
    'passkey-login-btn': button,
    'passkey-err': {classList: {add() {}, remove() {}}},
    'passkey-restart': password ? restart : null,
  };
  const requests = [];
  const location = {};
  vm.runInNewContext(source, {
    atob, btoa,
    document: {getElementById: id => elements[id]},
    window: {PublicKeyCredential: {}, location},
    navigator: {credentials: {async get() {
      if (cancel) throw new Error('cancelled');
      return {response: {userHandle}};
    }}},
    async fetch(url, request) {
      requests.push(url);
      if (respond) return respond(url, request);
      if (url.endsWith('/begin')) return {ok: true, json: async () => ({publicKey: {challenge: 'YQ'}})};
      if (offline) throw new Error('connection lost');
      return {ok: false, text: async () => 'assertion rejected'};
    },
  });
  return {button, restart, requests, location};
}

function forbidden(token) {
  return {
    ok: false, status: 403,
    headers: {get: name => name === 'X-CSRF-Token' ? token : null},
    text: async () => 'forbidden',
  };
}

test('assertions omit absent user handles and encode supplied handles as base64url', async () => {
  for (const userHandle of [null, new Uint8Array([0xfb, 0xff]).buffer]) {
    let response;
    const {button} = login({userHandle, respond(url, request) {
      if (url.endsWith('/finish')) response = JSON.parse(request.body).response;
      return forbidden(null);
    }});
    button.click();
    await flush();
    assert.ok(response);
    if (userHandle === null) assert.equal(Object.hasOwn(response, 'userHandle'), false);
    else assert.equal(response.userHandle, '-_8');
  }
});

test('a session from another tab allows one CSRF retry with the same assertion', async () => {
  for (const password of [true, false]) {
    const calls = [];
    const {button, location} = login({password, respond(url, request) {
      const token = request.headers['X-CSRF-Token'];
      calls.push({url, token, body: request.body, credentials: request.credentials});
      const begin = url.endsWith('/begin');
      if (!token) return forbidden(begin ? 'first' : 'current');
      return {ok: true, json: async () => begin ? {publicKey: {challenge: 'YQ'}} : {redirect: '/admin'}};
    }});
    button.click();
    await flush();
    assert.equal(location.href, '/admin');
    assert.deepEqual(calls.map(c => c.token), password
      ? [undefined, 'current'] : [undefined, 'first', undefined, 'current']);
    assert.ok(calls.every(c => c.credentials === 'same-origin'));
    const [initial, retry] = calls.slice(-2);
    assert.equal(initial.url, '/auth/passkey/login/finish');
    assert.ok(initial.body);
    assert.deepEqual(retry, {...initial, token: 'current'});
  }
});

test('a handler 403 or second CSRF failure never replays a submitted challenge', async () => {
  for (const token of [null, 'current']) {
    const {button, requests, restart} = login({respond: () => forbidden(token)});
    button.click();
    await flush();
    assert.equal(requests.length, token ? 2 : 1);
    assert.equal(restart.hidden, false);
  }
});

test('a submitted password challenge stays disabled and offers a fresh sign-in', async () => {
  for (const offline of [false, true]) {
    const {button, restart, requests} = login({offline});
    button.click();
    assert.equal(button.disabled, true);
    await flush();
    assert.equal(button.disabled, true);
    assert.equal(restart.hidden, false);
    button.click();
    await flush();
    assert.deepEqual(requests, ['/auth/passkey/login/finish']);
  }
});

test('cancelling the authenticator before submission allows retry', async () => {
  const {button, restart, requests} = login({cancel: true});
  button.click();
  await flush();
  assert.equal(button.disabled, false);
  assert.equal(restart.hidden, true);
  assert.deepEqual(requests, []);
});

test('a passwordless retry starts a new challenge', async () => {
  const {button, requests} = login({password: false});
  for (let i = 0; i < 2; i++) {
    button.click();
    await flush();
    assert.equal(button.disabled, false);
  }
  const attempt = ['/auth/passkey/login/begin', '/auth/passkey/login/finish'];
  assert.deepEqual(requests, [...attempt, ...attempt]);
});
