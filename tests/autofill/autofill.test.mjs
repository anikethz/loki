// Autofill end to end: the unmodified extension in Playwright's Chromium, the
// real loki-bridge as native host, and the real service over a throwaway vault.
//
// Build first, from the repository root:
//   cargo build -p loki-bridge -p loki-app --examples --bins
// then `npm install && npm test` here. LOKI_BIN_DIR overrides the binary folder.
//
// The popup is opened with the DevTools `Extensions.triggerAction` command,
// which is a toolbar click as far as `activeTab` is concerned.
//
// Registers the native host for Chromium only (never Chrome or Edge), refuses
// to run if a registration is already there, and removes its own afterwards.
// Where Loki is already installed for Chromium, set LOKI_TEST_HOST to another
// name, such as com.loki.bridge_test: a copy of the extension then uses it.

import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..', '..');
const sourceDir = path.join(root, 'extension');
const EXTENSION_ID = 'iiehhgdhbjfkifincifijdofgpinpmke';
const HOST = process.env.LOKI_TEST_HOST ?? 'com.loki.bridge';
const windows = process.platform === 'win32';
const exe = windows ? '.exe' : '';
const binDir = process.env.LOKI_BIN_DIR
  ?? path.join(root, process.env.CARGO_TARGET_DIR ?? 'target', 'debug');

const PARENT_KEY = 'HKCU\\Software\\Chromium\\NativeMessagingHosts';
const HOST_KEY = `${PARENT_KEY}\\${HOST}`;

let extensionDir = sourceDir;
let tmp, app, context, cdp, page, servers, SITE, OTHER;
const cleanups = [];
const appLog = [];
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function cleanup() {
  while (cleanups.length) {
    try { cleanups.pop()(); } catch (error) { console.error('cleanup:', error.message); }
  }
}
process.on('exit', cleanup);
for (const signal of ['SIGINT', 'SIGTERM']) process.on(signal, () => process.exit(1));

const reg = (...args) => execFileSync('reg', args, { stdio: 'pipe' }).toString();
const keyExists = (key) => {
  try { reg('query', key); return true; } catch { return false; }
};

function registerHost(userDataDir) {
  const manifest = {
    name: HOST,
    description: 'Loki autofill test',
    path: path.join(binDir, `loki-bridge${exe}`),
    type: 'stdio',
    allowed_origins: [`chrome-extension://${EXTENSION_ID}/`],
  };
  if (!windows) {
    // With --user-data-dir, Chromium looks here.
    const dir = path.join(userDataDir, 'NativeMessagingHosts');
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, `${HOST}.json`), JSON.stringify(manifest));
    return;
  }
  assert.ok(!keyExists(HOST_KEY), `${HOST_KEY} already exists; not touching it`);
  const parentExisted = keyExists(PARENT_KEY);
  const file = path.join(tmp, `${HOST}.json`);
  fs.writeFileSync(file, JSON.stringify(manifest));
  reg('add', HOST_KEY, '/ve', '/t', 'REG_SZ', '/d', file);
  cleanups.push(() => {
    reg('delete', HOST_KEY, '/f');
    const rest = parentExisted ? '' : reg('query', PARENT_KEY).trim();
    // Only the key's own header line is left: we created it and it is empty.
    if (!parentExisted && rest.split(/\r?\n/).filter(Boolean).length <= 1) {
      reg('delete', PARENT_KEY, '/f');
    }
    console.log(`removed ${HOST_KEY}`);
  });
  console.log(`created ${HOST_KEY} -> ${file}`);
}

// A sign-in that never submits a form, and a sign-up.
const SCRIPTED = `<div><input name="username" autocomplete="username">
  <input name="password" type="password">
  <button type="button" onclick="this.parentElement.replaceChildren()">Sign in</button></div>`;
const SIGN_UP = `<form onsubmit="return false"><input name="email" type="email">
  <input name="password" type="password" autocomplete="new-password">
  <input name="repeat" type="password" autocomplete="new-password">
  <button>Create account</button></form>`;
const FIRST_STEP = `<form action="/second-step"><input name="username" autocomplete="username">
  <button>Next</button></form>`;
const SECOND_STEP = `<form onsubmit="return false">
  <input name="password" type="password" autocomplete="current-password">
  <button>Sign in</button></form>`;
const PAYMENT = `<form onsubmit="return false"><input name="cardholder">
  <input name="cvv" type="password"><button>Pay</button></form>`;
const PAGES = {
  '/scripted': SCRIPTED, '/sign-up': SIGN_UP, '/payment': PAYMENT,
  '/first-step': FIRST_STEP, '/second-step': SECOND_STEP,
};

const FORM = `<form onsubmit="window.submitted = true; return false">
  <input name="username" autocomplete="username">
  <input name="password" type="password" autocomplete="current-password">
  <button>Sign in</button></form>`;

function serve() {
  const server = http.createServer((request, response) => {
    const url = new URL(request.url, 'http://x');
    const frame = `<iframe src="${OTHER}/login" width="400" height="200"></iframe>`;
    const body = url.pathname === '/framed' ? FORM + frame
      : url.pathname === '/frame-only' ? frame
      : PAGES[url.pathname] ?? FORM;
    response.setHeader('content-type', 'text/html');
    response.end(`<!doctype html><title>test</title>${body}`);
  });
  return new Promise((resolve) => server.listen(0, '127.0.0.1', () => resolve(server)));
}

before(async () => {
  for (const file of [`loki-bridge${exe}`, path.join('examples', `test_app${exe}`)]) {
    assert.ok(fs.existsSync(path.join(binDir, file)), `build ${file} first (${binDir})`);
  }
  tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'loki-autofill-'));
  cleanups.push(() => fs.rmSync(tmp, { recursive: true, force: true, maxRetries: 5 }));

  if (HOST !== 'com.loki.bridge') {
    extensionDir = path.join(tmp, 'extension');
    fs.cpSync(sourceDir, extensionDir, { recursive: true });
    const lib = path.join(extensionDir, 'lib.js');
    const code = fs.readFileSync(lib, 'utf8');
    assert.ok(code.includes("'com.loki.bridge'") || code.includes('"com.loki.bridge"'));
    fs.writeFileSync(lib, code.replace('com.loki.bridge', HOST));
  }

  const server = await serve();
  servers = [server];
  const { port } = server.address();
  // Different hosts, so different sites and different origins.
  SITE = `http://localhost:${port}`;
  OTHER = `http://127.0.0.1:${port}`;

  const env = { ...process.env, LOKI_DATA_DIR: path.join(tmp, 'data'), LOKI_NO_AUTOSTART: '1' };
  app = spawn(path.join(binDir, 'examples', `test_app${exe}`), [SITE], { env });
  cleanups.push(() => app.kill());
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`app not ready: ${appLog}`)), 30_000);
    const collect = (chunk) => {
      appLog.push(chunk.toString());
      if (appLog.join('').includes('ready')) { clearTimeout(timer); resolve(); }
    };
    app.stdout.on('data', collect);
    app.stderr.on('data', collect);
    app.on('exit', (code) => reject(new Error(`app exited ${code}: ${appLog.join('')}`)));
  });

  const profile = path.join(tmp, 'profile');
  fs.mkdirSync(profile);
  registerHost(profile);
  await launch(extensionDir, profile, env);
});

async function launch(extension, profile, env) {
  context = await chromium.launchPersistentContext(profile, {
    channel: 'chromium',
    env,
    args: [
      `--disable-extensions-except=${extension}`,
      `--load-extension=${extension}`,
      '--enable-unsafe-extension-debugging',
    ],
  });
  const worker = context.serviceWorkers()[0]
    ?? await context.waitForEvent('serviceworker', { timeout: 20_000 });
  assert.equal(new URL(worker.url()).host, EXTENSION_ID);
  page = context.pages()[0] ?? await context.newPage();
  cdp = await context.browser().newBrowserCDPSession();
}

after(async () => {
  await context?.close();
  servers?.forEach((server) => { server.closeAllConnections(); server.close(); });
  app?.kill();
  await sleep(500);
  cleanup();
});

const targets = async () =>
  (await cdp.send('Target.getTargets', { filter: [{}] })).targetInfos;

/** A toolbar click on the current page; returns a handle on the popup. */
async function openPopup() {
  for (const stale of (await targets()).filter((t) => t.type === 'page' && t.url.includes('popup'))) {
    await cdp.send('Target.closeTarget', { targetId: stale.targetId }).catch(() => {});
  }
  await sleep(200);
  const tab = (await targets()).find((t) => t.type === 'tab' && t.url === page.url());
  assert.ok(tab, `no tab for ${page.url()}`);
  await cdp.send('Extensions.triggerAction', { id: EXTENSION_ID, targetId: tab.targetId });

  let target;
  for (let i = 0; i < 50 && !target; i += 1) {
    await sleep(100);
    target = (await targets()).find(
      (t) => t.type === 'page' && t.url.startsWith(`chrome-extension://${EXTENSION_ID}/`));
  }
  assert.ok(target, 'the popup did not open');
  const { sessionId } = await cdp.send('Target.attachToTarget',
    { targetId: target.targetId, flatten: false });

  let next = 0;
  const evaluate = (expression) => new Promise((resolve, reject) => {
    const id = ++next;
    const timer = setTimeout(() => done(reject, new Error('popup did not answer')), 5_000);
    const listener = (event) => {
      if (event.sessionId !== sessionId) return;
      const message = JSON.parse(event.message);
      if (message.id === id) done(resolve, message.result?.result?.value);
    };
    const done = (settle, value) => {
      clearTimeout(timer);
      cdp.off('Target.receivedMessageFromTarget', listener);
      settle(value);
    };
    cdp.on('Target.receivedMessageFromTarget', listener);
    cdp.send('Target.sendMessageToTarget', {
      sessionId,
      message: JSON.stringify({
        id, method: 'Runtime.evaluate', params: { expression, returnByValue: true },
      }),
    }).catch((error) => done(reject, error));
  });

  return {
    text: () => evaluate('document.body?.innerText ?? ""').catch(() => ''),
    /** Clicks the row or button showing `title`; false if there is none. */
    choose: (title) => evaluate(`(() => {
      const has = (e) => e.textContent.includes(${JSON.stringify(title)}) && e.getClientRects().length;
      const leaf = [...document.querySelectorAll('body *')]
        .find((e) => has(e) && ![...e.children].some(has));
      if (!leaf) return false;
      const row = leaf.closest('button, a, [role=button], [role=option], li, tr') ?? leaf;
      (row.matches('button, a, [role=button]') ? row : row.querySelector('button') ?? leaf).click();
      return true;
    })()`),
    /** Clicks the visible button labelled exactly `label`. */
    press: (label) => evaluate(`(() => {
      const button = [...document.querySelectorAll('button')].find(
        (b) => b.textContent.trim() === ${JSON.stringify(label)} && b.getClientRects().length);
      button?.click();
      return Boolean(button);
    })()`),
    /** Types the code and submits; false if the form is not showing. */
    pair: (code) => evaluate(`(() => {
      const input = document.querySelector('#code');
      const button = document.querySelector('#pair');
      if (!input?.getClientRects().length || !button?.getClientRects().length) return false;
      input.value = ${JSON.stringify(code)};
      input.dispatchEvent(new Event('input', { bubbles: true }));
      button.click();
      return true;
    })()`).catch(() => false),
  };
}

/** Submits `code` as soon as the popup offers its pairing form. */
async function submitCode(code) {
  const popup = await openPopup();
  for (let i = 0; i < 40; i += 1) {
    await sleep(250);
    if (await popup.pair(code)) return;
  }
  assert.fail(`no pairing form: ${await popup.text()}`);
}

/** Opens the popup and waits for it to list `expected`, or to settle. */
async function pairedPopup(expected) {
  const popup = await openPopup();
  for (let i = 0; i < 60; i += 1) {
    await sleep(250);
    if (expected && (await popup.text()).includes(expected)) return popup;
    // Nothing expected: give the popup a few seconds to list what it will.
    if (!expected && i >= 12) return popup;
  }
  assert.fail(`popup never showed ${expected}: ${await popup.text()}\napp: ${appLog.join('')}`);
}

/** The user chooses "Pair a browser" in the app and reads the code. */
async function newCode() {
  const seen = appLog.join('').match(/pairing code \d{6}/g)?.length ?? 0;
  app.stdin.write('pair\n');
  for (let i = 0; i < 50; i += 1) {
    await sleep(100);
    const codes = appLog.join('').match(/pairing code \d{6}/g) ?? [];
    if (codes.length > seen) return codes.at(-1).slice(-6);
  }
  assert.fail(`no pairing code: ${appLog.join('')}`);
}

async function assertNotPaired() {
  await sleep(2000);
  const popup = await openPopup();
  await sleep(2000);
  const text = await popup.text();
  assert.ok(!text.includes('SiteLogin'), text);
  assert.ok(!appLog.join('').includes('prompt'), 'the user was asked anyway');
}

const fields = (frame) => frame.evaluate(() => ({
  username: document.querySelector('[name=username]').value,
  password: document.querySelector('[name=password]').value,
  submitted: window.submitted === true,
}));
const EMPTY = { username: '', password: '', submitted: false };
const FILLED = { username: 'autofill-user', password: 'autofillPW-1234', submitted: false };

let visit = 0;
const go = (url) => page.goto(`${url}?visit=${++visit}`);

test('the manifest asks for access to web pages only', () => {
  const manifest = JSON.parse(fs.readFileSync(path.join(extensionDir, 'manifest.json'), 'utf8'));
  // `storage` holds the pairing token.
  assert.deepEqual(manifest.permissions, ['activeTab', 'scripting', 'nativeMessaging', 'storage']);
  assert.deepEqual(manifest.host_permissions, ['http://*/*', 'https://*/*']);
});

test('pairing is refused without the code the app shows', async () => {
  await go(`${SITE}/login`);
  await submitCode('123456');
  await assertNotPaired();
  const code = await newCode();
  const wrong = String((Number(code) + 1) % 1_000_000).padStart(6, '0');
  await submitCode(wrong);
  await assertNotPaired();
  // The wrong attempt used the code up.
  await submitCode(code);
  await assertNotPaired();
  assert.deepEqual(await fields(page), EMPTY);
});

test('nothing is filled when a page loads, before or after pairing', async () => {
  await go(`${SITE}/login`);
  await sleep(2000);
  assert.deepEqual(await fields(page), EMPTY);
  await submitCode(await newCode());
  await sleep(2000);
  await pairedPopup('SiteLogin');
  await go(`${SITE}/login`);
  await sleep(2000);
  assert.deepEqual(await fields(page), EMPTY);
});

test('choosing a login fills it and does not submit', async () => {
  await go(`${SITE}/login`);
  const popup = await pairedPopup('SiteLogin');
  assert.deepEqual(await fields(page), EMPTY, 'opening the popup filled the page');
  assert.ok(!(await popup.text()).includes('OtherLogin'), 'listed a login for another site');
  const url = page.url();
  assert.ok(await popup.choose('SiteLogin'));
  await page.waitForFunction(() => document.querySelector('[name=password]').value !== '',
    null, { timeout: 10_000 });
  await sleep(500);
  assert.deepEqual(await fields(page), FILLED);
  assert.equal(page.url(), url);
});

test('a login is not offered or filled on another domain', async () => {
  await go(`${OTHER}/login`);
  const popup = await pairedPopup(null);
  const text = await popup.text();
  assert.ok(!text.includes('SiteLogin') && !text.includes('autofill-user'), text);
  assert.deepEqual(await fields(page), EMPTY);
});

test('a cross-origin frame is not filled', async () => {
  await go(`${SITE}/framed`);
  const popup = await pairedPopup('SiteLogin');
  assert.ok(await popup.choose('SiteLogin'));
  await page.waitForFunction(() => document.querySelector('[name=password]').value !== '',
    null, { timeout: 10_000 });
  await sleep(1000);
  const frame = page.frames().find((f) => f.url().startsWith(OTHER));
  assert.ok(frame, 'no cross-origin frame');
  assert.deepEqual(await fields(frame), EMPTY);
});

test('a page whose only form is in a cross-origin frame gets nothing', async () => {
  await go(`${SITE}/frame-only`);
  const popup = await pairedPopup('SiteLogin');
  assert.ok(await popup.choose('SiteLogin'));
  await sleep(2000);
  const frame = page.frames().find((f) => f.url().startsWith(OTHER));
  assert.deepEqual(await fields(frame), EMPTY);
});

test('navigating between listing and clicking cannot redirect the password', async (t) => {
  await go(`${SITE}/login`);
  const popup = await pairedPopup('SiteLogin');
  await go(`${OTHER}/login`);
  const chose = await popup.choose('SiteLogin').catch(() => false);
  t.diagnostic(chose ? 'popup stayed open and was clicked' : 'popup closed on navigation');
  await sleep(2000);
  assert.deepEqual(await fields(page), EMPTY);
});

/** The popup that opened by itself, or `null`. */
const popupTarget = async () => (await targets()).find(
  (t) => t.type === 'page' && t.url.startsWith(`chrome-extension://${EXTENSION_ID}/`)) ?? null;

async function closePopups() {
  for (let target = await popupTarget(); target; target = await popupTarget()) {
    await cdp.send('Target.closeTarget', { targetId: target.targetId }).catch(() => {});
    await sleep(200);
  }
}

async function savedLogins() {
  const seen = appLog.join('').match(/logins \[[^\]]*\]/g)?.length ?? 0;
  app.stdin.write('list\n');
  for (let i = 0; i < 50; i += 1) {
    await sleep(100);
    const lists = appLog.join('').match(/logins \[[^\]]*\]/g) ?? [];
    if (lists.length > seen) return lists.at(-1).slice(8, -1).split(' ');
  }
  assert.fail(`no list: ${appLog.join('')}`);
}

/** Runs `act` and expects the extension to ask; returns the popup. */
async function asked(act) {
  await closePopups();
  await act();
  let opened = null;
  for (let i = 0; i < 50 && !opened; i += 1) {
    await sleep(100);
    opened = await popupTarget();
  }
  assert.ok(opened, 'the extension did not open its popup');
  await closePopups();
  // Reopened by a toolbar click, which this harness can attach to.
  const popup = await openPopup();
  for (let i = 0; i < 40; i += 1) {
    await sleep(250);
    if (/this password\?/.test(await popup.text())) {
      await sleep(700);
      return popup;
    }
  }
  assert.fail(`no question: ${await popup.text()}`);
}

async function notAsked(act) {
  await closePopups();
  await act();
  await sleep(2000);
  assert.equal(await popupTarget(), null, 'the extension asked');
}

/** Runs `act`, answers with the button showing `answer`, and waits. */
async function save(act, answer = 'Save') {
  const popup = await asked(act);
  assert.ok(await popup.press(answer), `no ${answer} button: ${await popup.text()}`);
  await sleep(1000);
}

const signIn = async (username, password) => {
  await go(`${SITE}/login`);
  await page.fill('[name=username]', username);
  await page.fill('[name=password]', password);
  await page.click('button');
};

test('the extension asks about typed logins and saves only when told', async () => {
  const first = () => signIn('new-user', 'first-pw-111');
  await save(first, 'Not now');
  assert.ok(!(await savedLogins()).includes('new-user:first-pw-111'));
  await save(first);
  assert.ok((await savedLogins()).includes('new-user:first-pw-111'));
  await notAsked(first);

  const popup = await asked(() => signIn('new-user', 'second-pw-222'));
  assert.match(await popup.text(), /Update this password/);
  assert.ok((await savedLogins()).includes('new-user:first-pw-111'), 'saved before the answer');
  assert.ok(await popup.press('Update'));
  await sleep(1000);
  const logins = await savedLogins();
  assert.ok(logins.includes('new-user:second-pw-222'), logins.join());
  assert.ok(!logins.includes('new-user:first-pw-111'), logins.join());
  assert.ok(!appLog.join('').includes('prompt pairing=false'), 'the app showed a prompt');
});

test('a script that fills and submits the form raises nothing', async () => {
  await go(`${SITE}/login`);
  await notAsked(() => page.evaluate(() => {
    document.querySelector('[name=username]').value = 'scripted';
    const password = document.querySelector('[name=password]');
    password.value = 'scripted-pw';
    password.dispatchEvent(new Event('input', { bubbles: true }));
    document.querySelector('form').requestSubmit();
  }));
});

test('a sign-in that submits no form is offered', async () => {
  await go(`${SITE}/scripted`);
  await page.fill('[name=username]', 'spa-user');
  await page.fill('[name=password]', 'spa-pw-333');
  await save(() => page.click('button'));
  assert.ok((await savedLogins()).includes('spa-user:spa-pw-333'));
});

test('a sign-up is offered only when the two passwords match', async () => {
  await go(`${SITE}/sign-up`);
  await page.fill('[name=email]', 'new@example.com');
  await page.fill('[name=password]', 'joined-pw-444');
  await page.fill('[name=repeat]', 'joined-pw-445');
  await notAsked(() => page.click('button'));
  await page.fill('[name=repeat]', 'joined-pw-444');
  await save(() => page.click('button'));
  assert.ok((await savedLogins()).includes('new@example.com:joined-pw-444'));
});

test('a two-step sign-in keeps the username from the first step', async () => {
  await go(`${SITE}/first-step`);
  await page.fill('[name=username]', 'two-step-user');
  await page.click('button');
  await page.waitForSelector('[name=password]');
  await page.fill('[name=password]', 'step-pw-555');
  await save(() => page.click('button'));
  assert.ok((await savedLogins()).includes('two-step-user:step-pw-555'));
});

test('a card security code is not taken for a password', async () => {
  await go(`${SITE}/payment`);
  await page.fill('[name=cardholder]', 'A Person');
  await page.fill('[name=cvv]', '123');
  await notAsked(() => page.click('button'));
});

test('the popup button saves what is on the page', async () => {
  await go(`${SITE}/login`);
  // Set without typing, so that nothing is captured on its own.
  await page.evaluate(() => {
    document.querySelector('[name=username]').value = 'button-user';
    document.querySelector('[name=password]').value = 'button-pw-666';
  });
  const popup = await pairedPopup('Save login from this page');
  assert.ok(await popup.press('Save login from this page'));
  await sleep(1500);
  assert.match(await popup.text(), /Save this password/);
  assert.ok(await popup.press('Save'));
  await sleep(1000);
  assert.ok((await savedLogins()).includes('button-user:button-pw-666'));
});

/** Where the list under a field is; its contents are closed to the page. */
const listBox = async () => {
  await page.waitForSelector('[data-loki]', { state: 'attached', timeout: 10_000 });
  await sleep(600);
  return page.evaluate(() => {
    const box = document.querySelector('[data-loki]').getBoundingClientRect();
    return { x: box.x, y: box.y, height: box.height };
  });
};

test('clicking a field offers the login, and picking it fills', async () => {
  await go(`${SITE}/login`);
  await sleep(1000);
  assert.equal(await page.locator('[data-loki]').count(), 0, 'shown before a click');
  await page.click('[name=username]');
  const box = await listBox();
  assert.deepEqual(await fields(page), EMPTY, 'filled before a login was picked');
  // The first row, under the heading.
  await page.mouse.click(box.x + 40, box.y + 45);
  await page.waitForFunction(() => document.querySelector('[name=password]').value !== '',
    null, { timeout: 10_000 });
  assert.deepEqual(await fields(page), FILLED);
});

test('a faded list ignores clicks', async () => {
  await go(`${SITE}/login`);
  await page.click('[name=password]');
  const box = await listBox();
  await page.evaluate(() => (document.documentElement.style.opacity = '0.2'));
  await page.mouse.click(box.x + 40, box.y + 45);
  await sleep(1500);
  assert.deepEqual(await fields(page), EMPTY);
});

test('another site gets no list', async () => {
  await go(`${OTHER}/login`);
  await page.click('[name=password]');
  await sleep(2000);
  assert.equal(await page.locator('[data-loki]').count(), 0);
});

