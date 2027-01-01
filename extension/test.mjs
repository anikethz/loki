// Run with: node --test extension/test.mjs
// Uses stand-ins for the DOM and `chrome`, so it checks logic, not a browser.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import { fillLogin } from "./fill.js";
import {
  STATES,
  browserName,
  fillMessage,
  fillableOrigin,
  hostFailure,
  pairingError,
  replyFailure,
} from "./lib.js";

const read = (name) => readFileSync(new URL(name, import.meta.url), "utf8");

test("manifest has the fixed ID and only the agreed access", () => {
  const manifest = JSON.parse(read("manifest.json"));
  const digest = createHash("sha256").update(Buffer.from(manifest.key, "base64")).digest("hex");
  const id = [...digest.slice(0, 32)].map((c) => "abcdefghijklmnop"[parseInt(c, 16)]).join("");
  assert.equal(id, "iiehhgdhbjfkifincifijdofgpinpmke");
  assert.ok(read("../docs/CONTRACTS.md").includes(`"key": "${manifest.key}"`));
  assert.deepEqual(manifest.permissions, ["activeTab", "scripting", "nativeMessaging", "storage"]);
  assert.equal(manifest.host_permissions, undefined);
  // Asked for only when the user turns on offering to save.
  assert.deepEqual(manifest.optional_host_permissions, ["http://*/*", "https://*/*"]);
  assert.equal(manifest.content_scripts, undefined);
});

test("popup.html has every id and button the states use", () => {
  const html = read("popup.html");
  const ids = ["site", "title", "detail", 
    "logins", "notice", "pair", "open-app", "retry", "pair-form", "code", "pair-error", 
    "save", "offer", "offer-row"];
  for (const id of ids) assert.ok(html.includes(`id="${id}"`), id);
  for (const state of Object.values(STATES)) {
    for (const button of state.buttons) assert.ok(ids.includes(button), button);
  }
});

test("only web pages can be filled", () => {
  assert.equal(fillableOrigin("https://example.com/a?b#c"), "https://example.com");
  assert.equal(fillableOrigin("http://localhost:8000/"), "http://localhost:8000");
  for (const url of ["chrome://settings", "file:///a.html", "about:blank", "", undefined]) {
    assert.equal(fillableOrigin(url), null);
  }
});

test("failures become popup states", () => {
  assert.equal(hostFailure("Specified native messaging host not found.").state, "not_installed");
  assert.equal(
    hostFailure("Access to the specified native messaging host is forbidden.").state,
    "not_installed",
  );
  assert.equal(hostFailure("Native host has exited.").state, "error");
  assert.equal(replyFailure({ type: "error", code: "locked" }).state, "locked");
  assert.equal(replyFailure({ type: "error", code: "not_paired" }).state, "not_paired");
  assert.equal(replyFailure({ type: "error", code: "internal", message: "m" }).detail, "m");
  assert.equal(replyFailure({ type: "surprise" }).state, "error");
});

test("browser names and fill messages", () => {
  assert.equal(browserName([{ brand: "Chromium" }, { brand: "Microsoft Edge" }]), "Microsoft Edge");
  assert.equal(browserName(undefined), "Chromium");
  assert.match(fillMessage({ moved: true }), /page changed/);
  assert.match(fillMessage({ username: true, password: false }), /two-step/);
  assert.match(fillMessage({ username: false, password: false }), /No visible/);
});

test("a refused pairing shows the app's message and asks for a new code", () => {
  const text = pairingError(replyFailure({ type: "error", code: "invalid", message: "wrong code" }));
  assert.match(text, /^Wrong code\. A code works only once/);
  assert.equal(pairingError({ state: "locked" }), "");
  assert.equal(pairingError(null), "");
});

// ---- fill function -------------------------------------------------------

class FakeInput {
  constructor(attributes = {}, extra = {}) {
    this.attributes = attributes;
    this.type = attributes.type ?? "text";
    this.form = null;
    this.parentElement = null;
    this.box = { width: 200, height: 30, right: 200, bottom: 30 };
    this.events = [];
    this.current = "";
    Object.assign(this, extra);
  }
  get value() {
    return this.current;
  }
  set value(value) {
    this.current = value;
  }
  getAttribute(name) {
    return this.attributes[name] ?? null;
  }
  matches() {
    return Boolean(this.disabled);
  }
  closest() {
    return null;
  }
  checkVisibility() {
    return !this.invisible;
  }
  getBoundingClientRect() {
    return this.box;
  }
  compareDocumentPosition(other) {
    return this.order.indexOf(other) < this.order.indexOf(this) ? 2 : 4;
  }
  focus() {}
  dispatchEvent(event) {
    this.events.push(event.type);
  }
}

function fill(inputs, { origin = "https://example.com" } = {}) {
  for (const input of inputs) input.order = inputs;
  globalThis.window = { scrollX: 0, scrollY: 0, getComputedStyle: () => ({ overflow: "visible" }) };
  window.top = window;
  globalThis.location = { origin };
  globalThis.document = { querySelectorAll: () => inputs, body: null, documentElement: null };
  globalThis.Node = { DOCUMENT_POSITION_PRECEDING: 2 };
  globalThis.HTMLInputElement = FakeInput;
  return fillLogin("https://example.com", "ada", "s3cret");
}

const input = (type, attributes, extra) => new FakeInput({ type, ...attributes }, extra);
const password = (attributes, extra) => input("password", attributes, extra);

test("fills a login form and fires input and change", () => {
  const form = {};
  const user = input("text", { name: "login" }, { form });
  const pass = password({}, { form });
  assert.deepEqual(fill([user, pass]), { username: true, password: true });
  assert.deepEqual([user.value, pass.value], ["ada", "s3cret"]);
  assert.deepEqual(user.events, ["input", "change"]);
  assert.deepEqual(pass.events, ["input", "change"]);
});

test("does nothing once the page has left the matched origin", () => {
  const pass = password();
  assert.equal(fill([pass], { origin: "https://evil.test" }).moved, true);
  assert.equal(pass.value, "");
});

test("skips hidden, invisible, tiny, off-page and disabled fields", () => {
  const traps = [
    input("hidden", { name: "user" }),
    password({}, { invisible: true }),
    password({}, { box: { width: 1, height: 1, right: 1, bottom: 1 } }),
    password({}, { box: { width: 200, height: 30, right: -9000, bottom: 30 } }),
    password({}, { disabled: true }),
    password({}, { readOnly: true }),
  ];
  assert.deepEqual(fill(traps), { username: false, password: false });
  assert.ok(traps.every((field) => field.value === ""));
});

test("skips fields clipped away by a collapsed container", () => {
  const parentElement = {
    parentElement: null,
    getBoundingClientRect: () => ({ width: 0, height: 0 }),
  };
  const pass = password({}, { parentElement });
  assert.equal(fill([pass]).password, true, "visible overflow does not clip");
  pass.value = "";
  window.getComputedStyle = () => ({ overflow: "hidden" });
  assert.equal(fillLogin("https://example.com", "ada", "s3cret").password, false);
  assert.equal(pass.value, "");
});

test("prefers the login form over a sign-up form", () => {
  const signUp = {};
  const login = {};
  const fields = [
    input("email", {}, { form: signUp }),
    password({ autocomplete: "new-password" }, { form: signUp }),
    input("email", {}, { form: login }),
    password({ autocomplete: "current-password" }, { form: login }),
  ];
  fill(fields);
  assert.deepEqual(
    fields.map((field) => field.value),
    ["", "", "ada", "s3cret"],
  );
});

test("never fills a new-password field or its sign-up form", () => {
  const form = {};
  const fields = [
    input("email", {}, { form }),
    password({ autocomplete: "new-password" }, { form }),
  ];
  assert.deepEqual(fill(fields), { username: false, password: false });
});

test("handles a username-only step and ignores search boxes", () => {
  const search = input("text", { name: "q" });
  const user = input("email", { name: "identifier" });
  assert.deepEqual(fill([search, user]), { username: true, password: false });
  assert.equal(search.value, "");
});

test("handles a password-only step", () => {
  const search = input("text", { placeholder: "Search" });
  const pass = password();
  assert.deepEqual(fill([search, pass]), { username: false, password: true });
  assert.equal(search.value, "");
});

test("leaves an unmarked text box alone when there is no password field", () => {
  const box = input("text", { name: "city" });
  assert.deepEqual(fill([box]), { username: false, password: false });
});

// ---- popup and service worker -------------------------------------------

class FakeElement {
  constructor(tag) {
    this.tag = tag;
    this.children = [];
    this.dataset = {};
    this.listeners = {};
    this.hidden = false;
    this.textContent = "";
  }
  append(...nodes) {
    this.children.push(...nodes);
  }
  replaceChildren(...nodes) {
    this.children = nodes;
  }
  addEventListener(type, listener) {
    this.listeners[type] = listener;
  }
  focus() {}
}

const settle = () => new Promise((resolve) => setImmediate(resolve));
let run = 0;

async function popup({
  replies,
  token = "t0",
  pageUrl = "https://example.com/login",
  moved,
  worker = () => ({ pending: false, failure: null }),
}) {
  const elements = {};
  const stored = token ? { token } : {};
  const sent = [];
  const injected = [];
  globalThis.document = {
    body: new FakeElement("body"),
    getElementById: (id) => (elements[id] ??= new FakeElement(id)),
    createElement: (tag) => new FakeElement(tag),
    querySelectorAll: () => [],
  };
  globalThis.chrome = {
    runtime: {
      sendNativeMessage: async (host, request) => {
        sent.push(request);
        const reply = replies[request.type];
        if (reply instanceof Error) throw reply;
        return reply;
      },
      sendMessage: async (message) => worker(message, stored),
    },
    storage: {
      local: {
        get: async () => ({ ...stored }),
        remove: async (key) => delete stored[key],
      },
    },
    tabs: { query: async () => [{ id: 7 }] },
    scripting: {
      executeScript: async (call) => {
        if (!call.args) return [{ documentId: "doc-1", result: pageUrl }];
        if (moved) throw new Error("No document with id doc-1");
        injected.push(call);
        return [{ result: { username: true, password: true } }];
      },
    },
  };
  await import(`./popup.js?run=${++run}`);
  await settle();
  return { elements, stored, sent, injected, state: () => document.body.dataset.state };
}

const status = { type: "status", locked: false, vault_exists: true, entry_count: 1 };
const entries = {
  type: "entries",
  entries: [{ id: "e1", title: "<b>Example</b>", username: "ada" }],
};
const fillReply = { type: "fill", username: "ada", password: "s3cret" };
const click = async (ui) => {
  await ui.elements.logins.children[0].children[0].listeners.click();
  await settle();
};

test("popup states", async () => {
  const cases = [
    [{ status: new Error("Specified native messaging host not found.") }, {}, "not_installed"],
    [{ status: { ...status, locked: true } }, {}, "locked"],
    [{ status: { ...status, vault_exists: false } }, {}, "no_vault"],
    [{ status }, { token: null }, "not_paired"],
    [{ status }, { pageUrl: "chrome://newtab/" }, "unsupported"],
    [{ status, browser_logins: { type: "entries", entries: [] } }, {}, "no_matches"],
    [{ status, browser_logins: { type: "error", code: "internal" } }, {}, "error"],
  ];
  for (const [replies, options, expected] of cases) {
    const ui = await popup({ replies, ...options });
    assert.equal(ui.state(), expected);
  }
});

test("lists logins as text and fills only on click, into the matched document", async () => {
  const ui = await popup({ replies: { status, browser_logins: entries, browser_fill: fillReply } });
  assert.equal(ui.state(), "ready");
  assert.equal(ui.injected.length, 0);
  assert.ok(!ui.sent.some((request) => request.type === "browser_fill"));
  const [title] = ui.elements.logins.children[0].children[0].children;
  assert.equal(title.textContent, "<b>Example</b>");

  await click(ui);
  assert.deepEqual(ui.injected[0].target, { tabId: 7, documentIds: ["doc-1"] });
  assert.equal(ui.injected[0].func, fillLogin);
  assert.deepEqual(ui.injected[0].args, ["https://example.com", "ada", "s3cret"]);
  assert.match(ui.elements.notice.textContent, /Filled/);
  assert.deepEqual(ui.stored, { token: "t0" });
});

test("says so when the page changed before the fill", async () => {
  const replies = { status, browser_logins: entries, browser_fill: fillReply };
  const ui = await popup({ replies, moved: true });
  await click(ui);
  assert.match(ui.elements.notice.textContent, /page changed/);
});

test("a rejected token is forgotten and pairing is offered", async () => {
  const rejected = { type: "error", code: "not_paired", message: "" };
  for (const replies of [
    { status, browser_logins: rejected },
    { status, browser_logins: entries, browser_fill: rejected },
  ]) {
    const ui = await popup({ replies });
    if (ui.state() === "ready") await click(ui);
    assert.equal(ui.state(), "not_paired");
    assert.equal(ui.elements.pair.hidden, false);
    assert.deepEqual(ui.stored, {});
  }
});

const submit = async (ui, code) => {
  ui.elements.code.value = code;
  await ui.elements["pair-form"].listeners.submit({ preventDefault() {} });
  await settle();
};

test("sends only a well-formed code, and lists logins once paired", async () => {
  const asked = [];
  const worker = (message, stored) => {
    if (message.type === "pair_state") return { pending: false, failure: null };
    asked.push(message);
    stored.token = "t1";
    return { ok: true };
  };
  const ui = await popup({ replies: { status, browser_logins: entries }, token: null, worker });
  assert.equal(ui.state(), "not_paired");
  assert.equal(ui.elements["pair-form"].hidden, false);

  for (const code of ["", "12345", "12345a", "1234567"]) await submit(ui, code);
  assert.deepEqual(asked, []);
  assert.equal(ui.elements["pair-error"].hidden, false);

  await submit(ui, " 012345 ");
  assert.deepEqual(asked, [{ type: "pair", code: "012345" }]);
  assert.equal(ui.state(), "ready");
  assert.equal(ui.elements["pair-form"].hidden, true);
});

test("a refused code is cleared and explained", async () => {
  const worker = (message) =>
    message.type === "pair_state"
      ? { pending: false, failure: null }
      : { ok: false, state: "error", code: "invalid", detail: "that code is not right" };
  const ui = await popup({ replies: { status }, token: null, worker });
  await submit(ui, "111111");
  assert.equal(ui.state(), "not_paired");
  assert.equal(ui.elements.code.value, "");
  assert.match(ui.elements["pair-error"].textContent, /That code is not right\..*new one/);
  assert.match(ui.elements.detail.textContent, /Pair a browser/);
});

test("the service worker pairs over a port and stores only the token", async () => {
  const stored = {};
  let onMessage;
  let ports = 0;
  let replyWith;
  const posted = [];
  globalThis.chrome = {
    runtime: {
      onMessage: { addListener: (listener) => (onMessage = listener) },
      connectNative: () => {
        ports += 1;
        const listeners = {};
        return {
          onMessage: { addListener: (l) => (listeners.message = l) },
          onDisconnect: { addListener: (l) => (listeners.disconnect = l) },
          postMessage: (request) => {
            posted.push(request);
            replyWith = listeners.message;
          },
          disconnect: () => {},
        };
      },
    },
    storage: { local: { set: async (values) => Object.assign(stored, values) } },
  };
  await import("./background.js");
  const ask = (type, code) =>
    new Promise((resolve) => onMessage({ type, code }, {}, resolve));

  // Waiting with nothing pending must not send an attempt.
  assert.deepEqual(await ask("pair"), { ok: true });
  assert.equal(ports, 0);

  const first = ask("pair", "123456");
  const second = ask("pair");
  assert.equal((await ask("pair_state")).pending, true);
  assert.equal(ports, 1);
  assert.deepEqual(posted, [{ type: "browser_pair", name: "Chromium", code: "123456" }]);
  replyWith({ type: "paired", token: "new-token" });
  assert.deepEqual(await first, { ok: true });
  assert.deepEqual(await second, { ok: true });
  assert.deepEqual(stored, { token: "new-token" });

  const denied = ask("pair", "654321");
  replyWith({ type: "error", code: "denied", message: "" });
  assert.equal((await denied).ok, false);
  assert.match((await ask("pair_state")).failure.detail, /denied/);
});

/** Loads the service worker against stand-ins and returns what it does. */
async function worker(answer) {
  const posted = [];
  const stored = { token: "t0" };
  const session = {};
  const badges = [];
  let onMessage;
  globalThis.chrome = {
    runtime: {
      onMessage: { addListener: (listener) => (onMessage = listener) },
      connectNative: () => {
        let reply;
        return {
          onMessage: { addListener: (listener) => (reply = listener) },
          onDisconnect: { addListener: () => {} },
          postMessage: (request) => {
            posted.push(request);
            setImmediate(() => reply(answer));
          },
          disconnect: () => {},
        };
      },
    },
    storage: {
      local: {
        get: async () => ({ ...stored }),
        remove: async (key) => delete stored[key],
      },
      session: {
        get: async (key) => ({ [key]: session[key] }),
        set: async (values) => Object.assign(session, values),
      },
    },
    action: { setBadgeText: async ({ text }) => badges.push(text) },
  };
  await import(`./background.js?run=${++run}`);
  const say = async (message, sender) => {
    onMessage(message, sender, () => {});
    await settle();
    await settle();
  };
  return { say, posted, stored, session, badges };
}

const inPage = { tab: { id: 3 }, frameId: 0, url: "https://example.com/login" };

test("a captured login is sent with the browser's address for the page", async () => {
  const w = await worker({ type: "ok" });
  await w.say({ type: "capture_username", username: "ada" }, inPage);
  const message = { type: "capture", username: "", password: "pw", url: "https://evil.example/" };
  await w.say(message, inPage);
  assert.deepEqual(w.posted, [
    { type: "browser_save", token: "t0", url: inPage.url, username: "ada", password: "pw" },
  ]);
  assert.ok(!JSON.stringify(w.session).includes("pw"));
});

test("frames and pages cannot pair or save through the worker", async () => {
  const w = await worker({ type: "ok" });
  await w.say({ type: "capture", password: "pw" }, { ...inPage, frameId: 2 });
  await w.say({ type: "save", password: "pw", url: inPage.url }, inPage);
  await w.say({ type: "pair", code: "123456" }, inPage);
  assert.deepEqual(w.posted, []);
});

test("a failed save is reported, a dismissed one is not", async () => {
  const save = { type: "capture", username: "ada", password: "pw" };
  const dismissed = await worker({ type: "error", code: "denied" });
  await dismissed.say(save, inPage);
  assert.deepEqual(dismissed.badges, []);

  const locked = await worker({ type: "error", code: "locked" });
  await locked.say(save, inPage);
  assert.deepEqual(locked.badges, ["!"]);
  assert.match(locked.session.saveProblem, /example\.com was not saved\. Loki was locked/);
});
