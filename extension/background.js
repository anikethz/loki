// Pairing and saving run here, not in the popup: Loki's approval prompt takes
// focus from the browser, which closes the popup. The open native port keeps
// this worker alive until the user answers.

import { HOST, SITES, browserName, fillableOrigin, hostFailure, replyFailure } from "./lib.js";

// Longer than the app's own 60 second limit on its prompt.
const PAIR_TIMEOUT_MS = 90_000;
/** How long the username of a two-step sign-in is remembered. */
const USERNAME_MS = 5 * 60_000;
const CAPTURE = "capture";

let pending = null;
let lastFailure = null;

function pair(code) {
  return new Promise((resolve) => {
    const port = chrome.runtime.connectNative(HOST);
    let done = false;
    const finish = (failure) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      port.disconnect();
      lastFailure = failure;
      resolve(failure ? { ok: false, ...failure } : { ok: true });
    };
    const timer = setTimeout(
      () => finish({ state: "error", detail: "Loki did not answer the pairing request." }),
      PAIR_TIMEOUT_MS,
    );

    port.onMessage.addListener((reply) => {
      if (reply?.type !== "paired") {
        finish(replyFailure(reply));
        return;
      }
      clearTimeout(timer);
      chrome.storage.local.set({ token: reply.token }).then(
        () => finish(null),
        () => finish({ state: "error", detail: "The browser could not save the pairing." }),
      );
    });
    port.onDisconnect.addListener(() => {
      finish(hostFailure(chrome.runtime.lastError?.message));
    });
    port.postMessage({
      type: "browser_pair",
      name: browserName(navigator.userAgentData?.brands),
      code,
    });
  });
}

/** Sends one request over its own port. Resolves to `{ reply }` or `{ failure }`. */
function ask(request) {
  return new Promise((resolve) => {
    const port = chrome.runtime.connectNative(HOST);
    let done = false;
    const finish = (outcome) => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      port.disconnect();
      resolve(outcome);
    };
    const timer = setTimeout(
      () => finish({ failure: { state: "error", detail: "Loki did not answer." } }),
      PAIR_TIMEOUT_MS,
    );
    port.onMessage.addListener((reply) => finish({ reply }));
    port.onDisconnect.addListener(() => {
      finish({ failure: hostFailure(chrome.runtime.lastError?.message) });
    });
    port.postMessage(request);
  });
}

/** Says on the icon, and in the popup, why a login was not saved. */
async function report(problem) {
  await chrome.storage.session?.set({ saveProblem: problem });
  await chrome.action?.setBadgeText({ text: problem ? "!" : "" });
}

const userKey = (tabId) => `user:${tabId}`;

/** The username given on an earlier step of signing in to `origin`. */
async function rememberedUsername(tabId, origin) {
  const key = userKey(tabId);
  const found = (await chrome.storage.session?.get(key))?.[key];
  return found?.origin === origin && Date.now() - found.at < USERNAME_MS ? found.username : "";
}

async function saveLogin({ url, tabId, username, password }) {
  const origin = fillableOrigin(url);
  const { token } = await chrome.storage.local.get("token");
  if (!origin || !token || typeof password !== "string" || !password) return;
  const name = username || (await rememberedUsername(tabId, origin));
  const { reply, failure } = await ask({
    type: "browser_save",
    token,
    url,
    username: String(name),
    password,
  });
  if (reply?.type === "ok") return report(null);
  // Dismissed in Loki, or another save prompt is already up.
  if (reply?.code === "denied") return;
  const why = failure ?? replyFailure(reply);
  if (why.code === "not_paired") await chrome.storage.local.remove("token");
  const host = new URL(url).host;
  const detail = why.state === "locked" ? "Loki was locked." : (why.detail ?? "");
  await report(`The login for ${host} was not saved. ${detail}`.trim());
}

/** Registers the capture script while the user allows it on all sites. */
async function syncCapture() {
  if (!chrome.scripting?.registerContentScripts) return;
  const granted = await chrome.permissions.contains({ origins: SITES });
  const registered = await chrome.scripting.getRegisteredContentScripts({ ids: [CAPTURE] });
  if (granted && registered.length === 0) {
    await chrome.scripting.registerContentScripts([
      { id: CAPTURE, matches: SITES, js: ["read.js", "capture.js"], runAt: "document_idle" },
    ]);
  } else if (!granted && registered.length > 0) {
    await chrome.scripting.unregisterContentScripts({ ids: [CAPTURE] });
  }
}

// One at a time: registering the same script twice is an error.
let syncing = Promise.resolve();
const sync = () => (syncing = syncing.then(syncCapture).catch(console.error));

chrome.permissions?.onAdded.addListener(sync);
chrome.permissions?.onRemoved.addListener(sync);
chrome.runtime.onInstalled?.addListener(sync);
chrome.runtime.onStartup?.addListener(sync);
// Content scripts have no business reading the pairing token.
chrome.storage.local.setAccessLevel?.({ accessLevel: "TRUSTED_CONTEXTS" })?.catch(() => {});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // From capture.js, in a page: the address is the browser's word, not the page's.
  if (sender.tab) {
    const origin = fillableOrigin(sender.url);
    if (sender.frameId !== 0 || !origin) return false;
    const tabId = sender.tab.id;
    if (message?.type === "capture") {
      const { username, password } = message;
      saveLogin({ url: sender.url, tabId, username, password });
    } else if (message?.type === "capture_username") {
      const username = String(message.username).slice(0, 256);
      chrome.storage.session?.set({ [userKey(tabId)]: { origin, username, at: Date.now() } });
    }
    return false;
  }
  if (message?.type === "save") {
    const { url, tabId, username, password } = message;
    saveLogin({ url, tabId, username, password });
    return false;
  }
  if (message?.type === "pair") {
    // A reopened popup sends no code: it joins the request already waiting, and
    // if that has just finished it gets the outcome instead of starting another.
    if (!pending && !message.code) {
      sendResponse(lastFailure ? { ok: false, ...lastFailure } : { ok: true });
      return false;
    }
    pending ??= pair(message.code).finally(() => {
      pending = null;
    });
    pending.then(sendResponse);
    return true;
  }
  if (message?.type === "pair_state") {
    sendResponse({ pending: pending !== null, failure: lastFailure });
  }
  return false;
});
