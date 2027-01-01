// Pairing runs here, not in the popup: Loki's approval prompt takes focus from
// the browser, which closes the popup. The open native port keeps this worker
// alive until the user answers. A login waiting to be saved is held here too,
// in memory only, until the popup says what to do with it.

import { fillLogin } from "./fill.js";
import { HOST, browserName, fillableOrigin, hostFailure, replyFailure } from "./lib.js";

// Longer than the app's own 60 second limit on its prompt.
const PAIR_TIMEOUT_MS = 90_000;
/** How long the username of a two-step sign-in is remembered. */
const USERNAME_MS = 5 * 60_000;
/** How long an unanswered "Save this password?" is kept. */
const PENDING_MS = 3 * 60_000;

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

const badge = (text) => chrome.action?.setBadgeText({ text });

/** The login waiting for an answer, or `null`. Holds the password. */
async function pendingSave() {
  const found = (await chrome.storage.session.get("pendingSave")).pendingSave;
  if (found && Date.now() - found.at < PENDING_MS) return found;
  if (found) await forget();
  return null;
}

async function forget() {
  await chrome.storage.session.remove("pendingSave");
  await badge("");
}

async function neverSave() {
  return (await chrome.storage.local.get("neverSave")).neverSave ?? [];
}

/** Sends the pending login as `type`, with the pairing token. */
async function askAbout(type, { url, username, password }, extra) {
  const { token } = await chrome.storage.local.get("token");
  const { reply } = await ask({ type, token, url, username, password, ...extra });
  if (reply?.code === "not_paired") await chrome.storage.local.remove("token");
  return reply;
}

const userKey = (tabId) => `user:${tabId}`;

/** The username given on an earlier step of signing in to `origin`. */
async function rememberedUsername(tabId, origin) {
  const key = userKey(tabId);
  const found = (await chrome.storage.session?.get(key))?.[key];
  return found?.origin === origin && Date.now() - found.at < USERNAME_MS ? found.username : "";
}

/** Holds a typed login and asks about it, unless there is nothing to ask. */
async function offerSave({ url, tabId, username, password }, { open = true } = {}) {
  const origin = fillableOrigin(url);
  const { token } = await chrome.storage.local.get("token");
  if (!origin || !token || typeof password !== "string" || !password) return;
  const host = new URL(url).host;
  if ((await neverSave()).includes(host)) return;
  const name = username || (await rememberedUsername(tabId, origin));
  const login = { url, host, username: String(name), password, at: Date.now() };
  const reply = await askAbout("browser_check", login);
  // Already saved. While Loki is locked this is not known, so ask anyway.
  if (reply?.type === "save_state" ? !reply.save : reply?.code !== "locked") return;
  await chrome.storage.session.set({ pendingSave: login });
  await badge("?");
  // Fails if no browser window has focus; the badge is then the way in.
  if (open) await chrome.action?.openPopup?.().catch(() => {});
}

/** What the popup shows about the pending login. Never the password. */
async function pendingQuestion() {
  const login = await pendingSave();
  if (!login) return null;
  const { host, username } = login;
  const reply = await askAbout("browser_check", login);
  if (reply?.type === "save_state") {
    if (!reply.save) return forget().then(() => null);
    const existing = reply.existing.map(({ id, title }) => ({ id, title }));
    return { host, username, existing };
  }
  return { host, username, locked: reply?.code === "locked", existing: [] };
}

/** Acts on the popup's answer: "new", "update", "never" or "no". */
async function answerSave({ choice, id }) {
  const login = await pendingSave();
  if (!login) return { ok: false, detail: "That login is no longer waiting. Sign in again." };
  if (choice === "never") {
    await chrome.storage.local.set({ neverSave: [...(await neverSave()), login.host] });
  }
  if (choice !== "new" && choice !== "update") return forget().then(() => ({ ok: true }));
  const reply = await askAbout("browser_save", login, choice === "update" ? { update: id } : {});
  if (reply?.type === "ok") return forget().then(() => ({ ok: true }));
  // Kept, so that the user can unlock Loki and press the button again.
  const why = replyFailure(reply);
  return {
    ok: false,
    detail: why.state === "locked" ? "Loki is locked. Unlock it, then try again." : why.detail,
  };
}

/** The logins to list under a field on the page at `url`. */
async function suggestions(url) {
  const { token } = await chrome.storage.local.get("token");
  if (!token) return {};
  // Asked first: listing while locked would raise Loki's window.
  const { reply: status } = await ask({ type: "status" });
  if (status?.type !== "status" || !status.vault_exists) return {};
  if (status.locked) return { locked: true };
  const { reply } = await ask({ type: "browser_logins", token, url });
  if (reply?.code === "not_paired") await chrome.storage.local.remove("token");
  if (reply?.type !== "entries") return {};
  return { entries: reply.entries.map(({ id, title, username }) => ({ id, title, username })) };
}

/** Fills the login picked under a field, into the document that asked. */
async function fillChosen({ url, tab, documentId }, id) {
  const { token } = await chrome.storage.local.get("token");
  if (!token || !documentId) return;
  const { reply } = await ask({ type: "browser_fill", token, id, url });
  if (reply?.type !== "fill") return;
  await chrome.scripting
    .executeScript({
      target: { tabId: tab.id, documentIds: [documentId] },
      func: fillLogin,
      args: [fillableOrigin(url), reply.username, reply.password],
    })
    // The page has navigated away.
    .catch(() => {});
}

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
      offerSave({ url: sender.url, tabId, username, password });
    } else if (message?.type === "suggest") {
      suggestions(sender.url).then(sendResponse, () => sendResponse({}));
      return true;
    } else if (message?.type === "choose") {
      fillChosen(sender, String(message.id));
    } else if (message?.type === "unlock") {
      ask({ type: "show_window" });
    } else if (message?.type === "capture_username") {
      const username = String(message.username).slice(0, 256);
      chrome.storage.session?.set({ [userKey(tabId)]: { origin, username, at: Date.now() } });
    }
    return false;
  }
  // From here on, only the popup.
  if (message?.type === "save") {
    // The popup is already open and shows the question itself.
    offerSave(message, { open: false }).then(pendingQuestion).then(sendResponse);
    return true;
  }
  if (message?.type === "pending_save") {
    pendingQuestion().then(sendResponse, () => sendResponse(null));
    return true;
  }
  if (message?.type === "save_answer") {
    answerSave(message).then(sendResponse);
    return true;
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
