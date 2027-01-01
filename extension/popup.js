import { fillLogin } from "./fill.js";
import {
  HOST,
  SITES,
  STATES,
  fillMessage,
  fillableOrigin,
  hostFailure,
  pairingError,
  replyFailure,
} from "./lib.js";

const $ = (id) => document.getElementById(id);

/** The document the listed logins were matched against. */
let page = null;

function show(state, detail) {
  const view = STATES[state];
  document.body.dataset.state = state;
  $("title").textContent = view.title;
  $("detail").textContent = detail ?? view.detail;
  $("detail").hidden = !$("detail").textContent;
  for (const id of ["pair", "open-app", "retry", "save"]) {
    $(id).hidden = !view.buttons.includes(id);
  }
  $("pair-form").hidden = !view.buttons.includes("pair");
  $("pair-error").hidden = true;
  $("offer-row").hidden = !view.buttons.includes("save");
  $("logins").hidden = state !== "ready";
  if (state !== "ready") $("logins").replaceChildren();
  $("notice").hidden = true;
}

function notice(text) {
  $("notice").textContent = text;
  $("notice").hidden = false;
}

/** The pairing form, with why the last attempt or token was refused. */
function showNotPaired(error) {
  show("not_paired");
  $("pair-error").textContent = error ?? "";
  $("pair-error").hidden = !error;
  $("code").value = "";
  $("code").focus();
}

function fail(failure) {
  if (failure.state === "not_paired") return showNotPaired(failure.detail);
  show(failure.state, failure.detail);
}

/** Sends one request to the app. Resolves to `null` after showing a failure. */
async function send(request) {
  try {
    return await chrome.runtime.sendNativeMessage(HOST, request);
  } catch (error) {
    fail(hostFailure(error?.message));
    return null;
  }
}

/** Handles any reply but the expected one; a rejected token is forgotten. */
async function expect(reply, type) {
  if (reply === null) return false;
  if (reply.type === type) return true;
  const failure = replyFailure(reply);
  if (failure.code === "not_paired") await chrome.storage.local.remove("token");
  fail(failure);
  return false;
}

async function getToken() {
  return (await chrome.storage.local.get("token")).token;
}

/** The top frame of the active tab, or `null` if it cannot be filled. */
async function currentPage() {
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    const [frame] = await chrome.scripting.executeScript({
      target: { tabId: tab.id },
      func: () => location.href,
    });
    const origin = fillableOrigin(frame.result);
    if (!origin || !frame.documentId) return null;
    return { tabId: tab.id, documentId: frame.documentId, url: frame.result, origin };
  } catch {
    // Browser pages, the web store and error pages refuse scripts.
    return null;
  }
}

async function refresh() {
  show("loading");
  $("site").textContent = "";

  const status = await send({ type: "status" });
  if (!(await expect(status, "status"))) return;
  if (!status.vault_exists) return show("no_vault");
  if (status.locked) return show("locked");

  const token = await getToken();
  if (!token) {
    const pairing = await chrome.runtime.sendMessage({ type: "pair_state" });
    if (pairing.pending) return pair();
    return showNotPaired(pairingError(pairing.failure));
  }

  page = await currentPage();
  if (!page) return show("unsupported");
  $("site").textContent = new URL(page.url).host;

  const reply = await send({ type: "browser_logins", token, url: page.url });
  if (!(await expect(reply, "entries"))) return;
  if (reply.entries.length === 0) {
    show("no_matches");
  } else {
    show("ready");
    $("logins").replaceChildren(...reply.entries.map(loginItem));
  }
  await showSaving();
}

/** The state of automatic saving, and why the last save failed, once. */
async function showSaving() {
  $("offer").checked = Boolean(await chrome.permissions?.contains({ origins: SITES }));
  const problem = (await chrome.storage.session?.get("saveProblem"))?.saveProblem;
  if (!problem) return;
  notice(problem);
  await chrome.storage.session.remove("saveProblem");
  await chrome.action.setBadgeText({ text: "" });
}

/** Saves what is typed on the page now. Loki asks before keeping it. */
async function saveFromPage() {
  let login;
  try {
    const target = { tabId: page.tabId, documentIds: [page.documentId] };
    await chrome.scripting.executeScript({ target, files: ["read.js"] });
    const [frame] = await chrome.scripting.executeScript({
      target,
      func: () => globalThis.lokiReadLogin(),
    });
    login = frame.result;
  } catch {
    return notice("The page changed, so nothing was saved.");
  }
  if (!login) return notice("Type the username and password on the page first.");
  // Not awaited: Loki's window takes focus, which closes this popup.
  chrome.runtime.sendMessage({ type: "save", url: page.url, tabId: page.tabId, ...login });
  notice("Answer the question in Loki.");
}

/** Turning this on asks the browser for access to all sites. */
async function toggleOffer() {
  const wanted = $("offer").checked;
  // Must be called straight from the click.
  const done = wanted
    ? await chrome.permissions.request({ origins: SITES })
    : await chrome.permissions.remove({ origins: SITES });
  $("offer").checked = wanted ? done : !done;
  if (wanted && done) notice("Reload open pages for this to apply to them.");
}

// Vault text is only ever set through textContent.
function loginItem(entry) {
  const title = document.createElement("span");
  title.className = "title";
  title.textContent = entry.title;
  const username = document.createElement("span");
  username.className = "username";
  username.textContent = entry.username || "(no username)";

  const button = document.createElement("button");
  button.type = "button";
  button.className = "login";
  button.dataset.id = entry.id;
  button.append(title, username);
  button.addEventListener("click", () => fill(entry.id));

  const item = document.createElement("li");
  item.append(button);
  return item;
}

function setBusy(busy) {
  for (const button of document.querySelectorAll(".login")) button.disabled = busy;
}

async function fill(id) {
  setBusy(true);
  $("notice").hidden = true;
  try {
    const token = await getToken();
    const reply = await send({ type: "browser_fill", token, id, url: page.url });
    if (!(await expect(reply, "fill"))) return;
    let result;
    try {
      // Only the matched document: if the tab has navigated, this fails.
      const [frame] = await chrome.scripting.executeScript({
        target: { tabId: page.tabId, documentIds: [page.documentId] },
        func: fillLogin,
        args: [page.origin, reply.username, reply.password],
      });
      result = frame.result;
    } catch {
      result = { moved: true };
    }
    notice(fillMessage(result));
  } finally {
    setBusy(false);
  }
}

/** Without a code, waits for the request the service worker already has open. */
async function pair(code) {
  show("pairing");
  const result = await chrome.runtime.sendMessage({ type: "pair", code });
  if (result.ok) return refresh();
  // A refused or unanswered request leaves the browser unpaired: offer it again.
  if (result.state === "error") return showNotPaired(pairingError(result));
  fail(result);
}

function submitCode(event) {
  event.preventDefault();
  const code = $("code").value.trim();
  // Checked here because a malformed attempt would still use the code up.
  if (!/^[0-9]{6}$/.test(code)) {
    $("pair-error").textContent = "Enter the 6 digits shown in Loki.";
    $("pair-error").hidden = false;
    return;
  }
  return pair(code);
}

async function openApp() {
  const reply = await send({ type: "show_window" });
  await expect(reply, "ok");
}

$("pair-form").addEventListener("submit", submitCode);
$("open-app").addEventListener("click", openApp);
$("retry").addEventListener("click", refresh);
$("save").addEventListener("click", saveFromPage);
$("offer").addEventListener("change", toggleOffer);
refresh();
