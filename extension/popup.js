import { fillLogin } from "./fill.js";
import {
  HOST,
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
  $("save-form").hidden = state !== "confirm_save";
  $("offer-again").hidden = true;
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

  // A login waiting to be saved comes before anything else.
  const question = await chrome.runtime.sendMessage({ type: "pending_save" });
  if (question?.host) return showQuestion(question);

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
  await showNever();
}

/** Offers to undo "Never for this site". */
async function showNever() {
  const { neverSave = [] } = await chrome.storage.local.get("neverSave");
  $("offer-again").hidden = !neverSave.includes(new URL(page.url).host);
}

async function offerAgain() {
  const host = new URL(page.url).host;
  const { neverSave = [] } = await chrome.storage.local.get("neverSave");
  await chrome.storage.local.set({ neverSave: neverSave.filter((saved) => saved !== host) });
  $("offer-again").hidden = true;
  notice("Loki will offer to save on this site.");
}

/** Buttons ignore clicks and keys for this long after they appear. */
const ARM_MS = 500;
let question = null;

/** "Save this password?", or an update of one of the site's entries. */
function showQuestion(asked) {
  question = { ...asked, since: Date.now() };
  const update = asked.existing.length > 0;
  show("confirm_save", asked.locked ? "Loki is locked. Unlock it before saving." : "");
  if (update) $("title").textContent = "Update this password?";
  $("site").textContent = asked.host;
  $("save-user").textContent = asked.username || "(no username)";
  $("save-entry-row").hidden = !update;
  $("save-entry").replaceChildren(
    ...asked.existing.map((entry) => {
      const option = document.createElement("option");
      option.value = entry.id;
      option.textContent = entry.title;
      return option;
    }),
  );
  $("save-entry").value = asked.existing[0]?.id ?? "";
  $("save-new").textContent = update ? "Save as new" : "Save";
  $("save-update").hidden = !update;
  $("open-app").hidden = !asked.locked;
}

async function answer(choice) {
  if (Date.now() - question.since < ARM_MS) return;
  const id = $("save-entry").value;
  const result = await chrome.runtime.sendMessage({ type: "save_answer", choice, id });
  if (!result.ok) return notice(result.detail);
  await refresh();
  if (choice === "new" || choice === "update") notice("Saved to Loki.");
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
  const message = { type: "save", url: page.url, tabId: page.tabId, ...login };
  const asked = await chrome.runtime.sendMessage(message);
  if (asked) return showQuestion(asked);
  notice("That login is already saved, or this site is never saved.");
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
$("offer-again").addEventListener("click", offerAgain);
for (const choice of ["new", "update", "never", "no"]) {
  $(`save-${choice}`).addEventListener("click", () => answer(choice));
}
refresh();
