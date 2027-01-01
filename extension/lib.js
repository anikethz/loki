// Logic shared by the popup and the service worker. Nothing here touches
// `chrome` or the DOM, so it can be checked with Node.

export const HOST = "com.loki.bridge";

/** What "Offer to save passwords" needs access to. */
export const SITES = ["http://*/*", "https://*/*"];

/** What the popup shows in each state: heading, explanation and buttons. */
export const STATES = {
  loading: { title: "Contacting Loki…", detail: "", buttons: [] },
  not_installed: {
    title: "Loki is not set up for this browser",
    detail:
      "Install Loki, then use the browser setup button in its Settings (or run " +
      "“loki-bridge install-browser”) and try again.",
    buttons: ["retry"],
  },
  no_vault: {
    title: "No vault yet",
    detail: "Create your vault in the Loki app first.",
    buttons: ["open-app", "retry"],
  },
  locked: {
    title: "Loki is locked",
    detail: "Unlock the vault in the Loki app, then open this popup again.",
    buttons: ["open-app", "retry"],
  },
  not_paired: {
    title: "Not paired",
    detail:
      "In Loki, open Settings and choose “Pair a browser”. Type the code it shows " +
      "below, then approve the request in Loki.",
    buttons: ["pair", "open-app"],
  },
  pairing: {
    title: "Waiting for approval…",
    detail:
      "Approve this browser in the Loki app. If this popup closes, open it again afterwards.",
    buttons: [],
  },
  ready: { title: "Choose a login to fill", detail: "", buttons: ["save"] },
  no_matches: {
    title: "No logins for this site",
    detail: "Add one in the Loki app, with this site’s address.",
    buttons: ["open-app", "retry", "save"],
  },
  unsupported: {
    title: "This page can’t be filled",
    detail: "Loki fills only ordinary http and https pages.",
    buttons: [],
  },
  error: { title: "Something went wrong", detail: "", buttons: ["retry"] },
};

/** Turns a native messaging failure (`lastError` text) into a popup state. */
export function hostFailure(message) {
  const text = String(message ?? "");
  if (/host not found|failed to start/i.test(text)) {
    return { state: "not_installed" };
  }
  if (/host is forbidden/i.test(text)) {
    return {
      state: "not_installed",
      detail:
        "Loki’s browser registration does not allow this extension. Run the browser " +
        "setup in Loki again.",
    };
  }
  return {
    state: "error",
    detail: text ? `Could not talk to Loki: ${text}` : "Could not talk to Loki.",
  };
}

/** Turns an error reply, or an unexpected one, into a popup state. */
export function replyFailure(reply) {
  if (reply?.type !== "error") {
    return { state: "error", detail: "Loki sent an unexpected reply." };
  }
  switch (reply.code) {
    case "locked":
      return { state: "locked", code: reply.code };
    case "not_paired":
      return {
        state: "not_paired",
        code: reply.code,
        detail: "Loki no longer recognises this browser. Pair it again.",
      };
    case "denied":
      return { state: "error", code: reply.code, detail: "The request was denied in Loki." };
    case "timed_out":
      return { state: "error", code: reply.code, detail: "Loki did not get an answer in time." };
    case "not_found":
      return { state: "error", code: reply.code, detail: "That login is no longer available." };
    default:
      return {
        state: "error",
        code: reply.code,
        detail: String(reply.message || "Loki reported an error."),
      };
  }
}

/**
 * Why pairing failed, as shown under the code field. Any attempt uses the code
 * up, so the user is told to get another.
 */
export function pairingError(failure) {
  if (failure?.state !== "error") return "";
  const text = failure.detail.trim();
  const sentence = text.charAt(0).toUpperCase() + text.slice(1);
  const stop = /[.!?]$/.test(sentence) ? "" : ".";
  return `${sentence}${stop} A code works only once, so get a new one in Loki’s Settings.`;
}

/** The origin of a page that may be filled, or `null`. */
export function fillableOrigin(url) {
  try {
    const parsed = new URL(url);
    return parsed.protocol === "http:" || parsed.protocol === "https:" ? parsed.origin : null;
  } catch {
    return null;
  }
}

/** The name shown in Loki's pairing prompt, from `navigator.userAgentData.brands`. */
export function browserName(brands) {
  const names = (brands ?? []).map((brand) => brand.brand);
  if (names.includes("Microsoft Edge")) return "Microsoft Edge";
  if (names.includes("Brave")) return "Brave";
  if (names.includes("Google Chrome")) return "Google Chrome";
  return "Chromium";
}

/** What to tell the user after the fill function returns. */
export function fillMessage(result) {
  if (result?.moved) return "The page changed, so nothing was filled.";
  if (result?.username && result.password) return "Filled username and password.";
  if (result?.username) {
    return "Filled the username. For a two-step sign-in, open Loki again on the password step.";
  }
  if (result?.password) return "Filled the password.";
  return "No visible login fields were found on this page.";
}
