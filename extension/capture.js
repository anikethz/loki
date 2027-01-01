// Registered only while "Offer to save passwords" is on. Notices a sign-in or
// sign-up the user typed and hands it to the service worker, which asks Loki.
// Runs after read.js, in the top frame only.

(() => {
  if (window.top !== window || globalThis.lokiCapturing) return;
  globalThis.lokiCapturing = true;

  /** Password fields the user has typed in. */
  const typed = new WeakSet();
  /** Fields that have been password fields, whatever they are now. */
  const masked = new WeakSet();
  let last = "";

  const send = (message) => {
    // Fails after the extension is reloaded, until the page is too.
    try {
      chrome.runtime.sendMessage(message)?.catch(() => {});
    } catch {}
  };

  const capture = (from) => {
    const scope = from?.closest?.("form") ?? document;
    const fields = Array.from(scope.querySelectorAll("input"));
    if (fields.some((input) => typed.has(input))) {
      const login = globalThis.lokiReadLogin(scope, masked);
      // One sign-in can raise a key press, a click and a submit.
      const key = JSON.stringify(login);
      if (!login || key === last) return;
      last = key;
      setTimeout(() => (last = ""), 5000);
      send({ type: "capture", ...login });
      return;
    }
    // The first step of a two-step sign-in has only a username.
    if (fields.some((input) => input.type === "password" && input.getClientRects().length)) return;
    const name = fields.find(
      (input) =>
        ["text", "email", "tel"].includes(input.type) &&
        input.value &&
        /user|e-?mail|log-?in|identifier|account/i.test(
          [input.type, input.autocomplete, input.name, input.id].join(" "),
        ),
    );
    if (name) send({ type: "capture_username", username: name.value.trim() });
  };

  const noteMasked = (input) => {
    if (input?.type === "password") masked.add(input);
  };

  const listen = (type, handler) =>
    window.addEventListener(
      type,
      // Events made by the page's own scripts are ignored.
      (event) => event.isTrusted && handler(event),
      true,
    );

  listen("focusin", (event) => noteMasked(event.target));
  listen("input", (event) => {
    noteMasked(event.target);
    if (masked.has(event.target)) typed.add(event.target);
  });
  listen("submit", (event) => capture(event.target));
  listen("keydown", (event) => {
    if (event.key === "Enter" && event.target.tagName === "INPUT") capture(event.target);
  });
  // Pages that sign in from a script, without submitting a form.
  listen("click", (event) => {
    const button = event.target.closest?.("button, input[type=submit], [role=button]");
    if (!button) return;
    const submits = button.type === "submit" && button.closest("form");
    const words = `${button.textContent} ${button.value ?? ""}`;
    if (submits || /sign|log ?in|continue|next|register|create|submit|change|update|save/i.test(words)) {
      capture(button);
    }
  });
})();
