// Shows the saved logins under a username or password field the user clicks.
// Nothing is filled until one is picked, and the password never passes through
// this script: the service worker fills the page itself.

(() => {
  if (window.top !== window || globalThis.lokiSuggesting) return;
  globalThis.lokiSuggesting = true;

  /** How long the list must be up before a click on it counts. */
  const ARM_MS = 400;
  let open = null;
  let asking = null;

  const ask = async (message) => {
    // Fails after the extension is reloaded, until the page is too.
    try {
      return await chrome.runtime.sendMessage(message);
    } catch {
      return null;
    }
  };

  const tokens = (input) =>
    (input.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/);
  const words = (input) =>
    ["name", "id", "placeholder", "aria-label"]
      .map((name) => input.getAttribute(name) || "")
      .join(" ");

  const isLoginField = (input) => {
    if (input?.tagName !== "INPUT" || input.disabled || input.readOnly) return false;
    const marked = tokens(input);
    if (marked.includes("new-password") || marked.includes("one-time-code")) return false;
    if (/search|captcha|otp|cvv|cvc|coupon|newsletter|subscribe/i.test(words(input))) return false;
    if (input.type === "password") return true;
    if (!["text", "email", "tel"].includes(input.type)) return false;
    return (
      marked.includes("username") ||
      /user|e-?mail|log-?in|identifier|account/i.test(`${input.type} ${words(input)}`) ||
      Boolean(input.form?.querySelector("input[type=password]"))
    );
  };

  const close = () => {
    open?.host.remove();
    open = null;
    asking = null;
  };

  /** Whether the user can see what they are clicking: not faded or covered. */
  const inSight = (host, event) => {
    for (let node = host; node; node = node.parentElement) {
      const style = getComputedStyle(node);
      if (Number(style.opacity) < 0.9 || style.filter !== "none") return false;
    }
    return document.elementFromPoint(event.clientX, event.clientY) === host;
  };

  const row = (title, detail, choose) => {
    const button = document.createElement("button");
    button.type = "button";
    // Vault text is only ever set through textContent.
    const name = document.createElement("b");
    name.textContent = title;
    const user = document.createElement("span");
    user.textContent = detail;
    button.append(name, user);
    // Keep the field focused.
    button.addEventListener("mousedown", (event) => event.preventDefault());
    button.addEventListener("click", (event) => {
      if (!event.isTrusted || !open || Date.now() - open.since < ARM_MS) return;
      if (!inSight(open.host, event)) return;
      close();
      choose();
    });
    return button;
  };

  const STYLE = `
    div { font: 13px/1.4 system-ui, sans-serif; background: Canvas; color: CanvasText;
      border: 1px solid GrayText; border-radius: 6px; box-shadow: 0 4px 16px #0004;
      overflow: auto; max-height: 220px; padding: 4px; }
    p { margin: 2px 8px; font-size: 11px; color: GrayText; }
    button { display: block; width: 100%; padding: 6px 8px; border: 0; border-radius: 4px;
      background: none; color: inherit; font: inherit; text-align: left; cursor: pointer; }
    button:hover { background: color-mix(in srgb, CanvasText 10%, transparent); }
    b, span { display: block; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    span { color: GrayText; }`;

  const show = (field, rows) => {
    const host = document.createElement("div");
    host.setAttribute("data-loki", "");
    const box = field.getBoundingClientRect();
    const width = Math.max(box.width, 220);
    host.style.cssText = `all:initial; position:fixed; z-index:2147483647; margin:0;
      padding:0; border:0; background:none; overflow:visible; inset:auto;
      left:${Math.max(0, Math.min(box.left, innerWidth - width))}px;
      top:${box.bottom + 2}px; width:${width}px; color-scheme:light dark;`;
    // Closed: the page's scripts cannot read the list or click in it.
    const root = host.attachShadow({ mode: "closed" });
    const style = document.createElement("style");
    style.textContent = STYLE;
    const list = document.createElement("div");
    const heading = document.createElement("p");
    heading.textContent = "Loki";
    list.append(heading, ...rows);
    root.append(style, list);
    // Inside a modal dialog, anything outside it cannot be clicked.
    (field.closest("dialog") ?? document.documentElement).append(host);
    // The top layer, above whatever the page stacks.
    if (host.showPopover) {
      host.popover = "manual";
      host.showPopover();
    }
    open = { host, field, since: Date.now() };
  };

  const offer = async (field) => {
    if (open?.field === field || asking === field || !isLoginField(field)) return;
    close();
    asking = field;
    const found = await ask({ type: "suggest" });
    // Focus may have moved while Loki answered.
    if (asking !== field || document.activeElement !== field) return;
    asking = null;
    if (found?.locked) {
      show(field, [row("Loki is locked", "Open Loki to unlock it", () => ask({ type: "unlock" }))]);
    } else if (found?.entries?.length) {
      show(
        field,
        found.entries.map((entry) =>
          row(entry.title, entry.username || "(no username)", () =>
            ask({ type: "choose", id: entry.id }),
          ),
        ),
      );
    }
  };

  const onField = (event) => {
    if (event.isTrusted) offer(event.target);
  };
  window.addEventListener("focusin", onField, true);
  // The field may have had focus before this script ran, or before Escape.
  window.addEventListener("click", onField, true);
  window.addEventListener("focusout", close, true);
  window.addEventListener("resize", close);
  window.addEventListener("scroll", (event) => event.target !== open?.host && close(), true);
  window.addEventListener(
    "keydown",
    (event) => {
      // Typing means the user wants their own text.
      if (event.key !== "Tab" && event.key !== "Shift") close();
    },
    true,
  );
})();
