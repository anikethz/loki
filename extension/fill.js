/**
 * Fills the login fields of the page it is injected into. It never submits.
 *
 * `chrome.scripting.executeScript` sends only this function's source to the
 * page, so it must not use anything declared outside its own body.
 *
 * Returns which fields were filled, or `{ moved: true }` if the page is no
 * longer on the origin the login was matched against.
 */
export function fillLogin(origin, username, password) {
  const result = { username: false, password: false };
  if (window.top !== window || location.origin !== origin) {
    return { ...result, moved: true };
  }

  const visible = (input) => {
    if (input.matches(":disabled") || input.readOnly || input.closest("[inert]")) return false;
    // Both spellings: the option names changed between Chrome versions.
    const shown = input.checkVisibility({
      checkOpacity: true,
      checkVisibilityCSS: true,
      opacityProperty: true,
      visibilityProperty: true,
    });
    if (!shown) return false;
    const box = input.getBoundingClientRect();
    if (box.width < 8 || box.height < 8) return false;
    // Pushed off the top or left of the page, where it cannot be scrolled to.
    if (box.right + window.scrollX <= 0 || box.bottom + window.scrollY <= 0) return false;
    // Clipped away by a collapsed container.
    for (let node = input.parentElement; node; node = node.parentElement) {
      if (node === document.body || node === document.documentElement) break;
      if (window.getComputedStyle(node).overflow === "visible") continue;
      const clip = node.getBoundingClientRect();
      if (clip.width <= 1 || clip.height <= 1) return false;
    }
    return true;
  };

  const tokens = (input) =>
    (input.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/);
  const label = (input) =>
    ["name", "id", "placeholder", "aria-label"]
      .map((attribute) => input.getAttribute(attribute) || "")
      .join(" ");
  const looksLikeLogin = (input) =>
    input.type === "email" ||
    tokens(input).includes("email") ||
    /user|e-?mail|log-?in|identifier|account/i.test(label(input));
  const isOther = (input) =>
    tokens(input).includes("one-time-code") ||
    input.getAttribute("name") === "q" ||
    /search|query|captcha|otp|coupon|promo|newsletter|subscribe/i.test(label(input));

  const form = document.activeElement?.form;
  const within = form?.querySelector("input") ? form : document;
  const inputs = Array.from(within.querySelectorAll("input")).filter(visible);
  const passwords = inputs.filter((input) => input.type === "password");
  const texts = inputs.filter(
    (input) => ["text", "email", "tel"].includes(input.type) && !isOther(input),
  );

  // A saved password never goes into a "new password" field.
  const current = passwords.filter((input) => !tokens(input).includes("new-password"));
  const alone = (input) => passwords.filter((other) => other.form === input.form).length === 1;
  const passwordField =
    current.find((input) => tokens(input).includes("current-password")) ||
    current.find(alone) ||
    current[0];

  const declared = (input) => tokens(input).includes("username");
  let usernameField;
  if (passwordField) {
    const nearby = texts.filter((input) => input.form === passwordField.form);
    const before = nearby.filter(
      (input) =>
        passwordField.compareDocumentPosition(input) & Node.DOCUMENT_POSITION_PRECEDING,
    );
    usernameField =
      nearby.find(declared) ||
      before.filter(looksLikeLogin).pop() ||
      before.pop() ||
      texts.find(declared);
  } else {
    // The first step of a two-step sign-in. A form holding only new-password
    // fields is a sign-up form, so leave it alone.
    const signUp = new Set(passwords.map((input) => input.form).filter(Boolean));
    const candidates = texts.filter((input) => !signUp.has(input.form));
    usernameField =
      candidates.find(declared) ||
      candidates.find((input) => /user|log-?in|identifier|account/i.test(label(input))) ||
      candidates.find(looksLikeLogin);
  }

  // Use the native setter and real events so React, Vue and similar notice.
  const set = (input, value) => {
    input.focus();
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(input, value);
    input.dispatchEvent(new Event("input", { bubbles: true }));
    input.dispatchEvent(new Event("change", { bubbles: true }));
  };

  if (usernameField && username) {
    set(usernameField, username);
    result.username = true;
  }
  if (passwordField && password) {
    set(passwordField, password);
    result.password = true;
  }
  return result;
}
