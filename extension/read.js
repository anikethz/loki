// Reads the login typed into a page. Injected both by the popup's Save button
// and ahead of capture.js, so it is a plain script that defines one global.

/**
 * Returns `{ username, password }` from the fields in `scope`, or `null` if
 * there is no one password to save. Fields in `masked` count as password fields
 * even if a "show password" button has since turned them into text.
 */
globalThis.lokiReadLogin = (scope = document, masked = new WeakSet()) => {
  const tokens = (input) =>
    (input.getAttribute("autocomplete") || "").toLowerCase().split(/\s+/);
  const isPassword = (input) =>
    input.type === "password" ||
    masked.has(input) ||
    tokens(input).some((token) => token.endsWith("-password"));
  const shown = (input) => input.getClientRects().length > 0;
  // Often masked like passwords, but never to be kept.
  const isCode = (input) =>
    tokens(input).some((token) => token === "one-time-code" || token === "cc-csc") ||
    /cvv|cvc|otp|one.?time/i.test(`${input.getAttribute("name")} ${input.id}`);

  const inputs = Array.from(scope.querySelectorAll("input"));
  const passwords = inputs.filter(
    (input) => isPassword(input) && !isCode(input) && input.value && shown(input),
  );
  if (passwords.length === 0) return null;

  // Sign-up and change-password forms: take the new one, confirmed.
  const fresh = passwords.filter((input) => tokens(input).includes("new-password"));
  let chosen;
  if (fresh.length > 0) {
    if (fresh.some((input) => input.value !== fresh[0].value)) return null;
    chosen = fresh[0];
  } else if (passwords.length === 1) {
    chosen = passwords[0];
  } else {
    // Unmarked: "password, repeat it" or "current, new, repeat it".
    const [first, second] = passwords.slice(-2);
    if (passwords.length > 3 || first.value !== second.value) return null;
    chosen = second;
  }

  const texts = inputs.filter(
    (input) => !isPassword(input) && ["text", "email", "tel"].includes(input.type) && input.value,
  );
  // A declared username may be hidden, as on the second step of a sign-in.
  const declared = texts.find((input) => tokens(input).includes("username"));
  const before = texts.filter(
    (input) =>
      shown(input) &&
      passwords[0].compareDocumentPosition(input) & Node.DOCUMENT_POSITION_PRECEDING,
  );
  const usernameField = declared || before.pop();
  return { username: usernameField ? usernameField.value.trim() : "", password: chosen.value };
};
