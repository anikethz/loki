# Plan: "Save this password?"

Status: built, but superseded in part: the question is now asked in the extension popup, not in the app (see README and CONTRACTS). Saving was also made always on, replacing the opt-in and optional permissions described below. Other differences: "Never for this site" shows on update prompts too, and a login with no username is compared with all the site's entries.

## What the user sees

1. In the extension popup they turn on **Offer to save passwords** and accept the browser's permission prompt. It is off by default.
2. They sign in or sign up on a website.
3. The Loki app shows a prompt:
   - new login: "Save login for `example.com` as `alice`?" with **Save**, **Not now**, **Never for this site**
   - changed password: "Update the password for *entry title*?" with **Update**, **Save as new**, **Not now**
4. If the login is already saved with the same password, nothing appears.

## Why the prompt is in the app, not on the page

A banner injected into the page can be covered, imitated or clickjacked by that page. The app's approval prompt cannot, and it already delays its Allow button and ignores the keyboard. It also means the extension never has to keep a captured password while it waits for an answer.

The cost: the app window takes focus just after sign-in.

## Flow

```
content script -> service worker -> loki-bridge -> app -> prompt -> vault
   (captures)      (adds token, URL)   (forwards)    (decides)
```

## Protocol

One new request in `protocol.rs`:

```json
{"type":"browser_save","token":"...","url":"https://...","username":"...","password":"..."}
```

Replies: `ok` (saved, updated or already there), or `error` with `denied`, `timed_out`, `locked`, `not_paired` or `invalid`.

## App rules

- Check the pairing token first, as `browser_fill` does.
- Find entries with `matching::matches(url, saved)` and the same username.
  - Same password: reply `ok`, no prompt.
  - Different password: offer to update. With several matches, let the user pick.
  - No match: offer to create. Title is the host, URL is the page's origin, access is always **Ask every time**.
- Apply the existing limits: `check_fields`, `refuse_password_in`, `check_room`, `count_new_entry`.
- Update through `if_unchanged`, as other updates do.
- At most one save prompt at a time. Further ones are refused.
- Save prompts must not count towards the refusal limit in `session.rs`, and approving one must not reset it. Otherwise ten dismissed save prompts within a minute would block agent prompts.
- While locked, reply `locked` without raising the window.
- **Never for this site** is stored in a new `Settings` field. It is written only by the app UI, so the rule that no socket message changes settings still holds. Settings gets a list where sites can be removed.

## Extension rules

**Permission.** Add `optional_host_permissions` for `http://*/*` and `https://*/*`. Register the capture script with `chrome.scripting.registerContentScripts` only after the user grants it, and unregister it when they turn the feature off.

**Capture** (`capture.js`, top frame only):
- Trigger on form submit, and on Enter or a button click for pages that sign in without submitting a form.
- Only if the user typed in or Loki filled the password field. Ignore events where `isTrusted` is false.
- Sign-up and change-password forms: take the `new-password` value, and require the confirmation field to match.
- Two-step sign-in: remember the username from the first step, per tab, in `chrome.storage.session`. Never store a password.

**Service worker:**
- Take the URL from `sender.url`, never from the message body.
- Use a `connectNative` port, as pairing does, so the worker stays alive during the prompt.
- Accept `pair` and `pair_state` messages only from the popup. Today any sender in the extension is accepted, which matters once content scripts exist.
- Keep the pairing token out of reach of content scripts with `chrome.storage.local.setAccessLevel`. Confirm the minimum browser version that supports this for `local`.
- If the save fails, show a badge on the icon, and explain in the popup.

## Steps

| # | Step | Files |
|---|---|---|
| 1 | Request type, setting for ignored sites | `protocol.rs`, `model.rs` |
| 2 | Save logic and its tests | `service/handler.rs`, `session.rs`, `service/tests.rs` |
| 3 | Forward the new request | `loki-bridge/src/native.rs` |
| 4 | Prompt and Settings list | `ui/prompt.rs`, `ui/settings.rs` |
| 5 | **Save login from this page** button in the popup | `extension/popup.*` |
| 6 | Automatic capture and the opt-in switch | `extension/capture.js`, `background.js`, `manifest.json` |
| 7 | Browser tests and docs | `tests/autofill`, `extension/test.mjs`, `README.md`, `CONTRACTS.md` |

Steps 1 to 5 are useful without the rest: the button reads the filled-in fields using the existing `activeTab` permission. The user has to click it before submitting.

## Tests

- No prompt for an unchanged login; nothing written on deny, timeout, lock or disconnect.
- A wrong token saves nothing and raises no prompt.
- Dismissed save prompts do not block agent prompts.
- Capture ignores scripted submits and mismatched confirmation fields.
- Capture works on a normal form, a script-driven sign-in, a sign-up form and a two-step sign-in.
- `test.mjs` currently asserts there are no `content_scripts` or `host_permissions`. Keep that, and assert the optional permissions.

## Risks

- **Broader access.** With the feature on, the browser says the extension can read and change data on all sites.
- **Failed sign-ins.** Loki cannot reliably tell whether a password was accepted, so it may offer to save a wrong one.
- **Overwrites.** Entries have no password history. Only `vault.loki.bak` holds the previous value, until the next save. **Save as new** is the safe choice when unsure.
- **Hostile pages.** A page can read what is typed into it anyway. It could try to trigger a prompt for its own site, which the checks above limit and the user can refuse.
