# Contracts for builders

The behaviour to build is in the approved plan:
`C:\Users\Seraph\.claude\plans\need-to-create-an-fizzy-puffin-of-ecadb413-35c7-4bae-b82d-e54ea8361147.md`

## Ownership

| Agent | Writes only |
|---|---|
| Vault builder | `crates/loki-core/src/{vault,generator,matching}.rs`, new private modules beside them, `crates/loki-core/tests/` only if the tester has not claimed the file name (prefix yours `vault_`) |
| Service builder | `crates/loki-app/src/service/`, `crates/loki-bridge/src/` |
| UI builder | `crates/loki-app/src/ui/`, `crates/loki-app/build.rs`, `assets/`, `extension/icons/` |
| Extension builder | `extension/` except `extension/icons/` |
| Tester | `crates/*/tests/`, `crates/loki-app/examples/`, `tests/` |
| Lead | everything else, including `session.rs`, `clipboard.rs`, `main.rs`, `lib.rs`, `model.rs`, `protocol.rs`, `paths.rs`, `ipc.rs`, `policy.rs` and the manifests |

Need a change outside your paths? Say what and why in your final report, or send
it to the lead. Do not make it yourself.

## Shared working folder

All agents work in one folder at the same time.

- Set `CARGO_TARGET_DIR=target/agents/<your-role>` so builds don't block each other.
- A compile error in a file you don't own is probably another agent mid-edit.
  Wait and retry; never "fix" it.
- Format only your own files: `rustfmt --edition 2024 <files>`. Not `cargo fmt`.
- A missing dependency may be added with `cargo add -p <your crate> <name>`.
  Don't hand-edit any `Cargo.toml`.
- No `git commit`, `git push` or remotes. The repository stays local and uncommitted.
- Never touch a real vault: run everything with `LOKI_DATA_DIR` set to a new
  temporary directory.
- Stop only processes you started, by their process id.

## Security rules

- Only the UI calls `Session::resolve`, `create` and `unlock`. No socket message
  may reach them or change settings or an entry's permissions.
- Passwords travel as `Secret`. Never log them, never put them in an error
  message, never format a request or response that holds one.
- Release builds contain no auto-approve switch or test backdoor. Tests drive
  approvals by holding the `Session` themselves and calling `resolve`.

## Browser pairing (added after the plan)

A fill returns a password without a prompt, so the browser must prove the user
approved it, or any local program could pose as the browser and read `Ask`
entries.

1. In Loki's Settings the user chooses "Pair a browser", which shows a 6-digit
   code (`Session::open_pairing_window`, `pairing_code`). The user types it into
   the extension popup, which sends `browser_pair` with `name` and `code`. The
   app checks it with `Session::redeem_pairing_code` (one attempt per code, right
   or wrong) and then shows an approval prompt. Refusals use `invalid` with a
   message telling the user what to do.
2. On approval the app returns a random 256-bit token and stores only its
   SHA-256 in `Settings::paired_browsers`.
3. `browser_logins` and `browser_fill` must carry the token; otherwise the reply
   is `not_paired`. Compare hashes in constant time.
4. The user can remove paired browsers in Settings.

## Native messaging (extension to `loki-bridge`)

Host name `com.loki.bridge`; extension ID `iiehhgdhbjfkifincifijdofgpinpmke`,
fixed by this `manifest.json` value:

```
"key": "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAskKUduJ5wRBAiy2Wt4+/4qRL8CwcledtjzS9brvUoTsqKX7uiC/paAyO7l5tmTB1Kd50ValyRFIkRkTX4VhTKwtTz87m7/Ccqf4sU0KPzjmerbmy5KVDMSDwXlSEoAipWjiFL4Fgq7ZX4TG16VGFAbZjGz3b/2n9kPiUjUNlOYtT7ywIUvtrtySQINcIUMFYIJN7o61RSfSvMzjq5fyTEjsQiDEu9OkFBi08PB88p6R5DZ8R6XRuTs1+vy1eGlliizu851qKB5uaU167YIldHqMtOLPRrbG4F9s7JaXnuBPOTUnD+e0JEPS22wJT1l9Ab2CScIjWGNuBByJecgHFdwIDAQAB"
```

The browser starts `loki-bridge` with `chrome-extension://<id>/` as an argument.
Messages are the JSON of `Request` and `Response` in
`crates/loki-core/src/protocol.rs`, one response per request. The host sends
`hello` to the app itself and forwards only these types:

| Request | Success reply |
|---|---|
| `{"type":"status"}` | `{"type":"status","locked":false,"vault_exists":true,"entry_count":3}` |
| `{"type":"show_window"}` | `{"type":"ok"}` |
| `{"type":"browser_pair","name":"Chrome","code":"123456"}` | `{"type":"paired","token":"..."}` |
| `{"type":"browser_logins","token":"...","url":"https://..."}` | `{"type":"entries","entries":[{"id","title","username","urls","tags","access"}]}` |
| `{"type":"browser_fill","token":"...","id":"...","url":"https://..."}` | `{"type":"fill","username":"...","password":"..."}` |
| `{"type":"browser_check","token":"...","url":"https://...","username":"...","password":"..."}` | `{"type":"save_state","save":true,"existing":[...]}` |
| `{"type":"browser_save",...same,"update":"<id, or omitted>"}` | `{"type":"ok"}` |

`access` holds `"ask"` or `"allow"` for each of `get_password`, `copy_password`,
`run_with_secret`, `update_entry` and `delete_entry`.

Errors are `{"type":"error","code":"...","message":"..."}`, with code `locked`,
`denied`, `timed_out`, `not_found`, `not_paired`, `invalid`, `changed_on_disk`
or `internal`. `browser_fill` must re-check that the entry matches `url`.
`browser_save` is sent only after the user answers the extension's popup; the
app shows no prompt. It requires the token, limits how many changes it accepts,
and replaces a password only in an entry for that site and username.

Taking focus from the browser closes the extension popup, so pairing runs in the
service worker, which stores the token in `chrome.storage.local`. Use a
`connectNative` port there so the worker stays alive while the prompt is open.
