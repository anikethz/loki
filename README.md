<p align="center">
  <img src="Loki-logo.png" alt="Loki password manager" width="260">
</p>

<p align="center"><b>The agent-native password manager for Windows, Linux and macOS.</b></p>

> [!WARNING]
> Loki is new and has not been independently audited. Keep another copy of anything you store in it until you trust it.

## About

Loki is an **agent-native password manager for Windows, Linux and macOS**. It is built for AI agents to work with: they find and use your logins over MCP, and you decide for each password whether they must ask first. It is written in Rust, keeps everything in one encrypted file on your machine, and also fills and saves logins in Chromium browsers.

![Loki's entry list](assets/screenshot.png)

## Features

- One encrypted file on your machine. No account, server or telemetry.
- Desktop app for Windows, Linux and macOS, with a tray icon and a resource saver mode.
- MCP server, so AI agents can find and use logins. **You decide per password whether they must ask.**
- `run_with_secret`: an agent can use a password, for example to open an encrypted PDF, without seeing it.
- Autofill for Chrome, Edge, Brave and Chromium. Click a login field and pick a login.
- "Save this password?" when you sign in or sign up.
- Password generator, clipboard clearing after 30 seconds and auto-lock after 10 idle minutes.

## Quick start

You need [Rust](https://rustup.rs) (stable).

**Windows:** also install the Visual Studio Build Tools with the "Desktop development with C++" workload.

**macOS:** also run `xcode-select --install`.

**Linux** (Debian or Ubuntu):

```sh
sudo apt-get install pkg-config libgl1-mesa-dev libegl1-mesa-dev libwayland-dev \
  libxkbcommon-dev libx11-dev libxcursor-dev libxi-dev libxrandr-dev libxcb1-dev
```

Then, in the project folder:

```sh
cargo build --release
```

This produces two programs in `target/release`. Keep them in the same folder:

| Program | What it is |
|---|---|
| `loki` | The desktop app. Run this first and create your vault. |
| `loki-bridge` | The connection for AI agents and browsers. You don't run it yourself. |

The master password needs at least 8 characters. **If you forget it, the vault cannot be recovered.**

The vault is stored here:

| System | Location |
|---|---|
| Windows | `%LOCALAPPDATA%\loki\vault.loki` |
| Linux | `~/.local/share/loki/vault.loki` |
| macOS | `~/Library/Application Support/loki/vault.loki` |

## Connect an AI agent

Add Loki to your MCP client, using the full path to `loki-bridge`:

```json
{
  "mcpServers": {
    "loki": {
      "command": "/full/path/to/loki-bridge",
      "args": ["mcp"]
    }
  }
}
```

On Windows, write the path like `C:\\path\\to\\loki-bridge.exe`. In Claude Code:

```sh
claude mcp add loki -- /full/path/to/loki-bridge mcp
```

The bridge starts the app if it isn't running. You unlock the vault in the app; an agent cannot.

To limit misuse, agents can create at most 20 entries a minute and 200 an hour, cannot grow the entries past about 8 MB, and new prompts are refused for a while after many are denied or abandoned.

### Tools

| Tool | Approval |
|---|---|
| `vault_status`, `search_entries`, `get_entry` | None. Passwords and notes are never returned. |
| `get_password`, `copy_password`, `run_with_secret`, `update_entry`, `delete_entry` | Asks, unless the entry allows that tool |
| `create_entry` | None. New entries ask for everything. |

Each entry has its own **Ask** (the default) or **Allow** setting for each of those five tools. Only the desktop app can change them. An update that would put the password in a readable field asks even when updates are allowed.

Entries that were set to "Allow without asking" by an earlier version allow `get_password` and `copy_password` only. Once Loki saves a vault with per-tool settings, earlier versions cannot open it.

![An approval prompt](assets/screenshot-prompt.png)

### Using a password without showing it to the agent

Ask your agent to decrypt a PDF with a password stored in Loki. It calls `run_with_secret` with:

```json
{
  "id": "<entry id>",
  "program": "qpdf",
  "args": ["--password-file=-", "--decrypt", "statement.pdf", "statement-open.pdf"],
  "cwd": "/folder/with/the/pdf"
}
```

Unless the entry allows `run_with_secret`, you see the exact program and arguments and approve them. Loki sends the password to the program's standard input, and the agent gets the exit code and output. `qpdf` is not included.

- Only programs that read a password from standard input work. Scripts are refused; on Windows only `.exe` files run.
- Network and device paths are refused.
- If the password appears in the output, all output is withheld.
- Programs run with a reduced set of environment variables. For example, proxy settings, `SSH_AUTH_SOCK` and `GNUPGHOME` are not passed on.

## Browser autofill

1. In the app, open **Settings** and choose **Install browser integration**. If you later move the programs, do it again.
2. Open `chrome://extensions` (or `edge://extensions`, `brave://extensions`), turn on **Developer mode**, choose **Load unpacked** and select the `extension` folder.
3. In Loki's Settings choose **Pair a browser** to get a 6-digit code. Within two minutes, open the extension, type the code, click **Pair** and approve the prompt in Loki. Each code works for one attempt.
4. On a login page, click the username or password field and pick a login. You can also click the Loki icon or press `Alt+Shift+L`.

Loki matches the page against the URLs saved in your entries. It never fills without a click from you, never submits the form, and does not fill login forms inside frames.

To do this the extension can read and change data on all websites.

To remove the registration, run `loki-bridge install-browser --uninstall`.

### Saving passwords

When you sign in or sign up, the extension asks whether to save the login; the Loki app shows nothing. If its popup does not open, click the Loki icon, which shows a `?`. The question is dropped after three minutes. If it misses one, the popup has **Save login from this page**, which reads what you have typed.

Either way, nothing is saved until you answer. A changed password can update the entry or be saved as a new one. Updating replaces the old password: only `vault.loki.bak` keeps it, until the next save. **Never for this site** can be undone from the popup while on that site.

Loki cannot tell whether a sign-in succeeded, so check the password was right before saving. Logins inside frames are not offered.

## Resource saver

Minimise the window, or choose **Hide to tray**. The window and its graphics resources are destroyed while the vault stays available. Auto-lock still applies, and tools an entry allows are answered without a window. Closing the window instead locks the vault and quits.

Measured on one Windows 11 machine with an NVIDIA GTX 1050, release build:

| Measure | Result |
|---|---|
| CPU while hidden | 0 to 16 ms of CPU time per 30 seconds |
| Private memory while visible | 80 to 92 MB |
| Private memory while hidden | 75 to 87 MB |
| Window back after waking | about 100 ms, occasionally 1 to 4 seconds |
| "Allow" request answered while hidden | about 1 ms |
| `loki-bridge` private memory, idle | about 2 MB |

The graphics driver stays loaded while the app runs, which is why hiding saves little memory.

## Security

| Step | Algorithm |
|---|---|
| Master password to key | Argon2id: 256 MiB, 3 passes, 4 lanes, random 16-byte salt |
| Vault key | Random 256-bit key, wrapped with XChaCha20-Poly1305 |
| Vault contents | XChaCha20-Poly1305 with a new 192-bit nonce on every save |

Everything except the file header is encrypted, including titles, usernames, URLs and notes. The header is authenticated. Saves are atomic, and the previous version is kept as `vault.loki.bak`.

### What Loki does not protect against

- **Malware running as you.** This includes anything that can read the browser pairing token from your browser profile, which allows autofill requests without a prompt.
- **What an agent receives.** A password returned over MCP enters the AI's context and may reach its provider.
- **A stolen pairing token can change logins.** Saving from the browser needs no approval in the app, so whoever holds the token can add entries or replace passwords, up to 20 a minute and 200 an hour.
- **Tools an entry allows.** Any program under your account can use them on that entry while the vault is unlocked. Allowing `run_with_secret` is as good as allowing the password to be read, and allowing `update_entry` lets a program add a web address that autofill will then offer the login on. Client names in prompts are self-reported and cannot be verified.
- **Copying for an agent that has a shell** is the same as showing it, because it can read the clipboard.
- **The commands you approve or allow.** A program can send the password elsewhere, or disguise it in its output (for example with base64). Each run also reveals whether output was withheld and the exit code. Interpreters such as `python script.py`, or libraries placed in the working folder, can capture the password.
- **Decrypted files** stay on disk until you delete them.
- **Memory.** Keys are wiped where possible, but some copies of secrets can remain.
- **Old copies of the vault**, such as sync history, still open with the old master password.
- **A program that blocks pairing.** One that keeps sending wrong codes can use up each new code. It cannot pair this way.

## How it works

```mermaid
flowchart LR
  A[AI agent] -- MCP over stdio --> B[loki-bridge]
  E[Browser extension] -- native messaging --> B
  B -- local socket or named pipe --> L[loki app]
  L --> V[(Encrypted vault)]
  U[You] -- unlock and approve --> L
```

Only the app decrypts the vault and applies the rules. The bridge holds no keys. No message on the socket can unlock the vault, answer a prompt or change an entry's access setting.

| Folder | Contents |
|---|---|
| `crates/loki-core` | Vault, encryption, URL matching, generator, messages |
| `crates/loki-app` | Desktop app and socket service |
| `crates/loki-bridge` | MCP server, browser host, registration |
| `extension` | Chromium extension |

## Development

```sh
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
node --test extension/test.mjs
```

The browser tests in `tests/autofill` need Node.js and Playwright's Chromium:

```sh
cargo build -p loki-bridge -p loki-app --examples --bins
cd tests/autofill && npm install && npm test
```

Set `LOKI_DATA_DIR` to an absolute path to run the app against a separate vault.

## Limits of this version

- Linux and macOS code has only been type-checked from Windows. It has never been built into a program or run there.
- No sync, mobile apps, Firefox or Safari support, one-time codes, passkeys, import or signed installers.
- The built-in fonts lack Chinese, Japanese, Korean and some other scripts; such text shows as boxes.
- On some Linux setups minimising is not detected; use **Hide to tray**.
- Brave's browser registration location is not officially documented and is untested.

## License

[MIT](LICENSE)
