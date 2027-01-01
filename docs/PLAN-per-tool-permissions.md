# Plan: per-entry, per-tool permissions

## Problem

An entry has one setting, `access`. "Allow without asking" covers only
`get_password` and `copy_password`. `run_with_secret`, `update_entry` and
`delete_entry` always prompt (`policy::needs_approval`), which reads as a bug.

## Behaviour

Each entry has its own Ask / Allow choice for each MCP tool that acts on one
entry:

| Tool | Default |
|---|---|
| `get_password` | Ask |
| `copy_password` | Ask |
| `run_with_secret` | Ask |
| `update_entry` | Ask |
| `delete_entry` | Ask |

Not configurable: `vault_status`, `search_entries` and `get_entry` never release
a password or notes, and `search_entries` already returns what `get_entry` does.
`create_entry` has no entry to hold a setting.

## Rules that stay

- Only the desktop app changes permissions. No protocol message can.
- Entries made by a client or saved from the browser ask for everything.
- A client's update keeps the entry's permissions.
- An update that would put the current password in a readable field still
  prompts, even when updates are allowed. Refusing without a prompt would tell
  the client whether a guess was right.
- A locked vault releases nothing, and every use is in the activity log.

## Existing vaults

The stored `access` value becomes an object with one key per tool. The old
string is still read: `"allow"` means allow `get_password` and `copy_password`
only, and `"ask"` means ask for everything. No permission widens on upgrade.

An older build cannot open a vault once it has been saved with the new form.

## Work

1. `loki-core`: `Permissions` and `Tool` in `model.rs`; `policy.rs` takes them.
2. `loki-app` service: prompt for run, update and delete only when set to Ask.
3. `loki-app` UI: a row per tool in the editor, with warnings; the list badge.
4. `loki-bridge`: tool descriptions no longer say "always asks".
5. Tests, `README.md`, `docs/CONTRACTS.md`.

## Risks shown to the user

- Allowing `run_with_secret` lets a client run any program with the password,
  so it can obtain the password, whatever `get_password` is set to.
- Allowing `update_entry` lets a client change the password or add a web
  address that autofill will then offer the login on.
- Allowing `delete_entry` lets a client remove the entry.
