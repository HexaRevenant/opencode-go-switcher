# Per-device OpenCode Go receiver

The receiver protocol has two implementations. The Rust local receiver in
`src/receiver.rs` runs inside the controller for local updates and never
invokes Python. The stdlib-only Python 3 `receiver.py` is the remote payload
sent over SSH stdin and the conformance reference for the same protocol.

Both update the stored OpenCode Go credential on one device for the existing
Pi, Gentle Shell, Hermes, OpenCode, and Rune clients under a supplied home and
emit the same fixed JSON report, exit codes, and per-client reasons. The
shared report keeps six client fields for schema compatibility; Token Bar is a
Linux-only GNOME Shell client and is not applicable on Windows. The Rust
implementation runs local updates on POSIX (Linux controller) and on the
current Windows user profile; remote targets keep using `receiver.py` on their
own Python runtime (including the Windows `USERPROFILE` home). Rune updates go
through the registered, authenticated default local Rune service under the
same home state policy.

## Quick path (remote payload / reference CLI)

```sh
printf '%s\n' '<selected-opencode-go-token>' | python3 receiver.py
```

The CLI takes **no arguments** and reads exactly one token from **stdin** (one
safe ASCII token line, optional trailing `\n` or `\r\n`, 1–512 characters from
`A-Z a-z 0-9 . _ ~ + / : @ = -`). It never accepts a token from argv or
environment variables, and never prints the token. It emits one fixed JSON line
on stdout and nothing on stderr.

```json
{"schema":"opencode-go-switcher.receiver.v3","ok":true,"result":"updated","exit_code":0,"clients":{"pi":{"status":"updated","reason":"updated"},"gentle_shell":{"status":"skipped","reason":"profile_missing"},"hermes":{"status":"updated","reason":"updated"},"token_bar":{"status":"updated","reason":"updated"},"opencode":{"status":"updated","reason":"updated"},"rune":{"status":"skipped","reason":"profile_missing"}}}
```

| Exit | `result` | Meaning |
|------|----------|---------|
| `0` | `updated` | At least one existing client updated, no client failed. Missing profiles/registration are reported as skipped by the receiver; full Linux/POSIX device/fleet success still requires all six clients updated, while the Windows local desktop edition treats Token Bar as not applicable and completes when receiver result is `updated`. |
| `1` | `failed` | No client was updated and at least one existing profile/service update failed validation or writing. |
| `2` | `invalid_input` | Bad token input or any argv was supplied; nothing was attempted (all six clients `skipped`/`not_attempted`). |
| `3` | `no_profiles` | No supported existing profiles were found; nothing was written. |
| `4` | `partial` | At least one client was updated and at least one failed; failed clients were left untouched. |

Per-client `status` is `updated`, `skipped`, or `failed`; `reason` is a fixed
code such as `updated`, `shared_with_pi`, `profile_missing`,
`linked_to_missing_pi`, `shared_profile_failed`, `corrupt_json`, `corrupt_env`,
`ambiguous_env_key`, `symlink_refused`, `unsupported_custom_home`,
`config_invalid`, `not_regular_file`, `file_too_large`, `not_attempted`,
`internal_error`, or the Rune adapter reasons below. Malformed or incompatible
Token Bar/OpenCode JSON is reported as `corrupt_json` and left untouched. The
JSON never contains paths, tokens, exception text, or unbounded input.

## Rust local receiver

The Cargo library crate exposes the local receiver for the desktop controller
and future SSH dispatcher:

```rust
use opencode_go_switcher::receiver::{apply, valid_token, Report, ReportResult};

let report: Report = apply(home, token);
if report.is_consistent() && report.result == ReportResult::Updated {
    // receiver updated at least one existing client (all six for full Linux/POSIX success;
    // on the Windows local edition Token Bar is not applicable)
}
```

| API | Contract |
|-----|----------|
| `apply(home: &Path, token: &str) -> Report` | Validates `token` once, updates existing Pi, Gentle Shell, Hermes, Token Bar (Linux-only), OpenCode, and Rune clients under `home`, and returns the fixed typed report. Rejected input and per-client failures never raise and never echo tokens, paths, or raw error text. On Windows, Hermes resolves non-empty `HERMES_HOME`, then `%LOCALAPPDATA%\hermes` (`AppData\Local\hermes`), then `.hermes`; POSIX keeps `~/.hermes`. Rune is updated once in the valid path via its registered authenticated service; a synthetic home keeps Rune state isolated, while the process home honors an absolute `XDG_STATE_HOME` and refuses unsupported overrides. |
| `apply_current_user(token: &str) -> Report` (Windows) | Local Windows entry point. Resolves the real current user profile directory from the current process token (never a foreign `HOME`/`USERPROFILE` override), validates local path safety before profile IO, then updates the same clients under that profile with Windows Hermes resolution (`HERMES_HOME`, then `AppData\Local\hermes`, then `.hermes`). Uses the same six-field schema, partial status, token validation, and Rune process-home/XDG rules. |
| `current_user_profile_dir() -> Option<PathBuf>` (Windows) | Returns the current process token's real user profile directory for callers that need the same resolved profile path. |
| `apply_rune(home: &Path, token: &str) -> ClientReport` | Native Rune adapter for the registered authenticated default local Rune service (no subprocesses, environment secrets, or loopback fallback). Returns `skipped`/`profile_missing` when no registration exists or a fixed failure reason; a process-home call honors `XDG_STATE_HOME` (validated as a local absolute path on Windows). |
| `valid_token(token: &str) -> bool` | Exact ASCII token format: 1–512 bytes from `A-Z a-z 0-9 . _ ~ + / : @ = -`. |
| `Report`, `Clients`, `ClientReport` | Serde typed report with `schema` (`opencode-go-switcher.receiver.v3`), `ok`, `result`, `exit_code`, and `clients` (`pi`, `gentle_shell`, `hermes`, `token_bar`, `opencode`, `rune`). `#[serde(deny_unknown_fields)]` rejects extra fields, receiver v2/v1 schemas, omitted/extra clients, unknown values, and Rune-only reasons in the five legacy fields. The `rune` field accepts only its own fixed reasons. |
| `Schema`, `ReportResult`, `Status`, `Reason` | Typed enums for strict parsing by the fleet/SSH layer: fixed schema, results, statuses, and every per-client reason code listed below. Unknown values fail deserialization. |
| `Report::is_consistent()` | Checks `ok`, `exit_code`, per-client status/reason consistency, and the result/status relation for strict dispatch parsing. `ReportResult::exit_code()` returns the protocol exit code `0`–`4`. |
| Constants | `SCHEMA`, `MAX_TOKEN_BYTES`, `MAX_FILE_BYTES`, `PROVIDER_ID`, `HERMES_ENV_KEY`, `TOKEN_BAR_KEY`. |

### Remote payload vs Rust local

| Use | Implementation | Notes |
|-----|----------------|-------|
| Local controller (Legion) | Rust `receiver::apply` | In-process POSIX local update; no Python on the controller; same report protocol. |
| Local Windows PC | Rust `receiver::apply_current_user` | In-process Windows local update of the current user profile; no fleet, SSH, embedded Python, or Python runtime required; same report protocol. Other Windows devices remain remote `receiver.py` targets. |
| Remote SSH targets | Embedded `receiver.py` on stdin | Self-contained remote Python payload (receiver v3); strict SSH dispatch sends the token line plus this payload. Also the conformance reference for the Rust implementation. |

The Cargo package uses `serde` with derive, `serde_json` with `preserve_order`,
`zeroize`, `tempfile`, and `wait-timeout` for future SSH dispatch. Its default
`desktop` feature adds `gtk =0.18.2` and `secret-service =6.0.0` with
`crypto-rust`; receiver tests run with `--no-default-features` so those desktop
crates are not built.

## Profiles and credential precedence

| Client | Existing profile marker | Receiver target | Precedence verified against installed source/docs |
|--------|------------------------|-----------------|---------------------------------------------------|
| Pi | `~/.pi/agent` directory | `~/.pi/agent/auth.json` entry `opencode-go` = `{"type":"api_key","key":"<token>"}` | Pi resolves runtime `--api-key`, then stored `auth.json`, then `models.json` `apiKey`, then environment (`OPENCODE_API_KEY`). Stored credentials take precedence over env and `models.json`. |
| Gentle Shell | `~/.gentle-shell/agent` directory, or a shared Pi profile | `~/.gentle-shell/agent/auth.json`, same `opencode-go` entry | Gentle Shell's isolated home is `~/.gentle-shell/agent`; `--link` reuses Pi's `~/.pi/agent`. If `~/.gentle-shell/config.json` persists `{"home":"link"}`, or the Gentle Shell profile path is a symlink alias of the safe Pi profile, the receiver updates Pi once and reports Gentle Shell as `shared_with_pi`. |
| Hermes | POSIX: `~/.hermes` directory. Windows: non-empty `HERMES_HOME` if set (used only as given, no fallback), else `%LOCALAPPDATA%\hermes` (profile `AppData\Local\hermes`) when it is an existing directory, else `%USERPROFILE%\.hermes` when it is an existing directory, else skipped `profile_missing` | `<profile>/.env` line `OPENCODE_GO_API_KEY=<token>` (`~/.hermes/.env` on POSIX; `AppData\Local\hermes\.env` on Windows when both Windows defaults exist) | Hermes reads `OPENCODE_GO_API_KEY` for provider `opencode-go` from its profile `.env`, preferring the `.env` value over a stale shell export. On Windows a missing `HERMES_HOME` directory skips Hermes, while an unsafe/reparse/non-directory path fails with the existing reason and never falls back. |
| Token Bar | Linux-only GNOME Shell client: `~/.config/token-bar` directory | `~/.config/token-bar/credentials.json` top-level `opencodeGoKey` string | Token Bar reads its OpenCode Go key from `opencodeGoKey` alongside unrelated preferences. Other top-level fields and nested values are preserved; an existing non-string `opencodeGoKey` is refused as `corrupt_json`. On Windows Token Bar is marked not applicable in the desktop window (it never blocks Complete) and the shared report keeps its `token_bar` field for schema compatibility. |
| OpenCode | `~/.local/share/opencode` directory | `~/.local/share/opencode/auth.json` entry `opencode-go` = `{"type":"api","key":"<token>"}` | OpenCode 1.19.6 uses `type: "api"` for provider `opencode-go`, not Pi's `api_key`. Other providers, fields, and compatible credential metadata are preserved; an existing OAuth, Pi-style, or malformed `opencode-go` entry is refused as `corrupt_json` and left untouched. |
| Rune | Registered authenticated default local Rune service (`service.json` under `~/.local/state/opencode` or absolute `$XDG_STATE_HOME/opencode` for the process default) | Rune's own storage under service control, selected via the `opencode-go` integration and credential ID `cred_ogs_` + SHA-256 of `opencode-go-switcher:rune:v1\0` + token | Rune requires its installed, registered, authenticated default local service; this client does not edit Rune SQLite storage, list secrets, or replace credentials. It creates or activates only the deterministically identified OpenCode Go credential, preserves unrelated Rune credentials, and reports `skipped`/`profile_missing` when no registration exists. Registered credentials remain retained by Rune; a successful status means the selected credential changed, not that a live subscription/provider request was validated. |

For the Windows Rust local receiver, the same profile directories live under
the real current user profile resolved from the process token; the Python
remote payload on Windows still resolves its `USERPROFILE` home. Windows Hermes
resolution in both receivers honors a set, non-empty `HERMES_HOME` only (never
falling back), otherwise prefers the existing profile
`AppData\Local\hermes` directory, otherwise falls back to an existing
`.hermes` directory, otherwise skips Hermes as `profile_missing`. UNC or
network-share paths, device namespace paths, non-fixed drives, relative paths,
and reparse points (junctions/symlinks) are refused before profile IO,
including explicit Hermes override paths, the Rune registration path, and an
absolute `XDG_STATE_HOME` override. The exact Gentle Shell shared-Pi alias
remains supported only when its reparse target resolves lexically to the
already verified safe Pi profile path.

The receiver updates only these OpenCode Go credentials. It does not edit Pi,
Gentle Shell, Hermes, Token Bar preference values other than `opencodeGoKey`,
OpenCode provider selection or other providers, Rune SQLite storage or other
Rune credentials, or OpenCode Zen
(`opencode` / `opencode-zen`, `OPENCODE_API_KEY` / `OPENCODE_ZEN_API_KEY`).
Existing unrelated keys, comments, line endings, BOMs, nested preferences, and
provider entries/metadata are preserved. Missing profile directories are never
created; if an existing profile directory lacks its credential file, the file
is created privately. POSIX writes use mode `0600`; the Windows Rust receiver
creates the file with a protected private ACL owned by the current user,
whereas the Python remote payload on Windows uses `mkstemp`/`os.replace` with
best-effort `0600` and does not set or verify a Windows ACL.

## Safety and limitations

- **Validate before writing.** Existing Pi/Gentle Shell JSON must be a valid
  object with valid credential shapes and no duplicate keys; Hermes `.env` must
  be UTF-8 without NULs, lone CRs, unclosed quotes, or duplicate/ambiguous
  target-key lines. Token Bar must be a valid JSON object with a string
  `opencodeGoKey` if present; OpenCode must be a valid JSON object and any
  existing `opencode-go` entry must be compatible `type: "api"` with a string
  key (OAuth or malformed entries are refused). Corrupt or ambiguous inputs are
  refused and left untouched.
- **No symlink or reparse redirection.** Symlinked profile directories,
  intermediate parents (`~/.config`, `~/.local`, `share`, leaf profile
  directories), or credential files are refused (`symlink_refused`), including
  Windows reparse points/junctions and remote/device path forms, except a
  Gentle Shell alias resolving exactly to the safe Pi profile, which is treated
  as shared without writing through the link.
- **Atomic private writes.** POSIX writes (Rust and Python) use a same-directory
  temporary file, `0600` permissions, fsync, and replacement; failed writes
  clean up their temporary file. Permissions of an existing target are
  restricted to `0600` on POSIX. The Windows Rust receiver creates the
  same-directory temporary file with a protected private ACL owned by the
  current user (only the current user is granted access), writes and syncs it,
  replaces the target, verifies the resulting credential is owned by the
  current user with a restrictive ACL allowing only the current user,
  LocalSystem, and Administrators, and removes the temporary file on failure;
  it does not inherit the directory ACL. The Python remote payload on Windows
  uses `mkstemp`/`os.replace` with best-effort `0600` and does not set or
  verify Windows ACLs.
- **Shared/linked homes.** `--link` config and safe symlink aliases update Pi
  once and report Gentle Shell as `shared_with_pi`; a link with no Pi profile
  reports `linked_to_missing_pi`. `gentle-shell home import-pi` creates an
  independent `auth.json`, so both existing files are updated separately.
  Persisted custom `--home` paths are not followed (`unsupported_custom_home`).
- **Hermes `.env` scope.** The receiver only edits a simple line-oriented
  `OPENCODE_GO_API_KEY=...` assignment (including `export`/spaced forms) or
  appends one. Complex multiline values or duplicated keys are refused rather
  than rewritten.
- **Active sessions.** Updates are on disk. Already-running Pi/Gentle Shell
  sessions, Hermes CLI sessions, Hermes gateways/daemons, OpenCode, and Rune may
  keep a previously loaded credential or environment snapshot in memory.
  Token Bar is Linux-only and not applicable on Windows. Restart the affected
  client (and Hermes gateway), reopen Rune's session, or open a new
  session/reload after switching. This receiver does not signal processes or
  verify live requests.

## Rune service requirements and overrides

- **Registered authenticated default service.** Rune updates use only the
  default local Rune service registration (`service.json` in the home's
  `~/.local/state/opencode` directory, or in an absolute `$XDG_STATE_HOME`
  `/opencode` directory for process-default runs; explicit synthetic homes
  ignore process `XDG_STATE_HOME`). The registration must be a regular file
  that points at loopback `127.0.0.1` or `[::1]` with an explicit port and
  includes password, PID, and version metadata; unsafe or malformed
  registrations fail closed without connecting. On POSIX both implementations
  require it to be owned by the current user and inaccessible to group/other.
  The Windows Rust receiver requires it to be owned by the current user with a
  restrictive ACL whose allowed ACEs are only the current user, LocalSystem,
  and Administrators (and that allows the current user); the Python remote
  payload on Windows does not enforce a Windows ACL check.
- **Peer verification, no fallback.** Before sending authentication bytes, the
  adapter verifies the connected TCP peer belongs to the registered PID on
  Linux (with bounded deadlines). The Windows Rust receiver verifies it
  natively via `GetExtendedTcpTable(TCP_TABLE_OWNER_PID_ALL)` and also requires
  the registered PID's process token to have the same-user SID: the established
  loopback IPv4/IPv6 row must match the exact reversed connected tuple (the
  socket peer as row local, the socket local as row remote) and the registered
  PID before any HTTP or Basic authorization is sent; missing, unknown, wrong
  ownership, or a different user fails closed with `service_unavailable`. The
  Python remote payload on Windows performs the TCP-table PID check without the
  same-user SID check. Requests use one keep-alive connection to
  `GET /api/info` (PID/version identity check),
  `GET /api/integration/opencode-go`, and `POST /api/credential` or
  `POST /api/credential/:id/activate`. A missing registration reports
  `skipped`/`profile_missing` (open Rune to register its service); failures
  report fixed reasons such as `invalid_service_registration`,
  `unsafe_service_registration`, `service_unavailable`, `service_mismatch`,
  `service_protocol_error`, `credential_rejected`, `credential_conflict`,
  `activation_failed`, or `credential_unverified`.
- **Credential semantics.** Rune keeps its existing credentials under service
  control; the switcher creates or activates only its deterministic OpenCode
  Go credential and verifies it is the active managed connection. It never
  edits Rune SQLite files, lists credentials or secrets, changes provider
  selection, or claims installation. Environment overrides
  (`OPENCODE_SERVER_URL`, or non-default `OPENCODE_*CHANNEL` values) fail closed
  as `unsupported_override` in process-default runs instead of bypassing the
  registered service. On Windows a process-default `XDG_STATE_HOME` must be an
  absolute local fixed-drive path; remote, device, relative, or reparse path
  overrides fail closed before registration IO. A selected OpenCode Go
  credential in Rune is distinct from OpenCode Console entries, external
  environment overrides, or provider validity; success here is not live
  subscription/API validation.

## Remote payload dispatch interface

Remote SSH dispatch embeds and imports the self-contained module directly (it
has no third-party or local imports) and calls:

```python
report = receiver.apply_key(token: str, home=None) -> dict
```

- `token` is the selected OpenCode Go key string; invalid values return the
  fixed `invalid_input` report with `exit_code: 2` instead of raising.
- `home` is optional (`str`/`os.PathLike`); it defaults to `HOME` (POSIX) or
  `USERPROFILE` (Windows) and exists to isolate tests and dispatch targets.
  On Windows Hermes uses a set, non-empty `HERMES_HOME` only, otherwise the
  existing `AppData\Local\hermes` directory, otherwise an existing `.hermes`
  directory, otherwise `skipped`/`profile_missing`.
- The returned dict is the same fixed report printed by the CLI, including
  `schema` (`opencode-go-switcher.receiver.v3`), `ok`, `result`, `exit_code`,
  and `clients` (`pi`, `gentle_shell`, `hermes`, `token_bar`, `opencode`,
  `rune`). Rune uses the registered authenticated default local service under
  the explicit `home` (isolated) or the process home with absolute
  `XDG_STATE_HOME` (default); missing registration is `skipped`/`profile_missing`.
- `receiver.main(argv=None) -> int` is the stdin-only CLI entry point; it returns
  the exit code and writes the JSON line to stdout.

A dispatcher should send the key on stdin only, never in argv or environment,
parse the JSON line, and require all six clients to be `updated` for complete
Linux/POSIX device/fleet success. Receiver exit `0` only means at least one
existing client was updated without a failure (missing profiles/registration
are skipped); exit `4` is partial, and any other nonzero is not complete. The
Windows local desktop edition instead counts Windows-applicable clients (Pi,
Gentle Shell, Hermes, OpenCode, Rune), marks Token Bar not applicable, and
reports Complete when the receiver result is `updated`. This module makes no
network calls outside the validated loopback Rune service and has no UI or SSH
logic. The Rust controller uses `receiver::apply` locally and sends this
embedded payload to remote devices over SSH.

## Verification

Tests use fresh disposable system temp homes and fabricated tokens only; they
never read or write a real home or real credentials:

```sh
python3 -B -m unittest discover -s tests -p 'test_receiver.py' -v
python3 -B -m unittest discover -s tests -p 'test_rune.py' -v
CARGO_HOME=<prepared-public-cargo-home> PKG_CONFIG=/usr/bin/pkg-config \
  cargo build --locked --offline --target x86_64-pc-windows-gnu --no-default-features --lib
CARGO_HOME=<prepared-public-cargo-home> PKG_CONFIG=/usr/bin/pkg-config \
  cargo test --locked --offline --target x86_64-pc-windows-gnu --no-default-features \
  --test windows_receiver --no-run
CARGO_HOME=<prepared-public-cargo-home> PKG_CONFIG=/usr/bin/pkg-config \
  cargo test --locked --offline --no-default-features --lib
CARGO_HOME=<prepared-public-cargo-home> PKG_CONFIG=/usr/bin/pkg-config \
  cargo test --no-default-features --test receiver
CARGO_HOME=<prepared-public-cargo-home> PKG_CONFIG=/usr/bin/pkg-config \
  cargo test --no-default-features --test rune
CARGO_HOME=<prepared-public-cargo-home> PKG_CONFIG=/usr/bin/pkg-config \
  cargo test --locked --no-default-features
cargo fmt --check
```
