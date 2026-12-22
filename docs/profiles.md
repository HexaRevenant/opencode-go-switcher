# Per-device OpenCode Go receiver

The receiver protocol has two implementations. The Rust local receiver in
`src/receiver.rs` runs inside the controller for local updates and never
invokes Python. The stdlib-only Python 3 `receiver.py` is the remote payload
sent over SSH stdin and the conformance reference for the same protocol.

Both update the stored OpenCode Go credential on one device for the existing
Pi, Gentle Shell, Hermes, Token Bar, and OpenCode profiles under a supplied
home and emit the same fixed JSON report, exit codes, and per-client reasons.
The Rust implementation is scoped to POSIX local updates; remote targets keep
using `receiver.py` on their own Python runtime (including the Windows
`USERPROFILE` home).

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
{"schema":"opencode-go-switcher.receiver.v2","ok":true,"result":"updated","exit_code":0,"clients":{"pi":{"status":"updated","reason":"updated"},"gentle_shell":{"status":"skipped","reason":"profile_missing"},"hermes":{"status":"updated","reason":"updated"},"token_bar":{"status":"updated","reason":"updated"},"opencode":{"status":"skipped","reason":"profile_missing"}}}
```

| Exit | `result` | Meaning |
|------|----------|---------|
| `0` | `updated` | At least one existing profile was updated, no profile failed. Missing profiles are reported as skipped by the receiver; full fleet success still requires all five clients updated. |
| `1` | `failed` | No profile was updated and at least one existing profile failed validation or writing. |
| `2` | `invalid_input` | Bad token input or any argv was supplied; nothing was attempted. |
| `3` | `no_profiles` | No supported existing profiles were found; nothing was written. |
| `4` | `partial` | At least one profile was updated and at least one failed; failed profiles were left untouched. |

Per-client `status` is `updated`, `skipped`, or `failed`; `reason` is a fixed
code such as `updated`, `shared_with_pi`, `profile_missing`,
`linked_to_missing_pi`, `shared_profile_failed`, `corrupt_json`, `corrupt_env`,
`ambiguous_env_key`, `symlink_refused`, `unsupported_custom_home`,
`config_invalid`, `not_regular_file`, `file_too_large`, `not_attempted`, or
`internal_error`. Malformed or incompatible Token Bar/OpenCode JSON is
reported as `corrupt_json` and left untouched. The JSON never contains paths,
tokens, exception text, or unbounded input.

## Rust local receiver

The Cargo library crate exposes the local receiver for the desktop controller
and future SSH dispatcher:

```rust
use opencode_go_switcher::receiver::{apply, valid_token, Report, ReportResult};

let report: Report = apply(home, token);
if report.is_consistent() && report.result == ReportResult::Updated {
    // receiver updated at least one existing profile (all five for full success)
}
```

| API | Contract |
|-----|----------|
| `apply(home: &Path, token: &str) -> Report` | Validates `token` and updates existing Pi, Gentle Shell, Hermes, Token Bar, and OpenCode profiles under `home`. Returns the fixed typed report; rejected input and per-client failures never raise and never echo tokens, paths, or raw error text. |
| `valid_token(token: &str) -> bool` | Exact ASCII token format: 1–512 bytes from `A-Z a-z 0-9 . _ ~ + / : @ = -`. |
| `Report`, `Clients`, `ClientReport` | Serde typed report with `schema` (`opencode-go-switcher.receiver.v2`), `ok`, `result`, `exit_code`, and `clients` (`pi`, `gentle_shell`, `hermes`, `token_bar`, `opencode`). `#[serde(deny_unknown_fields)]` rejects extra fields and stale v1 reports. |
| `Schema`, `ReportResult`, `Status`, `Reason` | Typed enums for strict parsing by the fleet/SSH layer: fixed schema, results, statuses, and every per-client reason code listed below. Unknown values fail deserialization. |
| `Report::is_consistent()` | Checks `ok`, `exit_code`, and the result/status relation for strict dispatch parsing. `ReportResult::exit_code()` returns the protocol exit code `0`–`4`. |
| Constants | `SCHEMA`, `MAX_TOKEN_BYTES`, `MAX_FILE_BYTES`, `PROVIDER_ID`, `HERMES_ENV_KEY`, `TOKEN_BAR_KEY`. |

### Remote payload vs Rust local

| Use | Implementation | Notes |
|-----|----------------|-------|
| Local controller (Legion) | Rust `receiver::apply` | In-process POSIX local update; no Python on the controller; same report protocol. |
| Remote SSH targets | Embedded `receiver.py` on stdin | Self-contained remote Python payload (receiver v2); strict SSH dispatch sends the token line plus this payload. Also the conformance reference for the Rust implementation. |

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
| Hermes | `~/.hermes` directory | `~/.hermes/.env` line `OPENCODE_GO_API_KEY=<token>` | Hermes reads `OPENCODE_GO_API_KEY` for provider `opencode-go` from `~/.hermes/.env`, preferring the `.env` value over a stale shell export. |
| Token Bar | `~/.config/token-bar` directory | `~/.config/token-bar/credentials.json` top-level `opencodeGoKey` string | Token Bar reads its OpenCode Go key from `opencodeGoKey` alongside unrelated preferences. Other top-level fields and nested values are preserved; an existing non-string `opencodeGoKey` is refused as `corrupt_json`. |
| OpenCode | `~/.local/share/opencode` directory | `~/.local/share/opencode/auth.json` entry `opencode-go` = `{"type":"api","key":"<token>"}` | OpenCode 1.19.6 uses `type: "api"` for provider `opencode-go`, not Pi's `api_key`. Other providers, fields, and compatible credential metadata are preserved; an existing OAuth, Pi-style, or malformed `opencode-go` entry is refused as `corrupt_json` and left untouched. |

The receiver updates only these OpenCode Go credentials. It does not edit Pi,
Gentle Shell, Hermes, Token Bar preference values other than `opencodeGoKey`,
OpenCode provider selection or other providers, or OpenCode Zen
(`opencode` / `opencode-zen`, `OPENCODE_API_KEY` / `OPENCODE_ZEN_API_KEY`).
Existing unrelated keys, comments, line endings, BOMs, nested preferences, and
provider entries/metadata are preserved. Missing profile directories are never
created; if an existing profile directory lacks its credential file, the file
is created privately (`0600` on POSIX, inherited Windows ACLs).

## Safety and limitations

- **Validate before writing.** Existing Pi/Gentle Shell JSON must be a valid
  object with valid credential shapes and no duplicate keys; Hermes `.env` must
  be UTF-8 without NULs, lone CRs, unclosed quotes, or duplicate/ambiguous
  target-key lines. Token Bar must be a valid JSON object with a string
  `opencodeGoKey` if present; OpenCode must be a valid JSON object and any
  existing `opencode-go` entry must be compatible `type: "api"` with a string
  key (OAuth or malformed entries are refused). Corrupt or ambiguous inputs are
  refused and left untouched.
- **No symlink redirection.** Symlinked profile directories, intermediate
  parents (`~/.config`, `~/.local`, `share`, leaf profile directories), or
  credential files are refused (`symlink_refused`), except a Gentle Shell alias
  resolving exactly to the safe Pi profile, which is treated as shared without
  writing through the link.
- **Atomic private writes.** Writes use a same-directory temporary file, `0600`
  permissions, fsync, and `os.replace`; failed writes clean up their temporary
  file. Permissions of an existing target are restricted to `0600`.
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
  sessions, Hermes CLI sessions, Hermes gateways/daemons, Token Bar, and
  OpenCode may keep a previously loaded credential or environment snapshot in
  memory. Restart the affected client (and Hermes gateway) or open a new
  session/reload after switching. This receiver does not signal processes or
  verify live requests.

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
- The returned dict is the same fixed report printed by the CLI, including
  `schema` (`opencode-go-switcher.receiver.v2`), `ok`, `result`, `exit_code`,
  and `clients` (`pi`, `gentle_shell`, `hermes`, `token_bar`, `opencode`).
- `receiver.main(argv=None) -> int` is the stdin-only CLI entry point; it returns
  the exit code and writes the JSON line to stdout.

A dispatcher should send the key on stdin only, never in argv or environment,
parse the JSON line, and require all five clients to be `updated` for complete
device/fleet success. Receiver exit `0` only means at least one existing
profile was updated without a failure (missing profiles are skipped); exit `4`
is partial, and any other nonzero is not complete. This module makes no network
calls and has no UI or SSH logic. The Rust controller uses `receiver::apply`
locally and sends this embedded payload to remote devices over SSH.

## Verification

Tests use fresh disposable system temp homes and fabricated tokens only; they
never read or write a real home or real credentials:

```sh
python3 -B -m unittest discover -s tests -p 'test_receiver.py' -v
CARGO_HOME=<prepared-public-cargo-home> PKG_CONFIG=/usr/bin/pkg-config \
  cargo test --no-default-features --test receiver
CARGO_HOME=<prepared-public-cargo-home> PKG_CONFIG=/usr/bin/pkg-config \
  cargo test --locked --no-default-features
cargo fmt --check
```
