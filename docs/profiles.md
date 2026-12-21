# Per-device OpenCode Go receiver

`receiver.py` updates the stored OpenCode Go credential on one device for the
existing Pi, Gentle Shell, and Hermes profiles under the user's home. It is a
single stdlib-only Python 3 file: copy or run it directly, locally or over a
future SSH dispatch layer, without installing this application.

## Quick path

```sh
printf '%s\n' '<selected-opencode-go-token>' | python3 receiver.py
```

The CLI takes **no arguments** and reads exactly one token from **stdin** (one
safe ASCII token line, optional trailing `\n` or `\r\n`, 1–512 characters from
`A-Z a-z 0-9 . _ ~ + / : @ = -`). It never accepts a token from argv or
environment variables, and never prints the token. It emits one fixed JSON line
on stdout and nothing on stderr.

```json
{"schema":"opencode-go-switcher.receiver.v1","ok":true,"result":"updated","exit_code":0,"clients":{"pi":{"status":"updated","reason":"updated"},"gentle_shell":{"status":"skipped","reason":"profile_missing"},"hermes":{"status":"updated","reason":"updated"}}}
```

| Exit | `result` | Meaning |
|------|----------|---------|
| `0` | `updated` | At least one existing profile was updated, no profile failed. Missing profiles are reported as skipped. |
| `1` | `failed` | No profile was updated and at least one existing profile failed validation or writing. |
| `2` | `invalid_input` | Bad token input or any argv was supplied; nothing was attempted. |
| `3` | `no_profiles` | No supported existing profiles were found; nothing was written. |
| `4` | `partial` | At least one profile was updated and at least one failed; failed profiles were left untouched. |

Per-client `status` is `updated`, `skipped`, or `failed`; `reason` is a fixed
code such as `updated`, `shared_with_pi`, `profile_missing`,
`linked_to_missing_pi`, `shared_profile_failed`, `corrupt_json`, `corrupt_env`,
`ambiguous_env_key`, `symlink_refused`, `unsupported_custom_home`,
`config_invalid`, `not_regular_file`, `file_too_large`, `not_attempted`, or
`internal_error`. The JSON never contains paths, tokens, exception text, or
unbounded input.

## Profiles and credential precedence

| Client | Existing profile marker | Receiver target | Precedence verified against installed source/docs |
|--------|------------------------|-----------------|---------------------------------------------------|
| Pi | `~/.pi/agent` directory | `~/.pi/agent/auth.json` entry `opencode-go` = `{"type":"api_key","key":"<token>"}` | Pi resolves runtime `--api-key`, then stored `auth.json`, then `models.json` `apiKey`, then environment (`OPENCODE_API_KEY`). Stored credentials take precedence over env and `models.json`. |
| Gentle Shell | `~/.gentle-shell/agent` directory, or a shared Pi profile | `~/.gentle-shell/agent/auth.json`, same `opencode-go` entry | Gentle Shell's isolated home is `~/.gentle-shell/agent`; `--link` reuses Pi's `~/.pi/agent`. If `~/.gentle-shell/config.json` persists `{"home":"link"}`, or the Gentle Shell profile path is a symlink alias of the safe Pi profile, the receiver updates Pi once and reports Gentle Shell as `shared_with_pi`. |
| Hermes | `~/.hermes` directory | `~/.hermes/.env` line `OPENCODE_GO_API_KEY=<token>` | Hermes reads `OPENCODE_GO_API_KEY` for provider `opencode-go` from `~/.hermes/.env`, preferring the `.env` value over a stale shell export. |

The receiver updates only these OpenCode Go credentials. It does not edit Pi or
Hermes model/provider selection, `settings.json`, `config.yaml`, or OpenCode Zen
(`opencode` / `opencode-zen`, `OPENCODE_API_KEY` / `OPENCODE_ZEN_API_KEY`).
Existing unrelated keys, comments, line endings, BOMs, and provider entries are
preserved. Missing profile directories are never created; if an existing profile
directory lacks its credential file, the file is created privately (`0600` on
POSIX, inherited Windows ACLs).

## Safety and limitations

- **Validate before writing.** Existing Pi/Gentle Shell JSON must be a valid
  object with valid credential shapes and no duplicate keys; Hermes `.env` must
  be UTF-8 without NULs, lone CRs, unclosed quotes, or duplicate/ambiguous
  target-key lines. Corrupt or ambiguous inputs are refused and left untouched.
- **No symlink redirection.** Symlinked profile directories or credential files
  are refused (`symlink_refused`), except a Gentle Shell alias resolving exactly
  to the safe Pi profile, which is treated as shared without writing through the
  link. Symlinks inside parent profile paths are also refused.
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
  sessions, Hermes CLI sessions, and Hermes gateways/daemons may keep a
  previously loaded credential or environment snapshot in memory. Restart the
  affected client (and Hermes gateway) or open a new session/reload after
  switching. This receiver does not signal processes or verify live requests.

## Dispatch interface for T2

Import the module directly (it has no third-party or local imports) and call:

```python
report = receiver.apply_key(token: str, home=None) -> dict
```

- `token` is the selected OpenCode Go key string; invalid values return the
  fixed `invalid_input` report with `exit_code: 2` instead of raising.
- `home` is optional (`str`/`os.PathLike`); it defaults to `HOME` (POSIX) or
  `USERPROFILE` (Windows) and exists to isolate tests and dispatch targets.
- The returned dict is the same fixed report printed by the CLI, including
  `schema`, `ok`, `result`, `exit_code`, and `clients` (`pi`, `gentle_shell`,
  `hermes`).
- `receiver.main(argv=None) -> int` is the stdin-only CLI entry point; it returns
  the exit code and writes the JSON line to stdout.

A dispatcher should send the key on stdin only, never in argv or environment,
parse the JSON line, and treat exit `0` as complete, `4` as partial, and any
other nonzero as not complete. This module makes no network calls and has no
UI or SSH logic.

## Verification

Tests use fresh disposable system temp homes and fabricated tokens only; they
never read or write a real home or real credentials:

```sh
python3 -B -m unittest discover -s tests -p 'test_receiver.py' -v
```
