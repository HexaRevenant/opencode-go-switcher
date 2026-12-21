# Fixed fleet and SSH dispatch

`fleet.py` is the closed six-device inventory and dispatch API for the
desktop UI. It accepts a selected OpenCode Go token, validates every input
before side effects, and updates the existing Pi, Gentle Shell, and Hermes
profiles either locally on Legion or through strict, noninteractive OpenSSH
using the trusted `receiver.py` sent over stdin. It has no GUI, no credential
storage, and no third-party dependencies.

## Quick path

```python
import fleet

devices = fleet.list_devices()          # six fixed logical devices
selected = ["hexatron", "192.168.1.42"] # ids or fixed addresses; duplicates normalize
report = fleet.dispatch(
    selected_token,
    selection=selected,
    usernames={"windows": "alice"},    # optional; omit to use OpenSSH config
)
if report["ok"]:
    ...  # all three clients updated on every selected device
```

`dispatch` never prints and returns one JSON-compatible report. `selection=None`
or `"all"` selects all six devices in fixed fleet order.

## Fixed inventory

Host labels are design assumptions from the task (`L10`, `L17`–`L18`), not
verified identities; every entry exposes `"identity_source": "assumption"`.

| Id | Assumed label | Fixed address(es) | Platform | Role |
|----|---------------|-------------------|----------|------|
| `hexatron` | Hexatron | `192.168.1.31` | `posix` | device |
| `windows` | Windows | `192.168.1.42` | `windows` | device |
| `mac-mini` | Mac mini | `192.168.1.17` | `posix` | device |
| `legion` | Legion | `192.168.1.149` | `posix` | local controller |
| `unnamed` | Windows (.77) | `192.168.1.77` | `windows` | device |
| `macbook-neo` | MacBook Neo | `192.168.1.97` | `posix` | device |

`list_devices()` returns fresh copies. `normalize_selection(selection=None)`
accepts a logical id or fixed address (single or iterable), deduplicates, and
returns ids in fixed fleet order. Both Windows targets (`.42` and `.77`) are
separate entries using the `windows` platform; the MacBook Neo (`.97`) is a
separate `posix` (macOS) entry. The `.77` target keeps the existing compatible
logical id `unnamed` with a Windows label, and `.60` remains excluded and is
rejected like any unknown host. Unknown hosts, empty selections, and
non-string entries raise `fleet.InvalidInput` with a fixed reason; `dispatch`
returns `result: "invalid_input"` instead of raising. Username overrides may
use logical ids or fixed addresses, must match
`[A-Za-z_][A-Za-z0-9._-]{0,63}`, and conflicting duplicates for one logical
device are rejected.

## Report contract

```json
{"schema":"opencode-go-switcher.fleet.v1","ok":false,"result":"partial","exit_code":4,
 "devices":[{"id":"hexatron","label":"Hexatron","address":"192.168.1.31",
   "transport":"ssh","ok":false,"result":"partial","reason":"client_skipped",
   "clients":{"pi":{"status":"skipped","reason":"profile_missing"},
     "gentle_shell":{"status":"skipped","reason":"profile_missing"},
     "hermes":{"status":"updated","reason":"updated"}}}]}
```

| Top-level `result` | Exit | Meaning |
|--------------------|------|---------|
| `updated` | 0 | Every selected device has `updated` for Pi, Gentle Shell, and Hermes. |
| `partial` | 4 | Some client/device updated, but at least one was skipped, failed, or unreachable. |
| `no_profiles` | 3 | Every selected device had no existing supported profiles. |
| `failed` | 1 | Nothing updated (transport, validation of remote reply, or remote failure). |
| `invalid_input` | 2 | Bad token, selection, username, or local-address input; no side effects and `devices: []`. |

Per-device `result` is `updated`, `partial`, `failed`, or `no_profiles`;
`reason` is a fixed code: `updated`, `client_skipped`, `client_failed`,
`no_profiles`, `ssh_failed`, `timeout`, `invalid_response`, or `local_failed`.
Transport/local failures report all three clients as
`{"status":"skipped","reason":"not_attempted"}`. A device is `updated` only
when all three clients are `status: "updated"` (including Gentle Shell
`shared_with_pi`); a receiver report with a missing or failed client is
downgraded to `partial`/`no_profiles`, never full success. One failed device
does not stop the others and all per-device results are returned.

## Dispatch safety

- **Validate first.** Token validation reuses `receiver.py`; selection,
  usernames, and local-address input are checked before any SSH call or write.
- **Stdin-only receiver.** Each remote call sends `token + "\n" +
  receiver.py` on stdin only. Fixed commands are `python3 -B -I -c '...'` on
  POSIX/macOS and `py -3 -B -I -c "..."` on Windows; the fixed bootstrap
  executes the shipped receiver with the stdin token. The token never appears
  in argv, commands, environment variables, fleet temporary files, or logs;
  only the receiver writes it into the requested profile entries, and no shell
  interpolation uses user input.
- **Strict OpenSSH.** Every call uses `-T` (no PTY), `BatchMode=yes`,
  `StrictHostKeyChecking=yes`, `ForwardAgent=no`, `ForwardX11=no`,
  `ClearAllForwardings=yes`, `ConnectTimeout=10`, `ServerAliveInterval=10`,
  `ServerAliveCountMax=2`, `NumberOfPasswordPrompts=0`, and a 45 s subprocess
  timeout. Unknown hosts never reach SSH; usernames are passed only as a
  validated `-l` argument, otherwise OpenSSH config/default applies.
- **Direct `.77` and `.97` dispatch.** The `unnamed` Windows target has the
  single fixed address `.77`, and MacBook Neo has `.97`; both use the same
  strict direct SSH pipeline as the other fixed machines. OpenSSH verifies
  each address against its own trusted host key; there is no preflight,
  host-key alias, fallback address, or retry. The obsolete `.60` address is
  never accepted or contacted. Any SSH error, timeout, or invalid reply is
  returned as failure after that single attempt.
- **Sanitized replies.** Remote stderr is discarded; stdout must be one
  strict JSON receiver report within 64 KiB and is copied only through fixed
  fields, statuses, and allowlisted reason codes. Malformed or hostile output
  becomes `invalid_response` and never reaches the UI or logs. Only the
  `opencode-go` credential entries are changed by the receiver; unrelated
  provider entries and OpenCode Zen keys are preserved.
- **Local Legion.** `legion` is applied in-process only when
  `192.168.1.149` is detected among local addresses; otherwise it goes over
  SSH to `.149`. Other devices are always SSH, so the app never writes locally
  to an unintended host. `local_home` and `local_addresses` keyword arguments
  exist for isolated tests/embedding; the UI normally omits both.

## Prerequisites

- **OpenSSH and trust.** The controller needs `ssh` on `PATH`, key-based
  noninteractive auth, and each selected address already trusted in
  `known_hosts`; strict checking never auto-accepts keys. The `unnamed`
  Windows device is trusted at its own `.77` host key, and MacBook Neo at
  `.97`; no `.60` entry or alias is used. Establish host keys out of band;
  this app never scans or edits `known_hosts`.
- **SSH usernames.** Leave `usernames` empty to let `~/.ssh/config` or the
  local SSH default choose the login user per address, or pass validated
  overrides keyed by logical id or fixed address (one override applies per
  logical device).
- **Remote Python and profiles.** No app install is needed beyond Python 3 on
  each target: `python3` must be on the SSH user's `PATH` on Hexatron, Mac
  mini, Legion, and the macOS MacBook Neo (`.97`). Both Windows targets
  (`.42` and `.77`) use the fixed `py -3` launcher; the SSH username selects
  the Windows profile (`%USERPROFILE%`), which must contain the existing
  profile directories the receiver updates (`.pi\agent`,
  `.gentle-shell\agent`, `.hermes\.env`). POSIX/macOS profiles live under the
  remote user's `HOME`.
  Missing profiles are skipped and reported, so they cannot produce full
  success.

## Verification

Tests use disposable temp homes, synthetic tokens, mocked local addresses, a
fake `ssh` on `PATH`, and execute the shipped receiver through that fake SSH;
they never touch real profiles, host keys, network, or credentials:

```sh
python3 -B -m unittest discover -s tests -p 'test_fleet.py' -v
python3 -B -m unittest discover -s tests
```
