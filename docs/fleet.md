# Fixed fleet and strict SSH dispatch (Rust)

`src/fleet.rs` is the closed six-device inventory and dispatch core for the
GTK controller. It validates the whole request, label/address/platform data,
selection, and per-host SSH usernames before any side effect, then updates the
clients (Pi, Gentle Shell, Hermes, OpenCode, and Rune, plus Linux-only Token
Bar) either in-process with the Rust receiver on a local Legion or through
strict noninteractive OpenSSH to remote devices. The shared receiver report
keeps six client fields for schema compatibility. The reference `fleet.py` and
its tests remain the behavior reference; the controller never runs Python
locally.

## Quick path

```rust
use opencode_go_switcher::fleet::{dispatch, plan_dispatch, FleetResult, Usernames};

let mut usernames = Usernames::new();
usernames.insert("windows".to_string(), "alice".to_string());

// Renderer-facing validated rows: label, address, platform, username.
let plan = plan_dispatch(&["hexatron", "192.168.1.77"], Some(&usernames))?;

let report = dispatch(
    selected_token,
    &["hexatron", "192.168.1.77"],
    Some(&usernames),
);
if report.result == FleetResult::Updated {
    // All six clients updated on every selected device.
}
```

`["all"]` (or `DeviceId::ALL`) selects all six fixed devices once in fixed
fleet order. Logical ids and fixed addresses are interchangeable for selection
and username keys; duplicates are normalized and empty selections are rejected.

## Fixed inventory

Host labels are design assumptions from the task (`L10`, `L17`–`L18`), not
verified identities; every entry exposes `identity_source: "assumption"`.

| Id | Assumed label | Fixed address | Platform | Role |
|----|---------------|---------------|----------|------|
| `hexatron` | Hexatron | `192.168.1.31` | `posix` | device |
| `windows` | Windows | `192.168.1.42` | `windows` | device |
| `mac-mini` | Mac mini | `192.168.1.17` | `posix` | device |
| `legion` | Legion | `192.168.1.149` | `posix` | local controller |
| `unnamed` | Windows (.77) | `192.168.1.77` | `windows` | device |
| `macbook-neo` | MacBook Neo | `192.168.1.97` | `posix` | device |

Both Windows targets (`.42` and `.77`) are separate `windows` entries; the
MacBook Neo (`.97`) is a separate `posix` (macOS) entry. `.60` is not a
destination, alias, or fallback anywhere and is rejected like any unknown host.

## Public API

| API | Contract |
|-----|----------|
| `list_devices() -> &'static [Device]` | Six fixed devices in fleet order; `Device` exposes `id`, `label`, `address`, `platform`, `local_controller`, `identity_source` and serializes for renderers. |
| `DeviceId::ALL`, `as_str()`, `parse(&str) -> Option<DeviceId>`, `device()` | Stable logical ids and resolution from an id or fixed address. |
| `normalize_selection<S: AsRef<str>>(&[S]) -> Result<Vec<DeviceId>, InvalidInput>` | Validates one id/address, a list, or `"all"`; fixed order, deduplicated. |
| `normalize_usernames(Option<&BTreeMap<String, String>>) -> Result<BTreeMap<DeviceId, String>, InvalidInput>` | Validates per-host SSH usernames `[A-Za-z_][A-Za-z0-9._-]{0,63}`; conflicting duplicates per device fail. |
| `plan_dispatch<S: AsRef<str>>(&[S], Option<&Usernames>) -> Result<DispatchPlan, InvalidInput>` | Side-effect-free validated plan of `PlannedDevice` rows with resolved `username: Option<String>`. |
| `dispatch(token, &[S], Option<&Usernames>) -> FleetReport` | GUI entry point; validates token, selection, usernames, and dispatches with `SystemSsh` and default local options. |
| `dispatch_with(token, &[S], Option<&Usernames>, &DispatchOptions, &mut dyn SshTransport) -> FleetReport` | Same behavior with explicit `local_home`/`local_addresses` and an injectable transport for tests/embedding. |
| `SshTransport::run(&mut self, &SshCall) -> Result<SshOutput, TransportFailure>` | Transport seam; `SshCall` exposes `address()`, `username()`, `platform()`, `remote_command()`, `payload()` without Debug token output. |
| `SystemSsh::new(Duration)` / `Default` | Strict OpenSSH runner; default timeout 45 s (`SSH_TIMEOUT_SECONDS`). |
| `FleetReport`, `DeviceResult`, `FleetResult`, `DeviceReason`, `Transport`, `Clients` | Compact typed requests/results; `DeviceResult.clients` is the receiver's typed `Clients` (`pi`, `gentle_shell`, `hermes`, `token_bar`, `opencode`, `rune`), each a `ClientReport { status, reason }`. |

`InvalidInput` carries only fixed reason codes `invalid_token`,
`invalid_selection`, and `invalid_username`; `dispatch`/`dispatch_with` return
an `invalid_input` report with `devices: []` instead of raising.

## Report contract

```json
{"schema":"opencode-go-switcher.fleet.v3","ok":false,"result":"partial","exit_code":4,
 "devices":[{"id":"hexatron","label":"Hexatron","address":"192.168.1.31",
   "transport":"ssh","ok":false,"result":"partial","reason":"client_skipped",
   "clients":{"pi":{"status":"updated","reason":"updated"},
     "gentle_shell":{"status":"skipped","reason":"profile_missing"},
     "hermes":{"status":"updated","reason":"updated"},
     "token_bar":{"status":"updated","reason":"updated"},
     "opencode":{"status":"updated","reason":"updated"},
     "rune":{"status":"skipped","reason":"profile_missing"}}}]}
```

| Top-level `result` | Exit | Meaning |
|--------------------|------|---------|
| `updated` | 0 | Fleet library contract (unchanged): every selected device has `updated` for the six shared fields Pi, Gentle Shell, Hermes, Token Bar, OpenCode, and Rune. The Windows local desktop edition instead counts Windows-applicable clients Pi, Gentle Shell, Hermes, OpenCode, and Rune, marks Token Bar Linux-only/not applicable, and completes when receiver result is `updated`. |
| `partial` | 4 | Some client/device updated, but at least one was skipped, failed, or unreachable (including a missing required client; five of six on Linux/POSIX including Token Bar). |
| `no_profiles` | 3 | Every selected device had no existing supported profiles (Rune missing registration alone is skipped, not a hard failure). |
| `failed` | 1 | Nothing updated (transport, reply validation, or remote failure). |
| `invalid_input` | 2 | Bad token, selection, or username; no side effects and `devices: []`. |

Per-device `result` is `updated`, `partial`, `failed`, or `no_profiles`;
`reason` is a fixed code: `updated`, `client_skipped`, `client_failed`,
`no_profiles`, `ssh_failed`, `timeout`, `invalid_response`, or `local_failed`.
Transport/local failures report all six schema fields as
`{status: "skipped", reason: "not_attempted"}`. For the fleet library a device
is complete only when all six schema clients are `status: "updated"`
(including Gentle Shell `shared_with_pi`); a receiver report with a skipped or
failed client (for example a missing profile or missing Rune registration) is
downgraded to `partial`/`no_profiles` at the fleet layer, never full success.
This fleet behavior is unchanged. The Windows local desktop edition uses
Windows-applicable clients (Pi, Gentle Shell, Hermes, OpenCode, Rune), marks
Token Bar not applicable, and does not let skipped/missing clients block
Complete. One failed device does not stop the others and every per-device
result is returned.

## Dispatch safety

- **Validate first.** Token validation reuses `receiver::valid_token`; the
  selection, usernames, and plan are validated before any SSH call or write.
- **Stdin-only receiver protocol.** Each remote call sends
  `token + "\n" + receiver.py` on stdin only; `receiver.py` is embedded exactly
  with `include_bytes!`. Fixed commands are `python3 -B -I -c '...'` on
  POSIX/macOS and `py -3 -B -I -c "..."` on Windows; the fixed bootstrap runs
  the payload with the stdin token. The token never appears in argv, commands,
  environment variables, fleet temporary files, logs, or reports; only the
  receiver writes it into requested profile entries. No shell interpolation
  uses user input.
- **Strict OpenSSH.** Every call uses `-T`, `BatchMode=yes`,
  `StrictHostKeyChecking=yes`, `ForwardAgent=no`, `ForwardX11=no`,
  `ClearAllForwardings=yes`, `ConnectTimeout=10`, `ServerAliveInterval=10`,
  `ServerAliveCountMax=2`, `NumberOfPasswordPrompts=0`, and a 45 s timeout.
  Usernames are passed only as a validated `-l` argument; otherwise OpenSSH
  config/default applies. There is no retry.
- **Bounded subprocess I/O.** `SystemSsh` uses `std::process::Command` and
  `wait-timeout` over the whole child process while dedicated pipe workers
  drain stdin/stdout; stdout storage is capped at 64 KiB plus one byte, and
  timeout/errors kill and reap the child before joining both workers. Stderr is
  discarded (never included in reports).
- **Direct `.77` and `.97`.** Both use the same strict direct SSH pipeline with
  their own fixed address, per-host username, and OpenSSH host-key check; no
  preflight, host-key alias, fallback address, or retry is used.
- **Sanitized typed replies.** Remote stdout must be one strict JSON receiver
  report (`opencode-go-switcher.receiver.v3`) within 64 KiB, parsed into typed
  `receiver::Report` with `deny_unknown_fields` and checked with
  `Report::is_consistent()` plus the subprocess exit code (255 is
  `ssh_failed`). Receiver v2 schemas, stale v1 schemas, missing/extra clients,
  unknown/raw/inconsistent reasons or states, and exit mismatches become
  `invalid_response` with no token, path, or raw output leakage. The five
  legacy client fields reject Rune-only reasons; the `rune` field accepts
  only the Rune adapter's fixed reasons.
- **Local Legion.** `legion` is applied in-process with `receiver::apply` and
  typed `Report::is_consistent()` only when `.149` is local: an explicit
  `local_addresses` list contains it, or, when omitted, a local bind check on
  the fixed address succeeds without any external probe or packets. Otherwise
  Legion uses SSH to `.149`. Other devices are always SSH, so the controller
  never writes locally to an unintended host.

## Prerequisites

- **OpenSSH and trust.** The controller needs `ssh` on `PATH`, key-based
  noninteractive auth, and each selected address already trusted in
  `known_hosts`; strict checking never auto-accepts keys. Establish host keys
  out of band; this app never scans or edits `known_hosts`.
- **SSH usernames.** The open-ended `dispatch`/`plan_dispatch` API has no
  built-in per-host username default and does not inject a prefill; leave
  `usernames` empty to use `~/.ssh/config` or the local SSH default, or pass
  validated overrides keyed by id or fixed address. The desktop GTK window
  only seeds its visible editable Windows (.77) (`unnamed`) field at startup
  with `stramonium`; clearing that field removes the override and passes no
  explicit `-l`, with no hidden fallback. Other desktop username fields start
  empty.
- **Remote Python and profiles.** No app install is needed beyond Python 3 on
  each target: `python3` on Hexatron, Mac mini, Legion, and MacBook Neo (`.97`);
  both Windows targets (`.42` and `.77`) use the fixed `py -3` launcher. The
  SSH username selects the Windows profile (`%USERPROFILE%`). Existing
  profile directories for Pi, Gentle Shell, Hermes, OpenCode
  (`%USERPROFILE%\.local\share\opencode`), and Rune are required for updates;
  missing profiles are skipped and reported, so they cannot produce full
  success in the fleet library. On Windows Hermes resolves a set, non-empty
  `HERMES_HOME` only (no fallback), otherwise existing
  `%LOCALAPPDATA%\hermes` (profile `AppData\Local\hermes`), otherwise existing
  `%USERPROFILE%\.hermes`, otherwise `skipped`/`profile_missing`. Token Bar is
  Linux-only GNOME Shell and not applicable on Windows; the shared report keeps
  its `token_bar` field for schema compatibility.
- **Rune service.** Rune requires its registered, authenticated default local
  service (the `opencode-go` integration) under the target user's state
  directory. Missing registration is reported as `skipped`/`profile_missing`
  (not a hard failure) and the UI hints to open Rune; the service must be
  started/registered by Rune. Existing credentials remain under Rune's
  control; the fleet never edits Rune SQLite files or lists secrets, and a
  successful Rune status is not live subscription/provider validation.

## Verification

Tests use disposable temp homes, synthetic tokens, synthetic local addresses,
and an in-memory transport plus a temporary fake `ssh` executable; they never
touch real profiles, host keys, network, or credentials:

```sh
cargo test --locked --offline --no-default-features --test fleet
cargo test --locked --offline --no-default-features --test rune
cargo test --locked --offline --no-default-features
cargo fmt --check
```

Checklist:

- [ ] `list_devices()` exposes exactly `.31`, `.42`, `.17`, `.149`, `.77`, `.97`
  with no `.60` destination or fallback.
- [ ] Invalid token/selection/username returns `invalid_input` with no effects.
- [ ] For the fleet library all six schema clients are `updated` on every
  selected device for a full success; five of six or any partial/skipped/failed
  outcome is never reported complete. On Windows the applicable local clients
  are Pi, Gentle Shell, Hermes, OpenCode, and Rune; Token Bar is Linux-only and
  not applicable.
- [ ] Remote dispatch uses strict OpenSSH, stdin-only embedded receiver, bounded
  stdout, timeout/reap, no token leaks, and one attempt per selected device.
