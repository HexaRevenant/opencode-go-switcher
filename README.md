# OpenCode Go Switcher

Native Rust GTK 3 desktop window to switch the OpenCode Go credential for Pi, Gentle Shell, and Hermes across the six fixed fleet devices. The two editable token slots live only in the user's Secret Service keyring; applying a slot writes the selected token into the existing client credential files on each selected target, locally on Legion through the Rust receiver and over strict SSH on trusted remote devices.

The compiled binary is the whole controller: no local Python runtime, wrapper, or mockup is involved.

## Quick path

1. From this directory, launch the compiled binary directly:

   ```sh
   ./target/release/opencode-go-switcher
   ```

   If the binary is not built yet, build it once:

   ```sh
   cargo build --release --locked
   ```

2. Choose **Slot A** or **Slot B**, paste the token into the masked field, and click **Save to slot A/B**. Saving stores only that keyring slot, clears the field, and does not contact any device or write client files. Saving again replaces that slot.
3. Select one, several, or **All devices**, optionally enter a per-device SSH username override, and click **Apply slot A/B…**. Review the confirmation (chosen slot, every selected device/username, and the notice «La aplicación enviará la clave elegida por SSH a los equipos seleccionados. Requiere confiar en cada destino.»), then confirm. Cancelling or changing the snapshot before confirming applies nothing.
4. Wait for the background update and read the per-device columns **Pi**, **Gentle Shell**, **Hermes**, and **Device result**. Partial, skipped, or failed outcomes are never shown as complete success. After a confirmed apply, the selected token is intentionally written into the existing OpenCode Go credential files for those clients on each selected target (including this PC when Legion is selected). The window then shows short restart guidance: restart Pi, Gentle Shell, Hermes, and any Hermes gateway, or open a new session.

### Optional desktop-menu entry (not installed now)

`opencode-go-switcher.desktop` is a template; nothing is installed automatically. To add a menu entry, edit the `Exec=` line inside it to the absolute path of the built binary (for example `/home/you/opencode-go-switcher/target/release/opencode-go-switcher`) and copy it to `~/.local/share/applications/opencode-go-switcher.desktop`. The app opens with no saved selection and never applies automatically.

## Prerequisites

| Area | Requirement |
|------|-------------|
| Build | Rust/Cargo plus GTK 3 development files (`gtk+-3.0` visible to `pkg-config`) on Linux. `cargo build --release --locked` uses the committed `Cargo.lock`; no Python is needed to build or run the app. |
| Desktop runtime | Linux GTK 3 display (X11 or Wayland). The binary links GTK 3 and Secret Service through Cargo's `desktop` feature. |
| Keyring | A Secret Service provider (for example GNOME Keyring) with the default collection available and unlocked. If it is missing, locked, denied, ambiguous, or invalid, the window shows fixed safe feedback and a **Retry** button; there is no plaintext fallback. |
| Keyring schema | Slots `A` and `B` are separate items in the default collection with `xdg:schema=org.opencode-go-switcher.tokens` and `slot=A` or `slot=B`, labelled `OpenCode Go token slot A`/`B`. Lookups use those attributes, reject duplicate/ambiguous matches, and replace matching items in place. |
| SSH | OpenSSH client on Legion, key-based noninteractive auth, and every selected remote host key already trusted in `known_hosts` before use. Calls use `BatchMode=yes`, `StrictHostKeyChecking=yes`, agent/X11/forwarding disabled, and fixed timeouts. The app never scans or edits `known_hosts`. |
| Users | Leave username entries empty to use `~/.ssh/config` or the OpenSSH default login, or enter a validated override per logical device. One override applies per logical device. |
| Remote hosts | No app install is needed: remote `python3` on macOS/POSIX targets (Hexatron, Mac mini, Legion fallback, MacBook Neo) and the fixed `py -3` launcher on both Windows targets (`.42` and `.77`), plus the existing Pi/Gentle Shell/Hermes profiles for that user. |
| Device labels | Labels for `.31`, `.42`, `.17`, `.149`, `.77`, and `.97` (Hexatron, Windows, Mac mini, Legion, Windows (.77), MacBook Neo) are design assumptions, not verified identities. Both Windows machines are separate targets distinguished by IP; MacBook Neo is a separate macOS device. `.60` is not accepted, aliased, or contacted. Reachability is not checked and no online status is shown. |

## Rust desktop + local update vs legacy Python reference

| Part | Where it runs | Role |
|------|---------------|------|
| `target/release/opencode-go-switcher` | This Linux desktop | Production controller: GTK 3 window, keyring slots, six-device selection, confirmation, background worker, and local receiver updates in Rust. |
| Embedded `receiver.py` payload | Selected remote hosts only | Unchanged remote-only SSH payload sent over stdin for wire compatibility with existing remote hosts. It is never executed locally by the app. |
| `app.py`, `fleet.py`, `receiver.py` | Repository reference only | Earlier Python UI/dispatch implementation and the receiver conformance reference, kept intact for regression testing. The Rust binary does not call or require Python locally. |

## Storage, safety, and limits

| Topic | Behavior |
|-------|----------|
| Token storage | The central slots `A` and `B` live only as Secret Service items in the default collection using the schema above. The app keeps no token copies in its own files, argv, environment variables, logs, dialogs, confirmation text, results, or error text, clears the masked entry after each save attempt, and wraps live token buffers with `zeroize`. After a confirmed Apply, the selected token is intentionally written by the local Rust receiver or remote `receiver.py` into the existing client credential files on selected targets. |
| Apply boundary | Saving or selecting a slot never dispatches and does not write any target file. After an explicit confirmation naming the slot and every selected target, the chosen token is sent only to selected devices: Legion (`.149`) updates locally when it is this machine, and other selected devices receive it only over SSH with `receiver.py` on stdin. Unselected devices are untouched. |
| Results | Each selected device shows separate Pi, Gentle Shell, and Hermes outcomes plus its device outcome. Partial, skipped, and failed reasons are shown explicitly; old results are cleared when inputs change or a new run starts; inputs stay locked while the worker runs; stale completions are ignored; and only fixed sanitized reasons are displayed. |
| Limits | Updates are on disk for existing profiles only: missing profiles are skipped, unrelated providers and OpenCode Zen keys are preserved, and custom/invalid/symlink profile layouts are refused. There is no rollback across devices, no live profile verification, and no automatic profile creation. |

## Warm start after switching

Restart Pi, Gentle Shell, Hermes, and any running Hermes gateway or daemon (or open a new session) so they reload the credential from disk. Already-running sessions may keep the previous credential in memory until restarted; the app does not signal processes or verify live requests.

## Related docs

- [docs/fleet.md](docs/fleet.md) — fixed six-address / six-device inventory, SSH safety, direct `.77`/`.97` dispatch, and report contract.
- [docs/profiles.md](docs/profiles.md) — exact Pi, Gentle Shell, and Hermes storage locations, precedence, receiver validation, and limitations.

## Verification

Desktop GUI and keyring-store tests run real GTK under Xvfb with disposable homes, synthetic tokens, and injected fake keyring/dispatch seams only (no real keyring, homes, SSH, or network targets):

```sh
GSETTINGS_BACKEND=memory NO_AT_BRIDGE=1 xvfb-run -a cargo test --locked --offline --test desktop -- --test-threads=1
GSETTINGS_BACKEND=memory NO_AT_BRIDGE=1 xvfb-run -a cargo test --locked --offline -- --test-threads=1
cargo fmt --check
```

The unchanged Python reference suites remain available for regression comparison only; they are not required by the Rust app.
