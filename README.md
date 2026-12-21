# OpenCode Go Switcher

Native Rust GTK 3 desktop window to switch the OpenCode Go credential for Pi, Gentle Shell, and Hermes across the six fixed fleet devices. Saved accounts live only in the user's Secret Service keyring: legacy slots **A** and **B** remain compatible, and you can add three or more named accounts with no fixed two-account ceiling. Applying a selected account writes its saved token into the existing client credential files on each selected target, locally on Legion through the Rust receiver and over strict SSH on trusted remote devices.

The compiled binary is the whole controller: no local Python runtime, wrapper, or mockup is involved.

## Quick path

1. Build the release binary, then install it per user with its own menu launcher and icon:

   ```sh
   cargo build --release --locked
   install -Dm755 target/release/opencode-go-switcher ~/.local/bin/opencode-go-switcher
   install -Dm644 opencode-go-switcher.svg ~/.local/share/icons/hicolor/scalable/apps/opencode-go-switcher.svg
   install -Dm644 opencode-go-switcher.desktop ~/.local/share/applications/opencode-go-switcher.desktop
   sed -i \
     -e "s|^Exec=.*|Exec=$HOME/.local/bin/opencode-go-switcher|" \
     -e "s|^Icon=.*|Icon=$HOME/.local/share/icons/hicolor/scalable/apps/opencode-go-switcher.svg|" \
     ~/.local/share/applications/opencode-go-switcher.desktop
   desktop-file-validate ~/.local/share/applications/opencode-go-switcher.desktop
   ```

   Launch **OpenCode Go Switcher** from the Ubuntu applications menu (or run `~/.local/bin/opencode-go-switcher`). The repository `opencode-go-switcher.desktop` and `opencode-go-switcher.svg` are the installed launcher and icon sources; nothing is installed or launched automatically by the app.

2. In **Saved accounts (keyring)**, the single scrollable list shows only real saved accounts. If no accounts are stored yet, the window shows an add-first prompt and only **Add account** is enabled. Type a unique **New account name** and paste its token into the masked field, then click **Add account**. Adding stores the name in the keyring item label and the token only in the secret, clears both input fields, and does not contact any device or write client files. Add as many named accounts as you need; the list scrolls for many accounts or long names.

3. Choose the active account for Apply by clicking its row in the list (or focus the list and use Up/Down/Home/End). The active row is labeled **Active** and repeated in **Active for Apply**; the **Apply** button and confirmation always name it. Adding another account keeps an existing selection, and reloading keeps it by stable account identity while that account still exists. Selecting or saving never applies anything.

4. To rename the active saved account—including a really saved legacy **Slot A** or **Slot B**—without re-entering its token, type the new name in **Selected account name** and click **Rename selected**. This updates only the keyring item label; the token and account identity stay unchanged.

5. To replace the active account's saved token deliberately, paste the new token into the masked field and click **Update selected token**. Only that account is updated; its name and account identity stay the same, and the token field is cleared. Blank, duplicate, control-character, or direction-override names and invalid tokens are rejected before any keyring write; creating a new account never overwrites another item.

6. Select one, several, or **All devices**, optionally enter a per-device SSH username override, and click **Apply `<account name>`…** for the active account. Review the confirmation—it names the actual active account, every selected device/username, and the notice «La aplicación enviará la clave elegida por SSH a los equipos seleccionados. Requiere confiar en cada destino.»—then explicitly confirm. Cancelling, changing the account/token/targets/username snapshot, or a keyring failure before confirming applies nothing.

7. Wait for the background update and read the per-device columns **Pi**, **Gentle Shell**, **Hermes**, and **Device result**. The result summary names the selected account. Partial, skipped, or failed outcomes are never shown as complete success. After a confirmed apply, the selected token is intentionally written into the existing OpenCode Go credential files for those clients on each selected target (including this PC when Legion is selected). The window then shows short restart guidance: restart Pi, Gentle Shell, Hermes, and any Hermes gateway, or open a new session.

Selecting, adding, renaming, or updating an account never dispatches. Reloading the app discovers all saved named accounts again; select the account you want and apply it explicitly.

## Prerequisites

| Area | Requirement |
|------|-------------|
| Build | Rust/Cargo plus GTK 3 development files (`gtk+-3.0` visible to `pkg-config`) on Linux. `cargo build --release --locked` uses the committed `Cargo.lock`; no Python is needed to build or run the app. |
| Desktop runtime | Linux GTK 3 display (X11 or Wayland). The binary links GTK 3 and Secret Service through Cargo's `desktop` feature. |
| Keyring | A Secret Service provider (for example GNOME Keyring) with the default collection available and unlocked. If it is missing, locked, denied, ambiguous, or invalid, the window shows fixed safe feedback and a **Retry** button; there is no plaintext fallback. |
| Keyring schema | Every account is an item in the default collection with `xdg:schema=org.opencode-go-switcher.tokens` and a `slot` attribute. Legacy **A**/`slot=A` and **B**/`slot=B` items stay compatible and appear as **Slot A**/**Slot B** even when their label is empty or still the old default label. New accounts use a stable, unique, opaque `slot` value (never the name or token) and keep the user-visible name in the editable item label. Renaming changes only the label; updating replaces only the matching slot item. |
| Metadata visibility | Keyring item labels and attributes (`xdg:schema`, `slot`) are public metadata readable by keyring tools or applications with keyring access. Account names are public metadata; tokens are never placed in labels, attributes, window text, dialogs, logs, or errors. Only the item secret holds the token. |
| SSH | OpenSSH client on Legion, key-based noninteractive auth, and every selected remote host key already trusted in `known_hosts` before use. Calls use `BatchMode=yes`, `StrictHostKeyChecking=yes`, agent/X11/forwarding disabled, and fixed timeouts. The app never scans or edits `known_hosts`. |
| Users | Leave username entries empty to use `~/.ssh/config` or the OpenSSH default login, or enter a validated override per logical device. One override applies per logical device. |
| Remote hosts | No app install is needed: remote `python3` on macOS/POSIX targets (Hexatron, Mac mini, Legion fallback, MacBook Neo) and the fixed `py -3` launcher on both Windows targets (`.42` and `.77`), plus the existing Pi/Gentle Shell/Hermes profiles for that user. |
| Device labels | Labels for `.31`, `.42`, `.17`, `.149`, `.77`, and `.97` (Hexatron, Windows, Mac mini, Legion, Windows (.77), MacBook Neo) are design assumptions, not verified identities. Both Windows machines are separate targets distinguished by IP; MacBook Neo is a separate macOS device. `.60` is not accepted, aliased, or contacted. Reachability is not checked and no online status is shown. |

## Rust desktop + local update vs legacy Python reference

| Part | Where it runs | Role |
|------|---------------|------|
| `target/release/opencode-go-switcher` | This Linux desktop | Production controller: GTK 3 window, named keyring accounts with legacy A/B compatibility, six-device selection, confirmation, background worker, and local receiver updates in Rust. |
| Embedded `receiver.py` payload | Selected remote hosts only | Unchanged remote-only SSH payload sent over stdin for wire compatibility with existing remote hosts. It is never executed locally by the app. |
| `app.py`, `fleet.py`, `receiver.py` | Repository reference only | Earlier Python UI/dispatch implementation and the receiver conformance reference, kept intact for regression testing. The Rust binary does not call or require Python locally. |

## Storage, safety, and limits

| Topic | Behavior |
|-------|----------|
| Token storage | All accounts live only as Secret Service items in the default collection with the schema above. Labels and attributes are public metadata; the token lives only in the item secret. The app keeps no token copies in its own files, argv, environment variables, logs, dialogs, confirmation text, results, or error text, clears masked token fields after attempts, and wraps live token buffers with `zeroize`. After a confirmed Apply, the selected token is intentionally written by the local Rust receiver or remote `receiver.py` into the existing client credential files on selected targets. |
| Account identity and names | Legacy `slot=A`/`slot=B` items are discovered with default names **Slot A**/**Slot B** when unlabelled; new items get a stable opaque `slot` attribute and a human label. Names preserve Unicode and reject blank, whitespace-only, overlong, control, zero-width/bidi-override, and duplicate (case-insensitive, trimmed) names before writes. Creating uses non-replacing keyring writes so it cannot overwrite another account; explicit token updates replace only the selected slot; renames use label-only updates. There is no automatic migration, deletion, or plaintext fallback, and unrelated schema items are never read, changed, or deleted. |
| Apply boundary | Adding, selecting, renaming, or updating an account never dispatches and does not write any target file. After an explicit confirmation naming the actual account name and every selected target, the chosen token is sent only to selected devices: Legion (`.149`) updates locally when it is this machine, and other selected devices receive it only over SSH with `receiver.py` on stdin. Unselected devices are untouched. The confirmation snapshot includes the account name, token, selection, usernames, and revision; any change or keyring failure cancels before dispatch. |
| Results | Each selected device shows separate Pi, Gentle Shell, and Hermes outcomes plus its device outcome. The summary names the applied account. Partial, skipped, and failed reasons are shown explicitly; old results are cleared when inputs change or a new run starts; inputs stay locked while the worker runs; stale completions are ignored; and only fixed sanitized reasons are displayed. |
| Limits | Updates are on disk for existing profiles only: missing profiles are skipped, unrelated providers and OpenCode Zen keys are preserved, and custom/invalid/symlink profile layouts are refused. There is no account deletion in the window, no automatic migration of legacy items, no rollback across devices, no live profile verification, and no automatic profile creation. |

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
git diff --check
```

The unchanged Python reference suites remain available for regression comparison only; they are not required by the Rust app.
