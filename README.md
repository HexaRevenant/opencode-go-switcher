# OpenCode Go Switcher

Native Linux GTK 3 window to switch the OpenCode Go credential for Pi, Gentle Shell, and Hermes across the six fixed fleet devices. The two editable token slots live centrally and only in the user's Secret Service keyring; applying a slot writes the selected token into the existing Pi, Gentle Shell, and Hermes credential files on each selected target (locally on Legion or over strict SSH on trusted remote devices).

## Quick path

1. On Legion, from this directory run:

   ```sh
   python3 -B app.py
   ```

   Use `/usr/bin/python3 -B app.py` if your `python3` lacks PyGObject GTK 3 and Secret Service (`gi.repository.Secret` 1). Nothing needs to be installed or built for the app itself.
2. Choose **Slot A** or **Slot B**, paste the token into the masked field, and click **Save to slot A/B**. Saving stores only the keyring slot, clears the field, and does not contact devices or write client files. Saving again replaces that slot.
3. Select one, several, or **All devices** and optionally enter a per-device SSH username override. Click **Apply slot A/B…**, review the confirmation (chosen slot, targets, and the notice that the credential will be sent over SSH to selected remote machines), and confirm. Cancelling changes nothing.
4. Wait for the background update and read the per-device columns: **Pi**, **Gentle Shell**, **Hermes**, and **Device result**. After a confirmed Apply, the selected token is intentionally written into the existing OpenCode Go credential files for those clients on each selected target (including this PC when Legion is selected). A partial, skipped, or failed outcome is never shown as complete success. Then restart affected clients.

### Optional desktop-menu launcher (not installed now)

Create `~/.local/share/applications/opencode-go-switcher.desktop` yourself with the real absolute path to this directory:

```ini
[Desktop Entry]
Type=Application
Name=OpenCode Go Switcher
Exec=/usr/bin/python3 -B /absolute/path/to/opencode-go-switcher/app.py
Icon=utilities-terminal
Terminal=false
Categories=Utility;
```

The app opens with no saved selection and never applies automatically.

## Prerequisites

| Area | Requirement |
|------|-------------|
| Desktop runtime | `/usr/bin/python3` with PyGObject, GTK 3, and libsecret (`Secret` 1) on Legion. |
| Keyring | A Secret Service provider (for example GNOME Keyring) with the default collection available and unlocked. If it is missing, locked, or denied, the window shows safe feedback and a **Retry** button; there is no plaintext file fallback. |
| SSH | OpenSSH client on Legion, key-based noninteractive auth, and every selected target host key already trusted in `known_hosts` before use. Calls use `BatchMode=yes`, `StrictHostKeyChecking=yes`, agent/X11/forwarding disabled, and fixed timeouts. This app never scans or edits `known_hosts`. |
| Users | Leave username entries empty to use `~/.ssh/config` or the OpenSSH default login, or enter a validated override per logical device. One override applies per logical device. |
| Remote hosts | No app install is needed: remote `python3` on macOS/POSIX targets (Hexatron, Mac mini, Legion fallback, MacBook Neo) and the fixed `py -3` launcher on both Windows targets (`.42` and `.77`), plus the existing Pi/Gentle Shell/Hermes profiles for that user. |
| Device labels | Labels for `.31`, `.42`, `.17`, `.149`, `.77`, and `.97` (Hexatron, Windows, Mac mini, Legion, Windows (.77), MacBook Neo) are design assumptions, not verified identities. Both Windows machines are separate targets distinguished by IP; MacBook Neo is a separate macOS device. `.60` is not accepted or contacted. Reachability is not checked and no online status is shown. |

## Storage, safety, and limits

| Topic | Behavior |
|-------|----------|
| Token storage | The central slots `A` and `B` live only as Secret Service items with schema `org.opencode-go-switcher.tokens` and attribute `slot=A`/`slot=B` in the default collection. The app keeps no token copies in its own files, argv, environment variables, logs, dialogs, confirmation text, results, or exception text, and clears the masked entry after each save attempt. After a confirmed Apply, the selected token is intentionally written by `receiver.py` into the existing client credential files on each selected target (including this PC when Legion is selected). |
| Apply boundary | Saving or selecting a slot never dispatches and does not write any target file. After an explicit confirmation naming the slot and every selected target, the chosen token is sent to the selected devices only and `receiver.py` writes it into their existing Pi, Gentle Shell, and Hermes credential entries. Legion (`.149`) updates locally on this PC when that address belongs to this machine; other selected devices receive the credential only over SSH, with `receiver.py` fed on stdin. Unselected devices are untouched. |
| Results | Each selected device shows separate Pi, Gentle Shell, and Hermes outcomes plus its device outcome. Skipped and failed reasons are shown explicitly; partial outcomes are labelled partial, old results are cleared when inputs change or a new run starts, and only fixed sanitized reasons are displayed. |
| Limits | Updates are on disk for existing profiles only: missing profiles are skipped, unrelated providers and OpenCode Zen keys are preserved, and custom/invalid/symlink profile layouts are refused. There is no rollback across devices, no live profile verification, and no automatic profile creation. |

## Warm start after switching

Restart Pi, Gentle Shell, Hermes, and any running Hermes gateway or daemon (or open a new session) so they reload the credential from disk. Already-running sessions may keep the previous credential in memory until restarted; the app does not signal processes or verify live requests.

## Related docs

- [docs/fleet.md](docs/fleet.md) — fixed six-address / six-device inventory, SSH safety, direct `.77`/`.97` dispatch, and report contract.
- [docs/profiles.md](docs/profiles.md) — exact Pi, Gentle Shell, and Hermes storage locations, precedence, receiver validation, and limitations.

## Verification

Tests run real GTK under Xvfb with disposable homes, synthetic tokens, and fake keyring/SSH seams only:

```sh
GSETTINGS_BACKEND=memory NO_AT_BRIDGE=1 xvfb-run -a python3 -B -m unittest discover -s tests -p 'test_app.py' -v
GSETTINGS_BACKEND=memory NO_AT_BRIDGE=1 xvfb-run -a python3 -B -m unittest discover -s tests
```
