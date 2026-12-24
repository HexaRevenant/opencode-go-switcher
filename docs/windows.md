# OpenCode Go Switcher for Windows (local PC only)

This is the native Windows x64 edition of the existing Rust desktop app. It updates the saved OpenCode Go credential for the Windows-applicable local clients on **this Windows PC only**: Pi, Gentle Shell, Hermes, OpenCode, and Rune. Token Bar is a Linux-only GNOME Shell client and is not applicable on Windows. The shared receiver report still keeps its six client fields for schema compatibility. This is a portable single executable with no installer, service, registry setup, Python runtime, GTK, or Secret Service dependency.

## Build

Build the portable executable with the default features (GTK and Secret Service are excluded on Windows):

```sh
cargo build --release --locked --offline --target x86_64-pc-windows-gnu
```

The executable is `target/x86_64-pc-windows-gnu/release/opencode-go-switcher.exe`. The build embeds the application icon (multiple sizes) and a Common Controls 6 manifest with the Windows resource compiler. The binary is unsigned; Windows may show a SmartScreen warning for a portable download.

## Using the window

1. **Saved accounts** live in the current user's Windows Credential Manager as generic credentials under an opaque account slot. No accounts are imported from Linux or any other tool. If none exist yet, the list is empty and **Apply selected token** stays disabled.
2. Enter an **Account name** and **Token (masked)** and click **Add account**. The token field is a standard masked password control and is never shown in labels, messages, titles, confirmations, results, logs, or errors. Adding the first account does not select it, and adding another account keeps any existing selection.
3. Select a row in **Saved accounts on this PC** (mouse or keyboard Up/Down/Home/End) only when you want it available for a later Apply. Selecting never applies or writes anything. The active summary reads **Selected for Apply: `<name>`** or **Selected for Apply: none**.
4. **Rename selected** changes only the selected account name using the stale-checked store operation. It does not require re-entering the token.
5. **Update selected token** stores a new token for the selected account after revalidating its snapshot name and current token. Leave **Account name** empty; while it has text, updating is blocked and your valid token draft is preserved so it cannot overwrite a different account by mistake.
6. **Apply selected token** is enabled only with a valid selected account. Clicking it revalidates the account against Windows Credential Manager and then opens a native confirmation that names the selected account, this Windows PC, and the Windows-applicable local clients Pi, Gentle Shell, Hermes, OpenCode, and Rune, and states that Token Bar is Linux-only and not applicable on Windows. The confirmation defaults to **No**; cancelling or dismissing it performs zero writes and zero updates.
7. After explicit confirmation, the saved token is applied once to the existing local profiles for Pi, Gentle Shell, Hermes, OpenCode, and Rune on this PC. Token Bar is not applicable on Windows. Controls stay locked while the update runs and duplicate dispatch is ignored.
8. **Results** keeps six rows for shared report compatibility (Pi, Gentle Shell, Hermes, Token Bar, OpenCode, Rune). The Token Bar row is marked **Not applicable** with a Linux-only message and never blocks completion. Missing profiles, skipped clients, and a missing Rune service registration do not block Complete: **Complete** is shown when the receiver result is `Updated` (at least one present client updated and no client failed). A Token-Bar-only `Partial` (the only failed client is Token Bar) is also shown as **Complete** because Token Bar is not applicable on Windows and never blocks Complete. **Partial** is shown when the receiver result is `Partial` with a Windows-applicable client failed, and **Failed** when the receiver result is `Failed`. Rune requires its installed, authenticated, registered local Rune service; if the profile or service registration is missing, its row still guides you to open Rune on this PC, and you can apply again after opening it. After updated results, restart Pi, Gentle Shell, Hermes, OpenCode, and Rune (including any Hermes gateway) or open a new session; Token Bar is Linux-only and not applicable on Windows.

## Limits and safety

- This edition is **local to the current Windows PC and user**. It has no fleet, SSH, remote host, device, or user selectors, no network dispatch, no account import/export, no installer, no registry writes, and no background service.
- The app changes only existing supported local profiles. Missing profiles are skipped; custom, invalid, symlink/reparse, ambiguous, or corrupt layouts are refused. It does not create profiles, delete accounts, edit Rune's SQLite storage, reconfigure providers, validate a live subscription, or roll back changes across clients.
- **Hermes profile location on Windows** is resolved in this order: a set, non-empty `HERMES_HOME` is used only as given (missing directory reports skipped `profile_missing`; unsafe path, reparse point, or non-directory reports the existing failed reason and never falls back); otherwise the existing `%LOCALAPPDATA%\hermes` profile (the profile's `AppData\Local\hermes` directory) is preferred when it is an existing directory; otherwise `%USERPROFILE%\.hermes` is used when it exists; otherwise Hermes is skipped as `profile_missing`. When both default directories exist, only `%LOCALAPPDATA%\hermes\.env` is updated. POSIX hosts keep `~/.hermes` unchanged. The same Windows resolution applies in the Windows Rust local receiver and the Python remote receiver; existing private/safe-path, atomic-write, line-preserving `.env`, and fixed-reason behavior is unchanged.
- **Token Bar** is Linux-only (GNOME Shell). The Windows local window marks its row **Not applicable**, never counts it as a missing profile to fix, and never lets it block Complete, including when Token Bar is the only failed client and the receiver result is `Partial`. The shared receiver JSON still carries the `token_bar` field for schema compatibility.
- Windows Credential Manager holds the named accounts for the current user; the token lives only in the credential blob, never in the account name or metadata. A controlled stale check runs before update/rename/apply; external concurrent changes between read and write are refused rather than forced.
- **Rune** updates go through Rune's registered, authenticated local service on this PC. Open Rune first if that service is not registered or running; a missing registration is skipped and does not block Complete.
- The embedded manifest requests normal user privileges (`asInvoker`) and Common Controls 6. The executable is portable and unsigned.

## Verification

The deterministic behavior tests use in-memory fake stores, local dispatch fakes, and disposable simulated Windows homes only; no real Windows Credential Manager entry, credential, profile, network, or device is accessed:

```sh
cargo test --locked --offline
python3 -B -m unittest discover -s tests -p 'test_receiver.py' -v
cargo test --locked --offline --target x86_64-pc-windows-gnu --test windows_desktop --no-run
cargo test --locked --offline --target x86_64-pc-windows-gnu --no-run
```

On Linux the model and Hermes resolution tests run against simulated Windows homes and platforms; the Python receiver tests cover the remote Windows Hermes resolver as well. The Windows test executables include model, geometry, and native Win32 window creation smoke tests. Builds and tests on a Windows host are still required before release; a real Windows Credential Manager round-trip is explicit opt-in in the store test suite.
