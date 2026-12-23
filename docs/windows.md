# OpenCode Go Switcher for Windows (local PC only)

This is the native Windows x64 edition of the existing Rust desktop app. It updates the saved OpenCode Go credential for the six existing local clients on **this Windows PC only**: Pi, Gentle Shell, Hermes, Token Bar, OpenCode, and Rune. It is a portable single executable with no installer, service, registry setup, Python runtime, GTK, or Secret Service dependency.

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
6. **Apply selected token** is enabled only with a valid selected account. Clicking it revalidates the account against Windows Credential Manager and then opens a native confirmation that names the selected account, this Windows PC, and all six local clients. The confirmation defaults to **No**; cancelling or dismissing it performs zero writes and zero updates.
7. After explicit confirmation, the saved token is applied once to the existing local profiles for Pi, Gentle Shell, Hermes, Token Bar, OpenCode, and Rune on this PC. Controls stay locked while the update runs and duplicate dispatch is ignored.
8. **Results** keeps six independent rows (Pi, Gentle Shell, Hermes, Token Bar, OpenCode, Rune), each with its own status and fixed plain-English message. Full success is shown only when all six clients are updated; five of six is partial. Rune requires its installed, authenticated, registered local Rune service; if the profile or service registration is missing, open Rune on this PC to register/start it and apply again. After updated results, restart the affected clients (including any Hermes gateway) or open a new session.

## Limits and safety

- This edition is **local to the current Windows PC and user**. It has no fleet, SSH, remote host, device, or user selectors, no network dispatch, no account import/export, no installer, no registry writes, and no background service.
- The app changes only existing supported local profiles. Missing profiles are skipped; custom, invalid, symlink/reparse, ambiguous, or corrupt layouts are refused. It does not create profiles, delete accounts, edit Rune's SQLite storage, reconfigure providers, validate a live subscription, or roll back changes across clients.
- Windows Credential Manager holds the named accounts for the current user; the token lives only in the credential blob, never in the account name or metadata. A controlled stale check runs before update/rename/apply; external concurrent changes between read and write are refused rather than forced.
- **Rune** updates go through Rune's registered, authenticated local service on this PC. Open Rune first if that service is not registered or running.
- The embedded manifest requests normal user privileges (`asInvoker`) and Common Controls 6. The executable is portable and unsigned.

## Verification

The deterministic behavior tests use in-memory fake stores and local dispatch fakes only; no real Windows Credential Manager entry, credential, profile, network, or device is accessed:

```sh
cargo test --locked --offline --target x86_64-pc-windows-gnu --test windows_desktop --no-run
```

The test executable includes model, geometry, and native Win32 window creation smoke tests. Builds and tests on a Windows host are still required before release; a real Windows Credential Manager round-trip is explicit opt-in in the store test suite.
