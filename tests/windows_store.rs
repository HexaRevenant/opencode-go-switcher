//! Public behavior tests for the Windows Credential Manager account store.
//!
//! Deterministic tests use only an injected fake backend with synthetic tokens.
//! The opt-in native test reads or writes the real Windows Credential Manager
//! only when `OGS_RUN_WINDOWS_CREDENTIAL_TESTS=1`, and removes only the
//! synthetic credentials it created.

#![cfg(windows)]

use opencode_go_switcher::receiver::MAX_TOKEN_BYTES;
use opencode_go_switcher::store::{
    KeyringError, TokenStore, WindowsCredentialBackend, WindowsCredentialRecord,
    WindowsCredentialStore, ACCOUNT_NAME_MAX_CHARS, WINDOWS_ACCOUNT_COMMENT,
    WINDOWS_CREDENTIAL_PERSIST_LOCAL_MACHINE, WINDOWS_CREDENTIAL_TYPE_GENERIC,
    WINDOWS_ENUMERATION_FILTER, WINDOWS_TARGET_PREFIX,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Security::Credentials::{CredDeleteW, CRED_TYPE_GENERIC};
use zeroize::Zeroizing;

const TOKEN_A: &str = "sk-fake-alpha-1";
const TOKEN_B: &str = "sk-fake-beta-2";
const TOKEN_C: &str = "sk-fake-gamma-3";

fn record(
    target_name: &str,
    user_name: &str,
    comment: &str,
    token: &str,
) -> WindowsCredentialRecord {
    WindowsCredentialRecord {
        target_name: target_name.to_string(),
        user_name: user_name.to_string(),
        comment: comment.to_string(),
        credential_type: WINDOWS_CREDENTIAL_TYPE_GENERIC,
        persist: WINDOWS_CREDENTIAL_PERSIST_LOCAL_MACHINE,
        blob: Zeroizing::new(token.as_bytes().to_vec()),
    }
}

fn own_record(slot: &str, name: &str, token: &str) -> WindowsCredentialRecord {
    record(
        &format!("{WINDOWS_TARGET_PREFIX}{slot}"),
        name,
        WINDOWS_ACCOUNT_COMMENT,
        token,
    )
}

struct FakeState {
    entries: Vec<WindowsCredentialRecord>,
    enumerate_calls: Vec<String>,
    write_calls: Vec<(WindowsCredentialRecord, bool)>,
    enumerate_error: Option<KeyringError>,
    write_error: Option<KeyringError>,
    ignore_filter: bool,
}

#[derive(Clone)]
struct FakeBackend {
    state: Arc<Mutex<FakeState>>,
}

impl FakeBackend {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(FakeState {
                entries: Vec::new(),
                enumerate_calls: Vec::new(),
                write_calls: Vec::new(),
                enumerate_error: None,
                write_error: None,
                ignore_filter: false,
            })),
        }
    }

    fn insert(&self, record: WindowsCredentialRecord) {
        self.state.lock().unwrap().entries.push(record);
    }

    fn set_enumerate_error(&self, error: Option<KeyringError>) {
        self.state.lock().unwrap().enumerate_error = error;
    }

    fn set_write_error(&self, error: Option<KeyringError>) {
        self.state.lock().unwrap().write_error = error;
    }

    fn set_ignore_filter(&self, ignore_filter: bool) {
        self.state.lock().unwrap().ignore_filter = ignore_filter;
    }

    fn entries(&self) -> Vec<WindowsCredentialRecord> {
        self.state.lock().unwrap().entries.clone()
    }

    fn enumerate_calls(&self) -> Vec<String> {
        self.state.lock().unwrap().enumerate_calls.clone()
    }

    fn write_calls(&self) -> Vec<(WindowsCredentialRecord, bool)> {
        self.state.lock().unwrap().write_calls.clone()
    }

    fn write_count(&self) -> usize {
        self.state.lock().unwrap().write_calls.len()
    }
}

impl WindowsCredentialBackend for FakeBackend {
    fn enumerate_credentials(
        &mut self,
        filter: &str,
    ) -> Result<Vec<WindowsCredentialRecord>, KeyringError> {
        let mut state = self.state.lock().unwrap();
        state.enumerate_calls.push(filter.to_string());
        if let Some(error) = state.enumerate_error {
            return Err(error);
        }
        let prefix = filter.strip_suffix('*');
        let ignore_filter = state.ignore_filter;
        let matches = |target: &str| {
            if ignore_filter {
                return true;
            }
            match prefix {
                Some(prefix) => target.starts_with(prefix),
                None => target == filter,
            }
        };
        Ok(state
            .entries
            .iter()
            .filter(|entry| matches(&entry.target_name))
            .cloned()
            .collect())
    }

    fn write_credential(
        &mut self,
        record: &WindowsCredentialRecord,
        replace: bool,
    ) -> Result<(), KeyringError> {
        let mut state = self.state.lock().unwrap();
        state.write_calls.push((record.clone(), replace));
        if let Some(error) = state.write_error {
            return Err(error);
        }
        let existing = state.entries.iter().position(|entry| {
            entry.target_name == record.target_name
                && entry.credential_type == record.credential_type
        });
        match (replace, existing) {
            (false, None) => state.entries.push(record.clone()),
            (false, Some(_)) => return Err(KeyringError::Failed),
            (true, Some(index)) => state.entries[index] = record.clone(),
            (true, None) => return Err(KeyringError::Failed),
        }
        Ok(())
    }
}

fn summary(
    accounts: &[opencode_go_switcher::store::StoredAccount],
) -> Vec<(String, String, String)> {
    accounts
        .iter()
        .map(|account| {
            (
                account.slot.clone(),
                account.name.clone(),
                account.token.to_string(),
            )
        })
        .collect()
}

fn target_for(slot: &str) -> String {
    format!("{WINDOWS_TARGET_PREFIX}{slot}")
}

#[test]
fn create_load_and_reload_named_accounts_in_stable_slot_order_without_writes() {
    let backend = FakeBackend::new();
    let mut store = WindowsCredentialStore::with_backend(backend.clone());
    assert!(store.load_accounts().unwrap().is_empty());
    assert_eq!(backend.write_count(), 0);

    let alpha = store.create_account("Alpha", TOKEN_A).unwrap();
    let zeta = store.create_account("Zeta", TOKEN_B).unwrap();
    let saved = store.create_account("Saved account 1", TOKEN_C).unwrap();
    let slots = [alpha.clone(), zeta.clone(), saved.clone()];
    let unique: std::collections::BTreeSet<&str> = slots.iter().map(String::as_str).collect();
    assert_eq!(unique.len(), 3);
    for slot in &slots {
        assert!(!slot.is_empty());
        assert!(!slot.contains(TOKEN_A));
        assert!(!slot.contains(TOKEN_B));
        assert!(!slot.contains(TOKEN_C));
    }
    assert_eq!(backend.write_count(), 3);

    let accounts = store.load_accounts().unwrap();
    assert_eq!(accounts.len(), 3);
    assert_eq!(backend.write_count(), 3, "loading must not write");
    let loaded: BTreeMap<&str, (&str, &str)> = accounts
        .iter()
        .map(|account| {
            (
                account.slot.as_str(),
                (account.name.as_str(), account.token.as_str()),
            )
        })
        .collect();
    assert_eq!(loaded[alpha.as_str()], ("Alpha", TOKEN_A));
    assert_eq!(loaded[zeta.as_str()], ("Zeta", TOKEN_B));
    assert_eq!(loaded[saved.as_str()], ("Saved account 1", TOKEN_C));

    let mut sorted_slots: Vec<&str> = accounts.iter().map(|a| a.slot.as_str()).collect();
    sorted_slots.sort();
    assert_eq!(
        accounts.iter().map(|a| a.slot.as_str()).collect::<Vec<_>>(),
        sorted_slots
    );

    let mut reopened = WindowsCredentialStore::with_backend(backend.clone());
    let reloaded = reopened.load_accounts().unwrap();
    assert_eq!(summary(&reloaded), summary(&accounts));
    assert_eq!(backend.write_count(), 3, "reloading must not write");
    assert_eq!(backend.entries().len(), 3);
}

#[test]
fn load_sorts_by_slot_regardless_of_enumeration_order_and_allows_neutral_names() {
    let backend = FakeBackend::new();
    for (slot, name, token) in [
        ("slot-3", "B", "sk-fake-b"),
        ("slot-1", "A", "sk-fake-a"),
        ("slot-2", "42", "sk-fake-42"),
        ("slot-0", "Saved account 1", "sk-fake-saved"),
    ] {
        backend.insert(own_record(slot, name, token));
    }
    let mut store = WindowsCredentialStore::with_backend(backend.clone());
    let accounts = store.load_accounts().unwrap();
    assert_eq!(
        accounts
            .iter()
            .map(|a| (a.slot.as_str(), a.name.as_str(), a.token.as_str()))
            .collect::<Vec<_>>(),
        vec![
            ("slot-0", "Saved account 1", "sk-fake-saved"),
            ("slot-1", "A", "sk-fake-a"),
            ("slot-2", "42", "sk-fake-42"),
            ("slot-3", "B", "sk-fake-b"),
        ]
    );
    assert_eq!(backend.write_count(), 0);
}

#[test]
fn debug_format_redacts_credential_blob_but_keeps_metadata() {
    let token = "sk-synthetic-debug-secret";
    let sealed = record(
        &target_for("slot-debug"),
        "Display Name",
        WINDOWS_ACCOUNT_COMMENT,
        token,
    );
    let formatted = format!("{sealed:?}");
    assert!(!formatted.contains(token), "{formatted}");
    assert!(!formatted.contains("sk-synthetic"), "{formatted}");
    assert!(formatted.contains("slot-debug"), "{formatted}");
    assert!(formatted.contains("Display Name"), "{formatted}");
    assert!(formatted.contains(WINDOWS_ACCOUNT_COMMENT), "{formatted}");
    assert!(formatted.contains("credential_type: 1"), "{formatted}");
    assert!(formatted.contains("persist: 2"), "{formatted}");
    assert!(formatted.contains("blob: \"<redacted>\""), "{formatted}");

    let cloned = sealed.clone();
    assert_eq!(cloned, sealed);
    assert_eq!(sealed.blob.as_slice(), token.as_bytes());
}

#[test]
fn create_trims_name_and_keeps_token_only_in_credential_blob() {
    let backend = FakeBackend::new();
    let mut store = WindowsCredentialStore::with_backend(backend.clone());
    let token = "sk-fake-alpha-blob";

    let slot = store.create_account("  Alpha  ", token).unwrap();
    assert!(!slot.contains("Alpha"));
    assert!(!slot.contains(token));

    let accounts = store.load_accounts().unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].slot, slot);
    assert_eq!(accounts[0].name, "Alpha");
    assert_eq!(accounts[0].token.as_str(), token);

    let calls = backend.write_calls();
    assert_eq!(calls.len(), 1);
    let (written, replace) = &calls[0];
    assert!(!replace);
    assert_eq!(written.target_name, target_for(&slot));
    assert_eq!(written.user_name, "Alpha");
    assert_eq!(written.comment, WINDOWS_ACCOUNT_COMMENT);
    assert_eq!(written.credential_type, WINDOWS_CREDENTIAL_TYPE_GENERIC);
    assert_eq!(written.persist, WINDOWS_CREDENTIAL_PERSIST_LOCAL_MACHINE);
    assert_eq!(written.blob.as_slice(), token.as_bytes());
    for metadata in [
        written.target_name.as_str(),
        written.user_name.as_str(),
        written.comment.as_str(),
    ] {
        assert!(!metadata.contains(token));
    }
}

#[test]
fn create_rejects_invalid_names_duplicates_and_tokens_without_writing() {
    let backend = FakeBackend::new();
    let mut store = WindowsCredentialStore::with_backend(backend.clone());
    store.create_account("Taken", TOKEN_A).unwrap();
    let entries_before = backend.entries();
    let writes_before = backend.write_count();

    for bad_name in [
        "taken",
        "Taken",
        "  TAKEN  ",
        "",
        "   ",
        "\t",
        "Bad\nName",
        "Bad\tName",
        "Bad\u{202e}Name",
        "Bad\u{200b}Name",
        "\u{feff}",
        &"x".repeat(ACCOUNT_NAME_MAX_CHARS + 1),
    ] {
        assert_eq!(
            store
                .create_account(bad_name, "sk-fake-reject")
                .unwrap_err(),
            KeyringError::Failed,
            "name={bad_name:?}"
        );
    }
    let too_long_token = "a".repeat(MAX_TOKEN_BYTES + 1);
    for bad_token in [
        "",
        "bad token",
        "sk-bad!token",
        "sk-bad\ntoken",
        too_long_token.as_str(),
    ] {
        assert_eq!(
            store.create_account("Another", bad_token).unwrap_err(),
            KeyringError::Failed,
            "token={bad_token:?}"
        );
    }
    assert_eq!(backend.write_count(), writes_before);
    assert_eq!(backend.entries(), entries_before);

    let max_name = "x".repeat(ACCOUNT_NAME_MAX_CHARS);
    let max_slot = store.create_account(&max_name, "sk-fake-max").unwrap();
    let accounts = store.load_accounts().unwrap();
    assert!(accounts
        .iter()
        .any(|account| account.slot == max_slot && account.name == max_name));
}

#[test]
fn update_positive_preserves_name_and_other_accounts_and_rejects_stale_without_writes() {
    let backend = FakeBackend::new();
    let mut store = WindowsCredentialStore::with_backend(backend.clone());
    let work_slot = store.create_account("Work", TOKEN_A).unwrap();
    let backup_slot = store.create_account("Backup", TOKEN_B).unwrap();
    let backup_before = backend
        .entries()
        .into_iter()
        .find(|entry| entry.target_name == target_for(&backup_slot))
        .unwrap();
    let replacement = "sk-replacement-work-1";
    let replacement_two = "sk-replacement-work-2";

    store
        .update_account_token(&work_slot, "Work", Some(TOKEN_A), replacement)
        .unwrap();
    let calls = backend.write_calls();
    assert_eq!(calls.len(), 3);
    let (written, replace) = calls.last().unwrap();
    assert!(replace);
    assert_eq!(written.target_name, target_for(&work_slot));
    assert_eq!(written.user_name, "Work");
    assert_eq!(written.comment, WINDOWS_ACCOUNT_COMMENT);
    assert_eq!(written.credential_type, WINDOWS_CREDENTIAL_TYPE_GENERIC);
    assert_eq!(written.persist, WINDOWS_CREDENTIAL_PERSIST_LOCAL_MACHINE);
    assert_eq!(written.blob.as_slice(), replacement.as_bytes());
    for metadata in [
        written.target_name.as_str(),
        written.user_name.as_str(),
        written.comment.as_str(),
    ] {
        assert!(!metadata.contains(replacement));
        assert!(!metadata.contains(TOKEN_A));
    }
    assert_eq!(
        backend
            .entries()
            .into_iter()
            .find(|entry| entry.target_name == target_for(&backup_slot))
            .unwrap(),
        backup_before
    );

    store
        .update_account_token(&work_slot, "Work", None, replacement_two)
        .unwrap();
    let loaded: BTreeMap<String, (String, String)> = store
        .load_accounts()
        .unwrap()
        .into_iter()
        .map(|account| (account.slot, (account.name, account.token.to_string())))
        .collect();
    assert_eq!(
        loaded[&work_slot],
        ("Work".to_string(), replacement_two.to_string())
    );
    assert_eq!(
        loaded[&backup_slot],
        ("Backup".to_string(), TOKEN_B.to_string())
    );

    let entries_before = backend.entries();
    let writes_before = backend.write_count();
    for (slot, expected_name, expected_token, token) in [
        (work_slot.as_str(), "Work", Some(TOKEN_A), "sk-stale"),
        (work_slot.as_str(), "Work", Some(replacement), "sk-stale"),
        (
            work_slot.as_str(),
            "Other",
            Some(replacement_two),
            "sk-stale",
        ),
        ("slot-missing", "Work", Some(replacement_two), "sk-stale"),
        (
            work_slot.as_str(),
            "Work",
            Some(replacement_two),
            "bad token",
        ),
        (work_slot.as_str(), "Work", Some(replacement_two), ""),
    ] {
        let error = store
            .update_account_token(slot, expected_name, expected_token, token)
            .unwrap_err();
        assert_eq!(error, KeyringError::Failed, "slot={slot}");
        assert!(!error.to_string().contains("sk-"));
    }
    assert_eq!(backend.write_count(), writes_before);
    assert_eq!(backend.entries(), entries_before);
}

#[test]
fn rename_checked_preserves_credential_and_slot_without_rewriting_other_entries() {
    let backend = FakeBackend::new();
    let mut store = WindowsCredentialStore::with_backend(backend.clone());
    let work_slot = store.create_account("Work", TOKEN_A).unwrap();
    let backup_slot = store.create_account("Backup", TOKEN_B).unwrap();
    let backup_before = backend
        .entries()
        .into_iter()
        .find(|entry| entry.target_name == target_for(&backup_slot))
        .unwrap();
    let writes_before = backend.write_count();

    store
        .rename_account_checked(&work_slot, "Work", Some(TOKEN_A), "Trabajo")
        .unwrap();
    let calls = backend.write_calls();
    assert_eq!(calls.len(), writes_before + 1);
    let (written, replace) = calls.last().unwrap();
    assert!(replace);
    assert_eq!(written.target_name, target_for(&work_slot));
    assert_eq!(written.user_name, "Trabajo");
    assert_eq!(written.comment, WINDOWS_ACCOUNT_COMMENT);
    assert_eq!(written.credential_type, WINDOWS_CREDENTIAL_TYPE_GENERIC);
    assert_eq!(written.persist, WINDOWS_CREDENTIAL_PERSIST_LOCAL_MACHINE);
    assert_eq!(
        written.blob.as_slice(),
        TOKEN_A.as_bytes(),
        "rename must preserve the credential without token re-entry"
    );
    for metadata in [
        written.target_name.as_str(),
        written.user_name.as_str(),
        written.comment.as_str(),
    ] {
        assert!(!metadata.contains(TOKEN_A));
    }
    assert_eq!(
        backend
            .entries()
            .into_iter()
            .find(|entry| entry.target_name == target_for(&backup_slot))
            .unwrap(),
        backup_before
    );

    let loaded: BTreeMap<String, (String, String)> = store
        .load_accounts()
        .unwrap()
        .into_iter()
        .map(|account| (account.slot, (account.name, account.token.to_string())))
        .collect();
    assert_eq!(
        loaded[&work_slot],
        ("Trabajo".to_string(), TOKEN_A.to_string())
    );
    assert_eq!(
        loaded[&backup_slot],
        ("Backup".to_string(), TOKEN_B.to_string())
    );

    let entries_before = backend.entries();
    let writes_now = backend.write_count();
    for (slot, expected_name, expected_token, new_name) in [
        (work_slot.as_str(), "Work", Some(TOKEN_A), "Nuevo"),
        (work_slot.as_str(), "Trabajo", Some(TOKEN_B), "Nuevo"),
        ("slot-missing", "Trabajo", Some(TOKEN_A), "Nuevo"),
        (work_slot.as_str(), "Trabajo", Some(TOKEN_A), "backup"),
        (work_slot.as_str(), "Trabajo", Some(TOKEN_A), "  BACKUP  "),
        (work_slot.as_str(), "Trabajo", Some(TOKEN_A), ""),
        (work_slot.as_str(), "Trabajo", Some(TOKEN_A), "   "),
        (work_slot.as_str(), "Trabajo", Some(TOKEN_A), "Bad\nName"),
        (
            work_slot.as_str(),
            "Trabajo",
            Some(TOKEN_A),
            "Bad\u{202e}Name",
        ),
    ] {
        let error = store
            .rename_account_checked(slot, expected_name, expected_token, new_name)
            .unwrap_err();
        assert_eq!(error, KeyringError::Failed, "new_name={new_name:?}");
        assert!(!error.to_string().contains("sk-"));
    }
    let too_long = "x".repeat(ACCOUNT_NAME_MAX_CHARS + 1);
    assert_eq!(
        store
            .rename_account_checked(&work_slot, "Trabajo", Some(TOKEN_A), &too_long)
            .unwrap_err(),
        KeyringError::Failed
    );
    assert_eq!(backend.write_count(), writes_now);
    assert_eq!(backend.entries(), entries_before);
}

#[test]
fn trait_rename_account_preserves_slot_and_credential() {
    let backend = FakeBackend::new();
    let mut store = WindowsCredentialStore::with_backend(backend.clone());
    let slot = store.create_account("Work", TOKEN_A).unwrap();

    TokenStore::rename_account(&mut store, &slot, "Trabajo").unwrap();
    let accounts = store.load_accounts().unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].slot, slot);
    assert_eq!(accounts[0].name, "Trabajo");
    assert_eq!(accounts[0].token.as_str(), TOKEN_A);
    let last = backend.write_calls().pop().unwrap();
    assert_eq!(last.0.target_name, target_for(&slot));
    assert_eq!(last.0.blob.as_slice(), TOKEN_A.as_bytes());
    assert!(last.1);
}

#[test]
fn enumeration_uses_exact_own_prefix_filter_and_foreign_entries_stay_untouched() {
    let backend = FakeBackend::new();
    backend.insert(own_record("slot-own", "Mine", "sk-fake-mine"));
    let foreign = [
        record(
            "OtherApp:account:slot-own",
            "Foreign",
            "Foreign",
            "sk-foreign-secret",
        ),
        record(
            "opencode-go-switcher:account-other:slot",
            "Foreign",
            "Foreign",
            "sk-foreign-secret",
        ),
        record(
            "opencode-go-switcher:other:slot",
            "Foreign",
            "Foreign",
            "sk-foreign-secret",
        ),
    ];
    for entry in &foreign {
        backend.insert(entry.clone());
    }
    let entries_before = backend.entries();
    let mut store = WindowsCredentialStore::with_backend(backend.clone());

    let accounts = store.load_accounts().unwrap();
    assert_eq!(
        summary(&accounts),
        vec![(
            "slot-own".to_string(),
            "Mine".to_string(),
            "sk-fake-mine".to_string()
        )]
    );
    assert!(!summary(&accounts)
        .iter()
        .any(|(_, _, token)| token.contains("sk-foreign-secret")));
    assert_eq!(
        backend.enumerate_calls(),
        vec![WINDOWS_ENUMERATION_FILTER.to_string()]
    );
    assert_eq!(
        WINDOWS_ENUMERATION_FILTER,
        format!("{WINDOWS_TARGET_PREFIX}*")
    );
    assert_ne!(WINDOWS_ENUMERATION_FILTER, "*");
    assert_eq!(backend.write_count(), 0);
    assert_eq!(backend.entries(), entries_before);

    let new_slot = store.create_account("Second", TOKEN_B).unwrap();
    store
        .update_account_token(&new_slot, "Second", Some(TOKEN_B), TOKEN_C)
        .unwrap();
    store
        .rename_account_checked(&new_slot, "Second", Some(TOKEN_C), "Renamed")
        .unwrap();
    assert!(backend
        .enumerate_calls()
        .iter()
        .all(|filter| filter == WINDOWS_ENUMERATION_FILTER));
    for (written, _) in backend.write_calls() {
        assert!(written.target_name.starts_with(WINDOWS_TARGET_PREFIX));
    }
    for entry in &foreign {
        assert!(backend.entries().iter().any(|current| current == entry));
    }
}

fn assert_store_fails_closed(case: &str, backend: &FakeBackend) {
    let entries_before = backend.entries();
    let mut store = WindowsCredentialStore::with_backend(backend.clone());
    let valid_target = target_for("slot-valid");
    let errors = [
        store.load_accounts().err().unwrap(),
        store.create_account("New", "sk-new-token").unwrap_err(),
        store
            .update_account_token(
                "slot-valid",
                "Valid",
                Some("sk-valid-token"),
                "sk-new-token",
            )
            .unwrap_err(),
        store
            .rename_account_checked("slot-valid", "Valid", Some("sk-valid-token"), "Renamed")
            .unwrap_err(),
    ];
    for error in errors {
        let message = error.to_string();
        assert_eq!(error, KeyringError::Failed, "case={case}");
        for secret in [
            "sk-valid-token",
            "sk-foreign-do-not-leak",
            "sk-malformed-secret",
            &valid_target,
        ] {
            assert!(!message.contains(secret));
        }
    }
    assert_eq!(backend.write_count(), 0, "case={case}");
    assert_eq!(backend.entries(), entries_before, "case={case}");
}

#[test]
fn load_fails_closed_on_malformed_own_entries_without_writes_or_leaks() {
    let malformed = vec![
        (
            "wrong type",
            WindowsCredentialRecord {
                credential_type: WINDOWS_CREDENTIAL_TYPE_GENERIC + 1,
                ..own_record("slot-bad", "Bad", "sk-malformed-secret")
            },
        ),
        (
            "wrong persist",
            WindowsCredentialRecord {
                persist: WINDOWS_CREDENTIAL_PERSIST_LOCAL_MACHINE - 1,
                ..own_record("slot-bad", "Bad", "sk-malformed-secret")
            },
        ),
        (
            "missing slot",
            record(
                WINDOWS_TARGET_PREFIX,
                "Bad",
                WINDOWS_ACCOUNT_COMMENT,
                "sk-malformed-secret",
            ),
        ),
        (
            "invalid slot",
            own_record("bad slot", "Bad", "sk-malformed-secret"),
        ),
        (
            "blank user name",
            own_record("slot-bad", "", "sk-malformed-secret"),
        ),
        (
            "confusing user name",
            own_record("slot-bad", "Bad\u{202e}Name", "sk-malformed-secret"),
        ),
        (
            "unnormalized user name",
            own_record("slot-bad", " Bad", "sk-malformed-secret"),
        ),
        (
            "too long user name",
            own_record(
                "slot-bad",
                &"x".repeat(ACCOUNT_NAME_MAX_CHARS + 1),
                "sk-malformed-secret",
            ),
        ),
        (
            "unexpected comment",
            record(
                &target_for("slot-bad"),
                "Bad",
                "unexpected sk-malformed-secret",
                "sk-malformed-secret",
            ),
        ),
        (
            "invalid utf8 blob",
            WindowsCredentialRecord {
                blob: Zeroizing::new(vec![0xff, 0xfe, 0]),
                ..own_record("slot-bad", "Bad", "sk-malformed-secret")
            },
        ),
        (
            "invalid token blob",
            own_record("slot-bad", "Bad", "bad token"),
        ),
        (
            "empty token blob",
            WindowsCredentialRecord {
                blob: Zeroizing::new(Vec::new()),
                ..own_record("slot-bad", "Bad", "sk-malformed-secret")
            },
        ),
    ];

    for (label, bad) in malformed {
        let backend = FakeBackend::new();
        backend.insert(record(
            "OtherApp:foreign",
            "Foreign",
            "Foreign",
            "sk-foreign-do-not-leak",
        ));
        backend.insert(own_record("slot-valid", "Valid", "sk-valid-token"));
        backend.insert(bad);
        assert_store_fails_closed(label, &backend);
    }
}

#[test]
fn load_fails_closed_on_duplicate_slots_and_case_insensitive_duplicate_names() {
    let duplicate_slot = FakeBackend::new();
    duplicate_slot.insert(own_record("slot-dup", "One", "sk-valid-token"));
    duplicate_slot.insert(own_record("slot-dup", "Two", "sk-valid-token"));
    assert_store_fails_closed("duplicate slot", &duplicate_slot);

    let duplicate_name = FakeBackend::new();
    duplicate_name.insert(own_record("slot-1", "Same", "sk-valid-token"));
    duplicate_name.insert(own_record("slot-2", "same", "sk-malformed-secret"));
    assert_store_fails_closed("duplicate name", &duplicate_name);
}

#[test]
fn store_fails_closed_when_backend_returns_unexpected_foreign_record() {
    let backend = FakeBackend::new();
    backend.set_ignore_filter(true);
    backend.insert(own_record("slot-valid", "Valid", "sk-valid-token"));
    backend.insert(record(
        "OtherApp:foreign",
        "Foreign",
        "Foreign",
        "sk-foreign-do-not-leak",
    ));
    assert_store_fails_closed("unexpected foreign record", &backend);
}

#[test]
fn backend_errors_return_generic_errors_without_writes_or_leaks() {
    for error in [
        KeyringError::Locked,
        KeyringError::Unavailable,
        KeyringError::Failed,
    ] {
        let backend = FakeBackend::new();
        backend.insert(own_record("slot-valid", "Valid", "sk-valid-token"));
        backend.set_enumerate_error(Some(error));
        let entries_before = backend.entries();
        let mut store = WindowsCredentialStore::with_backend(backend.clone());
        let errors = [
            store.load_accounts().err().unwrap(),
            store.create_account("New", "sk-new-token").unwrap_err(),
            store
                .update_account_token(
                    "slot-valid",
                    "Valid",
                    Some("sk-valid-token"),
                    "sk-new-token",
                )
                .unwrap_err(),
            store
                .rename_account_checked("slot-valid", "Valid", Some("sk-valid-token"), "Renamed")
                .unwrap_err(),
        ];
        for observed in errors {
            assert_eq!(observed, error);
            let message = observed.to_string();
            assert!(!message.contains("sk-"));
            assert!(!message.contains(WINDOWS_TARGET_PREFIX));
        }
        assert_eq!(backend.write_count(), 0);
        assert_eq!(backend.entries(), entries_before);
    }

    let backend = FakeBackend::new();
    backend.insert(own_record("slot-valid", "Valid", "sk-valid-token"));
    backend.set_write_error(Some(KeyringError::Locked));
    let entries_before = backend.entries();
    let mut store = WindowsCredentialStore::with_backend(backend.clone());
    assert!(store.load_accounts().is_ok());
    for error in [
        store.create_account("New", "sk-new-token").unwrap_err(),
        store
            .update_account_token(
                "slot-valid",
                "Valid",
                Some("sk-valid-token"),
                "sk-new-token",
            )
            .unwrap_err(),
        store
            .rename_account_checked("slot-valid", "Valid", Some("sk-valid-token"), "Renamed")
            .unwrap_err(),
    ] {
        assert_eq!(error, KeyringError::Locked);
        assert!(!error.to_string().contains("sk-"));
    }
    assert_eq!(backend.entries(), entries_before);
}

struct NativeCleanup {
    targets: Vec<String>,
}

impl NativeCleanup {
    fn new() -> Self {
        Self {
            targets: Vec::new(),
        }
    }

    fn track(&mut self, slot: &str) {
        self.targets.push(target_for(slot));
    }

    fn delete_created(&mut self) {
        for target in self.targets.drain(..) {
            let wide: Vec<u16> = target.encode_utf16().chain(std::iter::once(0)).collect();
            unsafe {
                CredDeleteW(wide.as_ptr(), CRED_TYPE_GENERIC, 0);
            }
        }
    }
}

impl Drop for NativeCleanup {
    fn drop(&mut self) {
        self.delete_created();
    }
}

#[test]
fn native_credential_manager_round_trip_when_enabled() {
    if std::env::var("OGS_RUN_WINDOWS_CREDENTIAL_TESTS").as_deref() != Ok("1") {
        return;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let pid = std::process::id();
    let tag = format!("ogs-native-{pid}-{nanos}");
    let alpha = format!("Native Alpha {tag}");
    let beta = format!("Native Beta {tag}");
    let renamed = format!("Native Renamed {tag}");
    let token_a = format!("sk-native-a-{pid}-{nanos}");
    let token_a2 = format!("sk-native-a2-{pid}-{nanos}");
    let token_b = format!("sk-native-b-{pid}-{nanos}");

    let mut cleanup = NativeCleanup::new();
    let mut store = WindowsCredentialStore::new();
    let slot_a = store
        .create_account(&alpha, &token_a)
        .expect("native create alpha");
    cleanup.track(&slot_a);
    let slot_b = store
        .create_account(&beta, &token_b)
        .expect("native create beta");
    cleanup.track(&slot_b);
    assert_ne!(slot_a, slot_b);

    let loaded = store.load_accounts().expect("native load after create");
    let find = |accounts: &[opencode_go_switcher::store::StoredAccount], slot: &str| {
        accounts
            .iter()
            .find(|account| account.slot == slot)
            .map(|account| (account.name.clone(), account.token.to_string()))
    };
    assert_eq!(
        find(&loaded, &slot_a),
        Some((alpha.clone(), token_a.clone()))
    );
    assert_eq!(
        find(&loaded, &slot_b),
        Some((beta.clone(), token_b.clone()))
    );

    store
        .rename_account_checked(&slot_a, &alpha, Some(&token_a), &renamed)
        .expect("native rename");
    let loaded = store.load_accounts().expect("native load after rename");
    assert_eq!(
        find(&loaded, &slot_a),
        Some((renamed.clone(), token_a.clone()))
    );
    assert_eq!(
        find(&loaded, &slot_b),
        Some((beta.clone(), token_b.clone()))
    );

    assert_eq!(
        store
            .update_account_token(&slot_a, &alpha, Some(&token_a), &token_a2)
            .unwrap_err(),
        KeyringError::Failed
    );
    store
        .update_account_token(&slot_a, &renamed, Some(&token_a), &token_a2)
        .expect("native update");
    let mut reopened = WindowsCredentialStore::new();
    let reloaded = reopened.load_accounts().expect("native reload");
    assert_eq!(
        find(&reloaded, &slot_a),
        Some((renamed.clone(), token_a2.clone()))
    );
    assert_eq!(
        find(&reloaded, &slot_b),
        Some((beta.clone(), token_b.clone()))
    );

    cleanup.delete_created();
    let after_cleanup = reopened.load_accounts().expect("native load after cleanup");
    assert_eq!(find(&after_cleanup, &slot_a), None);
    assert_eq!(find(&after_cleanup, &slot_b), None);
}
