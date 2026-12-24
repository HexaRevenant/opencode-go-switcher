//! Behavior tests for the native local-only Windows desktop application.
//!
//! All stores and dispatch are in-memory synthetic fakes. No test touches a
//! real Windows Credential Manager entry, credential, profile, network, or
//! installed executable.

#![cfg(feature = "desktop")]

#[cfg(not(windows))]
mod receiver {
    pub use opencode_go_switcher::receiver::*;
}
#[cfg(not(windows))]
mod store {
    pub use opencode_go_switcher::store::*;
}
#[cfg(not(windows))]
#[path = "../src/windows_desktop/model.rs"]
mod model_src;

#[cfg(windows)]
use opencode_go_switcher::receiver::{
    ClientReport, Clients, Reason, Report, ReportResult, Schema, Status,
};
#[cfg(not(windows))]
use crate::receiver::{ClientReport, Clients, Reason, Report, ReportResult, Schema, Status};
#[cfg(windows)]
use opencode_go_switcher::store::{KeyringError, StoredAccount, TokenStore};
#[cfg(not(windows))]
use crate::store::{KeyringError, StoredAccount, TokenStore};
#[cfg(windows)]
use opencode_go_switcher::windows_desktop::model::{
    describe_client, ApplyDispatch, DesktopModel, DesktopStore, DispatchOutcome, FocusTarget,
    OverallOutcome, RESTART_GUIDANCE,
};
#[cfg(not(windows))]
use crate::model_src::{
    describe_client, ApplyDispatch, DesktopModel, DesktopStore, DispatchOutcome, FocusTarget,
    OverallOutcome, RESTART_GUIDANCE,
};
#[cfg(windows)]
use opencode_go_switcher::windows_desktop::ui::{
    compute_layout, run_with, DEFAULT_CLIENT_HEIGHT, DEFAULT_CLIENT_WIDTH, ID_ACCOUNT_LIST,
    ID_ADD_BUTTON, ID_APPLY_BUTTON, ID_NAME_EDIT, ID_RENAME_BUTTON, ID_RENAME_EDIT, ID_TOKEN_EDIT,
    ID_UPDATE_BUTTON, MIN_CLIENT_HEIGHT, MIN_CLIENT_WIDTH,
};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
#[cfg(windows)]
use std::thread::{self, JoinHandle};
#[cfg(windows)]
use std::time::{Duration, Instant};
#[cfg(windows)]
use windows_sys::Win32::Foundation::{HWND, LPARAM, RECT, WPARAM};
#[cfg(windows)]
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, FindWindowW, GetDlgItem, GetGUIThreadInfo, GetWindowLongPtrW, GetWindowTextW,
    GetWindowThreadProcessId, IsWindowVisible, PostMessageW, SendMessageW, GUITHREADINFO,
    GWL_STYLE, ICON_BIG, ICON_SMALL, LB_GETCOUNT, LB_GETCURSEL, LB_GETTEXT, WM_CLOSE, WM_GETICON,
    WS_DISABLED,
};
use zeroize::Zeroizing;

const TOKEN_A: &str = "sk-fake-windows-alpha-111";
const TOKEN_B: &str = "sk-fake-windows-bravo-222";
const TOKEN_C: &str = "sk-fake-windows-charlie-333";

#[derive(Default)]
struct StoreState {
    accounts: BTreeMap<String, (String, String)>,
    load_error: Option<KeyringError>,
    write_error: Option<KeyringError>,
    load_calls: usize,
    create_attempts: Vec<(String, String)>,
    update_attempts: Vec<(String, String, Option<String>, String)>,
    rename_checked_attempts: Vec<(String, String, Option<String>, String)>,
    unconditional_rename_calls: usize,
}

#[derive(Clone, Default)]
struct FakeStore {
    state: Arc<Mutex<StoreState>>,
}

impl FakeStore {
    fn new() -> Self {
        Self::default()
    }

    fn with_accounts(accounts: &[(&str, &str, &str)]) -> Self {
        let store = Self::new();
        for (slot, name, token) in accounts {
            store.insert(slot, name, token);
        }
        store
    }

    fn insert(&self, slot: &str, name: &str, token: &str) {
        let mut state = self.state.lock().unwrap();
        state
            .accounts
            .insert(slot.to_string(), (name.to_string(), token.to_string()));
    }

    fn remove(&self, slot: &str) {
        self.state.lock().unwrap().accounts.remove(slot);
    }

    fn set_account(&self, slot: &str, name: &str, token: &str) {
        let mut state = self.state.lock().unwrap();
        state
            .accounts
            .insert(slot.to_string(), (name.to_string(), token.to_string()));
    }

    fn set_load_error(&self, error: Option<KeyringError>) {
        self.state.lock().unwrap().load_error = error;
    }

    fn set_write_error(&self, error: Option<KeyringError>) {
        self.state.lock().unwrap().write_error = error;
    }

    fn load_calls(&self) -> usize {
        self.state.lock().unwrap().load_calls
    }

    fn create_attempts(&self) -> Vec<(String, String)> {
        self.state.lock().unwrap().create_attempts.clone()
    }

    fn update_attempts(&self) -> Vec<(String, String, Option<String>, String)> {
        self.state.lock().unwrap().update_attempts.clone()
    }

    fn rename_checked_attempts(&self) -> Vec<(String, String, Option<String>, String)> {
        self.state.lock().unwrap().rename_checked_attempts.clone()
    }

    fn unconditional_rename_calls(&self) -> usize {
        self.state.lock().unwrap().unconditional_rename_calls
    }

    fn write_count(&self) -> usize {
        let state = self.state.lock().unwrap();
        state.create_attempts.len()
            + state.update_attempts.len()
            + state.rename_checked_attempts.len()
    }

    fn account(&self, slot: &str) -> Option<(String, String)> {
        self.state.lock().unwrap().accounts.get(slot).cloned()
    }

    fn do_load(&self) -> Result<Vec<StoredAccount>, KeyringError> {
        let mut state = self.state.lock().unwrap();
        state.load_calls += 1;
        if let Some(error) = state.load_error {
            return Err(error);
        }
        Ok(state
            .accounts
            .iter()
            .map(|(slot, (name, token))| StoredAccount {
                slot: slot.clone(),
                name: name.clone(),
                raw_label: name.clone(),
                token: Zeroizing::new(token.clone()),
            })
            .collect())
    }

    fn do_create(&self, name: &str, token: &str) -> Result<String, KeyringError> {
        let mut state = self.state.lock().unwrap();
        state
            .create_attempts
            .push((name.to_string(), token.to_string()));
        if let Some(error) = state.write_error {
            return Err(error);
        }
        if state
            .accounts
            .values()
            .any(|(existing, _)| existing.to_lowercase() == name.to_lowercase())
        {
            return Err(KeyringError::Failed);
        }
        let mut index = state.accounts.len() + 1;
        loop {
            let slot = format!("w-slot-{index}");
            if !state.accounts.contains_key(&slot) {
                state
                    .accounts
                    .insert(slot.clone(), (name.to_string(), token.to_string()));
                return Ok(slot);
            }
            index += 1;
        }
    }

    fn do_update(
        &self,
        slot: &str,
        expected_name: &str,
        expected_token: Option<&str>,
        token: &str,
    ) -> Result<(), KeyringError> {
        let mut state = self.state.lock().unwrap();
        state.update_attempts.push((
            slot.to_string(),
            expected_name.to_string(),
            expected_token.map(str::to_string),
            token.to_string(),
        ));
        if let Some(error) = state.write_error {
            return Err(error);
        }
        let Some((name, current)) = state.accounts.get(slot).cloned() else {
            return Err(KeyringError::Failed);
        };
        if name != expected_name || expected_token.is_some_and(|expected| expected != current) {
            return Err(KeyringError::Failed);
        }
        state
            .accounts
            .insert(slot.to_string(), (name, token.to_string()));
        Ok(())
    }

    fn do_rename_checked(
        &self,
        slot: &str,
        expected_name: &str,
        expected_token: Option<&str>,
        new_name: &str,
    ) -> Result<(), KeyringError> {
        let mut state = self.state.lock().unwrap();
        state.rename_checked_attempts.push((
            slot.to_string(),
            expected_name.to_string(),
            expected_token.map(str::to_string),
            new_name.to_string(),
        ));
        if let Some(error) = state.write_error {
            return Err(error);
        }
        let Some((name, current)) = state.accounts.get(slot).cloned() else {
            return Err(KeyringError::Failed);
        };
        if name != expected_name
            || expected_token.is_some_and(|expected| expected != current)
            || state.accounts.iter().any(|(other_slot, (other, _))| {
                other_slot != slot && other.to_lowercase() == new_name.to_lowercase()
            })
        {
            return Err(KeyringError::Failed);
        }
        state
            .accounts
            .insert(slot.to_string(), (new_name.to_string(), current));
        Ok(())
    }
}

impl DesktopStore for FakeStore {
    fn load_accounts(&mut self) -> Result<Vec<StoredAccount>, KeyringError> {
        self.do_load()
    }

    fn create_account(&mut self, name: &str, token: &str) -> Result<String, KeyringError> {
        self.do_create(name, token)
    }

    fn update_account_token(
        &mut self,
        slot: &str,
        expected_name: &str,
        expected_token: Option<&str>,
        token: &str,
    ) -> Result<(), KeyringError> {
        self.do_update(slot, expected_name, expected_token, token)
    }

    fn rename_account_checked(
        &mut self,
        slot: &str,
        expected_name: &str,
        expected_token: Option<&str>,
        new_name: &str,
    ) -> Result<(), KeyringError> {
        self.do_rename_checked(slot, expected_name, expected_token, new_name)
    }
}

impl TokenStore for FakeStore {
    fn load_accounts(&mut self) -> Result<Vec<StoredAccount>, KeyringError> {
        self.do_load()
    }

    fn create_account(&mut self, name: &str, token: &str) -> Result<String, KeyringError> {
        self.do_create(name, token)
    }

    fn update_account_token(
        &mut self,
        slot: &str,
        expected_name: &str,
        expected_token: Option<&str>,
        token: &str,
    ) -> Result<(), KeyringError> {
        self.do_update(slot, expected_name, expected_token, token)
    }

    fn rename_account(&mut self, _slot: &str, _name: &str) -> Result<(), KeyringError> {
        self.state.lock().unwrap().unconditional_rename_calls += 1;
        Err(KeyringError::Failed)
    }
}

#[derive(Default)]
struct DispatchState {
    calls: Vec<String>,
    response: Option<Result<Report, ()>>,
}

#[derive(Clone, Default)]
struct FakeDispatch {
    state: Arc<Mutex<DispatchState>>,
}

impl FakeDispatch {
    fn new() -> Self {
        Self::default()
    }

    fn set_report(&self, report: Report) {
        self.state.lock().unwrap().response = Some(Ok(report));
    }

    fn set_transport_error(&self) {
        self.state.lock().unwrap().response = Some(Err(()));
    }

    fn calls(&self) -> Vec<String> {
        self.state.lock().unwrap().calls.clone()
    }
}

impl ApplyDispatch for FakeDispatch {
    fn apply(&self, token: &str) -> Result<Report, ()> {
        let mut state = self.state.lock().unwrap();
        state.calls.push(token.to_string());
        state.response.clone().unwrap_or(Err(()))
    }
}

fn client(status: Status, reason: Reason) -> ClientReport {
    ClientReport { status, reason }
}

fn clients_all(status: Status, reason: Reason) -> Clients {
    Clients {
        pi: client(status, reason),
        gentle_shell: client(status, reason),
        hermes: client(status, reason),
        token_bar: client(status, reason),
        opencode: client(status, reason),
        rune: client(status, reason),
    }
}

fn report_for(clients: Clients) -> Report {
    let statuses = [
        clients.pi.status,
        clients.gentle_shell.status,
        clients.hermes.status,
        clients.token_bar.status,
        clients.opencode.status,
        clients.rune.status,
    ];
    let has_updated = statuses.contains(&Status::Updated);
    let has_failed = statuses.contains(&Status::Failed);
    let result = if has_failed && has_updated {
        ReportResult::Partial
    } else if has_failed {
        ReportResult::Failed
    } else if has_updated {
        ReportResult::Updated
    } else {
        ReportResult::NoProfiles
    };
    Report {
        schema: Schema::V3,
        ok: result == ReportResult::Updated,
        result,
        exit_code: result.exit_code(),
        clients,
    }
}

fn full_updated_report() -> Report {
    report_for(clients_all(Status::Updated, Reason::Updated))
}

fn model_with(store: &FakeStore, dispatch: &FakeDispatch) -> DesktopModel {
    DesktopModel::with_store_and_dispatch(Box::new(store.clone()), Arc::new(dispatch.clone()))
}

fn confirmation_text(model: &mut DesktopModel) -> String {
    let effects = model.click_apply();
    assert!(effects.open_confirmation);
    model
        .confirmation_text()
        .expect("confirmation text for valid selected account")
}

fn apply_selected(model: &mut DesktopModel, dispatch: &FakeDispatch, report: Result<Report, ()>) {
    match report {
        Ok(report) => dispatch.set_report(report),
        Err(()) => dispatch.set_transport_error(),
    }
    let text = confirmation_text(model);
    assert!(!text.is_empty());
    let effects = model.confirm_pending(true);
    assert!(effects.update_controls);
    let before = dispatch.calls().len();
    let job = model
        .take_dispatch_job()
        .expect("dispatch job after confirmation");
    let outcome = job.run();
    assert_eq!(
        outcome.account_name,
        model.running_account_name().unwrap_or_default()
    );
    let effects = model.finish_dispatch(outcome);
    assert!(effects.update_controls);
    assert_eq!(dispatch.calls().len(), before + 1);
}

#[test]
fn startup_loads_accounts_without_selection_or_apply() {
    let store =
        FakeStore::with_accounts(&[("slot-z", "Bravo", TOKEN_B), ("slot-a", "Alpha", TOKEN_A)]);
    let dispatch = FakeDispatch::new();
    let model = model_with(&store, &dispatch);
    let accounts = model.accounts();
    assert_eq!(accounts.len(), 2);
    assert_eq!(accounts[0].slot, "slot-a");
    assert_eq!(accounts[0].name, "Alpha");
    assert_eq!(accounts[1].slot, "slot-z");
    assert_eq!(accounts[1].name, "Bravo");
    assert_eq!(model.selected_slot(), None);
    assert_eq!(model.selected_name(), None);
    assert!(model.selected_summary().contains("none"));
    assert!(!model.apply_enabled());
    assert!(!model.update_enabled());
    assert!(!model.rename_enabled());
    assert!(model.add_enabled());
    assert!(!model.retry_enabled());
    assert_eq!(store.load_calls(), 1);
    assert_eq!(store.write_count(), 0);
    assert!(dispatch.calls().is_empty());
    assert!(model.results().is_none());
}

#[test]
fn add_never_auto_selects_or_applies_and_preserves_existing_selection() {
    let store = FakeStore::new();
    let dispatch = FakeDispatch::new();
    let mut model = model_with(&store, &dispatch);
    assert!(model.accounts().is_empty());

    model.set_token_draft(TOKEN_A);
    let effects = model.click_add("Alpha");
    assert!(effects.accounts_changed);
    assert!(effects.clear_token);
    assert!(effects.clear_new_name);
    assert_eq!(
        store.create_attempts(),
        vec![("Alpha".to_string(), TOKEN_A.to_string())]
    );
    assert_eq!(model.accounts().len(), 1);
    assert_eq!(model.selected_slot(), None);
    assert!(!model.apply_enabled());
    assert_eq!(dispatch.calls().len(), 0);
    let alpha_slot = model.accounts()[0].slot.clone();

    let effects = model.select_account(&alpha_slot);
    assert!(effects.clear_token);
    assert!(effects.update_controls);
    assert_eq!(model.selected_slot(), Some(alpha_slot.as_str()));
    assert_eq!(model.selected_name(), Some("Alpha"));
    assert_eq!(dispatch.calls().len(), 0);
    assert_eq!(store.write_count(), 1);

    model.set_token_draft(TOKEN_B);
    let _ = model.click_add("Bravo");
    assert_eq!(model.accounts().len(), 2);
    assert_eq!(model.selected_slot(), Some(alpha_slot.as_str()));
    assert_eq!(model.selected_name(), Some("Alpha"));
    assert!(model.apply_enabled());
    assert_eq!(dispatch.calls().len(), 0);
    assert_eq!(store.write_count(), 2);
}

#[test]
fn selecting_only_selects_and_clears_transient_token_draft_without_apply() {
    let store =
        FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A), ("slot-b", "Bravo", TOKEN_B)]);
    let dispatch = FakeDispatch::new();
    let mut model = model_with(&store, &dispatch);
    let effects = model.select_account("slot-a");
    assert!(effects.update_controls);
    assert_eq!(model.selected_summary(), "Selected for Apply: Alpha");
    assert!(model.apply_enabled());
    assert_eq!(dispatch.calls().len(), 0);
    assert_eq!(store.write_count(), 0);

    model.set_token_draft(TOKEN_C);
    assert!(model.has_token_draft());
    let effects = model.select_account("slot-b");
    assert!(effects.clear_token);
    assert!(!model.has_token_draft());
    assert_eq!(model.selected_name(), Some("Bravo"));
    assert_eq!(dispatch.calls().len(), 0);
    assert_eq!(store.write_count(), 0);
}

#[test]
fn incomplete_add_preserves_token_and_focuses_missing_name_or_token() {
    let store = FakeStore::new();
    let dispatch = FakeDispatch::new();
    let mut model = model_with(&store, &dispatch);
    model.set_token_draft(TOKEN_A);
    let effects = model.click_add("   ");
    assert_eq!(effects.focus, FocusTarget::NewName);
    assert!(!effects.clear_token);
    assert!(model.has_token_draft());
    assert!(model.form_message().contains("Enter a name"));
    assert!(store.create_attempts().is_empty());
    assert!(model.accounts().is_empty());

    model.set_token_draft("");
    let effects = model.click_add("New Account");
    assert_eq!(effects.focus, FocusTarget::Token);
    assert!(!effects.clear_token);
    assert!(model.form_message().contains("token"));
    assert!(store.create_attempts().is_empty());

    let effects = model.click_add("");
    assert_eq!(effects.focus, FocusTarget::NewName);
    assert!(model.form_message().contains("name"));
    assert!(store.create_attempts().is_empty());
    assert_eq!(dispatch.calls().len(), 0);
}

#[test]
fn add_rejects_invalid_or_duplicate_inputs_without_writes_or_token_echo() {
    let store = FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A)]);
    let dispatch = FakeDispatch::new();
    let mut model = model_with(&store, &dispatch);

    model.set_token_draft(TOKEN_B);
    let effects = model.click_add("alpha");
    assert!(effects.clear_token);
    assert!(!model.has_token_draft());
    assert!(model.form_message().contains("already used"));
    assert_eq!(store.create_attempts().len(), 0);
    assert!(!model.form_message().contains(TOKEN_B));

    model.set_token_draft(TOKEN_B);
    let _ = model.click_add("Bad\u{202e}Name");
    assert_eq!(store.create_attempts().len(), 0);
    assert!(!model.has_token_draft());
    assert!(model.form_message().contains("Account name"));
    assert!(!model.form_message().contains(TOKEN_B));

    model.set_token_draft("bad token value");
    let _ = model.click_add("Fresh");
    assert_eq!(store.create_attempts().len(), 0);
    assert!(!model.has_token_draft());
    assert!(model.form_message().contains("Token"));
    assert!(!model.form_message().contains("bad token value"));
    assert_eq!(model.accounts().len(), 1);
    assert_eq!(dispatch.calls().len(), 0);
}

#[test]
fn update_without_selection_is_rejected_and_clears_token_draft() {
    let store = FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A)]);
    let dispatch = FakeDispatch::new();
    let mut model = model_with(&store, &dispatch);
    model.set_token_draft(TOKEN_B);
    let effects = model.click_update("");
    assert!(effects.clear_token);
    assert!(!model.has_token_draft());
    assert!(model.feedback_message().contains("Select"));
    assert!(store.update_attempts().is_empty());
    assert_eq!(store.write_count(), 0);
    assert_eq!(dispatch.calls().len(), 0);
}

#[test]
fn update_blocks_mismatched_new_name_preserves_draft_and_uses_expected_snapshot() {
    let store = FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A)]);
    let dispatch = FakeDispatch::new();
    let mut model = model_with(&store, &dispatch);
    let _ = model.select_account("slot-a");

    model.set_token_draft(TOKEN_C);
    let effects = model.click_update("Other Account");
    assert!(!effects.clear_token);
    assert!(model.has_token_draft());
    assert!(model.form_message().contains("Account name"));
    assert!(store.update_attempts().is_empty());

    let effects = model.click_update("");
    assert!(effects.clear_token);
    assert!(!model.has_token_draft());
    assert_eq!(
        store.update_attempts(),
        vec![(
            "slot-a".to_string(),
            "Alpha".to_string(),
            Some(TOKEN_A.to_string()),
            TOKEN_C.to_string()
        )]
    );
    assert_eq!(
        store.account("slot-a"),
        Some(("Alpha".to_string(), TOKEN_C.to_string()))
    );
    assert_eq!(model.selected_slot(), Some("slot-a"));
    assert!(model.feedback_message().contains("not been applied"));
    assert!(model.results().is_none());
    assert_eq!(dispatch.calls().len(), 0);

    store.set_account("slot-z", "External", TOKEN_B);
    store.set_account("slot-a", "Alpha", TOKEN_B);
    model.set_token_draft(TOKEN_A);
    let effects = model.click_update("");
    assert!(effects.clear_token);
    assert!(model.feedback_message().contains("not saved"));
    assert_eq!(
        store.account("slot-a"),
        Some(("Alpha".to_string(), TOKEN_B.to_string()))
    );
    assert_eq!(dispatch.calls().len(), 0);
}

#[test]
fn rename_uses_checked_operation_without_token_reentry_and_rejects_bad_names() {
    let store =
        FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A), ("slot-b", "Bravo", TOKEN_B)]);
    let dispatch = FakeDispatch::new();
    let mut model = model_with(&store, &dispatch);
    let _ = model.select_account("slot-a");

    let effects = model.click_rename("Alpha Renamed");
    assert!(effects.clear_rename);
    assert!(effects.accounts_changed);
    assert!(effects.clear_token);
    assert_eq!(
        store.rename_checked_attempts(),
        vec![(
            "slot-a".to_string(),
            "Alpha".to_string(),
            Some(TOKEN_A.to_string()),
            "Alpha Renamed".to_string()
        )]
    );
    assert_eq!(store.unconditional_rename_calls(), 0);
    assert_eq!(model.selected_name(), Some("Alpha Renamed"));
    assert!(model.selected_summary().contains("Alpha Renamed"));
    assert!(model.feedback_message().contains("not been applied"));
    assert_eq!(dispatch.calls().len(), 0);

    let attempts = store.rename_checked_attempts().len();
    let _ = model.click_rename("bravo");
    let _ = model.click_rename("");
    let _ = model.click_rename("Bad\u{202e}Name");
    assert_eq!(store.rename_checked_attempts().len(), attempts);
    assert_eq!(store.unconditional_rename_calls(), 0);

    store.set_write_error(Some(KeyringError::Locked));
    let _ = model.click_rename("Valid Name");
    assert_eq!(store.unconditional_rename_calls(), 0);
    assert!(model.feedback_message().contains("not saved"));
    assert_eq!(model.selected_name(), Some("Alpha Renamed"));
    assert_eq!(dispatch.calls().len(), 0);
}

#[test]
fn stale_account_changes_block_apply_and_refresh_without_dispatch() {
    let store = FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A)]);
    let dispatch = FakeDispatch::new();
    let mut model = model_with(&store, &dispatch);
    let _ = model.select_account("slot-a");

    store.set_account("slot-a", "Alpha External", TOKEN_A);
    let effects = model.click_apply();
    assert!(!effects.open_confirmation);
    assert!(model.confirmation_text().is_none());
    assert!(effects.accounts_changed);
    assert!(effects.clear_token);
    assert_eq!(model.accounts()[0].name, "Alpha External");
    assert_eq!(model.selected_name(), Some("Alpha External"));
    assert!(model.feedback_message().contains("changed"));
    assert!(dispatch.calls().is_empty());

    store.set_account("slot-a", "Alpha External", TOKEN_B);
    let effects = model.click_apply();
    assert!(!effects.open_confirmation);
    assert!(model.confirmation_text().is_none());
    assert_eq!(dispatch.calls().len(), 0);

    store.remove("slot-a");
    let _ = model.click_apply();
    assert_eq!(model.selected_slot(), None);
    assert_eq!(model.accounts().len(), 0);
    assert!(!model.apply_enabled());
    assert_eq!(dispatch.calls().len(), 0);
}

#[test]
fn unchanged_selected_apply_paths_report_other_account_changes_for_list_rebuild() {
    let check_apply = |mutate: &dyn Fn(&FakeStore), expected: &[&str]| {
        let store =
            FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A), ("slot-b", "Bravo", TOKEN_B)]);
        let dispatch = FakeDispatch::new();
        let mut model = model_with(&store, &dispatch);
        let _ = model.select_account("slot-a");
        mutate(&store);
        let effects = model.click_apply();
        assert!(effects.open_confirmation);
        assert!(
            effects.accounts_changed,
            "click_apply must rebuild the list when another account changed"
        );
        assert_eq!(
            model
                .accounts()
                .iter()
                .map(|account| account.name.as_str())
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(model.selected_slot(), Some("slot-a"));
        let _ = model.confirm_pending(false);
    };
    check_apply(
        &|store| {
            store.set_account("slot-0", "Aardvark", TOKEN_C);
        },
        &["Aardvark", "Alpha", "Bravo"],
    );
    check_apply(
        &|store| {
            store.set_account("slot-b", "Bravo External", TOKEN_B);
        },
        &["Alpha", "Bravo External"],
    );
    check_apply(
        &|store| {
            store.remove("slot-b");
        },
        &["Alpha"],
    );

    let check_confirm = |mutate: &dyn Fn(&FakeStore), expected: &[&str]| {
        let store =
            FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A), ("slot-b", "Bravo", TOKEN_B)]);
        let dispatch = FakeDispatch::new();
        let mut model = model_with(&store, &dispatch);
        let _ = model.select_account("slot-a");
        let effects = model.click_apply();
        assert!(effects.open_confirmation);
        mutate(&store);
        let effects = model.confirm_pending(true);
        assert!(
            effects.accounts_changed,
            "confirm_pending must rebuild the list when another account changed"
        );
        assert_eq!(
            model
                .accounts()
                .iter()
                .map(|account| account.name.as_str())
                .collect::<Vec<_>>(),
            expected
        );
        assert_eq!(model.selected_slot(), Some("slot-a"));
        let _ = model.take_dispatch_job();
    };
    check_confirm(
        &|store| {
            store.set_account("slot-0", "Aardvark", TOKEN_C);
        },
        &["Aardvark", "Alpha", "Bravo"],
    );
    check_confirm(
        &|store| {
            store.set_account("slot-b", "Bravo External", TOKEN_B);
        },
        &["Alpha", "Bravo External"],
    );
    check_confirm(
        &|store| {
            store.remove("slot-b");
        },
        &["Alpha"],
    );
}

#[test]
fn confirmation_cancel_does_nothing_and_accept_dispatches_once_with_snapshot_token() {
    let store = FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A)]);
    let dispatch = FakeDispatch::new();
    dispatch.set_report(full_updated_report());
    let mut model = model_with(&store, &dispatch);
    let _ = model.select_account("slot-a");

    let text = confirmation_text(&mut model);
    assert!(text.contains("Alpha"));
    assert!(text.contains("this Windows PC"));
    for name in [
        "Pi",
        "Gentle Shell",
        "Hermes",
        "Token Bar",
        "OpenCode",
        "Rune",
    ] {
        assert!(text.contains(name), "confirmation missing {name}");
    }
    assert!(!text.contains(TOKEN_A));
    let lower = text.to_lowercase();
    assert!(!lower.contains("ssh"));
    assert!(!lower.contains("fleet"));
    assert!(!lower.contains("device"));
    assert!(!lower.contains("remote"));

    let effects = model.confirm_pending(false);
    assert!(effects.update_controls);
    assert!(!model.is_running());
    assert!(model.take_dispatch_job().is_none());
    assert!(dispatch.calls().is_empty());
    assert!(model
        .feedback_message()
        .to_lowercase()
        .contains("cancelled"));
    assert!(store.write_count() == 0);

    let _ = confirmation_text(&mut model);
    let _ = model.confirm_pending(true);
    let job = model.take_dispatch_job().expect("single dispatch job");
    assert!(model.take_dispatch_job().is_none());
    let _ = model.confirm_pending(true);
    assert!(model.take_dispatch_job().is_none());
    let debug_job = format!("{:?}", job);
    assert!(!debug_job.contains(TOKEN_A));
    assert!(dispatch.calls().is_empty());

    let outcome = job.run();
    assert_eq!(dispatch.calls(), vec![TOKEN_A.to_string()]);
    let effects = model.finish_dispatch(outcome);
    assert!(effects.update_controls);
    assert!(!model.is_running());
    let results = model.results().expect("results after dispatch");
    assert_eq!(results.account_name, "Alpha");
    assert!(results.full_success);
    assert_eq!(results.rows.len(), 6);
    assert!(results.summary.contains("Complete"));
    assert!(results.summary.contains("Alpha"));
    assert!(results.detail.to_lowercase().contains("not full success") == false);
    assert!(results.restart_guidance.is_some());
    assert_eq!(dispatch.calls().len(), 1);

    let repeated = model.finish_dispatch(DispatchOutcome {
        run_id: 0,
        account_name: "Alpha".to_string(),
        result: Err(()),
    });
    assert!(repeated.update_controls);
    assert!(model.results().is_some_and(|view| view.full_success));
    assert_eq!(dispatch.calls().len(), 1);
}

#[test]
fn confirmation_revalidates_store_and_ignores_stale_or_duplicate_runs() {
    let store =
        FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A), ("slot-b", "Bravo", TOKEN_B)]);
    let dispatch = FakeDispatch::new();
    let mut model = model_with(&store, &dispatch);
    let _ = model.select_account("slot-a");
    let _ = confirmation_text(&mut model);
    store.set_account("slot-a", "Alpha Changed", TOKEN_A);
    let effects = model.confirm_pending(true);
    assert!(!effects.open_confirmation);
    assert!(model.take_dispatch_job().is_none());
    assert!(dispatch.calls().is_empty());
    assert!(model.accounts().iter().any(|a| a.name == "Alpha Changed"));

    let _ = model.select_account("slot-a");
    let _ = confirmation_text(&mut model);
    let _ = model.confirm_pending(true);
    let job = model.take_dispatch_job().expect("job once");
    assert!(model.is_running());
    assert!(!model.add_enabled());
    assert!(!model.update_enabled());
    assert!(!model.rename_enabled());
    assert!(!model.apply_enabled());
    let effects = model.click_apply();
    assert!(!effects.open_confirmation);
    assert!(model.take_dispatch_job().is_none());
    let _ = model.select_account("slot-b");
    assert_eq!(model.selected_slot(), Some("slot-a"));
    let _ = model.click_rename("Ignored While Running");
    assert_eq!(store.unconditional_rename_calls(), 0);
    assert!(dispatch.calls().is_empty());

    let outcome = job.run();
    let run_id = outcome.run_id;
    let _ = model.finish_dispatch(outcome);
    assert!(!model.is_running());
    assert!(dispatch.calls().len() == 1);
    let stale = model.finish_dispatch(DispatchOutcome {
        run_id: run_id.wrapping_add(999),
        account_name: "Stale".to_string(),
        result: Err(()),
    });
    assert!(stale.update_controls);
    assert_eq!(model.results().unwrap().account_name, "Alpha Changed");
}

#[test]
fn click_apply_while_confirmation_exists_does_not_replace_it() {
    let store = FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A)]);
    let dispatch = FakeDispatch::new();
    let mut model = model_with(&store, &dispatch);
    let _ = model.select_account("slot-a");

    let first = model.click_apply();
    assert!(first.open_confirmation);
    let confirmation = model.confirmation_text().expect("existing confirmation");
    let load_calls = store.load_calls();

    let second = model.click_apply();
    assert!(!second.open_confirmation);
    assert_eq!(model.confirmation_text().as_deref(), Some(confirmation.as_str()));
    assert_eq!(store.load_calls(), load_calls);
    assert!(dispatch.calls().is_empty());
    assert!(model.take_dispatch_job().is_none());

    let _ = model.confirm_pending(false);
    assert!(model.confirmation_text().is_none());
    assert!(dispatch.calls().is_empty());
}

#[test]
fn click_apply_while_dispatch_pending_does_not_open_confirmation() {
    let store = FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A)]);
    let dispatch = FakeDispatch::new();
    dispatch.set_report(full_updated_report());
    let mut model = model_with(&store, &dispatch);
    let _ = model.select_account("slot-a");

    let _ = confirmation_text(&mut model);
    let effects = model.confirm_pending(true);
    assert!(effects.update_controls);
    assert!(model.is_running());
    assert!(model.confirmation_text().is_none());

    let effects = model.click_apply();
    assert!(!effects.open_confirmation);
    assert!(model.confirmation_text().is_none());
    let job = model.take_dispatch_job().expect("original pending job");
    assert_eq!(job.account_name(), "Alpha");
    assert!(model.take_dispatch_job().is_none());
    assert!(dispatch.calls().is_empty());
}

#[test]
fn click_apply_while_dispatch_running_does_not_open_confirmation() {
    let store = FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A)]);
    let dispatch = FakeDispatch::new();
    dispatch.set_report(full_updated_report());
    let mut model = model_with(&store, &dispatch);
    let _ = model.select_account("slot-a");

    let _ = confirmation_text(&mut model);
    let _ = model.confirm_pending(true);
    let job = model.take_dispatch_job().expect("dispatch job");
    assert!(model.is_running());
    assert!(model.take_dispatch_job().is_none());

    let effects = model.click_apply();
    assert!(!effects.open_confirmation);
    assert!(model.confirmation_text().is_none());
    assert!(model.take_dispatch_job().is_none());
    assert!(dispatch.calls().is_empty());

    let outcome = job.run();
    assert_eq!(dispatch.calls(), vec![TOKEN_A.to_string()]);
    let effects = model.finish_dispatch(outcome);
    assert!(effects.update_controls);
    assert!(!model.is_running());
    assert!(model.results().is_some_and(|view| view.full_success));
}

#[test]
fn partial_failed_no_profiles_and_transport_never_report_full_success() {
    let store = FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A)]);
    let dispatch = FakeDispatch::new();
    let mut model = model_with(&store, &dispatch);
    let _ = model.select_account("slot-a");

    let missing_profiles = report_for(Clients {
        pi: client(Status::Updated, Reason::Updated),
        gentle_shell: client(Status::Updated, Reason::SharedWithPi),
        hermes: client(Status::Skipped, Reason::ProfileMissing),
        token_bar: client(Status::Skipped, Reason::ProfileMissing),
        opencode: client(Status::Updated, Reason::Updated),
        rune: client(Status::Skipped, Reason::ProfileMissing),
    });
    apply_selected(&mut model, &dispatch, Ok(missing_profiles));
    let complete = model.results().expect("complete results with missing profiles");
    assert_eq!(complete.outcome, OverallOutcome::Updated);
    assert!(complete.full_success);
    assert!(complete.summary.contains("Complete"));
    assert!(complete.summary.contains("Alpha"));
    assert!(!complete.summary.contains("apply again"));
    assert!(!complete.summary.contains("all six"));
    assert!(!complete.summary.to_lowercase().contains("six local"));
    assert!(!complete.summary.contains("Hermes"));
    assert!(!complete.summary.contains("Rune"));
    assert!(!complete.summary.contains("Token Bar"));
    assert!(!complete.summary.contains("updated all"));
    assert!(complete.detail.contains("Present Windows") || complete.detail.contains("present Windows"));
    assert!(complete.detail.contains("Token Bar"));
    assert!(complete.detail.contains("Linux-only"));
    assert!(complete.detail.contains("not applicable"));
    assert!(!complete.detail.to_lowercase().contains("not full success"));
    assert_eq!(complete.rows.len(), 6);
    assert_eq!(
        complete.rows.iter().map(|r| r.client).collect::<Vec<_>>(),
        vec![
            "Pi",
            "Gentle Shell",
            "Hermes",
            "Token Bar",
            "OpenCode",
            "Rune"
        ]
    );
    assert_eq!(complete.rows[3].status_label, "Not applicable");
    assert!(complete.rows[3].detail.contains("Linux-only"));
    assert!(!complete.rows[3].detail.contains("Existing profile is missing"));
    assert_eq!(complete.rows[5].status, Status::Skipped);
    assert!(complete.rows[5].detail.contains("Open Rune"));
    assert!(complete
        .rune_guidance
        .as_deref()
        .unwrap_or("")
        .contains("Open Rune"));
    let restart = complete.restart_guidance.expect("restart guidance");
    assert!(restart.to_lowercase().contains("restart"));
    assert!(restart.contains("Hermes gateway"));
    assert!(restart.contains("Token Bar"));
    assert!(restart.contains("Linux-only"));
    assert!(restart.contains("OpenCode"));
    assert!(restart.to_lowercase().contains("new session"));
    assert!(!restart.contains("all six"));

    let partial_report = report_for(Clients {
        pi: client(Status::Updated, Reason::Updated),
        gentle_shell: client(Status::Updated, Reason::Updated),
        hermes: client(Status::Failed, Reason::CorruptEnv),
        token_bar: client(Status::Skipped, Reason::ProfileMissing),
        opencode: client(Status::Updated, Reason::Updated),
        rune: client(Status::Skipped, Reason::ProfileMissing),
    });
    apply_selected(&mut model, &dispatch, Ok(partial_report));
    let partial = model.results().expect("partial results with failed client");
    assert_eq!(partial.outcome, OverallOutcome::Partial);
    assert!(!partial.full_success);
    assert!(!partial.summary.contains("Complete"));
    assert!(partial.summary.contains("Partial"));
    assert!(partial.summary.contains("Alpha"));
    assert!(partial.summary.contains("not full success"));
    assert!(partial.summary.contains("at least one present Windows local client failed"));
    assert!(!partial.summary.contains("Hermes"));
    assert!(partial.detail.to_lowercase().contains("not full success"));
    assert!(partial.detail.contains("Token Bar"));
    assert!(partial.detail.contains("Linux-only"));
    assert_eq!(partial.rows.len(), 6);
    assert!(partial.rows[2].detail.contains(".env"));
    assert!(partial.rows[5].detail.contains("Open Rune"));
    assert!(partial
        .rune_guidance
        .as_deref()
        .unwrap_or("")
        .contains("Open Rune"));
    let restart = partial.restart_guidance.expect("restart guidance");
    assert!(restart.to_lowercase().contains("restart"));
    assert!(restart.contains("Hermes gateway"));
    assert!(restart.contains("Token Bar"));
    assert!(restart.contains("Linux-only"));
    assert!(restart.contains("OpenCode"));
    assert!(restart.to_lowercase().contains("new session"));
    assert!(!restart.contains("all six"));
    let failed = report_for(Clients {
        pi: client(Status::Failed, Reason::CorruptJson),
        gentle_shell: client(Status::Failed, Reason::SharedProfileFailed),
        hermes: client(Status::Failed, Reason::CorruptEnv),
        token_bar: client(Status::Failed, Reason::AmbiguousCredential),
        opencode: client(Status::Failed, Reason::SymlinkRefused),
        rune: client(Status::Failed, Reason::ServiceUnavailable),
    });
    apply_selected(&mut model, &dispatch, Ok(failed));
    let view = model.results().unwrap();
    assert_eq!(view.outcome, OverallOutcome::Failed);
    assert!(!view.full_success);
    assert!(!view.summary.contains("Complete"));
    assert!(view.summary.contains("no local client updated"));
    assert!(!view.summary.contains("Hermes"));
    assert!(view.restart_guidance.is_none());
    assert!(view.rows.iter().all(|row| row.status == Status::Failed));
    assert!(view.rows[0].detail.contains("JSON"));
    assert!(view.rows[2].detail.contains(".env"));
    assert!(view.rows[5].detail.contains("local service"));

    let inconsistent = Report {
        schema: Schema::V3,
        ok: false,
        result: ReportResult::Failed,
        exit_code: ReportResult::Failed.exit_code(),
        clients: clients_all(Status::Skipped, Reason::NotAttempted),
    };
    apply_selected(&mut model, &dispatch, Ok(inconsistent));
    let view = model.results().unwrap();
    assert_eq!(view.outcome, OverallOutcome::Failed);
    assert!(view.summary.contains("Unverified result"));
    assert!(!view.full_success);

    let no_profiles = report_for(clients_all(Status::Skipped, Reason::ProfileMissing));
    apply_selected(&mut model, &dispatch, Ok(no_profiles));
    let view = model.results().unwrap();
    assert_eq!(view.outcome, OverallOutcome::NoProfiles);
    assert!(!view.full_success);
    assert!(view.summary.contains("No profiles"));
    assert!(view.detail.contains("Token Bar"));
    assert!(view.restart_guidance.is_none());
    assert!(view.rows.iter().all(|row| row.status == Status::Skipped));
    assert!(view.rune_guidance.is_some());

    let invalid = Report {
        schema: Schema::V3,
        ok: false,
        result: ReportResult::InvalidInput,
        exit_code: ReportResult::InvalidInput.exit_code(),
        clients: clients_all(Status::Skipped, Reason::NotAttempted),
    };
    apply_selected(&mut model, &dispatch, Ok(invalid));
    let view = model.results().unwrap();
    assert_eq!(view.outcome, OverallOutcome::InvalidInput);
    assert!(!view.full_success);
    assert!(view.rows.iter().all(|row| row.status == Status::Skipped));

    dispatch.set_transport_error();
    apply_selected(&mut model, &dispatch, Err(()));
    let view = model.results().unwrap();
    assert_eq!(view.outcome, OverallOutcome::Failed);
    assert!(!view.full_success);
    assert!(view.rows.iter().all(|row| row.status == Status::Failed));
    assert!(view.summary.contains("Alpha"));
    assert!(view.summary.contains("no local client updated"));
    assert!(view.restart_guidance.is_none());
}

#[test]
fn token_bar_row_is_not_applicable_and_never_claims_a_missing_profile() {
    for (status, reason) in [
        (Status::Skipped, Reason::ProfileMissing),
        (Status::Updated, Reason::Updated),
        (Status::Failed, Reason::CorruptJson),
    ] {
        let outcome = describe_client("Token Bar", &client(status, reason));
        assert_eq!(outcome.status_label, "Not applicable");
        assert!(outcome.detail.contains("Token Bar"));
        assert!(outcome.detail.contains("Linux-only"));
        assert!(outcome.detail.contains("not applicable"));
        assert!(!outcome.detail.contains("Existing profile is missing"));
        assert!(!outcome.display_text().contains("Skipped"));
    }
}

#[test]
fn token_bar_failure_does_not_block_complete() {
    let store = FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A)]);
    let dispatch = FakeDispatch::new();
    let mut model = model_with(&store, &dispatch);
    let _ = model.select_account("slot-a");
    let report = report_for(Clients {
        pi: client(Status::Updated, Reason::Updated),
        gentle_shell: client(Status::Skipped, Reason::ProfileMissing),
        hermes: client(Status::Skipped, Reason::ProfileMissing),
        token_bar: client(Status::Failed, Reason::AmbiguousCredential),
        opencode: client(Status::Skipped, Reason::ProfileMissing),
        rune: client(Status::Skipped, Reason::ProfileMissing),
    });
    assert_eq!(report.result, ReportResult::Partial);
    apply_selected(&mut model, &dispatch, Ok(report));
    let view = model.results().expect("complete despite token bar failure");
    assert_eq!(view.outcome, OverallOutcome::Updated);
    assert!(view.full_success);
    assert!(view.summary.contains("Complete"));
    assert_eq!(view.rows[3].status_label, "Not applicable");
    assert!(view.restart_guidance.is_some());
}

#[test]
fn windows_copy_names_applicable_clients_and_token_bar_not_applicable() {
    let store = FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A)]);
    let dispatch = FakeDispatch::new();
    let mut model = model_with(&store, &dispatch);
    let _ = model.select_account("slot-a");
    let confirmation = confirmation_text(&mut model);
    for name in ["Pi", "Gentle Shell", "Hermes", "OpenCode", "Rune"] {
        assert!(confirmation.contains(name), "confirmation missing {name}");
    }
    assert!(confirmation.contains("Token Bar"));
    assert!(confirmation.contains("Linux-only"));
    assert!(confirmation.contains("not applicable"));
    assert!(!confirmation.contains("six local clients"));
    assert!(!confirmation.contains("all six"));

    let restart = RESTART_GUIDANCE;
    for name in ["Pi", "Gentle Shell", "Hermes", "OpenCode", "Rune"] {
        assert!(restart.contains(name), "restart guidance missing {name}");
    }
    assert!(restart.contains("Token Bar"));
    assert!(restart.contains("Linux-only"));
    assert!(restart.contains("not applicable"));
    assert!(!restart.contains("all six"));
}

#[test]
fn every_reason_maps_to_fixed_readable_text() {
    let cases = [
        ("Pi", Status::Updated, Reason::Updated),
        ("Gentle Shell", Status::Updated, Reason::SharedWithPi),
        ("Pi", Status::Skipped, Reason::ProfileMissing),
        ("Gentle Shell", Status::Skipped, Reason::LinkedToMissingPi),
        ("Pi", Status::Skipped, Reason::NotAttempted),
        ("Pi", Status::Failed, Reason::CorruptJson),
        ("Pi", Status::Failed, Reason::CorruptEnv),
        ("Pi", Status::Failed, Reason::AmbiguousCredential),
        ("Pi", Status::Failed, Reason::AmbiguousEnvKey),
        ("Pi", Status::Failed, Reason::SymlinkRefused),
        ("Pi", Status::Failed, Reason::UnsupportedCustomHome),
        ("Pi", Status::Failed, Reason::ConfigInvalid),
        ("Pi", Status::Failed, Reason::SharedProfileFailed),
        ("Pi", Status::Failed, Reason::ReadFailed),
        ("Pi", Status::Failed, Reason::WriteFailed),
        ("Pi", Status::Failed, Reason::NotADirectory),
        ("Pi", Status::Failed, Reason::NotRegularFile),
        ("Pi", Status::Failed, Reason::FileTooLarge),
        ("Pi", Status::Failed, Reason::InternalError),
        ("Rune", Status::Failed, Reason::UnsupportedOverride),
        ("Rune", Status::Failed, Reason::InvalidServiceRegistration),
        ("Rune", Status::Failed, Reason::UnsafeServiceRegistration),
        ("Rune", Status::Failed, Reason::ServiceUnavailable),
        ("Rune", Status::Failed, Reason::ServiceMismatch),
        ("Rune", Status::Failed, Reason::ServiceProtocolError),
        ("Rune", Status::Failed, Reason::CredentialRejected),
        ("Rune", Status::Failed, Reason::CredentialConflict),
        ("Rune", Status::Failed, Reason::ActivationFailed),
        ("Rune", Status::Failed, Reason::CredentialUnverified),
    ];
    for (client_name, status, reason) in cases {
        let outcome = describe_client(client_name, &client(status, reason));
        assert_eq!(outcome.client, client_name);
        assert!(outcome.detail.len() > 5, "detail too short for {reason:?}");
        let text = outcome.display_text();
        assert!(!text.contains("Reason::"));
        assert!(!text.to_lowercase().contains("ssh"));
        assert!(!text.to_lowercase().contains("fleet"));
        assert!(!text.to_lowercase().contains("device"));
        if reason == Reason::ProfileMissing && client_name == "Rune" {
            assert!(outcome.detail.contains("Open Rune"));
        }
    }
}

#[test]
fn store_load_errors_show_fixed_messages_and_disable_actions_until_retry() {
    for error in [
        KeyringError::Locked,
        KeyringError::Unavailable,
        KeyringError::Failed,
    ] {
        let store = FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A)]);
        store.set_load_error(Some(error));
        let dispatch = FakeDispatch::new();
        let mut model = model_with(&store, &dispatch);
        assert!(model.store_unavailable());
        assert!(model.accounts().is_empty());
        assert_eq!(model.selected_slot(), None);
        assert!(!model.add_enabled());
        assert!(!model.update_enabled());
        assert!(!model.rename_enabled());
        assert!(!model.apply_enabled());
        assert!(model.retry_enabled());
        let message = model.feedback_message().to_string();
        assert!(message.contains("Windows Credential Manager"));
        assert!(!message.contains(TOKEN_A));
        let banner = model.store_error_message().unwrap_or_default();
        assert!(!banner.is_empty());

        store.set_load_error(None);
        let effects = model.reload();
        assert!(effects.accounts_changed);
        assert!(!model.store_unavailable());
        assert!(model.add_enabled());
        assert!(!model.retry_enabled());
        assert_eq!(model.accounts().len(), 1);
    }

    let store = FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A)]);
    let dispatch = FakeDispatch::new();
    let mut model = model_with(&store, &dispatch);
    store.set_write_error(Some(KeyringError::Locked));
    model.set_token_draft(TOKEN_B);
    let _ = model.click_add("Bravo");
    assert_eq!(model.accounts().len(), 1);
    assert!(!model.has_token_draft());
    assert!(model.form_message().contains("not saved"));
    assert!(!model.form_message().contains(TOKEN_B));
    assert!(model.form_message().contains("locked"));
    assert_eq!(dispatch.calls().len(), 0);
}

#[test]
fn tokens_never_appear_in_messages_confirmation_debug_or_results() {
    let store = FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A)]);
    let dispatch = FakeDispatch::new();
    dispatch.set_report(full_updated_report());
    let mut model = model_with(&store, &dispatch);
    let _ = model.select_account("slot-a");
    model.set_token_draft(TOKEN_C);
    let _ = model.click_update("Wrong Name");
    let _ = model.click_update("");
    let confirmation = confirmation_text(&mut model);
    let _ = model.confirm_pending(true);
    let job = model.take_dispatch_job().unwrap();
    let job_debug = format!("{:?}", job);
    let outcome = job.run();
    let _ = model.finish_dispatch(outcome);
    let view = model.results().unwrap();
    let combined = format!(
        "{:?}\n{}\n{}\n{}\n{}\n{}\n{}\n{:?}\n{}\n{}",
        model,
        model.selected_summary(),
        model.form_message(),
        model.feedback_message(),
        confirmation,
        job_debug,
        view.summary,
        view,
        view.detail,
        view.rows
            .iter()
            .map(|row| row.display_text())
            .collect::<Vec<_>>()
            .join("\n")
    );
    for token in [TOKEN_A, TOKEN_C] {
        assert!(!combined.contains(token), "leaked {token}");
    }
}

#[test]
fn results_clear_and_tie_to_account_on_selection_change_and_reload() {
    let store =
        FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A), ("slot-b", "Bravo", TOKEN_B)]);
    let dispatch = FakeDispatch::new();
    dispatch.set_report(full_updated_report());
    let mut model = model_with(&store, &dispatch);
    let _ = model.select_account("slot-a");
    apply_selected(&mut model, &dispatch, Ok(full_updated_report()));
    assert!(model.results().unwrap().summary.contains("Alpha"));

    let effects = model.select_account("slot-b");
    assert!(effects.update_controls);
    assert!(model.results().is_none());
    assert!(effects.clear_token);

    apply_selected(&mut model, &dispatch, Ok(full_updated_report()));
    assert!(model.results().unwrap().summary.contains("Bravo"));
    let _ = model.reload();
    assert!(model.results().is_none());
    assert_eq!(model.selected_slot(), Some("slot-b"));
    store.remove("slot-b");
    let _ = model.reload();
    assert_eq!(model.selected_slot(), None);
    assert!(model.results().is_none());
}

#[cfg(windows)]
#[test]
fn layout_keeps_controls_and_six_rows_inside_at_minimum_and_resized_sizes() {
    for (width, height) in [
        (MIN_CLIENT_WIDTH, MIN_CLIENT_HEIGHT),
        (1000, 700),
        (DEFAULT_CLIENT_WIDTH, DEFAULT_CLIENT_HEIGHT),
        (1400, 900),
    ] {
        let layout = compute_layout(width, height);
        let w = width.max(MIN_CLIENT_WIDTH);
        let h = height.max(MIN_CLIENT_HEIGHT);
        let mut rects: Vec<(&str, RECT)> = Vec::new();
        for (name, rect) in layout.named_rects() {
            assert!(
                rect.left >= 0 && rect.top >= 0,
                "{name} negative at {width}x{height}"
            );
            assert!(rect.right <= w, "{name} right {} > {w}", rect.right);
            assert!(rect.bottom <= h, "{name} bottom {} > {h}", rect.bottom);
            assert!(
                rect.right > rect.left && rect.bottom > rect.top,
                "{name} empty"
            );
            rects.push((name, rect));
        }
        for index in 0..6 {
            let row = layout.result_rows[index];
            assert!(row.row.bottom <= layout.results_group.bottom);
            assert!(row.row.top >= layout.results_group.top);
            assert!(
                row.row.bottom > row.row.top + 46,
                "row {index} too short at {width}x{height}"
            );
            assert!(row.outcome.right <= layout.results_group.right);
            assert!(row.outcome.left >= row.client.right);
            assert!(row.outcome.right - row.outcome.left >= 400);
            if index > 0 {
                assert!(layout.result_rows[index - 1].row.bottom <= row.row.top);
            }
        }
        assert!(layout.result_restart.top >= layout.result_rows[5].row.bottom);
        assert!(layout.result_restart.bottom <= layout.results_group.bottom);
        assert!(layout.feedback.left < layout.apply_button.left);
        assert!(layout.feedback.right <= layout.apply_button.left);
        assert!(layout.apply_button.bottom <= h);
        assert!(layout.feedback.top >= layout.results_group.bottom);
        let _ = rects;
    }
}

#[cfg(windows)]
#[test]
fn native_window_smoke_creates_controls_without_preselection_and_uses_embedded_icon() {
    use opencode_go_switcher::windows_desktop::WINDOW_TITLE;
    let store =
        FakeStore::with_accounts(&[("slot-a", "Alpha", TOKEN_A), ("slot-b", "Bravo", TOKEN_B)]);
    let dispatch = FakeDispatch::new();
    let join = thread::Builder::new()
        .name("windows-smoke".to_string())
        .spawn(move || run_with(Box::new(store), Arc::new(dispatch)))
        .expect("spawn window thread");
    let mut guard = SmokeGuard::new(join);

    let title: Vec<u16> = WINDOW_TITLE
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let deadline = Instant::now() + Duration::from_secs(8);
    let hwnd: HWND = loop {
        let found = unsafe { FindWindowW(std::ptr::null(), title.as_ptr()) };
        if !found.is_null() && unsafe { IsWindowVisible(found) } != 0 {
            break found;
        }
        if guard.join.is_finished() {
            let result = guard.take_join().join().expect("window thread panicked");
            panic!("window exited before creating: {result:?}");
        }
        if Instant::now() > deadline {
            panic!("timed out waiting for native window");
        }
        thread::sleep(Duration::from_millis(10));
    };
    guard.hwnd = hwnd;

    unsafe {
        assert_ne!(IsWindowVisible(hwnd), 0, "window must be visible");
        let mut rect = RECT::default();
        assert_ne!(
            windows_sys::Win32::UI::WindowsAndMessaging::GetClientRect(hwnd, &mut rect),
            0
        );
        assert!(
            rect.right >= MIN_CLIENT_WIDTH,
            "client width {}",
            rect.right
        );
        assert!(
            rect.bottom >= MIN_CLIENT_HEIGHT,
            "client height {}",
            rect.bottom
        );

        let list = GetDlgItem(hwnd, ID_ACCOUNT_LIST);
        let name_edit = GetDlgItem(hwnd, ID_NAME_EDIT);
        let token_edit = GetDlgItem(hwnd, ID_TOKEN_EDIT);
        let add_button = GetDlgItem(hwnd, ID_ADD_BUTTON);
        let update_button = GetDlgItem(hwnd, ID_UPDATE_BUTTON);
        let rename_button = GetDlgItem(hwnd, ID_RENAME_BUTTON);
        let rename_edit = GetDlgItem(hwnd, ID_RENAME_EDIT);
        let apply_button = GetDlgItem(hwnd, ID_APPLY_BUTTON);
        for (name, handle) in [
            ("list", list),
            ("name", name_edit),
            ("token", token_edit),
            ("add", add_button),
            ("update", update_button),
            ("rename", rename_button),
            ("rename edit", rename_edit),
            ("apply", apply_button),
        ] {
            assert!(!handle.is_null(), "missing control {name}");
        }
        assert!(control_enabled(name_edit));
        assert!(control_enabled(token_edit));
        assert!(control_enabled(add_button));
        assert!(!control_enabled(update_button));
        assert!(!control_enabled(rename_button));
        assert!(!control_enabled(apply_button));

        let count = SendMessageW(list, LB_GETCOUNT, 0, 0);
        assert_eq!(count, 2, "saved account rows");
        let selected = SendMessageW(list, LB_GETCURSEL, 0, 0);
        assert_eq!(selected, -1, "no automatic selection at startup");
        for index in 0..count {
            let mut buffer = [0u16; 128];
            let len = SendMessageW(
                list,
                LB_GETTEXT,
                index as WPARAM,
                buffer.as_mut_ptr() as LPARAM,
            );
            assert!(len > 0);
            let text = String::from_utf16_lossy(&buffer[..len as usize]);
            assert!(text == "Alpha" || text == "Bravo", "unexpected row {text}");
        }

        let mut texts = Vec::new();
        collect_child_texts(hwnd, &mut texts);
        let joined = texts.join("\n");
        assert!(joined.contains("Selected for Apply: none"));
        assert!(joined.contains("Windows PC"));
        for expected in [
            "Pi",
            "Gentle Shell",
            "Hermes",
            "Token Bar",
            "OpenCode",
            "Rune",
        ] {
            assert!(joined.contains(expected), "missing visible {expected}");
        }
        let lower = joined.to_lowercase();
        for forbidden in ["ssh", "fleet", "device", "remote"] {
            assert!(!lower.contains(forbidden), "forbidden UI word {forbidden}");
        }
        assert!(!joined.contains(TOKEN_A));
        assert!(!joined.contains(TOKEN_B));

        assert_ne!(
            SendMessageW(hwnd, WM_GETICON, ICON_SMALL as WPARAM, 0),
            0,
            "small icon must come from embedded resource"
        );
        assert_ne!(
            SendMessageW(hwnd, WM_GETICON, ICON_BIG as WPARAM, 0),
            0,
            "large icon must come from embedded resource"
        );

        let mut pid = 0u32;
        let thread_id = GetWindowThreadProcessId(hwnd, &mut pid);
        let mut info = GUITHREADINFO {
            cbSize: std::mem::size_of::<GUITHREADINFO>() as u32,
            ..Default::default()
        };
        if GetGUIThreadInfo(thread_id, &mut info) != 0 {
            assert_eq!(
                info.hwndFocus, name_edit,
                "initial focus must be account name"
            );
        }
    }

    guard.close();
    let result = guard.take_join().join().expect("window thread joined");
    assert_eq!(result, Ok(()));
}

#[cfg(windows)]
fn control_enabled(hwnd: HWND) -> bool {
    unsafe { (GetWindowLongPtrW(hwnd, GWL_STYLE) & WS_DISABLED as isize) == 0 }
}

#[cfg(windows)]
struct SmokeGuard {
    join: JoinHandle<Result<(), String>>,
    hwnd: HWND,
}

#[cfg(windows)]
impl SmokeGuard {
    fn new(join: JoinHandle<Result<(), String>>) -> Self {
        Self {
            join,
            hwnd: std::ptr::null_mut(),
        }
    }

    fn take_join(&mut self) -> JoinHandle<Result<(), String>> {
        let placeholder = thread::spawn(|| Ok(()));
        std::mem::replace(&mut self.join, placeholder)
    }

    fn close(&mut self) {
        if !self.hwnd.is_null() {
            unsafe {
                PostMessageW(self.hwnd, WM_CLOSE, 0, 0);
            }
        }
    }
}

#[cfg(windows)]
impl Drop for SmokeGuard {
    fn drop(&mut self) {
        self.close();
        let handle = std::mem::replace(&mut self.join, thread::spawn(|| Ok(())));
        let _ = handle.join();
    }
}

#[cfg(windows)]
unsafe extern "system" fn collect_child_text(
    hwnd: HWND,
    lparam: LPARAM,
) -> windows_sys::core::BOOL {
    let texts = &mut *(lparam as *mut Vec<String>);
    let len = windows_sys::Win32::UI::WindowsAndMessaging::GetWindowTextLengthW(hwnd);
    if len > 0 {
        let mut buffer = vec![0u16; len as usize + 1];
        let got = GetWindowTextW(hwnd, buffer.as_mut_ptr(), buffer.len() as i32);
        if got > 0 {
            texts.push(String::from_utf16_lossy(&buffer[..got as usize]));
        }
    }
    1
}

#[cfg(windows)]
unsafe fn collect_child_texts(hwnd: HWND, texts: &mut Vec<String>) {
    let _ = &mut *texts;
    let mut title = vec![0u16; 512];
    let got = GetWindowTextW(hwnd, title.as_mut_ptr(), title.len() as i32);
    if got > 0 {
        texts.push(String::from_utf16_lossy(&title[..got as usize]));
    }
    EnumChildWindows(
        hwnd,
        Some(collect_child_text),
        texts as *mut Vec<String> as LPARAM,
    );
}
