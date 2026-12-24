//! Pure local-only controller for the native Windows desktop window.
//!
//! No Win32 calls live here so the complete interaction state machine,
//! stale-state checks, confirmation snapshots, and report mapping are tested
//! deterministically with injected fakes. Tokens are only held in
//! `Zeroizing` buffers and never placed in labels, summaries, confirmations,
//! results, or `Debug` output.

use crate::receiver::{self, ClientReport, Reason, Report, ReportResult, Status};
use crate::store::{normalize_account_name, KeyringError, StoredAccount};
#[cfg(windows)]
use crate::store::{TokenStore, WindowsCredentialBackend, WindowsCredentialStore};
use std::collections::BTreeSet;
use std::fmt;
use std::sync::Arc;
use zeroize::Zeroizing;

pub const WINDOW_TITLE: &str = "OpenCode Go Switcher — This Windows PC";
pub const CLIENT_NAMES: [&str; 6] = [
    "Pi",
    "Gentle Shell",
    "Hermes",
    "Token Bar",
    "OpenCode",
    "Rune",
];
const TOKEN_BAR_CLIENT: &str = "Token Bar";
pub const RESTART_GUIDANCE: &str = "Restart Pi, Gentle Shell, Hermes, OpenCode, and Rune (including any Hermes gateway) or open a new session so updated clients load the saved token. Token Bar is Linux-only and not applicable on Windows.";

const NAME_RULE: &str =
    "Account name: use 1-200 characters without control or direction-override characters.";
const TOKEN_RULE: &str = "Token: use 1-512 characters from A-Z a-z 0-9 . _ ~ + / : @ = -.";
const DUPLICATE_NAME_RULE: &str =
    "That name is already used by another account. Choose a distinct name.";
const ADD_MISSING_NAME_PROMPT: &str = "Enter a name for the new account.";
const ADD_MISSING_TOKEN_PROMPT: &str = "Enter the OpenCode Go token for the new account.";
const ADD_MISSING_BOTH_PROMPT: &str = "Enter a name and token for the new account.";
const UPDATE_BLOCKED_BY_ADD_FORM: &str = "Clear Account name before updating the selected account.";
const NO_SELECTION_PROMPT: &str = "Select a saved account first.";
const STALE_APPLY_MESSAGE: &str = "Selected account changed in Windows Credential Manager. Nothing was applied. Review the reloaded account and try again.";
const STALE_CONFIRM_MESSAGE: &str = "The selected account changed before applying. Nothing was applied. Review the reloaded account and try again.";

/// Local account store used by the desktop controller.
///
/// Production uses [`WindowsCredentialStore`], whose checked rename revalidates
/// the loaded snapshot. Tests inject a deterministic in-memory fake.
pub trait DesktopStore: Send {
    fn load_accounts(&mut self) -> Result<Vec<StoredAccount>, KeyringError>;

    fn create_account(&mut self, name: &str, token: &str) -> Result<String, KeyringError>;

    fn update_account_token(
        &mut self,
        slot: &str,
        expected_name: &str,
        expected_token: Option<&str>,
        token: &str,
    ) -> Result<(), KeyringError>;

    fn rename_account_checked(
        &mut self,
        slot: &str,
        expected_name: &str,
        expected_token: Option<&str>,
        new_name: &str,
    ) -> Result<(), KeyringError>;
}

#[cfg(windows)]
impl<B: WindowsCredentialBackend + Send> DesktopStore for WindowsCredentialStore<B> {
    fn load_accounts(&mut self) -> Result<Vec<StoredAccount>, KeyringError> {
        <Self as TokenStore>::load_accounts(self)
    }

    fn create_account(&mut self, name: &str, token: &str) -> Result<String, KeyringError> {
        <Self as TokenStore>::create_account(self, name, token)
    }

    fn update_account_token(
        &mut self,
        slot: &str,
        expected_name: &str,
        expected_token: Option<&str>,
        token: &str,
    ) -> Result<(), KeyringError> {
        <Self as TokenStore>::update_account_token(self, slot, expected_name, expected_token, token)
    }

    fn rename_account_checked(
        &mut self,
        slot: &str,
        expected_name: &str,
        expected_token: Option<&str>,
        new_name: &str,
    ) -> Result<(), KeyringError> {
        WindowsCredentialStore::rename_account_checked(
            self,
            slot,
            expected_name,
            expected_token,
            new_name,
        )
    }
}

/// Local application boundary; production updates only this Windows PC.
pub trait ApplyDispatch: Send + Sync {
    fn apply(&self, token: &str) -> Result<Report, ()>;
}

pub struct SystemApplyDispatch;

#[cfg(windows)]
impl ApplyDispatch for SystemApplyDispatch {
    fn apply(&self, token: &str) -> Result<Report, ()> {
        Ok(receiver::apply_current_user(token))
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountView {
    pub slot: String,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FocusTarget {
    #[default]
    None,
    NewName,
    Token,
    RenameName,
    AccountList,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Effects {
    pub accounts_changed: bool,
    pub clear_new_name: bool,
    pub clear_token: bool,
    pub clear_rename: bool,
    pub focus: FocusTarget,
    pub open_confirmation: bool,
    pub update_controls: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverallOutcome {
    Updated,
    Partial,
    Failed,
    NoProfiles,
    InvalidInput,
}

#[derive(Debug, Clone)]
pub struct ClientOutcome {
    pub client: &'static str,
    pub status: Status,
    pub reason: Reason,
    pub status_label: &'static str,
    pub detail: String,
}

impl ClientOutcome {
    pub fn display_text(&self) -> String {
        format!("{} — {}", self.status_label, self.detail)
    }
}

#[derive(Debug, Clone)]
pub struct ResultsView {
    pub account_name: String,
    pub outcome: OverallOutcome,
    pub full_success: bool,
    pub summary: String,
    pub detail: String,
    pub rows: [ClientOutcome; 6],
    pub rune_guidance: Option<String>,
    pub restart_guidance: Option<&'static str>,
}

#[derive(Debug, Clone)]
pub struct DispatchOutcome {
    pub run_id: u64,
    pub account_name: String,
    pub result: Result<Report, ()>,
}

pub struct DispatchJob {
    run_id: u64,
    account_name: String,
    token: Zeroizing<String>,
    dispatch: Arc<dyn ApplyDispatch>,
}

impl DispatchJob {
    pub fn run_id(&self) -> u64 {
        self.run_id
    }

    pub fn account_name(&self) -> &str {
        &self.account_name
    }

    pub fn run(self) -> DispatchOutcome {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.dispatch.apply(self.token.as_str())
        }))
        .unwrap_or(Err(()));
        DispatchOutcome {
            run_id: self.run_id,
            account_name: self.account_name,
            result,
        }
    }
}

impl fmt::Debug for DispatchJob {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DispatchJob")
            .field("run_id", &self.run_id)
            .field("account_name", &self.account_name)
            .field("token", &"<redacted>")
            .finish()
    }
}

#[derive(Clone)]
struct LoadedAccount {
    slot: String,
    name: String,
    raw_label: String,
    token: Zeroizing<String>,
}

struct ConfirmationContext {
    slot: String,
    name: String,
    raw_label: String,
    token: Zeroizing<String>,
    revision: u64,
}

struct RunningState {
    run_id: u64,
    account_name: String,
}

pub struct DesktopModel {
    store: Box<dyn DesktopStore>,
    dispatch: Arc<dyn ApplyDispatch>,
    accounts: Vec<LoadedAccount>,
    selected_slot: Option<String>,
    store_error: Option<KeyringError>,
    token_draft: Zeroizing<String>,
    form_message: String,
    feedback_message: String,
    results: Option<ResultsView>,
    confirmation: Option<ConfirmationContext>,
    pending_job: Option<DispatchJob>,
    running: Option<RunningState>,
    run_counter: u64,
    revision: u64,
}

impl fmt::Debug for DesktopModel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let accounts: Vec<(&str, &str)> = self
            .accounts
            .iter()
            .map(|account| (account.slot.as_str(), account.name.as_str()))
            .collect();
        formatter
            .debug_struct("DesktopModel")
            .field("accounts", &accounts)
            .field("selected_slot", &self.selected_slot)
            .field("store_error", &self.store_error)
            .field("token_draft", &"<redacted>")
            .field("form_message", &self.form_message)
            .field("feedback_message", &self.feedback_message)
            .field("confirmation_pending", &self.confirmation.is_some())
            .field("running", &self.running.as_ref().map(|run| run.run_id))
            .field("results", &self.results)
            .finish()
    }
}

fn decode_accounts(raw: Vec<StoredAccount>) -> Result<Vec<LoadedAccount>, KeyringError> {
    let mut accounts = Vec::with_capacity(raw.len());
    let mut seen_slots = BTreeSet::new();
    let mut seen_names = BTreeSet::new();
    for account in raw {
        let normalized = normalize_account_name(&account.name).map_err(|_| KeyringError::Failed)?;
        if normalized != account.name
            || account.slot.is_empty()
            || !receiver::valid_token(account.token.as_str())
        {
            return Err(KeyringError::Failed);
        }
        if !seen_slots.insert(account.slot.clone()) || !seen_names.insert(normalized.to_lowercase())
        {
            return Err(KeyringError::Failed);
        }
        accounts.push(LoadedAccount {
            slot: account.slot,
            name: account.name,
            raw_label: account.raw_label,
            token: account.token,
        });
    }
    accounts.sort_by(|left, right| left.slot.cmp(&right.slot));
    Ok(accounts)
}

fn store_error_message(error: KeyringError) -> &'static str {
    match error {
        KeyringError::Locked => {
            "Windows Credential Manager is locked. Sign in to this Windows account, then click Retry."
        }
        KeyringError::Unavailable => {
            "Windows Credential Manager is unavailable. Check that you are signed in on this Windows PC, then click Retry."
        }
        KeyringError::Failed => {
            "Windows Credential Manager could not be read. Nothing was changed. Click Retry."
        }
    }
}

fn save_error_message(error: KeyringError) -> &'static str {
    match error {
        KeyringError::Locked => "Credential Manager is locked; sign in and try again.",
        KeyringError::Unavailable => "Credential Manager is unavailable; sign in and try again.",
        KeyringError::Failed => "Credential Manager could not save the change; try again.",
    }
}

fn failure_detail(reason: Reason, is_rune: bool) -> String {
    match reason {
        Reason::ProfileMissing if is_rune => {
            "Profile or registered local service missing. Open Rune on this PC to register its local service, then apply again.".to_string()
        }
        Reason::ProfileMissing => {
            "Existing profile is missing; nothing was changed for this client.".to_string()
        }
        Reason::LinkedToMissingPi => {
            "Linked Pi profile is missing; this shared profile was not changed.".to_string()
        }
        Reason::NotAttempted => "Not attempted; nothing was changed.".to_string(),
        Reason::CorruptJson => {
            "Existing JSON file is corrupt or has an unexpected format.".to_string()
        }
        Reason::CorruptEnv => {
            "Existing .env file is corrupt or has an unexpected format.".to_string()
        }
        Reason::AmbiguousCredential => {
            "Multiple matching credentials were found; nothing was changed.".to_string()
        }
        Reason::AmbiguousEnvKey => {
            "Multiple matching entries for the environment key were found; nothing was changed."
                .to_string()
        }
        Reason::SymlinkRefused => {
            "A symbolic link or reparse point was refused; nothing was changed.".to_string()
        }
        Reason::UnsupportedCustomHome => {
            "The custom home setting is not supported; nothing was changed.".to_string()
        }
        Reason::ConfigInvalid => {
            "Existing configuration is invalid; nothing was changed.".to_string()
        }
        Reason::SharedProfileFailed => {
            "The shared Pi profile could not be updated.".to_string()
        }
        Reason::ReadFailed => "The existing profile could not be read.".to_string(),
        Reason::WriteFailed => "The profile could not be written.".to_string(),
        Reason::NotADirectory => "The profile path is not a directory.".to_string(),
        Reason::NotRegularFile => "The profile path is not a regular file.".to_string(),
        Reason::FileTooLarge => "The profile file is too large.".to_string(),
        Reason::InternalError => {
            "An internal error occurred while updating this client.".to_string()
        }
        Reason::UnsupportedOverride => {
            "The state override is not supported on this Windows PC.".to_string()
        }
        Reason::InvalidServiceRegistration => {
            "Rune local service registration is invalid. Open Rune on this PC to register or repair its local service.".to_string()
        }
        Reason::UnsafeServiceRegistration => {
            "Rune local service registration is not safe. Open Rune on this PC to register a safe local service.".to_string()
        }
        Reason::ServiceUnavailable => {
            "Rune local service is unavailable; open Rune on this PC and check its registered local service.".to_string()
        }
        Reason::ServiceMismatch => {
            "Rune local service does not match the expected local service; open Rune on this PC and try again.".to_string()
        }
        Reason::ServiceProtocolError => {
            "Rune local service returned an invalid response; open Rune on this PC and try again.".to_string()
        }
        Reason::CredentialRejected => {
            "Rune local service rejected the credential; check the saved token and try again."
                .to_string()
        }
        Reason::CredentialConflict => {
            "Rune local service reported a credential conflict; open Rune on this PC and try again.".to_string()
        }
        Reason::ActivationFailed => {
            "Rune local service could not activate the credential; open Rune on this PC and try again.".to_string()
        }
        Reason::CredentialUnverified => {
            "Rune local service could not verify the credential; open Rune on this PC and try again.".to_string()
        }
        Reason::Updated | Reason::SharedWithPi => {
            "The saved credential was not changed for this client.".to_string()
        }
    }
}

/// Convert one typed client report into fixed user-facing English text.
pub fn describe_client(client: &'static str, report: &ClientReport) -> ClientOutcome {
    let is_rune = client == "Rune";
    let is_token_bar = client == TOKEN_BAR_CLIENT;
    let status_label = if is_token_bar {
        "Not applicable"
    } else {
        match report.status {
            Status::Updated => "Updated",
            Status::Skipped => "Skipped",
            Status::Failed => "Failed",
        }
    };
    let detail = if is_token_bar {
        "Token Bar is Linux-only (GNOME Shell) and is not applicable on this Windows PC.".to_string()
    } else {
        match report.status {
            Status::Updated if report.reason == Reason::SharedWithPi => {
                "Shared with the updated Pi profile.".to_string()
            }
            Status::Updated => "The saved token was written for this client.".to_string(),
            Status::Skipped | Status::Failed => failure_detail(report.reason, is_rune),
        }
    };
    ClientOutcome {
        client,
        status: report.status,
        reason: report.reason,
        status_label,
        detail,
    }
}

fn build_results(account_name: &str, result: Result<Report, ()>) -> ResultsView {
    let report = match result {
        Ok(report) => report,
        Err(()) => {
            let failure = "Local update could not complete. No client is confirmed as updated.";
            let rows = std::array::from_fn(|index| ClientOutcome {
                client: CLIENT_NAMES[index],
                status: Status::Failed,
                reason: Reason::InternalError,
                status_label: "Failed",
                detail: failure.to_string(),
            });
            return ResultsView {
                account_name: account_name.to_string(),
                outcome: OverallOutcome::Failed,
                full_success: false,
                summary: format!(
                    "Failed — account \"{}\" confirmed no local client updated",
                    account_name
                ),
                detail: "Not full success. No local client is confirmed as updated. Check the saved account and try again."
                    .to_string(),
                rows,
                rune_guidance: None,
                restart_guidance: None,
            };
        }
    };
    let reports = [
        &report.clients.pi,
        &report.clients.gentle_shell,
        &report.clients.hermes,
        &report.clients.token_bar,
        &report.clients.opencode,
        &report.clients.rune,
    ];
    let rows = std::array::from_fn(|index| describe_client(CLIENT_NAMES[index], reports[index]));
    let rune_row = &rows[5];
    let rune_guidance = if rune_row.status == Status::Skipped
        && rune_row.reason == Reason::ProfileMissing
    {
        Some("Open Rune on this PC so it registers or starts its registered local service, then apply again.".to_string())
    } else {
        None
    };
    let any_updated = rows
        .iter()
        .any(|row| row.client != TOKEN_BAR_CLIENT && row.status == Status::Updated);
    let applicable_failed = rows
        .iter()
        .any(|row| row.client != TOKEN_BAR_CLIENT && row.status == Status::Failed);
    let consistent = report.is_consistent();
    let restart_guidance = if any_updated && consistent {
        Some(RESTART_GUIDANCE)
    } else {
        None
    };

    let (outcome, full_success, summary, base_detail) = if !consistent {
        (
            OverallOutcome::Failed,
            false,
            format!(
                "Unverified result — account \"{}\" was not treated as a full update",
                account_name
            ),
            "The result could not be verified. This is not full success; review the client outcomes below."
                .to_string(),
        )
    } else if report.result == ReportResult::Updated
        || (report.result == ReportResult::Partial && !applicable_failed)
    {
        (
            OverallOutcome::Updated,
            true,
            format!(
                "Complete — account \"{}\" updated every present Windows local client",
                account_name
            ),
            "Every present Windows local client was updated with the saved token; missing or skipped clients do not block Complete. Token Bar is Linux-only and not applicable on Windows."
                .to_string(),
        )
    } else if report.result == ReportResult::Partial {
        (
            OverallOutcome::Partial,
            false,
            format!(
                "Partial — account \"{}\" is not full success; at least one present Windows local client failed",
                account_name
            ),
            "This is not full success; at least one present Windows local client failed or could not be updated. Token Bar is Linux-only and not applicable on Windows. Review the client outcomes below."
                .to_string(),
        )
    } else if report.result == ReportResult::Failed {
        (
            OverallOutcome::Failed,
            false,
            format!(
                "Failed — account \"{}\" confirmed no local client updated",
                account_name
            ),
            "No local client is confirmed as updated. Token Bar is Linux-only and not applicable on Windows. Review the client outcomes below."
                .to_string(),
        )
    } else if report.result == ReportResult::NoProfiles {
        (
            OverallOutcome::NoProfiles,
            false,
            format!(
                "No profiles found — nothing was updated for account \"{}\"",
                account_name
            ),
            "No existing supported local profiles were found on this Windows PC. Token Bar is Linux-only and not applicable on Windows."
                .to_string(),
        )
    } else {
        (
            OverallOutcome::InvalidInput,
            false,
            format!(
                "Invalid input — nothing was changed for account \"{}\"",
                account_name
            ),
            "The saved token or input was rejected; nothing was changed on this Windows PC."
                .to_string(),
        )
    };
    let detail = match &rune_guidance {
        Some(guidance) if outcome != OverallOutcome::Updated => {
            format!("{base_detail} {guidance}")
        }
        _ => base_detail,
    };
    ResultsView {
        account_name: account_name.to_string(),
        outcome,
        full_success,
        summary,
        detail,
        rows,
        rune_guidance,
        restart_guidance,
    }
}

impl DesktopModel {
    #[cfg(windows)]
    pub fn new() -> Self {
        let store = WindowsCredentialStore::new();
        Self::with_store_and_dispatch(Box::new(store), Arc::new(SystemApplyDispatch))
    }

    pub fn with_store_and_dispatch(
        store: Box<dyn DesktopStore>,
        dispatch: Arc<dyn ApplyDispatch>,
    ) -> Self {
        let mut model = Self {
            store,
            dispatch,
            accounts: Vec::new(),
            selected_slot: None,
            store_error: None,
            token_draft: Zeroizing::new(String::new()),
            form_message: String::new(),
            feedback_message: String::new(),
            results: None,
            confirmation: None,
            pending_job: None,
            running: None,
            run_counter: 0,
            revision: 0,
        };
        let _ = model.reload();
        model
    }

    pub fn accounts(&self) -> Vec<AccountView> {
        self.accounts
            .iter()
            .map(|account| AccountView {
                slot: account.slot.clone(),
                name: account.name.clone(),
            })
            .collect()
    }

    fn selected_account(&self) -> Option<&LoadedAccount> {
        let slot = self.selected_slot.as_deref()?;
        self.accounts.iter().find(|account| account.slot == slot)
    }

    pub fn selected_slot(&self) -> Option<&str> {
        self.selected_slot.as_deref()
    }

    pub fn selected_name(&self) -> Option<&str> {
        self.selected_account().map(|account| account.name.as_str())
    }

    pub fn selected_summary(&self) -> String {
        match self.selected_account() {
            Some(account) => format!("Selected for Apply: {}", account.name),
            None => "Selected for Apply: none".to_string(),
        }
    }

    pub fn set_token_draft(&mut self, token: &str) {
        self.token_draft = Zeroizing::new(token.to_string());
    }

    pub fn has_token_draft(&self) -> bool {
        !self.token_draft.is_empty()
    }

    pub fn store_error_message(&self) -> Option<&'static str> {
        self.store_error.map(store_error_message)
    }

    pub fn store_unavailable(&self) -> bool {
        self.store_error.is_some()
    }

    pub fn form_message(&self) -> &str {
        &self.form_message
    }

    pub fn feedback_message(&self) -> &str {
        &self.feedback_message
    }

    pub fn results(&self) -> Option<&ResultsView> {
        self.results.as_ref()
    }

    pub fn is_running(&self) -> bool {
        self.running.is_some()
    }

    pub fn running_account_name(&self) -> Option<&str> {
        self.running
            .as_ref()
            .map(|running| running.account_name.as_str())
    }

    fn store_ready(&self) -> bool {
        self.store_error.is_none()
            && self.running.is_none()
            && self.pending_job.is_none()
            && self.confirmation.is_none()
    }

    pub fn add_enabled(&self) -> bool {
        self.store_ready()
    }

    pub fn update_enabled(&self) -> bool {
        self.store_ready() && self.selected_account().is_some()
    }

    pub fn rename_enabled(&self) -> bool {
        self.store_ready() && self.selected_account().is_some()
    }

    pub fn apply_enabled(&self) -> bool {
        self.store_ready()
            && self
                .selected_account()
                .is_some_and(|account| receiver::valid_token(account.token.as_str()))
    }

    pub fn retry_enabled(&self) -> bool {
        self.store_error.is_some() && self.running.is_none() && self.pending_job.is_none()
    }

    pub fn confirmation_text(&self) -> Option<String> {
        self.confirmation.as_ref().map(|context| {
            format!(
                "Apply saved account \"{}\" to this Windows PC?\n\nThis will update the Windows-applicable local clients on this Windows PC only: Pi, Gentle Shell, Hermes, OpenCode, and Rune. Token Bar is Linux-only and not applicable on Windows.\n\nRune uses its registered local service on this PC. The token value is never shown. Nothing has been applied yet.\n\nChoose Yes to apply now, or No to cancel.",
                context.name
            )
        })
    }

    fn set_store_error(&mut self, error: KeyringError, effects: &mut Effects) {
        self.store_error = Some(error);
        self.accounts.clear();
        self.selected_slot = None;
        self.results = None;
        self.confirmation = None;
        self.pending_job = None;
        self.running = None;
        self.token_draft = Zeroizing::new(String::new());
        self.form_message.clear();
        self.feedback_message = store_error_message(error).to_string();
        self.revision = self.revision.wrapping_add(1);
        effects.accounts_changed = true;
        effects.clear_token = true;
        effects.open_confirmation = false;
        effects.update_controls = true;
    }

    pub fn reload(&mut self) -> Effects {
        let mut effects = Effects {
            update_controls: true,
            ..Effects::default()
        };
        if self.running.is_some() || self.pending_job.is_some() || self.confirmation.is_some() {
            return effects;
        }
        let previous_selected = self.selected_slot.clone();
        self.token_draft = Zeroizing::new(String::new());
        self.form_message.clear();
        self.feedback_message.clear();
        self.results = None;
        self.confirmation = None;
        self.revision = self.revision.wrapping_add(1);
        effects.clear_token = true;
        match self.store.load_accounts().and_then(decode_accounts) {
            Err(error) => {
                self.set_store_error(error, &mut effects);
            }
            Ok(accounts) => {
                self.accounts = accounts;
                self.selected_slot = previous_selected
                    .filter(|slot| self.accounts.iter().any(|account| &account.slot == slot));
                self.store_error = None;
                effects.accounts_changed = true;
            }
        }
        effects
    }

    pub fn select_account(&mut self, slot: &str) -> Effects {
        let mut effects = Effects {
            update_controls: true,
            ..Effects::default()
        };
        if self.running.is_some() || self.pending_job.is_some() || self.store_error.is_some() {
            return effects;
        }
        if !self.accounts.iter().any(|account| account.slot == slot) {
            return effects;
        }
        if self.selected_slot.as_deref() == Some(slot) {
            return effects;
        }
        self.selected_slot = Some(slot.to_string());
        self.confirmation = None;
        self.token_draft = Zeroizing::new(String::new());
        self.form_message.clear();
        self.feedback_message.clear();
        self.results = None;
        self.revision = self.revision.wrapping_add(1);
        effects.clear_token = true;
        effects.clear_rename = true;
        effects
    }

    pub fn click_add(&mut self, name: &str) -> Effects {
        let mut effects = Effects {
            update_controls: true,
            ..Effects::default()
        };
        if !self.add_enabled() {
            return effects;
        }
        let token_empty = self.token_draft.is_empty();
        if name.trim().is_empty() {
            let message = if token_empty {
                ADD_MISSING_BOTH_PROMPT
            } else {
                ADD_MISSING_NAME_PROMPT
            };
            self.form_message = message.to_string();
            self.feedback_message = message.to_string();
            effects.focus = FocusTarget::NewName;
            return effects;
        }
        if token_empty {
            if normalize_account_name(name).is_err() {
                self.form_message = NAME_RULE.to_string();
                self.feedback_message = NAME_RULE.to_string();
                effects.focus = FocusTarget::NewName;
                return effects;
            }
            self.form_message = ADD_MISSING_TOKEN_PROMPT.to_string();
            self.feedback_message = ADD_MISSING_TOKEN_PROMPT.to_string();
            effects.focus = FocusTarget::Token;
            return effects;
        }
        let token = std::mem::replace(&mut self.token_draft, Zeroizing::new(String::new()));
        effects.clear_token = true;
        let normalized = match normalize_account_name(name) {
            Ok(name) => name,
            Err(_) => {
                self.form_message = NAME_RULE.to_string();
                self.feedback_message = NAME_RULE.to_string();
                effects.focus = FocusTarget::NewName;
                return effects;
            }
        };
        if !receiver::valid_token(token.as_str()) {
            self.form_message = TOKEN_RULE.to_string();
            self.feedback_message = TOKEN_RULE.to_string();
            effects.focus = FocusTarget::Token;
            return effects;
        }
        if self
            .accounts
            .iter()
            .any(|account| account.name.to_lowercase() == normalized.to_lowercase())
        {
            self.form_message = DUPLICATE_NAME_RULE.to_string();
            self.feedback_message = DUPLICATE_NAME_RULE.to_string();
            effects.focus = FocusTarget::NewName;
            return effects;
        }
        let selected_before = self.selected_slot.clone();
        match self.store.create_account(&normalized, token.as_str()) {
            Err(error) => {
                self.revision = self.revision.wrapping_add(1);
                self.form_message = format!("Account not saved. {}", save_error_message(error));
                self.feedback_message = format!(
                    "Account \"{}\" was not saved. {}",
                    normalized,
                    save_error_message(error)
                );
                effects.focus = FocusTarget::None;
            }
            Ok(_slot) => match self.store.load_accounts().and_then(decode_accounts) {
                Err(error) => {
                    self.set_store_error(error, &mut effects);
                }
                Ok(accounts) => {
                    self.accounts = accounts;
                    self.selected_slot = selected_before
                        .filter(|slot| self.accounts.iter().any(|account| &account.slot == slot));
                    self.store_error = None;
                    self.results = None;
                    self.revision = self.revision.wrapping_add(1);
                    self.form_message.clear();
                    self.feedback_message = format!(
                        "Account \"{}\" saved in Windows Credential Manager. It has not been applied to any client.",
                        normalized
                    );
                    effects.accounts_changed = true;
                    effects.clear_new_name = true;
                    effects.focus = FocusTarget::NewName;
                }
            },
        }
        effects
    }

    pub fn click_update(&mut self, new_name_input: &str) -> Effects {
        let mut effects = Effects {
            update_controls: true,
            ..Effects::default()
        };
        if !self.store_ready() {
            return effects;
        }
        let Some(account) = self.selected_account().cloned() else {
            self.token_draft = Zeroizing::new(String::new());
            self.feedback_message = NO_SELECTION_PROMPT.to_string();
            self.form_message = NO_SELECTION_PROMPT.to_string();
            effects.clear_token = true;
            effects.focus = FocusTarget::AccountList;
            return effects;
        };
        if !receiver::valid_token(self.token_draft.as_str()) {
            self.token_draft = Zeroizing::new(String::new());
            self.form_message = TOKEN_RULE.to_string();
            self.feedback_message = TOKEN_RULE.to_string();
            effects.clear_token = true;
            effects.focus = FocusTarget::Token;
            return effects;
        }
        if !new_name_input.is_empty() {
            self.form_message = UPDATE_BLOCKED_BY_ADD_FORM.to_string();
            self.feedback_message = UPDATE_BLOCKED_BY_ADD_FORM.to_string();
            effects.focus = FocusTarget::NewName;
            return effects;
        }
        let token = std::mem::replace(&mut self.token_draft, Zeroizing::new(String::new()));
        effects.clear_token = true;
        match self.store.update_account_token(
            &account.slot,
            &account.name,
            Some(account.token.as_str()),
            token.as_str(),
        ) {
            Err(error) => {
                self.revision = self.revision.wrapping_add(1);
                self.form_message = format!("Token not saved. {}", save_error_message(error));
                self.feedback_message = format!(
                    "Token was not saved to account \"{}\". {}",
                    account.name,
                    save_error_message(error)
                );
            }
            Ok(()) => {
                if let Some(stored) = self
                    .accounts
                    .iter_mut()
                    .find(|stored| stored.slot == account.slot)
                {
                    stored.token = token;
                }
                self.revision = self.revision.wrapping_add(1);
                self.results = None;
                self.form_message.clear();
                self.feedback_message = format!(
                    "Token updated for account \"{}\" in Windows Credential Manager. It has not been applied to any client.",
                    account.name
                );
                effects.focus = FocusTarget::None;
            }
        }
        effects
    }

    pub fn click_rename(&mut self, new_name: &str) -> Effects {
        let mut effects = Effects {
            update_controls: true,
            ..Effects::default()
        };
        if !self.store_ready() {
            return effects;
        }
        let Some(account) = self.selected_account().cloned() else {
            self.feedback_message = NO_SELECTION_PROMPT.to_string();
            effects.focus = FocusTarget::AccountList;
            return effects;
        };
        let normalized = match normalize_account_name(new_name) {
            Ok(name) => name,
            Err(_) => {
                self.feedback_message = NAME_RULE.to_string();
                return effects;
            }
        };
        if self.accounts.iter().any(|candidate| {
            candidate.slot != account.slot
                && candidate.name.to_lowercase() == normalized.to_lowercase()
        }) {
            self.feedback_message = DUPLICATE_NAME_RULE.to_string();
            return effects;
        }
        match self.store.rename_account_checked(
            &account.slot,
            &account.name,
            Some(account.token.as_str()),
            &normalized,
        ) {
            Err(error) => {
                self.revision = self.revision.wrapping_add(1);
                self.feedback_message =
                    format!("Account name was not saved. {}", save_error_message(error));
            }
            Ok(()) => {
                if let Some(stored) = self
                    .accounts
                    .iter_mut()
                    .find(|stored| stored.slot == account.slot)
                {
                    stored.name = normalized.clone();
                    stored.raw_label = normalized.clone();
                }
                self.token_draft = Zeroizing::new(String::new());
                self.results = None;
                self.revision = self.revision.wrapping_add(1);
                self.form_message.clear();
                self.feedback_message = format!(
                    "Selected account renamed to \"{}\". It has not been applied to any client.",
                    normalized
                );
                effects.accounts_changed = true;
                effects.clear_rename = true;
                effects.clear_token = true;
            }
        }
        effects
    }

    pub fn click_apply(&mut self) -> Effects {
        let mut effects = Effects {
            update_controls: true,
            ..Effects::default()
        };
        if self.confirmation.is_some() || self.pending_job.is_some() || self.running.is_some() {
            return effects;
        }
        if !self.store_ready() {
            return effects;
        }
        let Some(snapshot) = self.selected_account().cloned() else {
            self.feedback_message =
                "No saved account is selected. Select an account first.".to_string();
            effects.focus = FocusTarget::AccountList;
            return effects;
        };
        if !receiver::valid_token(snapshot.token.as_str()) {
            self.feedback_message =
                "The saved token in the selected account is invalid. Replace it first.".to_string();
            return effects;
        }
        match self.store.load_accounts().and_then(decode_accounts) {
            Err(error) => {
                self.set_store_error(error, &mut effects);
            }
            Ok(accounts) => {
                let fresh_matches = accounts
                    .iter()
                    .find(|account| account.slot == snapshot.slot);
                let unchanged = fresh_matches.is_some_and(|account| {
                    account.name == snapshot.name
                        && account.raw_label == snapshot.raw_label
                        && account.token.as_str() == snapshot.token.as_str()
                });
                if !unchanged {
                    let previous = self.selected_slot.clone();
                    self.accounts = accounts;
                    self.selected_slot = previous
                        .filter(|slot| self.accounts.iter().any(|account| &account.slot == slot));
                    self.results = None;
                    self.token_draft = Zeroizing::new(String::new());
                    self.confirmation = None;
                    self.revision = self.revision.wrapping_add(1);
                    self.feedback_message = STALE_APPLY_MESSAGE.to_string();
                    effects.accounts_changed = true;
                    effects.clear_token = true;
                    return effects;
                }
                self.accounts = accounts;
                self.store_error = None;
                effects.accounts_changed = true;
                self.confirmation = Some(ConfirmationContext {
                    slot: snapshot.slot,
                    name: snapshot.name,
                    raw_label: snapshot.raw_label,
                    token: snapshot.token,
                    revision: self.revision,
                });
                effects.open_confirmation = true;
            }
        }
        effects
    }

    pub fn confirm_pending(&mut self, accepted: bool) -> Effects {
        let mut effects = Effects {
            update_controls: true,
            ..Effects::default()
        };
        if self.running.is_some() || self.pending_job.is_some() {
            return effects;
        }
        let Some(context) = self.confirmation.take() else {
            return effects;
        };
        if !accepted {
            drop(context);
            self.feedback_message = "Confirmation cancelled — nothing was applied.".to_string();
            return effects;
        }
        let current_matches = self.revision == context.revision
            && self.selected_slot.as_deref() == Some(context.slot.as_str())
            && self.selected_account().is_some_and(|account| {
                account.name == context.name
                    && account.raw_label == context.raw_label
                    && account.token.as_str() == context.token.as_str()
            })
            && receiver::valid_token(context.token.as_str());
        match self.store.load_accounts().and_then(decode_accounts) {
            Err(error) => {
                drop(context);
                self.set_store_error(error, &mut effects);
            }
            Ok(accounts) => {
                let fresh_matches = accounts
                    .iter()
                    .filter(|account| account.slot == context.slot)
                    .collect::<Vec<_>>();
                let fresh_ok = fresh_matches.len() == 1
                    && fresh_matches[0].name == context.name
                    && fresh_matches[0].raw_label == context.raw_label
                    && fresh_matches[0].token.as_str() == context.token.as_str();
                if !current_matches || !fresh_ok {
                    let previous = self.selected_slot.clone();
                    self.accounts = accounts;
                    self.selected_slot = previous
                        .filter(|slot| self.accounts.iter().any(|account| &account.slot == slot));
                    self.store_error = None;
                    self.results = None;
                    self.token_draft = Zeroizing::new(String::new());
                    self.revision = self.revision.wrapping_add(1);
                    self.feedback_message = STALE_CONFIRM_MESSAGE.to_string();
                    effects.accounts_changed = true;
                    effects.clear_token = true;
                    return effects;
                }
                self.accounts = accounts;
                effects.accounts_changed = true;
                self.run_counter = self.run_counter.wrapping_add(1);
                let run_id = self.run_counter;
                let account_name = context.name.clone();
                self.pending_job = Some(DispatchJob {
                    run_id,
                    account_name: account_name.clone(),
                    token: context.token,
                    dispatch: Arc::clone(&self.dispatch),
                });
                self.running = Some(RunningState {
                    run_id,
                    account_name,
                });
                self.results = None;
                self.token_draft = Zeroizing::new(String::new());
                self.form_message.clear();
                self.feedback_message.clear();
                self.revision = self.revision.wrapping_add(1);
                effects.clear_token = true;
            }
        }
        effects
    }

    pub fn take_dispatch_job(&mut self) -> Option<DispatchJob> {
        self.pending_job.take()
    }

    pub fn finish_dispatch(&mut self, outcome: DispatchOutcome) -> Effects {
        let effects = Effects {
            update_controls: true,
            ..Effects::default()
        };
        let Some(running) = &self.running else {
            return effects;
        };
        if running.run_id != outcome.run_id {
            return effects;
        }
        let account_name = running.account_name.clone();
        self.running = None;
        self.pending_job = None;
        self.results = Some(build_results(&account_name, outcome.result));
        self.revision = self.revision.wrapping_add(1);
        effects
    }

    pub fn fail_dispatch(&mut self, run_id: u64) -> Effects {
        let effects = Effects {
            update_controls: true,
            ..Effects::default()
        };
        let Some(running) = &self.running else {
            return effects;
        };
        if running.run_id != run_id {
            return effects;
        }
        let account_name = running.account_name.clone();
        self.running = None;
        self.pending_job = None;
        self.results = Some(build_results(&account_name, Err(())));
        self.revision = self.revision.wrapping_add(1);
        effects
    }
}

#[cfg(windows)]
impl Default for DesktopModel {
    fn default() -> Self {
        Self::new()
    }
}
