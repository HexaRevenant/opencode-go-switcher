//! Native GTK 3 desktop window for OpenCode Go Switcher.
//!
//! The window owns the named accounts stored in the central keyring and only
//! dispatches after an explicit confirmation that names the chosen account
//! and every selected device. Dispatch runs on a worker thread while all input
//! controls stay locked; the worker result is applied only on the GTK main
//! thread for the current run.

use crate::fleet::{self, DeviceId, FleetReport, FleetResult, Transport, Usernames};
use crate::receiver::{self, ClientReport, Reason, Status};
use crate::store::{normalize_account_name, KeyringError, StoredAccount, TokenStore};
use gtk::atk::prelude::AtkObjectExt;
use gtk::prelude::*;
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::mpsc::TryRecvError;
use std::sync::Arc;
use std::time::Duration;
use zeroize::Zeroizing;

pub const WINDOW_TITLE: &str = "OpenCode Go Switcher";
pub const DESCRIPTION: &str = "La aplicación enviará la clave elegida por SSH a los equipos seleccionados. Requiere confiar en cada destino.";
pub const RESTART_ACTION: &str = "After applying, restart Pi, Gentle Shell, Hermes, Token Bar, OpenCode, and Rune, including any Hermes gateway, or open a new session, so they load the new credential.";

const KEYRING_LOCKED: &str =
    "Secret Service keyring is locked. Unlock your keyring, then click Retry.";
const KEYRING_UNAVAILABLE: &str = "Secret Service keyring is unavailable. Start a Secret Service keyring provider, then click Retry.";
const KEYRING_FAILED: &str =
    "The keyring operation failed. Check that your keyring is unlocked, then click Retry.";
const SAVE_ERROR_LOCKED: &str = "Unlock the Secret Service keyring and try again.";
const SAVE_ERROR_UNAVAILABLE: &str = "The Secret Service keyring is unavailable; check that it is running and unlocked, then try again.";
const SAVE_ERROR_FAILED: &str = "The keyring operation failed; try again.";
const TOKEN_RULE: &str =
    "Token was not saved: use 1-512 characters from A-Z a-z 0-9 . _ ~ + / : @ = -.";
const NAME_RULE: &str = "Account name was not saved: use 1-200 characters without control or direction-override characters.";
const DUPLICATE_NAME_RULE: &str =
    "That name is already used by another account. Choose a unique name.";
const HEADERS: [&str; 8] = [
    "Device",
    "Pi",
    "Gentle Shell",
    "Hermes",
    "Token Bar",
    "OpenCode",
    "Rune",
    "Device result",
];
const EMPTY_ACCOUNTS_PROMPT: &str =
    "No saved accounts yet. Use the Add account form above: enter a name and token, then click Add account.";
const ADD_MISSING_NAME_PROMPT: &str = "Enter a name for the new account.";
const ADD_MISSING_TOKEN_PROMPT: &str = "Enter the OpenCode Go token for the new account.";
const ADD_MISSING_BOTH_PROMPT: &str = "Enter a name and token for the new account.";
const UPDATE_BLOCKED_BY_ADD_FORM: &str = "Update selected token is disabled while New account name has text. Click Add account to create the new account, or clear New account name to update the selected account.";
const WINDOWS_77_USERNAME_PREFILL: &str = "stramonium";

pub trait Dispatcher: Send + Sync {
    fn dispatch(
        &self,
        token: &str,
        selection: &[String],
        usernames: Option<&Usernames>,
    ) -> Result<FleetReport, ()>;
}

pub struct SystemDispatcher;

impl Dispatcher for SystemDispatcher {
    fn dispatch(
        &self,
        token: &str,
        selection: &[String],
        usernames: Option<&Usernames>,
    ) -> Result<FleetReport, ()> {
        Ok(fleet::dispatch(token, selection, usernames))
    }
}

#[derive(Clone)]
struct AccountEntry {
    slot: String,
    name: String,
    raw_label: String,
    token: Option<Zeroizing<String>>,
    invalid: bool,
    stored: bool,
}

impl AccountEntry {
    fn state_text(&self, keyring_failed: bool) -> &'static str {
        if keyring_failed {
            "Not loaded"
        } else if self.invalid {
            "Invalid stored value"
        } else if self.token.is_some() {
            "Saved in keyring"
        } else {
            "Empty"
        }
    }
}

#[derive(Clone)]
struct Widgets {
    window: gtk::Window,
    keyring_banner: gtk::Box,
    keyring_message: gtk::Label,
    retry_button: gtk::Button,
    account_list: gtk::ListBox,
    account_scroller: gtk::ScrolledWindow,
    account_active_summary: gtk::Label,
    account_empty_label: gtk::Label,
    account_rows: Rc<RefCell<BTreeMap<String, gtk::ListBoxRow>>>,
    account_active_labels: Rc<RefCell<BTreeMap<String, gtk::Label>>>,
    account_state_labels: Rc<RefCell<BTreeMap<String, gtk::Label>>>,
    account_name_labels: Rc<RefCell<BTreeMap<String, gtk::Label>>>,
    new_name_entry: gtk::Entry,
    token_entry: gtk::Entry,
    add_form_message: gtk::Label,
    add_button: gtk::Button,
    update_button: gtk::Button,
    rename_entry: gtk::Entry,
    rename_button: gtk::Button,
    select_all_check: gtk::CheckButton,
    device_checks: BTreeMap<DeviceId, gtk::CheckButton>,
    username_entries: BTreeMap<DeviceId, gtk::Entry>,
    apply_hint: gtk::Label,
    apply_button: gtk::Button,
    feedback_label: gtk::Label,
    result_summary: gtk::Label,
    result_detail: gtk::Label,
    results_grid: gtk::Grid,
    results_scroller: gtk::ScrolledWindow,
    result_restart: gtk::Label,
}

struct State {
    store: Box<dyn TokenStore>,
    dispatch: Arc<dyn Dispatcher>,
    accounts: Vec<AccountEntry>,
    selected_slot: String,
    preferred_slot: String,
    keyring_error: Option<KeyringError>,
    keyring_failed: bool,
    running: bool,
    dispatch_count: usize,
    destroyed: bool,
    syncing: bool,
    confirm_dialog: Option<gtk::Dialog>,
    selection_snapshot: Vec<DeviceId>,
    account_snapshot: String,
    usernames_snapshot: BTreeMap<String, String>,
    run_id: u64,
    revision: u64,
}

impl State {
    fn new(store: Box<dyn TokenStore>, dispatch: Arc<dyn Dispatcher>) -> Self {
        Self {
            store,
            dispatch,
            accounts: Vec::new(),
            selected_slot: String::new(),
            preferred_slot: String::new(),
            keyring_error: None,
            keyring_failed: false,
            running: false,
            dispatch_count: 0,
            destroyed: false,
            syncing: false,
            confirm_dialog: None,
            selection_snapshot: Vec::new(),
            account_snapshot: String::new(),
            usernames_snapshot: BTreeMap::new(),
            run_id: 0,
            revision: 0,
        }
    }

    fn selected_account(&self) -> Option<&AccountEntry> {
        self.accounts
            .iter()
            .find(|account| account.slot == self.selected_slot)
    }
}

struct ConfirmContext {
    slot: String,
    name: String,
    raw_label: String,
    token: RefCell<Zeroizing<String>>,
    selected_ids: Vec<DeviceId>,
    usernames: BTreeMap<String, String>,
    revision: u64,
}

pub struct SwitcherApp {
    pub window: gtk::Window,
    pub keyring_banner: gtk::Box,
    pub keyring_message: gtk::Label,
    pub retry_button: gtk::Button,
    pub account_list: gtk::ListBox,
    pub account_scroller: gtk::ScrolledWindow,
    pub new_name_entry: gtk::Entry,
    pub token_entry: gtk::Entry,
    pub add_form_message: gtk::Label,
    pub add_button: gtk::Button,
    pub update_button: gtk::Button,
    pub rename_entry: gtk::Entry,
    pub rename_button: gtk::Button,
    pub select_all_check: gtk::CheckButton,
    pub device_checks: BTreeMap<DeviceId, gtk::CheckButton>,
    pub username_entries: BTreeMap<DeviceId, gtk::Entry>,
    pub apply_hint: gtk::Label,
    pub apply_button: gtk::Button,
    pub feedback_label: gtk::Label,
    pub result_summary: gtk::Label,
    pub result_detail: gtk::Label,
    pub results_grid: gtk::Grid,
    pub result_restart: gtk::Label,
    results_scroller: gtk::ScrolledWindow,
    account_active_summary: gtk::Label,
    account_empty_label: gtk::Label,
    account_rows: Rc<RefCell<BTreeMap<String, gtk::ListBoxRow>>>,
    account_active_labels: Rc<RefCell<BTreeMap<String, gtk::Label>>>,
    account_state_labels: Rc<RefCell<BTreeMap<String, gtk::Label>>>,
    account_name_labels: Rc<RefCell<BTreeMap<String, gtk::Label>>>,
    shared: Rc<RefCell<State>>,
}

fn label(text: &str) -> gtk::Label {
    let label = gtk::Label::new(Some(text));
    label.set_xalign(0.0);
    label.set_line_wrap(true);
    label
}

fn cell_label(text: &str, max_width: i32) -> gtk::Label {
    let label = label(text);
    label.set_max_width_chars(max_width);
    label
}

fn accessible(widget: &impl IsA<gtk::Widget>, name: &str) {
    if let Some(object) = widget.accessible() {
        object.set_name(name);
    }
}

fn keyring_message(error: KeyringError) -> &'static str {
    match error {
        KeyringError::Locked => KEYRING_LOCKED,
        KeyringError::Unavailable => KEYRING_UNAVAILABLE,
        KeyringError::Failed => KEYRING_FAILED,
    }
}

fn save_error_message(error: KeyringError) -> &'static str {
    match error {
        KeyringError::Locked => SAVE_ERROR_LOCKED,
        KeyringError::Unavailable => SAVE_ERROR_UNAVAILABLE,
        KeyringError::Failed => SAVE_ERROR_FAILED,
    }
}

fn receiver_reason_text(reason: Reason) -> &'static str {
    match reason {
        Reason::Updated => "updated",
        Reason::SharedWithPi => "shared with Pi profile",
        Reason::ProfileMissing => "profile missing",
        Reason::LinkedToMissingPi => "linked Pi profile missing",
        Reason::CorruptJson => "corrupt JSON",
        Reason::CorruptEnv => "corrupt .env",
        Reason::AmbiguousCredential => "ambiguous credential",
        Reason::AmbiguousEnvKey => "ambiguous .env key",
        Reason::SymlinkRefused => "symlink refused",
        Reason::UnsupportedCustomHome => "custom home unsupported",
        Reason::ConfigInvalid => "invalid config",
        Reason::SharedProfileFailed => "shared profile failed",
        Reason::NotAttempted => "not attempted",
        Reason::ReadFailed => "read failed",
        Reason::WriteFailed => "write failed",
        Reason::NotADirectory => "not a directory",
        Reason::NotRegularFile => "not a regular file",
        Reason::FileTooLarge => "file too large",
        Reason::InternalError => "internal error",
        Reason::UnsupportedOverride => "unsupported override",
        Reason::InvalidServiceRegistration => "invalid service registration",
        Reason::UnsafeServiceRegistration => "unsafe service registration",
        Reason::ServiceUnavailable => "service unavailable",
        Reason::ServiceMismatch => "service mismatch",
        Reason::ServiceProtocolError => "service protocol error",
        Reason::CredentialRejected => "credential rejected",
        Reason::CredentialConflict => "credential conflict",
        Reason::ActivationFailed => "activation failed",
        Reason::CredentialUnverified => "credential unverified",
    }
}

fn device_reason_text(reason: fleet::DeviceReason) -> &'static str {
    use fleet::DeviceReason;
    match reason {
        DeviceReason::Updated => "updated",
        DeviceReason::ClientSkipped => "some clients skipped",
        DeviceReason::ClientFailed => "some clients failed",
        DeviceReason::NoProfiles => "no profiles found",
        DeviceReason::SshFailed => "SSH failed",
        DeviceReason::Timeout => "SSH timed out",
        DeviceReason::InvalidResponse => "invalid remote reply",
        DeviceReason::LocalFailed => "local update failed",
    }
}

fn client_cell(client: &ClientReport) -> String {
    match client.status {
        Status::Updated => {
            if client.reason == Reason::SharedWithPi {
                "Updated (shared with Pi profile)".to_string()
            } else {
                "Updated".to_string()
            }
        }
        Status::Skipped => format!("Skipped — {}", receiver_reason_text(client.reason)),
        Status::Failed => format!("Failed — {}", receiver_reason_text(client.reason)),
    }
}

fn device_result_cell(device: &fleet::DeviceResult) -> String {
    match device.result {
        FleetResult::Updated => "Updated".to_string(),
        FleetResult::Partial => format!("Partial — {}", device_reason_text(device.reason)),
        FleetResult::NoProfiles => "No profiles found".to_string(),
        FleetResult::Failed => format!("Failed — {}", device_reason_text(device.reason)),
        FleetResult::InvalidInput => "Invalid input".to_string(),
    }
}

fn device_cell(device: &fleet::DeviceResult) -> String {
    let info = device.id.device();
    let mut text = format!("{} — {}", info.label, info.address);
    match device.transport {
        Transport::Local => text.push_str(" — local update"),
        Transport::Ssh => {
            text.push_str(" — SSH");
            if device.address == info.address {
                text.push_str(" at ");
                text.push_str(device.address);
            }
        }
    }
    text
}

fn short_button_name(name: &str) -> String {
    if name.chars().count() <= 24 {
        name.to_string()
    } else {
        let mut shortened: String = name.chars().take(21).collect();
        shortened.push('…');
        shortened
    }
}

fn build_widgets() -> Widgets {
    let window = gtk::Window::new(gtk::WindowType::Toplevel);
    window.set_title(WINDOW_TITLE);
    window.set_default_size(1040, 700);
    window.set_border_width(8);

    let outer = gtk::Box::new(gtk::Orientation::Vertical, 8);
    outer.set_border_width(4);
    window.add(&outer);

    let header = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    let title = gtk::Label::new(None);
    title.set_markup("<span size='x-large' weight='bold'>OpenCode Go Switcher</span>");
    title.set_xalign(0.0);
    header.pack_start(&title, false, false, 0);
    let subtitle = label(
        "Switch the OpenCode Go key for Pi, Gentle Shell, Hermes, Token Bar, OpenCode, and Rune.",
    );
    subtitle.set_valign(gtk::Align::Center);
    header.pack_start(&subtitle, true, true, 0);
    outer.pack_start(&header, false, false, 0);

    let keyring_banner = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let keyring_message = label("");
    let retry_button = gtk::Button::with_label("Retry");
    accessible(&retry_button, "Retry loading token accounts from keyring");
    keyring_banner.pack_start(&keyring_message, true, true, 0);
    keyring_banner.pack_start(&retry_button, false, false, 0);
    outer.pack_start(&keyring_banner, false, false, 0);

    let scroller = gtk::ScrolledWindow::new(None::<&gtk::Adjustment>, None::<&gtk::Adjustment>);
    scroller.set_policy(gtk::PolicyType::Automatic, gtk::PolicyType::Automatic);
    scroller.set_vexpand(true);
    scroller.set_hexpand(true);
    outer.pack_start(&scroller, true, true, 0);
    let content = gtk::Box::new(gtk::Orientation::Horizontal, 12);
    content.set_border_width(2);
    scroller.add(&content);
    let left_column = gtk::Box::new(gtk::Orientation::Vertical, 8);
    left_column.set_size_request(470, -1);
    let right_column = gtk::Box::new(gtk::Orientation::Vertical, 8);
    right_column.set_hexpand(true);
    content.pack_start(&left_column, false, false, 0);
    content.pack_start(&right_column, true, true, 0);

    let add_frame = gtk::Frame::new(Some("Add account"));
    let add_box = gtk::Box::new(gtk::Orientation::Vertical, 5);
    add_box.set_border_width(6);
    add_frame.add(&add_box);

    let new_name_label = label("New account name");
    let new_name_entry = gtk::Entry::new();
    new_name_entry.set_width_chars(18);
    new_name_entry.set_hexpand(true);
    accessible(&new_name_entry, "New account name");
    new_name_label.set_mnemonic_widget(Some(&new_name_entry));
    add_box.pack_start(&new_name_label, false, false, 0);
    add_box.pack_start(&new_name_entry, false, false, 0);

    let token_label = label("OpenCode Go token (masked)");
    let token_entry = gtk::Entry::new();
    token_entry.set_visibility(false);
    token_entry.set_input_purpose(gtk::InputPurpose::Password);
    token_entry.set_width_chars(22);
    token_entry.set_hexpand(true);
    accessible(
        &token_entry,
        "OpenCode Go token (masked) for new account or selected account token update",
    );
    token_label.set_mnemonic_widget(Some(&token_entry));
    add_box.pack_start(&token_label, false, false, 0);
    add_box.pack_start(&token_entry, false, false, 0);

    let add_form_message = label("");
    accessible(&add_form_message, "Add account guidance");
    add_box.pack_start(&add_form_message, false, false, 0);

    let add_button = gtk::Button::with_label("Add account");
    accessible(&add_button, "Add account with new name and token");
    add_button.style_context().add_class("suggested-action");
    add_box.pack_start(&add_button, false, false, 0);
    add_box.pack_start(
        &label("Adding saves only to the keyring; it never contacts a device and does not select the new account."),
        false,
        false,
        0,
    );
    left_column.pack_start(&add_frame, false, false, 0);

    let account_frame = gtk::Frame::new(Some("Saved accounts (keyring)"));
    let account_box = gtk::Box::new(gtk::Orientation::Vertical, 5);
    account_box.set_border_width(6);
    account_frame.add(&account_box);

    let account_active_summary = label("Active for Apply: none");
    accessible(&account_active_summary, "Active account for Apply");
    account_box.pack_start(&account_active_summary, false, false, 0);

    let account_empty_label = label(EMPTY_ACCOUNTS_PROMPT);
    accessible(&account_empty_label, "No saved accounts yet");
    account_box.pack_start(&account_empty_label, false, false, 0);

    let account_scroller =
        gtk::ScrolledWindow::new(None::<&gtk::Adjustment>, None::<&gtk::Adjustment>);
    account_scroller.set_policy(gtk::PolicyType::Automatic, gtk::PolicyType::Automatic);
    account_scroller.set_min_content_height(96);
    account_scroller.set_max_content_height(160);
    let account_list = gtk::ListBox::new();
    account_list.set_selection_mode(gtk::SelectionMode::Single);
    account_list.set_activate_on_single_click(true);
    account_list.set_can_focus(true);
    accessible(&account_list, "Saved accounts list");
    account_scroller.add(&account_list);
    account_box.pack_start(&account_scroller, false, false, 0);

    account_box.pack_start(
        &gtk::Separator::new(gtk::Orientation::Horizontal),
        false,
        false,
        0,
    );
    account_box.pack_start(&label("Selected account actions"), false, false, 0);

    let rename_label = label("Selected account name");
    let rename_row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let rename_entry = gtk::Entry::new();
    rename_entry.set_width_chars(18);
    rename_entry.set_hexpand(true);
    accessible(&rename_entry, "New name for selected account");
    rename_label.set_mnemonic_widget(Some(&rename_entry));
    let rename_button = gtk::Button::with_label("Rename selected");
    accessible(
        &rename_button,
        "Rename selected account without changing its token",
    );
    rename_row.pack_start(&rename_entry, true, true, 0);
    rename_row.pack_start(&rename_button, false, false, 0);
    account_box.pack_start(&rename_label, false, false, 0);
    account_box.pack_start(&rename_row, false, false, 0);

    account_box.pack_start(
        &label("Update selected token uses the OpenCode Go token field above and requires New account name to be empty."),
        false,
        false,
        0,
    );
    let update_row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let update_button = gtk::Button::with_label("Update selected token");
    accessible(&update_button, "Update token for selected account");
    update_row.pack_start(&update_button, false, false, 0);
    account_box.pack_start(&update_row, false, false, 0);

    account_box.pack_start(
        &label("Adding, renaming, or updating stores keyring data only; nothing is applied to any device."),
        false,
        false,
        0,
    );
    left_column.pack_start(&account_frame, false, false, 0);

    let devices_frame = gtk::Frame::new(Some("Devices"));
    let devices_box = gtk::Box::new(gtk::Orientation::Vertical, 5);
    devices_box.set_border_width(6);
    devices_frame.add(&devices_box);
    let select_all_check = gtk::CheckButton::with_label("All devices");
    accessible(&select_all_check, "Select all devices");
    devices_box.pack_start(&select_all_check, false, false, 0);
    devices_box.pack_start(
        &label("Labels are assumptions; connection status is not checked."),
        false,
        false,
        0,
    );
    let device_grid = gtk::Grid::new();
    device_grid.set_column_spacing(8);
    device_grid.set_row_spacing(4);
    let mut device_checks = BTreeMap::new();
    let mut username_entries = BTreeMap::new();
    for (row, device) in fleet::list_devices().iter().enumerate() {
        let suffix = if device.local_controller {
            " (local controller)"
        } else {
            ""
        };
        let check = gtk::CheckButton::with_label(&format!(
            "{} — {}{}",
            device.label, device.address, suffix
        ));
        accessible(
            &check,
            &format!("Select {} at {}", device.label, device.address),
        );
        device_grid.attach(&check, 0, row as i32, 1, 1);
        let username = gtk::Entry::new();
        username.set_placeholder_text(Some("SSH user (optional)"));
        username.set_width_chars(15);
        if device.id == DeviceId::Unnamed {
            username.set_text(WINDOWS_77_USERNAME_PREFILL);
        }
        accessible(
            &username,
            &format!("SSH username override for {}", device.label),
        );
        device_grid.attach(&username, 1, row as i32, 1, 1);
        device_checks.insert(device.id, check);
        username_entries.insert(device.id, username);
    }
    devices_box.pack_start(&device_grid, false, false, 0);
    left_column.pack_start(&devices_frame, false, false, 0);

    right_column.pack_start(
        &label("Applying sends the selected saved account over SSH to selected remote machines; Legion updates locally when it is this machine. You will confirm the account name and targets first."),
        false,
        false,
        0,
    );
    right_column.pack_start(
        &label("Rune updates require an installed, authenticated default local Rune service; open Rune if it is needed."),
        false,
        false,
        0,
    );
    let results_frame = gtk::Frame::new(Some("Results"));
    let results_box = gtk::Box::new(gtk::Orientation::Vertical, 5);
    results_box.set_border_width(6);
    results_frame.add(&results_box);
    let result_summary = label("No results yet.");
    results_box.pack_start(&result_summary, false, false, 0);
    let result_detail = label("");
    results_box.pack_start(&result_detail, false, false, 0);
    let results_grid = gtk::Grid::new();
    results_grid.set_column_spacing(10);
    results_grid.set_row_spacing(4);
    results_grid.set_hexpand(true);
    results_grid.set_size_request(760, -1);
    let results_scroller =
        gtk::ScrolledWindow::new(None::<&gtk::Adjustment>, None::<&gtk::Adjustment>);
    results_scroller.set_policy(gtk::PolicyType::Automatic, gtk::PolicyType::Automatic);
    results_scroller.set_propagate_natural_height(true);
    results_scroller.add(&results_grid);
    let scroller_weak = results_scroller.downgrade();
    results_grid.connect_size_allocate(move |grid, allocation| {
        if let Some(scroller) = scroller_weak.upgrade() {
            update_results_height(grid, &scroller, allocation.width());
        }
    });
    let changed_grid_weak = results_grid.downgrade();
    let changed_scroller_weak = results_scroller.downgrade();
    scroller.vadjustment().connect_changed(move |_| {
        if let (Some(grid), Some(results_scroller)) =
            (changed_grid_weak.upgrade(), changed_scroller_weak.upgrade())
        {
            update_results_height(&grid, &results_scroller, grid.allocation().width());
        }
    });
    results_box.pack_start(&results_scroller, false, false, 0);
    let result_restart = label("");
    results_box.pack_start(&result_restart, false, false, 0);
    right_column.pack_start(&results_frame, false, false, 0);

    let footer = gtk::Box::new(gtk::Orientation::Vertical, 4);
    let footer_row = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    let apply_hint = label("");
    apply_hint.set_hexpand(true);
    apply_hint.set_valign(gtk::Align::Center);
    footer_row.pack_start(&apply_hint, true, true, 0);
    let apply_button = gtk::Button::with_label("Apply…");
    accessible(
        &apply_button,
        "Apply saved token from selected account to selected devices",
    );
    apply_button.style_context().add_class("suggested-action");
    apply_button.set_size_request(220, -1);
    apply_button.set_valign(gtk::Align::Center);
    footer_row.pack_start(&apply_button, false, false, 0);
    footer.pack_start(&footer_row, false, false, 0);
    let feedback_label = label("");
    footer.pack_start(&feedback_label, false, false, 0);
    outer.pack_start(&footer, false, false, 0);

    Widgets {
        window,
        keyring_banner,
        keyring_message,
        retry_button,
        account_list,
        account_scroller,
        account_active_summary,
        account_empty_label,
        account_rows: Rc::new(RefCell::new(BTreeMap::new())),
        account_active_labels: Rc::new(RefCell::new(BTreeMap::new())),
        account_state_labels: Rc::new(RefCell::new(BTreeMap::new())),
        account_name_labels: Rc::new(RefCell::new(BTreeMap::new())),
        new_name_entry,
        token_entry,
        add_form_message,
        add_button,
        update_button,
        rename_entry,
        rename_button,
        select_all_check,
        device_checks,
        username_entries,
        apply_hint,
        apply_button,
        feedback_label,
        result_summary,
        result_detail,
        results_grid,
        results_scroller,
        result_restart,
    }
}

impl SwitcherApp {
    pub fn new() -> Self {
        Self::with_store_and_dispatch(
            Box::new(crate::store::SecretServiceStore::new()),
            Arc::new(SystemDispatcher),
        )
    }

    pub fn with_store_and_dispatch(
        store: Box<dyn TokenStore>,
        dispatch: Arc<dyn Dispatcher>,
    ) -> Self {
        let widgets = build_widgets();
        let shared = Rc::new(RefCell::new(State::new(store, dispatch)));
        connect_signals(&widgets, &shared);
        rebuild_account_list(&widgets, &shared);
        load_slots(&widgets, &shared);
        Self {
            window: widgets.window.clone(),
            keyring_banner: widgets.keyring_banner.clone(),
            keyring_message: widgets.keyring_message.clone(),
            retry_button: widgets.retry_button.clone(),
            account_list: widgets.account_list.clone(),
            account_scroller: widgets.account_scroller.clone(),
            account_active_summary: widgets.account_active_summary.clone(),
            account_empty_label: widgets.account_empty_label.clone(),
            new_name_entry: widgets.new_name_entry.clone(),
            token_entry: widgets.token_entry.clone(),
            add_form_message: widgets.add_form_message.clone(),
            add_button: widgets.add_button.clone(),
            update_button: widgets.update_button.clone(),
            rename_entry: widgets.rename_entry.clone(),
            rename_button: widgets.rename_button.clone(),
            select_all_check: widgets.select_all_check.clone(),
            device_checks: widgets.device_checks.clone(),
            username_entries: widgets.username_entries.clone(),
            apply_hint: widgets.apply_hint.clone(),
            apply_button: widgets.apply_button.clone(),
            feedback_label: widgets.feedback_label.clone(),
            result_summary: widgets.result_summary.clone(),
            result_detail: widgets.result_detail.clone(),
            results_grid: widgets.results_grid.clone(),
            result_restart: widgets.result_restart.clone(),
            results_scroller: widgets.results_scroller.clone(),
            account_rows: widgets.account_rows.clone(),
            account_active_labels: widgets.account_active_labels.clone(),
            account_state_labels: widgets.account_state_labels.clone(),
            account_name_labels: widgets.account_name_labels.clone(),
            shared,
        }
    }

    pub fn show(&self) {
        self.window.show_all();
        sync_keyring_visibility_from_state(&self.shared, &Widgets::from_app(self));
        update_controls(&Widgets::from_app(self), &self.shared);
        self.new_name_entry.grab_focus();
    }

    pub fn running(&self) -> bool {
        self.shared.borrow().running
    }

    pub fn confirm_dialog(&self) -> Option<gtk::Dialog> {
        self.shared.borrow().confirm_dialog.clone()
    }

    pub fn account_slots(&self) -> Vec<String> {
        self.shared
            .borrow()
            .accounts
            .iter()
            .map(|account| account.slot.clone())
            .collect()
    }

    pub fn account_names(&self) -> Vec<String> {
        self.shared
            .borrow()
            .accounts
            .iter()
            .map(|account| account.name.clone())
            .collect()
    }

    pub fn account_name_for(&self, slot: &str) -> Option<String> {
        self.shared
            .borrow()
            .accounts
            .iter()
            .find(|account| account.slot == slot)
            .map(|account| account.name.clone())
    }

    pub fn selected_account_slot(&self) -> String {
        self.shared.borrow().selected_slot.clone()
    }

    pub fn selected_account_name(&self) -> Option<String> {
        self.shared
            .borrow()
            .selected_account()
            .map(|account| account.name.clone())
    }

    pub fn account_state_label(&self, slot: &str) -> Option<gtk::Label> {
        self.account_state_labels.borrow().get(slot).cloned()
    }

    pub fn account_name_label(&self, slot: &str) -> Option<gtk::Label> {
        self.account_name_labels.borrow().get(slot).cloned()
    }
}

impl Default for SwitcherApp {
    fn default() -> Self {
        Self::new()
    }
}

impl Widgets {
    fn from_app(app: &SwitcherApp) -> Self {
        Self {
            window: app.window.clone(),
            keyring_banner: app.keyring_banner.clone(),
            keyring_message: app.keyring_message.clone(),
            retry_button: app.retry_button.clone(),
            account_list: app.account_list.clone(),
            account_scroller: app.account_scroller.clone(),
            account_active_summary: app.account_active_summary.clone(),
            account_empty_label: app.account_empty_label.clone(),
            account_rows: app.account_rows.clone(),
            account_active_labels: app.account_active_labels.clone(),
            account_state_labels: app.account_state_labels.clone(),
            account_name_labels: app.account_name_labels.clone(),
            new_name_entry: app.new_name_entry.clone(),
            token_entry: app.token_entry.clone(),
            add_form_message: app.add_form_message.clone(),
            add_button: app.add_button.clone(),
            update_button: app.update_button.clone(),
            rename_entry: app.rename_entry.clone(),
            rename_button: app.rename_button.clone(),
            select_all_check: app.select_all_check.clone(),
            device_checks: app.device_checks.clone(),
            username_entries: app.username_entries.clone(),
            apply_hint: app.apply_hint.clone(),
            apply_button: app.apply_button.clone(),
            feedback_label: app.feedback_label.clone(),
            result_summary: app.result_summary.clone(),
            result_detail: app.result_detail.clone(),
            results_grid: app.results_grid.clone(),
            result_restart: app.result_restart.clone(),
            results_scroller: app.results_scroller.clone(),
        }
    }
}

fn connect_signals(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    {
        let destroy_widgets = widgets.clone();
        let destroy_shared = Rc::clone(shared);
        widgets.window.connect_destroy(move |_| {
            on_destroy(&destroy_widgets, &destroy_shared);
        });
    }
    {
        let bound_widgets = widgets.clone();
        let bound_shared = Rc::clone(shared);
        widgets.add_button.connect_clicked(move |_| {
            on_add_clicked(&bound_widgets, &bound_shared);
        });
    }
    {
        let bound_widgets = widgets.clone();
        let bound_shared = Rc::clone(shared);
        widgets.update_button.connect_clicked(move |_| {
            on_update_clicked(&bound_widgets, &bound_shared);
        });
    }
    {
        let bound_widgets = widgets.clone();
        let bound_shared = Rc::clone(shared);
        widgets.new_name_entry.connect_changed(move |_| {
            if !bound_widgets.add_form_message.text().is_empty() {
                bound_widgets.add_form_message.set_text("");
            }
            update_controls(&bound_widgets, &bound_shared);
        });
    }
    {
        let bound_widgets = widgets.clone();
        widgets.token_entry.connect_changed(move |_| {
            if !bound_widgets.add_form_message.text().is_empty() {
                bound_widgets.add_form_message.set_text("");
            }
        });
    }
    {
        let bound_widgets = widgets.clone();
        let bound_shared = Rc::clone(shared);
        widgets.rename_button.connect_clicked(move |_| {
            on_rename_clicked(&bound_widgets, &bound_shared);
        });
    }
    {
        let bound_widgets = widgets.clone();
        let bound_shared = Rc::clone(shared);
        widgets.retry_button.connect_clicked(move |_| {
            on_retry_clicked(&bound_widgets, &bound_shared);
        });
    }
    {
        let bound_widgets = widgets.clone();
        let bound_shared = Rc::clone(shared);
        widgets.apply_button.connect_clicked(move |_| {
            on_apply_clicked(&bound_widgets, &bound_shared);
        });
    }
    {
        let bound_widgets = widgets.clone();
        let bound_shared = Rc::clone(shared);
        widgets.select_all_check.connect_toggled(move |_| {
            on_select_all_toggled(&bound_widgets, &bound_shared);
        });
    }
    {
        let bound_widgets = widgets.clone();
        let bound_shared = Rc::clone(shared);
        widgets
            .account_list
            .connect_row_selected(move |_list, row| {
                if let Some(row) = row {
                    on_account_selected(&bound_widgets, &bound_shared, row);
                }
            });
    }
    {
        let bound_widgets = widgets.clone();
        let bound_shared = Rc::clone(shared);
        widgets
            .account_list
            .connect_key_press_event(move |list, event| {
                on_account_key_press(list, &bound_widgets, &bound_shared, event)
            });
    }
    for check in widgets.device_checks.values() {
        let bound_widgets = widgets.clone();
        let bound_shared = Rc::clone(shared);
        check.connect_toggled(move |_| {
            on_device_toggled(&bound_widgets, &bound_shared);
        });
    }
    for entry in widgets.username_entries.values() {
        let bound_widgets = widgets.clone();
        let bound_shared = Rc::clone(shared);
        entry.connect_changed(move |_| {
            on_username_changed(&bound_widgets, &bound_shared);
        });
    }
}

fn apply_keyring_visibility(widgets: &Widgets, error: Option<KeyringError>) {
    let visible = error.is_some();
    widgets.keyring_message.set_text(match error {
        Some(error) => keyring_message(error),
        None => "",
    });
    widgets.retry_button.set_visible(visible);
    widgets.keyring_banner.set_visible(visible);
}

fn sync_keyring_visibility_from_state(shared: &Rc<RefCell<State>>, widgets: &Widgets) {
    let error = shared.borrow().keyring_error;
    apply_keyring_visibility(widgets, error);
}

fn content_viewport_height(scroller: &gtk::ScrolledWindow) -> Option<f64> {
    let mut parent = scroller.parent();
    while let Some(current) = parent {
        if current.is::<gtk::Window>() {
            break;
        }
        if let Some(outer) = current.downcast_ref::<gtk::ScrolledWindow>() {
            return Some(outer.vadjustment().page_size());
        }
        parent = current.parent();
    }
    None
}

fn update_results_height(grid: &gtk::Grid, scroller: &gtk::ScrolledWindow, width: i32) {
    let natural = if grid.children().is_empty() {
        -1
    } else {
        grid.preferred_height_for_width(width.max(1)).1
    };
    let height = if natural < 0 {
        -1
    } else {
        content_viewport_height(scroller)
            .filter(|page| page.is_finite() && *page >= 1.0)
            .map(|page| natural.min(page.floor() as i32))
            .unwrap_or(natural)
    };
    let minimum = scroller.min_content_height();
    if minimum == height && scroller.max_content_height() == height {
        return;
    }
    if height < minimum {
        scroller.set_min_content_height(height);
        scroller.set_max_content_height(height);
    } else {
        scroller.set_max_content_height(height);
        scroller.set_min_content_height(height);
    }
    scroller.queue_resize();
}

fn set_results_expanded(widgets: &Widgets, expanded: bool) {
    update_results_height(
        &widgets.results_grid,
        &widgets.results_scroller,
        widgets.results_grid.allocation().width(),
    );
    let results_frame = widgets
        .results_scroller
        .parent()
        .and_then(|parent| parent.parent())
        .and_then(|parent| parent.downcast::<gtk::Frame>().ok());
    if let Some(results_frame) = results_frame {
        results_frame.set_vexpand(expanded);
        if let Some(right_column) = results_frame
            .parent()
            .and_then(|parent| parent.downcast::<gtk::Box>().ok())
        {
            right_column.set_child_packing(
                &results_frame,
                expanded,
                expanded,
                0,
                gtk::PackType::Start,
            );
            right_column.queue_resize();
        }
        results_frame.queue_resize();
    }
    widgets.results_scroller.queue_resize();
}

fn clear_results(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    if shared.borrow().running {
        return;
    }
    for child in widgets.results_grid.children() {
        widgets.results_grid.remove(&child);
    }
    widgets.result_summary.set_text("No results yet.");
    widgets.result_detail.set_text("");
    widgets.result_restart.set_text("");
    set_results_expanded(widgets, false);
}

fn selected_ids(widgets: &Widgets) -> Vec<DeviceId> {
    fleet::list_devices()
        .iter()
        .filter(|device| {
            widgets
                .device_checks
                .get(&device.id)
                .map(|check| check.is_active())
                .unwrap_or(false)
        })
        .map(|device| device.id)
        .collect()
}

fn selected_usernames(widgets: &Widgets, ids: &[DeviceId]) -> BTreeMap<String, String> {
    let mut usernames = BTreeMap::new();
    for id in ids {
        if let Some(entry) = widgets.username_entries.get(id) {
            let value = entry.text();
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                usernames.insert(id.as_str().to_string(), trimmed.to_string());
            }
        }
    }
    usernames
}

fn rebuild_account_list(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    for row in widgets.account_list.children() {
        widgets.account_list.remove(&row);
    }
    widgets.account_rows.borrow_mut().clear();
    widgets.account_active_labels.borrow_mut().clear();
    widgets.account_state_labels.borrow_mut().clear();
    widgets.account_name_labels.borrow_mut().clear();

    let (selected_slot, entries) = {
        let state = shared.borrow();
        let entries: Vec<(String, String, &'static str)> = state
            .accounts
            .iter()
            .map(|account| {
                (
                    account.slot.clone(),
                    account.name.clone(),
                    account.state_text(state.keyring_failed),
                )
            })
            .collect();
        (state.selected_slot.clone(), entries)
    };

    let mut created = Vec::new();
    for (slot, name, state_text) in entries {
        let row = gtk::ListBoxRow::new();
        row.set_activatable(true);
        row.set_selectable(true);
        row.set_tooltip_text(Some(&name));
        accessible(&row, &format!("Select account {name}"));
        let content = gtk::Box::new(gtk::Orientation::Horizontal, 6);
        content.set_border_width(4);
        let active_label = label("");
        active_label.set_width_chars(7);
        active_label.set_line_wrap(false);
        active_label.set_valign(gtk::Align::Center);
        let name_label = label(&name);
        name_label.set_line_wrap_mode(gtk::pango::WrapMode::WordChar);
        name_label.set_max_width_chars(32);
        name_label.set_hexpand(true);
        name_label.set_xalign(0.0);
        let state_label = label(state_text);
        state_label.set_line_wrap(false);
        state_label.set_valign(gtk::Align::Start);
        content.pack_start(&active_label, false, false, 0);
        content.pack_start(&name_label, true, true, 0);
        content.pack_start(&state_label, false, false, 0);
        row.add(&content);
        widgets.account_list.add(&row);
        created.push((slot, row, active_label, state_label, name_label));
    }

    for (slot, row, active_label, state_label, name_label) in &created {
        widgets
            .account_rows
            .borrow_mut()
            .insert(slot.clone(), row.clone());
        widgets
            .account_active_labels
            .borrow_mut()
            .insert(slot.clone(), active_label.clone());
        widgets
            .account_state_labels
            .borrow_mut()
            .insert(slot.clone(), state_label.clone());
        widgets
            .account_name_labels
            .borrow_mut()
            .insert(slot.clone(), name_label.clone());
    }
    shared.borrow_mut().syncing = true;
    let target = widgets.account_rows.borrow().get(&selected_slot).cloned();
    if let Some(row) = target {
        widgets.account_list.select_row(Some(&row));
    } else {
        widgets.account_list.select_row(None::<&gtk::ListBoxRow>);
    }
    shared.borrow_mut().syncing = false;
    widgets.account_list.show_all();
}

fn refresh_account_markers(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    let (selected_slot, entries) = {
        let state = shared.borrow();
        let entries: Vec<(String, String)> = state
            .accounts
            .iter()
            .map(|account| (account.slot.clone(), account.name.clone()))
            .collect();
        (state.selected_slot.clone(), entries)
    };
    let active_labels = widgets.account_active_labels.borrow();
    let rows = widgets.account_rows.borrow();
    let has_accounts = !entries.is_empty();
    let mut active_name: Option<String> = None;
    for (slot, name) in entries {
        let active = slot == selected_slot;
        if active {
            active_name = Some(name.clone());
        }
        if let Some(label) = active_labels.get(&slot) {
            label.set_text(if active { "Active" } else { "" });
        }
        if let Some(row) = rows.get(&slot) {
            accessible(
                row,
                &if active {
                    format!("Active account {name}")
                } else {
                    format!("Select account {name}")
                },
            );
        }
    }
    widgets.account_active_summary.set_text(&match active_name {
        Some(name) => format!("Active for Apply: \"{name}\""),
        None if has_accounts => {
            "Active for Apply: none — choose an account from the list.".to_string()
        }
        None => "Active for Apply: none".to_string(),
    });
}

fn refresh_account_state_labels(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    let keyring_failed = shared.borrow().keyring_failed;
    let entries: Vec<(String, &'static str)> = {
        let state = shared.borrow();
        state
            .accounts
            .iter()
            .map(|account| (account.slot.clone(), account.state_text(keyring_failed)))
            .collect()
    };
    let labels = widgets.account_state_labels.borrow();
    for (slot, text) in entries {
        if let Some(label) = labels.get(&slot) {
            label.set_text(text);
        }
    }
}

fn update_controls(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    let (
        selected_name,
        selected_valid,
        selected_invalid,
        selected_stored,
        keyring_failed,
        running,
        confirm_open,
        dispatch_count,
        accounts_empty,
    ) = {
        let state = shared.borrow();
        let account = state.selected_account();
        let name = account.map(|account| account.name.clone());
        let valid = account.and_then(|account| account.token.as_ref()).is_some();
        let invalid = account.map(|account| account.invalid).unwrap_or(false);
        let stored = account.map(|account| account.stored).unwrap_or(false);
        (
            name,
            valid,
            invalid,
            stored,
            state.keyring_failed,
            state.running,
            state.confirm_dialog.is_some(),
            state.dispatch_count,
            state.accounts.is_empty(),
        )
    };
    let selected_count = widgets
        .device_checks
        .values()
        .filter(|check| check.is_active())
        .count();
    let editable = !running;
    let keyring_ok = !keyring_failed;
    let add_form_active = !widgets.new_name_entry.text().is_empty();
    widgets.new_name_entry.set_sensitive(editable && keyring_ok);
    widgets.token_entry.set_sensitive(editable && keyring_ok);
    widgets.rename_entry.set_sensitive(editable && keyring_ok);
    widgets.add_button.set_sensitive(editable && keyring_ok);
    widgets
        .update_button
        .set_sensitive(editable && keyring_ok && selected_stored && !add_form_active);
    widgets
        .rename_button
        .set_sensitive(editable && keyring_ok && selected_stored);
    widgets.account_list.set_sensitive(editable);
    for row in widgets.account_rows.borrow().values() {
        row.set_sensitive(editable);
    }
    let show_empty_prompt = accounts_empty && !keyring_failed;
    widgets.account_empty_label.set_text(if show_empty_prompt {
        EMPTY_ACCOUNTS_PROMPT
    } else {
        ""
    });
    widgets.account_empty_label.set_visible(show_empty_prompt);
    widgets.account_scroller.set_visible(!accounts_empty);
    widgets.retry_button.set_sensitive(editable);
    widgets.select_all_check.set_sensitive(editable);
    for check in widgets.device_checks.values() {
        check.set_sensitive(editable);
    }
    for entry in widgets.username_entries.values() {
        entry.set_sensitive(editable);
    }
    widgets.apply_button.set_sensitive(
        editable && keyring_ok && selected_valid && selected_count > 0 && !confirm_open,
    );
    let apply_label = match &selected_name {
        Some(name) => format!("Apply {}…", short_button_name(name)),
        None => "Apply…".to_string(),
    };
    widgets.apply_button.set_label(&apply_label);
    if let Some(accessible) = widgets.apply_button.accessible() {
        accessible.set_name(&match &selected_name {
            Some(name) => format!("Apply saved token from account {name} to selected devices"),
            None => "Apply saved token from selected account to selected devices".to_string(),
        });
    }
    let hint = if running {
        format!("Updating {} selected device(s)…", dispatch_count)
    } else if keyring_failed {
        "Resolve the keyring message and click Retry before applying.".to_string()
    } else if accounts_empty {
        if selected_count == 0 {
            "Select at least one device.".to_string()
        } else {
            "Add an account and save a token first.".to_string()
        }
    } else if selected_name.is_none() {
        "Choose an account from the saved accounts list first.".to_string()
    } else if selected_count == 0 {
        "Select at least one device.".to_string()
    } else if selected_invalid {
        format!(
            "Replace the invalid stored value in account \"{}\" first.",
            selected_name.unwrap_or_default()
        )
    } else if !selected_valid {
        "Save a token to the selected account first.".to_string()
    } else {
        format!(
            "Ready to apply \"{}\" to {} selected device(s); confirmation is required.",
            selected_name.unwrap_or_default(),
            selected_count
        )
    };
    widgets.apply_hint.set_text(&hint);
    refresh_account_markers(widgets, shared);
}

fn build_loaded_accounts(
    stored_accounts: Vec<StoredAccount>,
) -> Result<(Vec<AccountEntry>, Vec<String>), KeyringError> {
    let mut accounts = Vec::new();
    let mut invalid_names = Vec::new();
    for account in stored_accounts {
        let raw_label = account.raw_label;
        let (slot, name, token) = (account.slot, account.name, account.token);
        if accounts
            .iter()
            .any(|account: &AccountEntry| account.slot == slot)
        {
            return Err(KeyringError::Failed);
        }
        if accounts.iter().any(|account: &AccountEntry| {
            account.name.trim().to_lowercase() == name.trim().to_lowercase()
        }) {
            return Err(KeyringError::Failed);
        }
        let (token, invalid) = if receiver::valid_token(token.as_str()) {
            (Some(token), false)
        } else {
            invalid_names.push(name.clone());
            (None, true)
        };
        accounts.push(AccountEntry {
            slot,
            name,
            raw_label,
            token,
            invalid,
            stored: true,
        });
    }
    accounts.sort_by(|left, right| left.slot.cmp(&right.slot));
    Ok((accounts, invalid_names))
}

fn load_slots(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    let previous_selected = {
        let state = shared.borrow();
        if state.selected_slot.is_empty() {
            state.preferred_slot.clone()
        } else {
            state.selected_slot.clone()
        }
    };
    {
        let mut state = shared.borrow_mut();
        state.accounts.clear();
        state.selected_slot = String::new();
        state.keyring_error = None;
        state.keyring_failed = false;
        state.revision = state.revision.wrapping_add(1);
    }
    widgets.token_entry.set_text("");
    widgets.add_form_message.set_text("");
    clear_results(widgets, shared);
    let result = {
        let mut state = shared.borrow_mut();
        state.store.load_accounts().and_then(build_loaded_accounts)
    };
    match result {
        Err(error) => {
            {
                let mut state = shared.borrow_mut();
                state.keyring_failed = true;
                state.keyring_error = Some(error);
                state.selected_slot = String::new();
                state.preferred_slot = previous_selected;
            }
            apply_keyring_visibility(widgets, Some(error));
            rebuild_account_list(widgets, shared);
            update_controls(widgets, shared);
        }
        Ok((accounts, invalid_names)) => {
            let selected = if !previous_selected.is_empty()
                && accounts
                    .iter()
                    .any(|account| account.slot == previous_selected)
            {
                previous_selected
            } else {
                String::new()
            };
            {
                let mut state = shared.borrow_mut();
                state.accounts = accounts;
                state.selected_slot = selected.clone();
                state.preferred_slot = selected;
                state.keyring_error = None;
                state.keyring_failed = false;
                state.revision = state.revision.wrapping_add(1);
            }
            apply_keyring_visibility(widgets, None);
            rebuild_account_list(widgets, shared);
            if !invalid_names.is_empty() {
                let names = invalid_names
                    .iter()
                    .map(|name| format!("\"{name}\""))
                    .collect::<Vec<_>>()
                    .join(", ");
                widgets.feedback_label.set_text(&format!(
                    "Stored token in account(s) {} is invalid. Replace the invalid stored value or choose another account.",
                    names
                ));
            }
            update_controls(widgets, shared);
        }
    }
}

fn reload_after_change(widgets: &Widgets, shared: &Rc<RefCell<State>>, new_label: Option<&str>) {
    let snapshot = shared.borrow().selected_account().cloned();
    load_slots(widgets, shared);
    let stale = snapshot.is_some_and(|account| {
        let state = shared.borrow();
        state.selected_slot == account.slot
            && state.accounts.iter().any(|fresh| {
                fresh.slot == account.slot
                    && (fresh.raw_label != new_label.unwrap_or(&account.raw_label)
                        || fresh.token.as_deref() != account.token.as_deref())
            })
    });
    if stale {
        let mut state = shared.borrow_mut();
        state.selected_slot.clear();
        state.preferred_slot.clear();
        state.revision = state.revision.wrapping_add(1);
        drop(state);
        rebuild_account_list(widgets, shared);
        update_controls(widgets, shared);
    }
}
fn sync_select_all(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    let all_selected = !widgets.device_checks.is_empty()
        && widgets
            .device_checks
            .values()
            .all(|check| check.is_active());
    shared.borrow_mut().syncing = true;
    widgets.select_all_check.set_active(all_selected);
    shared.borrow_mut().syncing = false;
}

fn restore_snapshots(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    let (selection, account_slot, usernames) = {
        let state = shared.borrow();
        (
            state.selection_snapshot.clone(),
            state.account_snapshot.clone(),
            state.usernames_snapshot.clone(),
        )
    };
    shared.borrow_mut().syncing = true;
    for device in fleet::list_devices() {
        let id = device.id;
        if let Some(check) = widgets.device_checks.get(&id) {
            check.set_active(selection.contains(&id));
        }
        if let Some(entry) = widgets.username_entries.get(&id) {
            let text = usernames.get(id.as_str()).cloned().unwrap_or_default();
            if entry.text().as_str() != text {
                entry.set_text(&text);
            }
        }
    }
    if let Some(row) = widgets.account_rows.borrow().get(&account_slot).cloned() {
        let already_selected = widgets
            .account_list
            .selected_row()
            .map(|selected| selected == row)
            .unwrap_or(false);
        if !already_selected {
            widgets.account_list.select_row(Some(&row));
        }
    } else if !account_slot.is_empty() {
        widgets.account_list.select_row(None::<&gtk::ListBoxRow>);
    }
    let all_selected = !widgets.device_checks.is_empty()
        && widgets
            .device_checks
            .values()
            .all(|check| check.is_active());
    widgets.select_all_check.set_active(all_selected);
    shared.borrow_mut().syncing = false;
}

fn on_account_key_press(
    list: &gtk::ListBox,
    widgets: &Widgets,
    shared: &Rc<RefCell<State>>,
    event: &gtk::gdk::EventKey,
) -> gtk::glib::Propagation {
    if shared.borrow().running {
        return gtk::glib::Propagation::Stop;
    }
    let rows: Vec<gtk::ListBoxRow> = widgets
        .account_list
        .children()
        .into_iter()
        .filter_map(|child| child.downcast::<gtk::ListBoxRow>().ok())
        .collect();
    if rows.is_empty() {
        return gtk::glib::Propagation::Proceed;
    }
    let current = list
        .selected_row()
        .and_then(|selected| rows.iter().position(|row| *row == selected));
    let key = event.keyval();
    let target = if key == gtk::gdk::keys::constants::Up {
        current.map(|index| index.saturating_sub(1)).unwrap_or(0)
    } else if key == gtk::gdk::keys::constants::Down {
        current
            .map(|index| (index + 1).min(rows.len() - 1))
            .unwrap_or(0)
    } else if key == gtk::gdk::keys::constants::Home {
        0
    } else if key == gtk::gdk::keys::constants::End {
        rows.len() - 1
    } else {
        return gtk::glib::Propagation::Proceed;
    };
    if let Some(row) = rows.get(target) {
        if list.selected_row().as_ref() != Some(row) {
            list.select_row(Some(row));
        }
    }
    gtk::glib::Propagation::Stop
}

fn on_account_selected(widgets: &Widgets, shared: &Rc<RefCell<State>>, row: &gtk::ListBoxRow) {
    let (syncing, running) = {
        let state = shared.borrow();
        (state.syncing, state.running)
    };
    if syncing {
        return;
    }
    let Some(slot) = widgets
        .account_rows
        .borrow()
        .iter()
        .find(|(_, candidate)| *candidate == row)
        .map(|(slot, _)| slot.clone())
    else {
        return;
    };
    if running {
        restore_snapshots(widgets, shared);
        return;
    }
    let changed = {
        let mut state = shared.borrow_mut();
        if state.selected_slot != slot {
            state.selected_slot = slot.clone();
            state.preferred_slot = slot;
            true
        } else {
            false
        }
    };
    if changed {
        widgets.token_entry.set_text("");
        widgets.add_form_message.set_text("");
        widgets.feedback_label.set_text("");
        clear_results(widgets, shared);
        update_controls(widgets, shared);
    } else {
        update_controls(widgets, shared);
    }
}

fn on_device_toggled(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    let (syncing, running) = {
        let state = shared.borrow();
        (state.syncing, state.running)
    };
    if syncing {
        return;
    }
    if running {
        restore_snapshots(widgets, shared);
        return;
    }
    sync_select_all(widgets, shared);
    clear_results(widgets, shared);
    update_controls(widgets, shared);
}

fn on_select_all_toggled(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    let (syncing, running) = {
        let state = shared.borrow();
        (state.syncing, state.running)
    };
    if syncing {
        return;
    }
    if running {
        restore_snapshots(widgets, shared);
        return;
    }
    let active = widgets.select_all_check.is_active();
    shared.borrow_mut().syncing = true;
    for check in widgets.device_checks.values() {
        check.set_active(active);
    }
    shared.borrow_mut().syncing = false;
    clear_results(widgets, shared);
    update_controls(widgets, shared);
}

fn on_username_changed(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    let (syncing, running) = {
        let state = shared.borrow();
        (state.syncing, state.running)
    };
    if syncing {
        return;
    }
    if running {
        restore_snapshots(widgets, shared);
        return;
    }
    clear_results(widgets, shared);
}

fn on_add_clicked(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    let (running, keyring_failed, has_selection) = {
        let state = shared.borrow();
        (
            state.running,
            state.keyring_failed,
            state.selected_account().is_some(),
        )
    };
    if running || keyring_failed {
        return;
    }
    let name_text = widgets.new_name_entry.text().to_string();
    let token = Zeroizing::new(widgets.token_entry.text().to_string());
    if !has_selection {
        if name_text.trim().is_empty() {
            widgets.add_form_message.set_text(if token.is_empty() {
                ADD_MISSING_BOTH_PROMPT
            } else {
                ADD_MISSING_NAME_PROMPT
            });
            widgets.new_name_entry.grab_focus();
            return;
        }
        if token.is_empty() {
            if normalize_account_name(&name_text).is_err() {
                widgets.token_entry.set_text("");
                widgets.feedback_label.set_text(NAME_RULE);
                widgets.add_form_message.set_text(NAME_RULE);
                widgets.new_name_entry.grab_focus();
                return;
            }
            widgets.add_form_message.set_text(ADD_MISSING_TOKEN_PROMPT);
            widgets.token_entry.grab_focus();
            return;
        }
    }
    widgets.token_entry.set_text("");
    let name = match normalize_account_name(&name_text) {
        Ok(name) => name,
        Err(_) => {
            widgets.feedback_label.set_text(NAME_RULE);
            widgets.add_form_message.set_text(NAME_RULE);
            widgets.new_name_entry.grab_focus();
            return;
        }
    };
    if !receiver::valid_token(token.as_str()) {
        widgets.feedback_label.set_text(TOKEN_RULE);
        widgets.add_form_message.set_text(TOKEN_RULE);
        widgets.token_entry.grab_focus();
        return;
    }
    let duplicate = shared
        .borrow()
        .accounts
        .iter()
        .any(|account| account.name.trim().to_lowercase() == name.trim().to_lowercase());
    if duplicate {
        widgets.feedback_label.set_text(DUPLICATE_NAME_RULE);
        widgets.add_form_message.set_text(DUPLICATE_NAME_RULE);
        widgets.new_name_entry.grab_focus();
        return;
    }
    let result = {
        let mut state = shared.borrow_mut();
        state.store.create_account(&name, token.as_str())
    };
    match result {
        Err(error) => {
            {
                let mut state = shared.borrow_mut();
                state.revision = state.revision.wrapping_add(1);
            }
            widgets.feedback_label.set_text(&format!(
                "Account \"{}\" was not saved. {} Your token field was cleared; try again.",
                name,
                save_error_message(error)
            ));
            update_controls(widgets, shared);
        }
        Ok(_slot) => {
            reload_after_change(widgets, shared, None);
            widgets.new_name_entry.set_text("");
            widgets.add_form_message.set_text("");
            widgets.feedback_label.set_text(&format!(
                "Account \"{}\" saved in the keyring. It has not been applied to any device.",
                name
            ));
        }
    }
}

fn on_update_clicked(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    let (running, keyring_failed) = {
        let state = shared.borrow();
        (state.running, state.keyring_failed)
    };
    if running || keyring_failed {
        return;
    }
    let token = Zeroizing::new(widgets.token_entry.text().to_string());
    let selected = {
        let state = shared.borrow();
        state.selected_account().map(|a| {
            let token = a.token.as_ref().map(|t| t.clone());
            (a.slot.clone(), a.name.clone(), a.stored, token)
        })
    };
    let Some((slot, name, stored, cached_token)) = selected else {
        widgets.token_entry.set_text("");
        widgets
            .feedback_label
            .set_text("Select a saved account first.");
        update_controls(widgets, shared);
        return;
    };
    if !stored {
        widgets.token_entry.set_text("");
        widgets
            .feedback_label
            .set_text("Select a saved account with a token before updating it.");
        update_controls(widgets, shared);
        return;
    }
    if !receiver::valid_token(token.as_str()) {
        widgets.token_entry.set_text("");
        widgets.feedback_label.set_text(TOKEN_RULE);
        widgets.add_form_message.set_text(TOKEN_RULE);
        widgets.token_entry.grab_focus();
        return;
    }
    if !widgets.new_name_entry.text().is_empty() {
        widgets
            .add_form_message
            .set_text(UPDATE_BLOCKED_BY_ADD_FORM);
        return;
    }
    widgets.token_entry.set_text("");
    let result = {
        let mut state = shared.borrow_mut();
        let expected = cached_token.as_ref().map(|value| value.as_str());
        let store = &mut state.store;
        store.update_account_token(&slot, &name, expected, token.as_str())
    };
    match result {
        Err(error) => {
            {
                let mut state = shared.borrow_mut();
                state.revision = state.revision.wrapping_add(1);
            }
            widgets.feedback_label.set_text(&format!(
                "Token was not saved to account \"{}\". {} Your token field was cleared; try again.",
                name,
                save_error_message(error)
            ));
            update_controls(widgets, shared);
        }
        Ok(()) => {
            {
                let mut state = shared.borrow_mut();
                if let Some(account) = state
                    .accounts
                    .iter_mut()
                    .find(|account| account.slot == slot)
                {
                    account.token = Some(token);
                    account.invalid = false;
                    account.stored = true;
                }
                state.revision = state.revision.wrapping_add(1);
            }
            widgets.add_form_message.set_text("");
            widgets.feedback_label.set_text(&format!(
                "Token updated for account \"{}\" in the keyring. It has not been applied to any device.",
                name
            ));
            clear_results(widgets, shared);
            refresh_account_state_labels(widgets, shared);
            update_controls(widgets, shared);
        }
    }
}

fn on_rename_clicked(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    let (running, keyring_failed) = {
        let state = shared.borrow();
        (state.running, state.keyring_failed)
    };
    if running || keyring_failed {
        return;
    }
    let name = match normalize_account_name(&widgets.rename_entry.text()) {
        Ok(name) => name,
        Err(_) => {
            widgets.feedback_label.set_text(NAME_RULE);
            return;
        }
    };
    let selected = {
        let state = shared.borrow();
        state
            .selected_account()
            .map(|account| (account.slot.clone(), account.stored))
    };
    let Some((slot, stored)) = selected else {
        widgets
            .feedback_label
            .set_text("Select a saved account first.");
        update_controls(widgets, shared);
        return;
    };
    if !stored {
        widgets
            .feedback_label
            .set_text("Select a saved account before renaming it.");
        update_controls(widgets, shared);
        return;
    }
    let snapshot = shared.borrow().selected_account().cloned();
    let duplicate = shared.borrow().accounts.iter().any(|account| {
        account.slot != slot && account.name.trim().to_lowercase() == name.trim().to_lowercase()
    });
    if duplicate {
        widgets.feedback_label.set_text(DUPLICATE_NAME_RULE);
        return;
    }
    let result = {
        let mut state = shared.borrow_mut();
        let snapshot_ok = snapshot.as_ref().is_some_and(|s| {
            state.store.load_accounts().ok().is_some_and(|accounts| {
                let mut matches = accounts.iter().filter(|a| a.slot == s.slot);
                matches.next().is_some_and(|a| {
                    matches.next().is_none()
                        && a.name == s.name
                        && a.raw_label == s.raw_label
                        && s.token
                            .as_ref()
                            .map_or(true, |e| a.token.as_str() == e.as_str())
                })
            })
        });
        if snapshot_ok {
            state.store.rename_account(&slot, &name)
        } else {
            Err(KeyringError::Failed)
        }
    };
    match result {
        Err(error) => {
            {
                let mut state = shared.borrow_mut();
                state.revision = state.revision.wrapping_add(1);
            }
            widgets.feedback_label.set_text(&format!(
                "Account name was not saved. {} Try again.",
                save_error_message(error)
            ));
            update_controls(widgets, shared);
        }
        Ok(()) => {
            reload_after_change(widgets, shared, Some(&name));
            widgets.rename_entry.set_text("");
            widgets.feedback_label.set_text(&format!(
                "Selected account renamed to \"{}\". It has not been applied to any device.",
                name
            ));
        }
    }
}

fn on_retry_clicked(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    if shared.borrow().running {
        return;
    }
    widgets.feedback_label.set_text("");
    load_slots(widgets, shared);
}

fn on_apply_clicked(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    let (running, keyring_failed, confirm_open) = {
        let state = shared.borrow();
        (
            state.running,
            state.keyring_failed,
            state.confirm_dialog.is_some(),
        )
    };
    if running || keyring_failed || confirm_open {
        return;
    }
    let (slot, name, raw_label, token, revision) = {
        let state = shared.borrow();
        let Some(account) = state.selected_account() else {
            widgets
                .feedback_label
                .set_text("No saved account is selected. Add an account first.");
            drop(state);
            update_controls(widgets, shared);
            return;
        };
        if account.invalid {
            widgets
                .feedback_label
                .set_text("Stored token in the selected account is invalid. Replace it first.");
            drop(state);
            update_controls(widgets, shared);
            return;
        }
        let Some(token) = account.token.as_ref().map(|token| token.clone()) else {
            widgets
                .feedback_label
                .set_text("No saved token in the selected account. Save a token first.");
            drop(state);
            update_controls(widgets, shared);
            return;
        };
        (
            account.slot.clone(),
            account.name.clone(),
            account.raw_label.clone(),
            token,
            state.revision,
        )
    };
    let ids = selected_ids(widgets);
    if ids.is_empty() {
        widgets
            .feedback_label
            .set_text("Select at least one device first.");
        update_controls(widgets, shared);
        return;
    }
    let usernames = selected_usernames(widgets, &ids);
    let selection: Vec<String> = ids.iter().map(|id| id.as_str().to_string()).collect();
    let plan = match fleet::plan_dispatch(
        &selection,
        if usernames.is_empty() {
            None
        } else {
            Some(&usernames)
        },
    ) {
        Ok(plan) => plan,
        Err(_) => {
            widgets.feedback_label.set_text(
                "Invalid device selection or SSH username. Check the fields and try again.",
            );
            update_controls(widgets, shared);
            return;
        }
    };

    let dialog = gtk::Dialog::new();
    dialog.set_title("Confirm credential update");
    dialog.set_transient_for(Some(&widgets.window));
    dialog.set_modal(true);
    dialog.set_destroy_with_parent(true);
    dialog.set_default_size(640, 360);
    dialog.add_button("Cancel", gtk::ResponseType::Cancel);
    let apply_dialog_button = dialog.add_button("Apply credential", gtk::ResponseType::Ok);
    dialog.set_default_response(gtk::ResponseType::Cancel);
    accessible(&dialog, "Confirm credential update");
    accessible(
        &apply_dialog_button,
        "Apply saved credential to selected devices",
    );
    let content = dialog.content_area();
    content.set_border_width(12);
    content.set_spacing(8);
    content.pack_start(
        &label(&format!(
            "Chosen credential: account \"{}\" (saved in the system keyring; the token value is never shown).",
            name
        )),
        false,
        false,
        0,
    );
    content.pack_start(
        &label(&format!("Selected targets ({}):", plan.devices.len())),
        false,
        false,
        0,
    );
    for device in &plan.devices {
        let mut line = format!("• {} — {}", device.label, device.address);
        if device.local_controller {
            line.push_str(" (local controller; updates locally when it is this machine)");
            if let Some(username) = &device.username {
                line.push_str(&format!(" (SSH username if remote: {username})"));
            }
        } else if let Some(username) = &device.username {
            line.push_str(&format!(" (SSH username: {username})"));
        } else {
            line.push_str(" (SSH; default user)");
        }
        content.pack_start(&label(&line), false, false, 0);
    }
    content.pack_start(&label(DESCRIPTION), false, false, 0);
    content.pack_start(
        &label("Clients updated: Pi, Gentle Shell, Hermes, Token Bar, OpenCode, and Rune. Rune updates require an installed, authenticated default local Rune service on each target; open Rune first if it is not running."),
        false,
        false,
        0,
    );
    content.pack_start(
        &label(&format!(
            "This will send the saved credential for account \"{}\" over SSH to the selected remote machines; the local controller updates locally. Nothing has been applied yet.",
            name
        )),
        false,
        false,
        0,
    );

    let context = Rc::new(ConfirmContext {
        slot,
        name,
        raw_label,
        token: RefCell::new(token),
        selected_ids: ids,
        usernames,
        revision,
    });
    {
        let bound_widgets = widgets.clone();
        let bound_shared = Rc::clone(shared);
        let bound_context = Rc::clone(&context);
        dialog.connect_response(move |dialog, response| {
            on_confirm_response(
                &bound_widgets,
                &bound_shared,
                dialog,
                response,
                &bound_context,
            );
        });
    }
    dialog.connect_delete_event(move |dialog, _event| {
        dialog.response(gtk::ResponseType::Cancel);
        gtk::glib::Propagation::Stop
    });
    shared.borrow_mut().confirm_dialog = Some(dialog.clone());
    update_controls(widgets, shared);
    dialog.show_all();
}

fn on_confirm_response(
    widgets: &Widgets,
    shared: &Rc<RefCell<State>>,
    dialog: &gtk::Dialog,
    response: gtk::ResponseType,
    context: &ConfirmContext,
) {
    let is_current = {
        let state = shared.borrow();
        state
            .confirm_dialog
            .as_ref()
            .map(|current| current == dialog)
            .unwrap_or(false)
    };
    if !is_current {
        return;
    }
    shared.borrow_mut().confirm_dialog = None;
    dialog.hide();
    let token = context.token.replace(Zeroizing::new(String::new()));
    let unchanged = {
        let state = shared.borrow();
        !state.running
            && !state.keyring_failed
            && state.revision == context.revision
            && state.selected_slot == context.slot
            && state
                .accounts
                .iter()
                .find(|account| account.slot == context.slot)
                .map(|account| {
                    account.name == context.name
                        && !account.invalid
                        && account.token.as_ref().map(|token| token.as_str())
                            == Some(token.as_str())
                })
                .unwrap_or(false)
            && receiver::valid_token(token.as_str())
    };
    let current_ids = selected_ids(widgets);
    let current_usernames = selected_usernames(widgets, &context.selected_ids);
    let mut fresh_matches = false;
    if response == gtk::ResponseType::Ok
        && unchanged
        && current_ids == context.selected_ids
        && current_usernames == context.usernames
        && receiver::valid_token(token.as_str())
    {
        let mut state = shared.borrow_mut();
        match state.store.load_accounts() {
            Ok(accounts) => {
                let mut matches = accounts
                    .iter()
                    .filter(|account| account.slot == context.slot);
                let first = matches.next();
                fresh_matches = first.is_some_and(|account| {
                    matches.next().is_none()
                        && account.name == context.name
                        && account.raw_label == context.raw_label
                        && account.token.as_str() == token.as_str()
                });
            }
            Err(error) => {
                state.keyring_failed = true;
                state.keyring_error = Some(error);
                state.revision = state.revision.wrapping_add(1);
                apply_keyring_visibility(widgets, Some(error));
            }
        }
    }
    if !fresh_matches {
        drop(token);
        widgets
            .feedback_label
            .set_text("Confirmation cancelled — nothing was applied.");
        update_controls(widgets, shared);
        return;
    }
    start_dispatch(
        widgets,
        shared,
        context.slot.clone(),
        context.name.clone(),
        token,
        context.selected_ids.clone(),
        context.usernames.clone(),
    );
}

fn start_dispatch(
    widgets: &Widgets,
    shared: &Rc<RefCell<State>>,
    slot: String,
    name: String,
    token: Zeroizing<String>,
    ids: Vec<DeviceId>,
    usernames: BTreeMap<String, String>,
) {
    let username_snapshot = selected_usernames(widgets, &DeviceId::ALL);
    let (dispatch, run_id) = {
        let mut state = shared.borrow_mut();
        state.running = true;
        state.dispatch_count = ids.len();
        state.selection_snapshot = ids.clone();
        state.account_snapshot = slot;
        state.usernames_snapshot = username_snapshot;
        state.run_id = state.run_id.wrapping_add(1);
        (Arc::clone(&state.dispatch), state.run_id)
    };
    for child in widgets.results_grid.children() {
        widgets.results_grid.remove(&child);
    }
    widgets.result_summary.set_text(&format!(
        "Updating {} selected device(s) with account \"{}\"…",
        ids.len(),
        name
    ));
    widgets.result_detail.set_text(
        "Update in progress in the background; selection and account controls are locked until it finishes.",
    );
    widgets.result_restart.set_text("");
    widgets.feedback_label.set_text("");
    set_results_expanded(widgets, false);
    update_controls(widgets, shared);

    let (sender, receiver) = std::sync::mpsc::channel::<(u64, String, Result<FleetReport, ()>)>();
    let selection: Vec<String> = ids.iter().map(|id| id.as_str().to_string()).collect();
    let usernames_option = if usernames.is_empty() {
        None
    } else {
        Some(usernames)
    };
    let result_name = name.clone();
    let spawned = std::thread::Builder::new()
        .name("opencode-go-dispatch".to_string())
        .spawn(move || {
            let result = dispatch.dispatch(token.as_str(), &selection, usernames_option.as_ref());
            let _ = sender.send((run_id, result_name, result));
        });
    if spawned.is_err() {
        shared.borrow_mut().running = false;
        render_unexpected_failure(widgets, shared);
        update_controls(widgets, shared);
        return;
    }
    let bound_widgets = widgets.clone();
    let bound_shared = Rc::clone(shared);
    gtk::glib::timeout_add_local(Duration::from_millis(10), move || {
        if bound_shared.borrow().destroyed {
            return gtk::glib::ControlFlow::Break;
        }
        match receiver.try_recv() {
            Ok((incoming_run, incoming_name, result)) => {
                let is_current = {
                    let state = bound_shared.borrow();
                    state.running && state.run_id == incoming_run
                };
                if !is_current {
                    return gtk::glib::ControlFlow::Continue;
                }
                bound_shared.borrow_mut().running = false;
                match result {
                    Ok(report) => {
                        render_report(&bound_widgets, &bound_shared, &incoming_name, &report)
                    }
                    Err(()) => render_unexpected_failure(&bound_widgets, &bound_shared),
                }
                update_controls(&bound_widgets, &bound_shared);
                gtk::glib::ControlFlow::Break
            }
            Err(TryRecvError::Empty) => gtk::glib::ControlFlow::Continue,
            Err(TryRecvError::Disconnected) => {
                let was_running = {
                    let mut state = bound_shared.borrow_mut();
                    if state.running {
                        state.running = false;
                        true
                    } else {
                        false
                    }
                };
                if was_running {
                    render_unexpected_failure(&bound_widgets, &bound_shared);
                    update_controls(&bound_widgets, &bound_shared);
                }
                gtk::glib::ControlFlow::Break
            }
        }
    });
}

fn rune_hint(report: &FleetReport) -> Option<&'static str> {
    let mut missing = false;
    let mut unavailable = false;
    for device in &report.devices {
        let rune = &device.clients.rune;
        match (rune.status, rune.reason) {
            (Status::Skipped, Reason::ProfileMissing) => missing = true,
            (Status::Failed, _) => unavailable = true,
            _ => {}
        }
    }
    if missing {
        Some("Rune profile missing: open Rune on the target device to register its local service, then apply again.")
    } else if unavailable {
        Some("Rune service unavailable or rejected the update: open Rune and check its registered local service, then apply again.")
    } else {
        None
    }
}

fn render_unexpected_failure(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    if shared.borrow().destroyed {
        return;
    }
    for child in widgets.results_grid.children() {
        widgets.results_grid.remove(&child);
    }
    widgets
        .result_summary
        .set_text("Dispatch failed — unexpected error.");
    widgets
        .result_detail
        .set_text("No credentials are shown. Check SSH access and the keyring, then try again.");
    widgets.result_restart.set_text("");
    set_results_expanded(widgets, false);
}

fn render_report(
    widgets: &Widgets,
    shared: &Rc<RefCell<State>>,
    account_name: &str,
    report: &FleetReport,
) {
    if shared.borrow().destroyed {
        return;
    }
    for child in widgets.results_grid.children() {
        widgets.results_grid.remove(&child);
    }
    let (title, detail) = match report.result {
        FleetResult::Updated => (
            "Complete — all selected clients updated",
            "Every selected device updated Pi, Gentle Shell, Hermes, Token Bar, OpenCode, and Rune.",
        ),
        FleetResult::Partial => (
            "Partial — some selected devices or clients were not updated",
            "Not all selected devices or clients were updated; this is not full success.",
        ),
        FleetResult::NoProfiles => (
            "No profiles found — nothing was updated",
            "No existing supported profiles were found on the selected devices.",
        ),
        FleetResult::Failed => (
            "Failed — no clients were updated",
            "No selected client was updated. Review the device outcomes below.",
        ),
        FleetResult::InvalidInput => (
            "Invalid input — nothing was changed",
            "Check the selected devices, usernames, and saved token, then try again.",
        ),
    };
    widgets
        .result_summary
        .set_text(&format!("Account \"{}\" result: {}", account_name, title));
    if report.devices.is_empty() {
        widgets
            .result_detail
            .set_text(&format!("{detail} No device results were returned."));
        widgets.result_restart.set_text("");
        set_results_expanded(widgets, false);
        return;
    }
    let detail = match rune_hint(report) {
        Some(hint) => format!("{detail} {hint}"),
        None => detail.to_string(),
    };
    widgets.result_detail.set_text(&detail);
    for (column, text) in HEADERS.iter().enumerate() {
        let header = gtk::Label::new(None);
        header.set_markup(&format!("<b>{text}</b>"));
        header.set_xalign(0.0);
        widgets.results_grid.attach(&header, column as i32, 0, 1, 1);
    }
    for (row, device) in report.devices.iter().enumerate() {
        let row_index = row as i32 + 1;
        let device_cell = cell_label(&device_cell(device), 18);
        widgets
            .results_grid
            .attach(&device_cell, 0, row_index, 1, 1);
        let clients = [
            &device.clients.pi,
            &device.clients.gentle_shell,
            &device.clients.hermes,
            &device.clients.token_bar,
            &device.clients.opencode,
            &device.clients.rune,
        ];
        for (column, client) in clients.iter().enumerate() {
            let cell = cell_label(&client_cell(client), 12);
            widgets
                .results_grid
                .attach(&cell, column as i32 + 1, row_index, 1, 1);
        }
        let result_cell = cell_label(&device_result_cell(device), 14);
        widgets
            .results_grid
            .attach(&result_cell, 7, row_index, 1, 1);
    }
    widgets.results_grid.show_all();
    widgets.result_restart.set_text(RESTART_ACTION);
    set_results_expanded(widgets, true);
}

fn on_destroy(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    let mut state = shared.borrow_mut();
    state.destroyed = true;
    state.accounts.clear();
    if let Some(dialog) = state.confirm_dialog.take() {
        dialog.hide();
    }
    widgets.token_entry.set_text("");
}
