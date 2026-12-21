//! Native GTK 3 desktop window for OpenCode Go Switcher.
//!
//! The window owns the two central token slots and only dispatches after an
//! explicit confirmation that names the chosen slot and every selected device.
//! Dispatch runs on a worker thread while all input controls stay locked; the
//! worker result is applied only on the GTK main thread for the current run.

use crate::fleet::{self, DeviceId, FleetReport, FleetResult, Transport, Usernames};
use crate::receiver::{self, ClientReport, Reason, Status};
use crate::store::{KeyringError, Slot, TokenStore};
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
pub const RESTART_ACTION: &str = "After applying, restart Pi, Gentle Shell, Hermes, and any Hermes gateway, or open a new session, so they load the new credential.";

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
const HEADERS: [&str; 5] = ["Device", "Pi", "Gentle Shell", "Hermes", "Device result"];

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
struct Widgets {
    window: gtk::Window,
    keyring_banner: gtk::Box,
    keyring_message: gtk::Label,
    retry_button: gtk::Button,
    slot_radios: BTreeMap<Slot, gtk::RadioButton>,
    slot_state_labels: BTreeMap<Slot, gtk::Label>,
    token_entry: gtk::Entry,
    save_button: gtk::Button,
    select_all_check: gtk::CheckButton,
    device_checks: BTreeMap<DeviceId, gtk::CheckButton>,
    username_entries: BTreeMap<DeviceId, gtk::Entry>,
    apply_hint: gtk::Label,
    apply_button: gtk::Button,
    feedback_label: gtk::Label,
    result_summary: gtk::Label,
    result_detail: gtk::Label,
    results_grid: gtk::Grid,
    result_restart: gtk::Label,
}

struct State {
    store: Box<dyn TokenStore>,
    dispatch: Arc<dyn Dispatcher>,
    tokens: BTreeMap<Slot, Option<Zeroizing<String>>>,
    slot_invalid: BTreeMap<Slot, bool>,
    selected_slot: Slot,
    keyring_error: Option<KeyringError>,
    keyring_failed: bool,
    running: bool,
    dispatch_count: usize,
    destroyed: bool,
    syncing: bool,
    confirm_dialog: Option<gtk::Dialog>,
    selection_snapshot: Vec<DeviceId>,
    slot_snapshot: Slot,
    usernames_snapshot: BTreeMap<String, String>,
    run_id: u64,
}

impl State {
    fn new(store: Box<dyn TokenStore>, dispatch: Arc<dyn Dispatcher>) -> Self {
        Self {
            store,
            dispatch,
            tokens: [(Slot::A, None), (Slot::B, None)].into_iter().collect(),
            slot_invalid: [(Slot::A, false), (Slot::B, false)].into_iter().collect(),
            selected_slot: Slot::A,
            keyring_error: None,
            keyring_failed: false,
            running: false,
            dispatch_count: 0,
            destroyed: false,
            syncing: false,
            confirm_dialog: None,
            selection_snapshot: Vec::new(),
            slot_snapshot: Slot::A,
            usernames_snapshot: BTreeMap::new(),
            run_id: 0,
        }
    }
}

struct ConfirmContext {
    slot: Slot,
    token: RefCell<Zeroizing<String>>,
    selected_ids: Vec<DeviceId>,
    usernames: BTreeMap<String, String>,
}

pub struct SwitcherApp {
    pub window: gtk::Window,
    pub keyring_banner: gtk::Box,
    pub keyring_message: gtk::Label,
    pub retry_button: gtk::Button,
    pub slot_radios: BTreeMap<Slot, gtk::RadioButton>,
    pub slot_state_labels: BTreeMap<Slot, gtk::Label>,
    pub token_entry: gtk::Entry,
    pub save_button: gtk::Button,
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
    let subtitle = label("Switch the OpenCode Go key for Pi, Gentle Shell, and Hermes.");
    subtitle.set_valign(gtk::Align::Center);
    header.pack_start(&subtitle, true, true, 0);
    outer.pack_start(&header, false, false, 0);

    let keyring_banner = gtk::Box::new(gtk::Orientation::Horizontal, 8);
    let keyring_message = label("");
    let retry_button = gtk::Button::with_label("Retry");
    accessible(&retry_button, "Retry loading token slots from keyring");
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
    left_column.set_size_request(430, -1);
    let right_column = gtk::Box::new(gtk::Orientation::Vertical, 8);
    right_column.set_hexpand(true);
    content.pack_start(&left_column, false, false, 0);
    content.pack_start(&right_column, true, true, 0);

    let slot_frame = gtk::Frame::new(Some("Token slots (keyring)"));
    let slot_box = gtk::Box::new(gtk::Orientation::Vertical, 5);
    slot_box.set_border_width(6);
    slot_frame.add(&slot_box);
    let radio_row = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    let radio_a = gtk::RadioButton::with_label("Slot A");
    let radio_b = gtk::RadioButton::with_label_from_widget(&radio_a, "Slot B");
    accessible(&radio_a, "Token slot A");
    accessible(&radio_b, "Token slot B");
    radio_a.set_active(true);
    let state_a = label("");
    let state_b = label("");
    state_a.set_line_wrap(false);
    state_b.set_line_wrap(false);
    radio_row.pack_start(&radio_a, false, false, 0);
    radio_row.pack_start(&state_a, false, false, 0);
    radio_row.pack_start(&radio_b, false, false, 0);
    radio_row.pack_start(&state_b, false, false, 0);
    slot_box.pack_start(&radio_row, false, false, 0);

    let entry_row = gtk::Box::new(gtk::Orientation::Horizontal, 6);
    let token_entry = gtk::Entry::new();
    token_entry.set_visibility(false);
    token_entry.set_input_purpose(gtk::InputPurpose::Password);
    token_entry.set_placeholder_text(Some("OpenCode Go token (masked)"));
    token_entry.set_width_chars(24);
    token_entry.set_hexpand(true);
    accessible(&token_entry, "OpenCode Go token for selected slot");
    entry_row.pack_start(&token_entry, true, true, 0);
    let save_button = gtk::Button::with_label("Save to slot A");
    accessible(&save_button, "Save token to selected slot");
    entry_row.pack_start(&save_button, false, false, 0);
    slot_box.pack_start(&entry_row, false, false, 0);
    slot_box.pack_start(
        &label("Saving stores only the selected slot; it does not apply it."),
        false,
        false,
        0,
    );
    left_column.pack_start(&slot_frame, false, false, 0);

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
        &label("Applying sends the saved slot over SSH to selected remote machines; Legion updates locally when it is this machine. You will confirm the slot and targets first."),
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
    results_box.pack_start(&results_grid, false, false, 0);
    let result_restart = label("");
    results_box.pack_start(&result_restart, false, false, 0);
    right_column.pack_start(&results_frame, false, false, 0);

    let footer = gtk::Box::new(gtk::Orientation::Vertical, 4);
    let footer_row = gtk::Box::new(gtk::Orientation::Horizontal, 10);
    let apply_hint = label("");
    apply_hint.set_hexpand(true);
    apply_hint.set_valign(gtk::Align::Center);
    footer_row.pack_start(&apply_hint, true, true, 0);
    let apply_button = gtk::Button::with_label("Apply slot A…");
    accessible(
        &apply_button,
        "Apply saved token from selected slot to selected devices",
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
        slot_radios: [(Slot::A, radio_a), (Slot::B, radio_b)]
            .into_iter()
            .collect(),
        slot_state_labels: [(Slot::A, state_a), (Slot::B, state_b)]
            .into_iter()
            .collect(),
        token_entry,
        save_button,
        select_all_check,
        device_checks,
        username_entries,
        apply_hint,
        apply_button,
        feedback_label,
        result_summary,
        result_detail,
        results_grid,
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
        load_slots(&widgets, &shared);
        Self {
            window: widgets.window.clone(),
            keyring_banner: widgets.keyring_banner.clone(),
            keyring_message: widgets.keyring_message.clone(),
            retry_button: widgets.retry_button.clone(),
            slot_radios: widgets.slot_radios.clone(),
            slot_state_labels: widgets.slot_state_labels.clone(),
            token_entry: widgets.token_entry.clone(),
            save_button: widgets.save_button.clone(),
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
            shared,
        }
    }

    pub fn show(&self) {
        self.window.show_all();
        sync_keyring_visibility_from_state(&self.shared, &Widgets::from_app(self));
        update_controls(&Widgets::from_app(self), &self.shared);
        self.token_entry.grab_focus();
    }

    pub fn running(&self) -> bool {
        self.shared.borrow().running
    }

    pub fn confirm_dialog(&self) -> Option<gtk::Dialog> {
        self.shared.borrow().confirm_dialog.clone()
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
            slot_radios: app.slot_radios.clone(),
            slot_state_labels: app.slot_state_labels.clone(),
            token_entry: app.token_entry.clone(),
            save_button: app.save_button.clone(),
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
        }
    }
}

fn connect_signals(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    let destroy_shared = Rc::clone(shared);
    widgets.window.connect_destroy(move |_| {
        on_destroy(&destroy_shared);
    });

    for slot in Slot::ALL {
        let bound_widgets = widgets.clone();
        let bound_shared = Rc::clone(shared);
        widgets.slot_radios[&slot].connect_toggled(move |radio| {
            if radio.is_active() {
                on_slot_toggled(&bound_widgets, &bound_shared, slot);
            }
        });
    }

    {
        let bound_widgets = widgets.clone();
        let bound_shared = Rc::clone(shared);
        widgets.save_button.connect_clicked(move |_| {
            on_save_clicked(&bound_widgets, &bound_shared);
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

fn update_controls(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    let (
        selected_slot,
        keyring_failed,
        keyring_ok,
        has_token,
        invalid_selected,
        running,
        confirm_open,
        dispatch_count,
    ) = {
        let state = shared.borrow();
        let slot = state.selected_slot;
        let has_token = state
            .tokens
            .get(&slot)
            .and_then(|token| token.as_ref())
            .is_some();
        let invalid = *state.slot_invalid.get(&slot).unwrap_or(&false);
        let keyring_failed = state.keyring_failed;
        (
            slot,
            keyring_failed,
            !keyring_failed,
            has_token,
            invalid,
            state.running,
            state.confirm_dialog.is_some(),
            state.dispatch_count,
        )
    };
    let selected_count = widgets
        .device_checks
        .values()
        .filter(|check| check.is_active())
        .count();
    let editable = !running;
    widgets.token_entry.set_sensitive(editable && keyring_ok);
    widgets.save_button.set_sensitive(editable && keyring_ok);
    for radio in widgets.slot_radios.values() {
        radio.set_sensitive(editable);
    }
    widgets.retry_button.set_sensitive(editable);
    widgets.select_all_check.set_sensitive(editable);
    for check in widgets.device_checks.values() {
        check.set_sensitive(editable);
    }
    for entry in widgets.username_entries.values() {
        entry.set_sensitive(editable);
    }
    widgets
        .apply_button
        .set_sensitive(editable && keyring_ok && has_token && selected_count > 0 && !confirm_open);
    widgets
        .save_button
        .set_label(&format!("Save to slot {}", selected_slot.as_str()));
    widgets
        .apply_button
        .set_label(&format!("Apply slot {}…", selected_slot.as_str()));
    let hint = if running {
        format!("Updating {} selected device(s)…", dispatch_count)
    } else if keyring_failed {
        "Resolve the keyring message and click Retry before applying.".to_string()
    } else if selected_count == 0 {
        "Select at least one device.".to_string()
    } else if !has_token {
        if invalid_selected {
            "Replace the invalid stored value in the selected slot first.".to_string()
        } else {
            "Save a token to the selected slot first.".to_string()
        }
    } else {
        format!(
            "Ready to apply slot {} to {} selected device(s); confirmation is required.",
            selected_slot.as_str(),
            selected_count
        )
    };
    widgets.apply_hint.set_text(&hint);
}

fn refresh_slot_ui(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    let states: Vec<(Slot, &'static str)> = {
        let state = shared.borrow();
        Slot::ALL
            .iter()
            .map(|slot| {
                let text = if state.keyring_failed {
                    "Not loaded"
                } else if *state.slot_invalid.get(slot).unwrap_or(&false) {
                    "Invalid stored value"
                } else if state
                    .tokens
                    .get(slot)
                    .and_then(|token| token.as_ref())
                    .is_some()
                {
                    "Saved in keyring"
                } else {
                    "Empty"
                };
                (*slot, text)
            })
            .collect()
    };
    for (slot, text) in states {
        if let Some(label) = widgets.slot_state_labels.get(&slot) {
            label.set_text(text);
        }
    }
    update_controls(widgets, shared);
}

fn load_slots(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    {
        let mut state = shared.borrow_mut();
        state.tokens = [(Slot::A, None), (Slot::B, None)].into_iter().collect();
        state.slot_invalid = [(Slot::A, false), (Slot::B, false)].into_iter().collect();
        state.keyring_error = None;
        state.keyring_failed = false;
    }
    clear_results(widgets, shared);
    let mut loaded = Vec::new();
    let mut failure = None;
    for slot in Slot::ALL {
        let result = {
            let mut state = shared.borrow_mut();
            state.store.load(slot)
        };
        match result {
            Ok(value) => loaded.push((slot, value)),
            Err(error) => {
                failure = Some(error);
                break;
            }
        }
    }
    if let Some(error) = failure {
        {
            let mut state = shared.borrow_mut();
            state.keyring_failed = true;
            state.keyring_error = Some(error);
        }
        apply_keyring_visibility(widgets, Some(error));
        refresh_slot_ui(widgets, shared);
        return;
    }
    {
        let mut state = shared.borrow_mut();
        state.keyring_error = None;
        state.keyring_failed = false;
    }
    apply_keyring_visibility(widgets, None);
    let mut invalid_slots = Vec::new();
    for (slot, value) in loaded {
        match value {
            None => {}
            Some(token) => {
                if receiver::valid_token(token.as_str()) {
                    shared.borrow_mut().tokens.insert(slot, Some(token));
                } else {
                    shared.borrow_mut().slot_invalid.insert(slot, true);
                    invalid_slots.push(slot);
                }
            }
        }
    }
    if !invalid_slots.is_empty() {
        let names: Vec<&str> = invalid_slots.iter().map(|slot| slot.as_str()).collect();
        widgets.feedback_label.set_text(&format!(
            "Stored token in slot {} is invalid. Replace it below or choose another slot.",
            names.join(", ")
        ));
    }
    refresh_slot_ui(widgets, shared);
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
    let (selection, slot, usernames) = {
        let state = shared.borrow();
        (
            state.selection_snapshot.clone(),
            state.slot_snapshot,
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
    if let Some(radio) = widgets.slot_radios.get(&slot) {
        if !radio.is_active() {
            radio.set_active(true);
        }
    }
    let all_selected = !widgets.device_checks.is_empty()
        && widgets
            .device_checks
            .values()
            .all(|check| check.is_active());
    widgets.select_all_check.set_active(all_selected);
    shared.borrow_mut().syncing = false;
}

fn on_slot_toggled(widgets: &Widgets, shared: &Rc<RefCell<State>>, slot: Slot) {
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
    let changed = {
        let mut state = shared.borrow_mut();
        if state.selected_slot != slot {
            state.selected_slot = slot;
            true
        } else {
            false
        }
    };
    if changed {
        widgets.feedback_label.set_text("");
        clear_results(widgets, shared);
        refresh_slot_ui(widgets, shared);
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

fn on_save_clicked(widgets: &Widgets, shared: &Rc<RefCell<State>>) {
    let (running, keyring_failed) = {
        let state = shared.borrow();
        (state.running, state.keyring_failed)
    };
    if running || keyring_failed {
        return;
    }
    let slot = shared.borrow().selected_slot;
    let token = Zeroizing::new(widgets.token_entry.text().to_string());
    widgets.token_entry.set_text("");
    if !receiver::valid_token(token.as_str()) {
        widgets.feedback_label.set_text(TOKEN_RULE);
        return;
    }
    let result = {
        let mut state = shared.borrow_mut();
        state.store.save(slot, token.as_str())
    };
    match result {
        Err(error) => {
            widgets.feedback_label.set_text(&format!(
                "Token was not saved to slot {}. {} Your token field was cleared; try again.",
                slot.as_str(),
                save_error_message(error)
            ));
        }
        Ok(()) => {
            {
                let mut state = shared.borrow_mut();
                state.tokens.insert(slot, Some(token));
                state.slot_invalid.insert(slot, false);
            }
            widgets.feedback_label.set_text(&format!(
                "Token saved to slot {} in the keyring. It has not been applied to any device.",
                slot.as_str()
            ));
            clear_results(widgets, shared);
            refresh_slot_ui(widgets, shared);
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
    let (running, keyring_failed, confirm_open, slot) = {
        let state = shared.borrow();
        (
            state.running,
            state.keyring_failed,
            state.confirm_dialog.is_some(),
            state.selected_slot,
        )
    };
    if running || keyring_failed || confirm_open {
        return;
    }
    let token = shared
        .borrow()
        .tokens
        .get(&slot)
        .and_then(|token| token.clone());
    let Some(token) = token else {
        widgets
            .feedback_label
            .set_text("No saved token in the selected slot. Save a token first.");
        update_controls(widgets, shared);
        return;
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
            "Chosen credential: slot {} (saved in the system keyring; the token value is never shown).",
            slot.as_str()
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
        &label("This will send the saved credential for the chosen slot over SSH to the selected remote machines; the local controller updates locally. Nothing has been applied yet."),
        false,
        false,
        0,
    );

    let context = Rc::new(ConfirmContext {
        slot,
        token: RefCell::new(token),
        selected_ids: ids,
        usernames,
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
            && state.selected_slot == context.slot
            && state
                .tokens
                .get(&context.slot)
                .and_then(|token| token.as_ref())
                .map(|token| token.as_str())
                == Some(token.as_str())
    };
    let current_ids = selected_ids(widgets);
    let current_usernames = selected_usernames(widgets, &context.selected_ids);
    if response != gtk::ResponseType::Ok
        || !unchanged
        || current_ids != context.selected_ids
        || current_usernames != context.usernames
    {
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
        context.slot,
        token,
        context.selected_ids.clone(),
        context.usernames.clone(),
    );
}

fn start_dispatch(
    widgets: &Widgets,
    shared: &Rc<RefCell<State>>,
    slot: Slot,
    token: Zeroizing<String>,
    ids: Vec<DeviceId>,
    usernames: BTreeMap<String, String>,
) {
    let (dispatch, run_id) = {
        let mut state = shared.borrow_mut();
        state.running = true;
        state.dispatch_count = ids.len();
        state.selection_snapshot = ids.clone();
        state.slot_snapshot = slot;
        state.usernames_snapshot = usernames.clone();
        state.run_id = state.run_id.wrapping_add(1);
        (Arc::clone(&state.dispatch), state.run_id)
    };
    for child in widgets.results_grid.children() {
        widgets.results_grid.remove(&child);
    }
    widgets.result_summary.set_text(&format!(
        "Updating {} selected device(s) with slot {}…",
        ids.len(),
        slot.as_str()
    ));
    widgets.result_detail.set_text(
        "Update in progress in the background; selection and slot controls are locked until it finishes.",
    );
    widgets.result_restart.set_text("");
    widgets.feedback_label.set_text("");
    update_controls(widgets, shared);

    let (sender, receiver) = std::sync::mpsc::channel::<(u64, Slot, Result<FleetReport, ()>)>();
    let selection: Vec<String> = ids.iter().map(|id| id.as_str().to_string()).collect();
    let usernames_option = if usernames.is_empty() {
        None
    } else {
        Some(usernames)
    };
    let spawned = std::thread::Builder::new()
        .name("opencode-go-dispatch".to_string())
        .spawn(move || {
            let result = dispatch.dispatch(token.as_str(), &selection, usernames_option.as_ref());
            let _ = sender.send((run_id, slot, result));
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
            Ok((incoming_run, incoming_slot, result)) => {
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
                        render_report(&bound_widgets, &bound_shared, incoming_slot, &report)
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
}

fn render_report(widgets: &Widgets, shared: &Rc<RefCell<State>>, slot: Slot, report: &FleetReport) {
    if shared.borrow().destroyed {
        return;
    }
    for child in widgets.results_grid.children() {
        widgets.results_grid.remove(&child);
    }
    let (title, detail) = match report.result {
        FleetResult::Updated => (
            "Complete — all selected clients updated",
            "Every selected device updated Pi, Gentle Shell, and Hermes.",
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
        .set_text(&format!("Slot {} result: {}", slot.as_str(), title));
    if report.devices.is_empty() {
        widgets
            .result_detail
            .set_text(&format!("{detail} No device results were returned."));
        widgets.result_restart.set_text("");
        return;
    }
    widgets.result_detail.set_text(detail);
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
            .attach(&result_cell, 4, row_index, 1, 1);
    }
    widgets.results_grid.show_all();
    widgets.result_restart.set_text(RESTART_ACTION);
}

fn on_destroy(shared: &Rc<RefCell<State>>) {
    let mut state = shared.borrow_mut();
    state.destroyed = true;
    state.tokens = [(Slot::A, None), (Slot::B, None)].into_iter().collect();
    if let Some(dialog) = state.confirm_dialog.take() {
        dialog.hide();
    }
}
