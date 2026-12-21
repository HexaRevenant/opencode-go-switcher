//! Public behavior tests for the native Rust GTK 3 desktop window and store.
//!
//! Tests run real GTK under Xvfb with disposable homes, synthetic tokens, and
//! injected fake keyring and dispatch seams only. No test reads real homes,
//! credentials, keyring services, SSH configuration, or contacts any host.

use gtk::prelude::*;
use opencode_go_switcher::desktop::{
    Dispatcher, SwitcherApp, DESCRIPTION, RESTART_ACTION, WINDOW_TITLE,
};
use opencode_go_switcher::fleet::{
    self, DeviceId, DeviceReason, DeviceResult, DispatchOptions, FleetReport, FleetResult,
    Platform, SshCall, SshOutput, SshTransport, Transport, TransportFailure, Usernames,
    SCHEMA as FLEET_SCHEMA,
};
use opencode_go_switcher::receiver::{self, ClientReport, Clients, Reason, Status};
use opencode_go_switcher::store::{
    default_account_name, normalize_account_name, slot_attributes, KeyringBackend, KeyringError,
    KeyringItem, NameProblem, SecretServiceStore, Slot, StoredAccount, TokenStore,
    ACCOUNT_NAME_MAX_CHARS, SECRET_SCHEMA_NAME,
};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::ThreadId;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use zeroize::Zeroizing;

const TOKENS: [(&str, &str); 2] = [("A", "sk-fake-slot-A"), ("B", "sk-fake-slot-B")];
const ALL_IDS: [DeviceId; 6] = [
    DeviceId::Hexatron,
    DeviceId::Windows,
    DeviceId::MacMini,
    DeviceId::Legion,
    DeviceId::Unnamed,
    DeviceId::MacBookNeo,
];

fn run_gtk<F: FnOnce() + Send + 'static>(f: F) {
    use std::sync::mpsc::{self, Sender};
    use std::sync::OnceLock;

    type Job = Box<dyn FnOnce() + Send>;
    static SENDER: OnceLock<Sender<Job>> = OnceLock::new();
    let sender = SENDER.get_or_init(|| {
        let (tx, rx) = mpsc::channel::<Job>();
        std::thread::Builder::new()
            .name("gtk-test-main".to_string())
            .spawn(move || {
                gtk::init().expect("GTK initialization failed");
                while let Ok(job) = rx.recv() {
                    job();
                }
            })
            .expect("spawn GTK test thread");
        tx
    });
    let (done_tx, done_rx) = mpsc::channel();
    let job: Job = Box::new(move || {
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        let _ = done_tx.send(result);
    });
    sender.send(job).expect("send GTK test job");
    match done_rx.recv().expect("GTK test result") {
        Ok(()) => {}
        Err(payload) => std::panic::resume_unwind(payload),
    }
}

struct EnvGuard {
    saved: Vec<(&'static str, Option<OsString>)>,
}

impl EnvGuard {
    fn set(pairs: &[(&'static str, String)]) -> Self {
        let mut saved = Vec::new();
        for (key, value) in pairs {
            saved.push((*key, std::env::var_os(key)));
            std::env::set_var(key, value);
        }
        Self { saved }
    }
}

impl Drop for EnvGuard {
    fn drop(&mut self) {
        for (key, value) in self.saved.drain(..).rev() {
            match value {
                Some(value) => std::env::set_var(key, value),
                None => std::env::remove_var(key),
            }
        }
    }
}

fn isolate_env() -> (TempDir, EnvGuard) {
    let tmp = tempfile::tempdir().expect("tempdir");
    let base = tmp.path();
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    for dir in [
        "xdg-config",
        "xdg-state",
        "xdg-data",
        "xdg-runtime",
        "xdg-cache",
        "tmp",
    ] {
        std::fs::create_dir_all(base.join(dir)).unwrap();
    }
    let guard = EnvGuard::set(&[
        ("HOME", home.to_string_lossy().into_owned()),
        ("USERPROFILE", home.to_string_lossy().into_owned()),
        (
            "XDG_CONFIG_HOME",
            base.join("xdg-config").to_string_lossy().into_owned(),
        ),
        (
            "XDG_STATE_HOME",
            base.join("xdg-state").to_string_lossy().into_owned(),
        ),
        (
            "XDG_DATA_HOME",
            base.join("xdg-data").to_string_lossy().into_owned(),
        ),
        (
            "XDG_RUNTIME_DIR",
            base.join("xdg-runtime").to_string_lossy().into_owned(),
        ),
        (
            "XDG_CACHE_HOME",
            base.join("xdg-cache").to_string_lossy().into_owned(),
        ),
        ("TMPDIR", base.join("tmp").to_string_lossy().into_owned()),
        ("TMP", base.join("tmp").to_string_lossy().into_owned()),
        ("TEMP", base.join("tmp").to_string_lossy().into_owned()),
        ("LC_ALL", "C".to_string()),
        ("TZ", "UTC".to_string()),
        ("GSETTINGS_BACKEND", "memory".to_string()),
        ("NO_AT_BRIDGE", "1".to_string()),
    ]);
    (tmp, guard)
}

fn drain_events() {
    let context = gtk::glib::MainContext::default();
    for _ in 0..4 {
        let mut progressed = false;
        while context.pending() {
            progressed = true;
            context.iteration(false);
        }
        while gtk::events_pending() {
            progressed = true;
            gtk::main_iteration_do(false);
        }
        if !progressed {
            break;
        }
    }
}

fn pump_until<F: FnMut() -> bool>(mut predicate: F, description: &str) {
    let deadline = Instant::now() + Duration::from_secs(6);
    while !predicate() {
        if Instant::now() > deadline {
            panic!("timed out waiting for {description}");
        }
        drain_events();
        std::thread::sleep(Duration::from_millis(2));
    }
    drain_events();
}

struct WindowGuard(gtk::Window);

impl Drop for WindowGuard {
    fn drop(&mut self) {
        self.0.close();
        drain_events();
    }
}

#[derive(Clone)]
struct FakeAccount {
    name: String,
    token: String,
}

#[derive(Default)]
struct FakeStoreState {
    values: BTreeMap<Slot, String>,
    accounts: BTreeMap<String, FakeAccount>,
    load_failure: Option<KeyringError>,
    save_failure: Option<KeyringError>,
    load_calls: Vec<Slot>,
    save_attempts: Vec<(Slot, String)>,
    load_accounts_calls: usize,
    create_attempts: Vec<(String, String)>,
    update_attempts: Vec<(String, String)>,
    rename_attempts: Vec<(String, String)>,
}

#[derive(Clone, Default)]
struct FakeStore {
    state: Arc<Mutex<FakeStoreState>>,
}

impl FakeStore {
    fn new() -> Self {
        Self::default()
    }

    fn with_values(values: &[(Slot, &str)]) -> Self {
        let store = Self::default();
        for (slot, value) in values {
            let mut state = store.state.lock().unwrap();
            state.values.insert(*slot, (*value).to_string());
            state.accounts.insert(
                slot.as_str().to_string(),
                FakeAccount {
                    name: default_account_name(slot.as_str()),
                    token: (*value).to_string(),
                },
            );
        }
        store
    }

    fn insert_account(&self, slot: &str, name: &str, token: &str) {
        let mut state = self.state.lock().unwrap();
        state.accounts.insert(
            slot.to_string(),
            FakeAccount {
                name: name.to_string(),
                token: token.to_string(),
            },
        );
        if let Some(slot) = Slot::parse(slot) {
            state.values.insert(slot, token.to_string());
        }
    }

    fn save_attempts(&self) -> Vec<(Slot, String)> {
        self.state.lock().unwrap().save_attempts.clone()
    }

    fn load_accounts_calls(&self) -> usize {
        self.state.lock().unwrap().load_accounts_calls
    }

    fn create_attempts(&self) -> Vec<(String, String)> {
        self.state.lock().unwrap().create_attempts.clone()
    }

    fn update_attempts(&self) -> Vec<(String, String)> {
        self.state.lock().unwrap().update_attempts.clone()
    }

    fn rename_attempts(&self) -> Vec<(String, String)> {
        self.state.lock().unwrap().rename_attempts.clone()
    }

    fn total_write_attempts(&self) -> usize {
        let state = self.state.lock().unwrap();
        state.create_attempts.len() + state.update_attempts.len() + state.rename_attempts.len()
    }

    fn account_entry(&self, slot: &str) -> Option<(String, String)> {
        self.state
            .lock()
            .unwrap()
            .accounts
            .get(slot)
            .map(|account| (account.name.clone(), account.token.clone()))
    }

    fn set_load_failure(&self, failure: Option<KeyringError>) {
        self.state.lock().unwrap().load_failure = failure;
    }

    fn set_save_failure(&self, failure: Option<KeyringError>) {
        self.state.lock().unwrap().save_failure = failure;
    }
}

impl TokenStore for FakeStore {
    fn load(&mut self, slot: Slot) -> Result<Option<Zeroizing<String>>, KeyringError> {
        let mut state = self.state.lock().unwrap();
        state.load_calls.push(slot);
        if let Some(failure) = state.load_failure {
            return Err(failure);
        }
        Ok(state
            .values
            .get(&slot)
            .map(|value| Zeroizing::new(value.clone())))
    }

    fn save(&mut self, slot: Slot, token: &str) -> Result<(), KeyringError> {
        let mut state = self.state.lock().unwrap();
        state.save_attempts.push((slot, token.to_string()));
        if let Some(failure) = state.save_failure {
            return Err(failure);
        }
        state.values.insert(slot, token.to_string());
        state.accounts.insert(
            slot.as_str().to_string(),
            FakeAccount {
                name: default_account_name(slot.as_str()),
                token: token.to_string(),
            },
        );
        Ok(())
    }

    fn load_accounts(&mut self) -> Result<Vec<StoredAccount>, KeyringError> {
        let mut state = self.state.lock().unwrap();
        state.load_accounts_calls += 1;
        if let Some(failure) = state.load_failure {
            return Err(failure);
        }
        let mut accounts: Vec<StoredAccount> = state
            .accounts
            .iter()
            .map(|(slot, account)| StoredAccount {
                slot: slot.clone(),
                name: account.name.clone(),
                token: Some(Zeroizing::new(account.token.clone())),
            })
            .collect();
        for slot in Slot::ALL {
            let id = slot.as_str();
            if !accounts.iter().any(|account| account.slot == id) {
                accounts.push(StoredAccount {
                    slot: id.to_string(),
                    name: default_account_name(id),
                    token: None,
                });
            }
        }
        accounts.sort_by(|left, right| {
            let rank = |slot: &str| match slot {
                "A" => 0,
                "B" => 1,
                _ => 2,
            };
            (rank(&left.slot), &left.slot).cmp(&(rank(&right.slot), &right.slot))
        });
        Ok(accounts)
    }

    fn create_account(&mut self, name: &str, token: &str) -> Result<String, KeyringError> {
        let mut state = self.state.lock().unwrap();
        state
            .create_attempts
            .push((name.to_string(), token.to_string()));
        if let Some(failure) = state.save_failure {
            return Err(failure);
        }
        let mut index = state.accounts.len();
        let slot = loop {
            let candidate = format!("u-{}", index);
            if !state.accounts.contains_key(&candidate) {
                break candidate;
            }
            index += 1;
        };
        state.accounts.insert(
            slot.clone(),
            FakeAccount {
                name: name.to_string(),
                token: token.to_string(),
            },
        );
        Ok(slot)
    }

    fn update_account_token(
        &mut self,
        slot: &str,
        _expected_name: &str,
        _expected_token: Option<&str>,
        token: &str,
    ) -> Result<(), KeyringError> {
        let mut state = self.state.lock().unwrap();
        state
            .update_attempts
            .push((slot.to_string(), token.to_string()));
        if let Some(failure) = state.save_failure {
            return Err(failure);
        }
        let Some(account) = state.accounts.get_mut(slot) else {
            return Err(KeyringError::Failed);
        };
        account.token = token.to_string();
        if let Some(slot) = Slot::parse(slot) {
            state.values.insert(slot, token.to_string());
        }
        Ok(())
    }

    fn rename_account(&mut self, slot: &str, name: &str) -> Result<(), KeyringError> {
        let mut state = self.state.lock().unwrap();
        state
            .rename_attempts
            .push((slot.to_string(), name.to_string()));
        if let Some(failure) = state.save_failure {
            return Err(failure);
        }
        let Some(account) = state.accounts.get_mut(slot) else {
            return Err(KeyringError::Failed);
        };
        account.name = name.to_string();
        Ok(())
    }
}

#[derive(Default)]
struct Gate {
    released: Mutex<bool>,
    signal: Condvar,
}

impl Gate {
    fn wait(&self) {
        let guard = self.released.lock().unwrap();
        let (_guard, _) = self
            .signal
            .wait_timeout_while(guard, Duration::from_secs(5), |released| !*released)
            .unwrap();
    }

    fn release(&self) {
        *self.released.lock().unwrap() = true;
        self.signal.notify_all();
    }
}

struct DispatchCall {
    token: String,
    selection: Vec<String>,
    usernames: BTreeMap<String, String>,
    thread: ThreadId,
}

#[derive(Default)]
struct FakeDispatchState {
    report: Option<FleetReport>,
    error: bool,
    gate: Option<Arc<Gate>>,
    returned: Option<Arc<AtomicBool>>,
    calls: Vec<DispatchCall>,
}

#[derive(Clone, Default)]
struct FakeDispatch {
    state: Arc<Mutex<FakeDispatchState>>,
}

impl FakeDispatch {
    fn new(report: FleetReport) -> Self {
        let dispatch = Self::default();
        dispatch.set_report(report);
        dispatch
    }

    fn set_report(&self, report: FleetReport) {
        self.state.lock().unwrap().report = Some(report);
    }

    fn set_error(&self, error: bool) {
        self.state.lock().unwrap().error = error;
    }

    fn set_gate(&self, gate: Option<Arc<Gate>>) {
        self.state.lock().unwrap().gate = gate;
    }

    fn set_returned(&self, returned: Option<Arc<AtomicBool>>) {
        self.state.lock().unwrap().returned = returned;
    }

    fn calls(&self) -> Vec<DispatchCall> {
        self.state
            .lock()
            .unwrap()
            .calls
            .iter()
            .map(|call| DispatchCall {
                token: call.token.clone(),
                selection: call.selection.clone(),
                usernames: call.usernames.clone(),
                thread: call.thread,
            })
            .collect()
    }

    fn call_count(&self) -> usize {
        self.state.lock().unwrap().calls.len()
    }
}

impl Dispatcher for FakeDispatch {
    fn dispatch(
        &self,
        token: &str,
        selection: &[String],
        usernames: Option<&Usernames>,
    ) -> Result<FleetReport, ()> {
        let (report, error, gate, returned) = {
            let mut state = self.state.lock().unwrap();
            state.calls.push(DispatchCall {
                token: token.to_string(),
                selection: selection.to_vec(),
                usernames: usernames.cloned().unwrap_or_default(),
                thread: std::thread::current().id(),
            });
            (
                state.report.clone(),
                state.error,
                state.gate.clone(),
                state.returned.clone(),
            )
        };
        if let Some(gate) = gate {
            gate.wait();
        }
        if let Some(returned) = returned {
            returned.store(true, Ordering::SeqCst);
        }
        if error {
            return Err(());
        }
        Ok(report.unwrap_or_else(empty_report))
    }
}

fn make_app(store: FakeStore, dispatch: Arc<FakeDispatch>) -> SwitcherApp {
    let dispatcher: Arc<dyn Dispatcher> = dispatch;
    SwitcherApp::with_store_and_dispatch(Box::new(store), dispatcher)
}

fn show_app(app: &SwitcherApp) {
    app.show();
    drain_events();
}

fn collect_label_texts(widget: &gtk::Widget, out: &mut Vec<String>) {
    if let Some(label) = widget.downcast_ref::<gtk::Label>() {
        out.push(label.text().to_string());
    }
    if let Some(container) = widget.downcast_ref::<gtk::Container>() {
        for child in container.children() {
            collect_label_texts(&child, out);
        }
    }
}

fn window_texts(app: &SwitcherApp) -> Vec<String> {
    let mut texts = Vec::new();
    collect_label_texts(app.window.upcast_ref::<gtk::Widget>(), &mut texts);
    if let Some(title) = app.window.title() {
        texts.push(title.to_string());
    }
    texts.push(app.token_entry.text().to_string());
    texts.push(app.feedback_label.text().to_string());
    texts.push(app.apply_hint.text().to_string());
    if let Some(dialog) = app.confirm_dialog() {
        collect_label_texts(dialog.upcast_ref::<gtk::Widget>(), &mut texts);
    }
    texts
}

fn account_list_widget(app: &SwitcherApp) -> gtk::ListBox {
    app.account_list
        .clone()
        .upcast::<gtk::Widget>()
        .downcast::<gtk::ListBox>()
        .ok()
        .expect("account list must be a native single-choice ListBox")
}

fn account_rows(app: &SwitcherApp) -> Vec<gtk::ListBoxRow> {
    app.account_list
        .children()
        .into_iter()
        .filter_map(|child| child.downcast::<gtk::ListBoxRow>().ok())
        .collect()
}

fn row_labels(row: &gtk::ListBoxRow) -> Vec<String> {
    let mut labels = Vec::new();
    collect_label_texts(row.upcast_ref::<gtk::Widget>(), &mut labels);
    labels
}

fn account_row_for(app: &SwitcherApp, slot: &str) -> Option<gtk::ListBoxRow> {
    let name = app.account_name_for(slot)?;
    account_rows(app).into_iter().find(|row| {
        let mut labels = Vec::new();
        collect_label_texts(row.upcast_ref::<gtk::Widget>(), &mut labels);
        labels.iter().any(|text| text == &name)
    })
}

fn select_account(app: &SwitcherApp, slot: &str) {
    let row =
        account_row_for(app, slot).unwrap_or_else(|| panic!("missing account row for slot {slot}"));
    account_list_widget(app).select_row(Some(&row));
    drain_events();
}

fn send_key(app: &SwitcherApp, keyval: gtk::gdk::keys::Key) {
    let mut event = gtk::gdk::Event::new(gtk::gdk::EventType::KeyPress);
    if let Some(key) = event.downcast_mut::<gtk::gdk::EventKey>() {
        let raw = key.as_mut();
        raw.keyval = *keyval;
        raw.state = 0;
        raw.send_event = 1;
    }
    assert!(app
        .account_list
        .emit_by_name::<bool>("key-press-event", &[&event]));
    drain_events();
}

fn assert_active_account(app: &SwitcherApp, slot: &str, name: &str) {
    assert_eq!(app.selected_account_slot(), slot);
    assert_eq!(app.selected_account_name().as_deref(), Some(name));
    let list = account_list_widget(app);
    let row = account_row_for(app, slot).expect("active account row");
    assert_eq!(list.selected_row().as_ref(), Some(&row));
    assert!(row_labels(&row).iter().any(|text| text == "Active"));
    assert!(window_text(app).contains(&format!("Active for Apply: \"{name}\"")));
}

fn window_text(app: &SwitcherApp) -> String {
    window_texts(app).join("\n")
}

fn client(status: Status, reason: Reason) -> ClientReport {
    ClientReport { status, reason }
}

fn updated_clients() -> Clients {
    let updated = client(Status::Updated, Reason::Updated);
    Clients {
        pi: updated.clone(),
        gentle_shell: updated.clone(),
        hermes: updated,
    }
}

fn skipped_clients(reason: Reason) -> Clients {
    let skipped = client(Status::Skipped, reason);
    Clients {
        pi: skipped.clone(),
        gentle_shell: skipped.clone(),
        hermes: skipped,
    }
}

fn device_result(
    id: DeviceId,
    result: FleetResult,
    reason: DeviceReason,
    transport: Transport,
    clients: Clients,
) -> DeviceResult {
    let device = id.device();
    DeviceResult {
        id,
        label: device.label,
        address: device.address,
        transport,
        ok: result == FleetResult::Updated,
        result,
        reason,
        clients,
    }
}

fn updated_device(id: DeviceId) -> DeviceResult {
    device_result(
        id,
        FleetResult::Updated,
        DeviceReason::Updated,
        if id == DeviceId::Legion {
            Transport::Local
        } else {
            Transport::Ssh
        },
        updated_clients(),
    )
}

fn make_report(result: FleetResult, devices: Vec<DeviceResult>) -> FleetReport {
    FleetReport {
        schema: FLEET_SCHEMA,
        ok: result == FleetResult::Updated,
        result,
        exit_code: result.exit_code(),
        devices,
    }
}

fn empty_report() -> FleetReport {
    make_report(FleetResult::InvalidInput, Vec::new())
}

#[test]
fn initial_window_shows_six_devices_empty_account_prompt_and_no_online_claims() {
    let (_tmp, _guard) = isolate_env();
    run_gtk(|| {
        let app = make_app(FakeStore::new(), Arc::new(FakeDispatch::default()));
        let _window_guard = WindowGuard(app.window.clone());
        show_app(&app);

        assert_eq!(app.window.title().as_deref(), Some(WINDOW_TITLE));
        let ids: Vec<DeviceId> = app.device_checks.keys().copied().collect();
        assert_eq!(ids, ALL_IDS);
        let labels: Vec<String> = app
            .device_checks
            .values()
            .map(|check| check.label().unwrap_or_default().to_string())
            .collect();
        assert_eq!(
            labels,
            [
                "Hexatron — 192.168.1.31",
                "Windows — 192.168.1.42",
                "Mac mini — 192.168.1.17",
                "Legion — 192.168.1.149 (local controller)",
                "Windows (.77) — 192.168.1.77",
                "MacBook Neo — 192.168.1.97",
            ]
        );
        let joined_labels = labels.join("\n");
        assert!(!joined_labels.contains("Unnamed machine"));
        assert!(!joined_labels.contains("192.168.1.60"));
        assert_eq!(joined_labels.matches("192.168.1.77").count(), 1);
        assert_eq!(joined_labels.matches("192.168.1.97").count(), 1);

        let text = window_text(&app);
        assert!(!text.contains(DESCRIPTION));
        assert!(!text.contains("aplicación"));
        assert!(!text.contains("Requiere confiar"));
        assert!(text.contains("over SSH"));
        assert!(text.contains("Legion"));
        assert!(!text.contains("online"));
        assert!(!text.contains("offline"));
        assert!(!text.contains("sk-fake"));

        assert!(!gtk::prelude::EntryExt::is_visible(&app.token_entry));
        assert_eq!(app.token_entry.input_purpose(), gtk::InputPurpose::Password);
        assert!(app.account_slots().is_empty());
        assert!(app.account_names().is_empty());
        assert!(account_rows(&app).is_empty());
        assert!(app.account_state_label("A").is_none());
        assert!(app.account_state_label("B").is_none());
        assert_eq!(app.selected_account_slot(), "");
        assert_eq!(app.selected_account_name(), None);
        let empty_text = window_text(&app);
        assert!(empty_text.contains("No saved accounts yet"));
        assert!(empty_text.contains("Add account"));
        assert!(!empty_text.contains("Slot A"));
        assert!(!empty_text.contains("Slot B"));
        assert!(empty_text.contains("Active for Apply: none"));
        assert!(app.add_button.is_sensitive());
        assert!(!app.rename_button.is_sensitive());
        assert!(!app.update_button.is_sensitive());
        assert_eq!(app.apply_button.label().as_deref(), Some("Apply…"));
        assert!(!app.apply_button.is_sensitive());
        assert!(app
            .apply_hint
            .text()
            .contains("Select at least one device."));
        for check in app.device_checks.values() {
            assert!(!check.is_active());
        }
        assert!(!app.select_all_check.is_active());

        let mut widgets: Vec<gtk::Widget> = vec![
            app.new_name_entry.clone().upcast(),
            app.token_entry.clone().upcast(),
            app.add_button.clone().upcast(),
            app.update_button.clone().upcast(),
            app.rename_entry.clone().upcast(),
            app.rename_button.clone().upcast(),
            app.apply_button.clone().upcast(),
            app.select_all_check.clone().upcast(),
            app.retry_button.clone().upcast(),
        ];
        widgets.extend(
            app.device_checks
                .values()
                .map(|widget| widget.clone().upcast::<gtk::Widget>()),
        );
        widgets.extend(
            app.username_entries
                .values()
                .map(|widget| widget.clone().upcast::<gtk::Widget>()),
        );
        widgets.extend(
            account_rows(&app)
                .into_iter()
                .map(|row| row.upcast::<gtk::Widget>()),
        );
        for widget in widgets {
            let accessible = widget.accessible().expect("accessible object");
            assert!(!accessible.name().unwrap_or_default().is_empty());
        }
        assert_eq!(app.username_entries.len(), 6);
        app.apply_button.clicked();
        drain_events();
        assert!(app.confirm_dialog().is_none());
    });
}

#[test]
fn save_validates_masks_clears_and_replaces_slots_without_dispatch() {
    let (_tmp, _guard) = isolate_env();
    run_gtk(|| {
        let store = FakeStore::new();
        let dispatch = Arc::new(FakeDispatch::default());
        let app = make_app(store.clone(), dispatch.clone());
        let _window_guard = WindowGuard(app.window.clone());
        show_app(&app);

        let token_a = TOKENS[0].1;
        let token_b = TOKENS[1].1;
        app.new_name_entry.set_text("Primary");
        app.token_entry.set_text(token_a);
        app.add_button.clicked();
        drain_events();
        let primary_slot = app.selected_account_slot();
        assert_eq!(
            store.create_attempts(),
            vec![("Primary".to_string(), token_a.to_string())]
        );
        assert_eq!(
            store.account_entry(&primary_slot),
            Some(("Primary".to_string(), token_a.to_string()))
        );
        assert_eq!(app.token_entry.text().as_str(), "");
        assert_eq!(app.new_name_entry.text().as_str(), "");
        assert_eq!(
            app.account_state_label(&primary_slot)
                .unwrap()
                .text()
                .as_str(),
            "Saved in keyring"
        );
        let feedback = app.feedback_label.text();
        assert!(feedback.contains("Primary"));
        assert!(feedback.contains("saved in the keyring"));
        assert!(feedback.contains("not been applied"));
        assert!(!window_text(&app).contains(token_a));

        let replacement = "sk-fake-slot-A2";
        app.token_entry.set_text(replacement);
        app.update_button.clicked();
        drain_events();
        assert_eq!(
            store.update_attempts(),
            vec![(primary_slot.clone(), replacement.to_string())]
        );
        assert_eq!(
            store.account_entry(&primary_slot),
            Some(("Primary".to_string(), replacement.to_string()))
        );
        assert_eq!(app.token_entry.text().as_str(), "");
        assert!(!window_text(&app).contains(replacement));

        app.new_name_entry.set_text("Backup");
        app.token_entry.set_text(token_b);
        app.add_button.clicked();
        drain_events();
        let backup_slot = app
            .account_slots()
            .into_iter()
            .find(|slot| app.account_name_for(slot).as_deref() == Some("Backup"))
            .expect("backup slot");
        assert_ne!(backup_slot, primary_slot);
        assert_eq!(
            store.account_entry(&backup_slot),
            Some(("Backup".to_string(), token_b.to_string()))
        );
        assert_eq!(app.selected_account_slot(), primary_slot);
        assert_active_account(&app, &primary_slot, "Primary");
        assert_eq!(app.token_entry.text().as_str(), "");
        assert_eq!(app.new_name_entry.text().as_str(), "");
        assert!(app
            .account_state_label(&backup_slot)
            .unwrap()
            .text()
            .contains("Saved"));
        assert!(dispatch.calls().is_empty());

        let attempts_before = store.total_write_attempts();
        for bad in [
            "".to_string(),
            "bad token".to_string(),
            format!("sk-{}", "a".repeat(513)),
            "sk-ñ".to_string(),
        ] {
            app.token_entry.set_text(&bad);
            app.update_button.clicked();
            drain_events();
            assert_eq!(store.total_write_attempts(), attempts_before, "bad={bad:?}");
            assert_eq!(app.token_entry.text().as_str(), "");
            assert!(app.feedback_label.text().contains("not saved"));
            if !bad.is_empty() {
                assert!(!window_text(&app).contains(&bad));
            }
        }

        drop(_window_guard);
        let app2 = make_app(store.clone(), Arc::new(FakeDispatch::default()));
        let _window_guard2 = WindowGuard(app2.window.clone());
        show_app(&app2);
        let names = app2.account_names();
        assert_eq!(names, vec!["Primary", "Backup"]);
        assert_eq!(app2.account_slots().len(), 2);
        assert_eq!(app2.selected_account_name().as_deref(), Some("Primary"));
        assert!(app2
            .account_state_label(&primary_slot)
            .unwrap()
            .text()
            .contains("Saved"));
        assert!(app2
            .account_state_label(&backup_slot)
            .unwrap()
            .text()
            .contains("Saved"));
        let joined2 = window_text(&app2);
        for secret in [token_a, replacement, token_b] {
            assert!(!joined2.contains(secret));
        }
    });
}

#[derive(Clone)]
struct FakeBackendEntry {
    label: String,
    secret: String,
}

struct FakeBackendState {
    entries: BTreeMap<(String, String), FakeBackendEntry>,
    find_calls: Vec<Vec<(String, String)>>,
    list_calls: Vec<Vec<(String, String)>>,
    store_calls: Vec<(String, Vec<(String, String)>, String, bool)>,
    label_calls: Vec<(Vec<(String, String)>, String)>,
    find_override: Option<Vec<String>>,
    find_raw_override: Option<Vec<Vec<u8>>>,
    find_error: Option<KeyringError>,
    store_error: Option<KeyringError>,
    label_error: Option<KeyringError>,
}

#[derive(Clone)]
struct FakeBackend {
    state: Arc<Mutex<FakeBackendState>>,
}

impl FakeBackend {
    fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(FakeBackendState {
                entries: BTreeMap::new(),
                find_calls: Vec::new(),
                list_calls: Vec::new(),
                store_calls: Vec::new(),
                label_calls: Vec::new(),
                find_override: None,
                find_raw_override: None,
                find_error: None,
                store_error: None,
                label_error: None,
            })),
        }
    }

    fn insert_entry(&self, schema: &str, slot: &str, label: &str, secret: &str) {
        self.state.lock().unwrap().entries.insert(
            (schema.to_string(), slot.to_string()),
            FakeBackendEntry {
                label: label.to_string(),
                secret: secret.to_string(),
            },
        );
    }

    fn with_entry(slot: Slot, secret: &str) -> Self {
        let backend = Self::new();
        backend.insert_entry(SECRET_SCHEMA_NAME, slot.as_str(), slot.label(), secret);
        backend
    }

    fn set_find_override(&self, values: Option<Vec<String>>) {
        self.state.lock().unwrap().find_override = values;
    }

    fn set_find_raw_override(&self, values: Option<Vec<Vec<u8>>>) {
        self.state.lock().unwrap().find_raw_override = values;
    }

    fn set_find_error(&self, error: Option<KeyringError>) {
        self.state.lock().unwrap().find_error = error;
    }

    fn set_store_error(&self, error: Option<KeyringError>) {
        self.state.lock().unwrap().store_error = error;
    }

    fn set_label_error(&self, error: Option<KeyringError>) {
        self.state.lock().unwrap().label_error = error;
    }

    fn find_calls(&self) -> Vec<Vec<(String, String)>> {
        self.state.lock().unwrap().find_calls.clone()
    }

    fn list_calls(&self) -> Vec<Vec<(String, String)>> {
        self.state.lock().unwrap().list_calls.clone()
    }

    fn store_calls(&self) -> Vec<(String, Vec<(String, String)>, String, bool)> {
        self.state.lock().unwrap().store_calls.clone()
    }

    fn label_calls(&self) -> Vec<(Vec<(String, String)>, String)> {
        self.state.lock().unwrap().label_calls.clone()
    }

    fn entries(&self) -> BTreeMap<(String, String), String> {
        self.state
            .lock()
            .unwrap()
            .entries
            .iter()
            .map(|(key, entry)| (key.clone(), entry.secret.clone()))
            .collect()
    }

    fn label_of(&self, schema: &str, slot: &str) -> Option<String> {
        self.state
            .lock()
            .unwrap()
            .entries
            .get(&(schema.to_string(), slot.to_string()))
            .map(|entry| entry.label.clone())
    }

    fn secret(&self, slot: &str) -> Option<String> {
        let key = (SECRET_SCHEMA_NAME.to_string(), slot.to_string());
        let entries = &self.state.lock().unwrap().entries;
        entries.get(&key).map(|e| e.secret.clone())
    }
}

impl KeyringBackend for FakeBackend {
    fn find_secrets(
        &mut self,
        attributes: &[(&'static str, &str)],
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, KeyringError> {
        let mut state = self.state.lock().unwrap();
        let pairs: Vec<(String, String)> = attributes
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect();
        state.find_calls.push(pairs.clone());
        if let Some(error) = state.find_error {
            return Err(error);
        }
        if let Some(values) = &state.find_raw_override {
            return Ok(values
                .iter()
                .map(|value| Zeroizing::new(value.clone()))
                .collect());
        }
        if let Some(values) = &state.find_override {
            return Ok(values
                .iter()
                .map(|value| Zeroizing::new(value.as_bytes().to_vec()))
                .collect());
        }
        let schema = pairs
            .iter()
            .find(|(key, _)| key == "xdg:schema")
            .map(|(_, value)| value.clone());
        let slot = pairs
            .iter()
            .find(|(key, _)| key == "slot")
            .map(|(_, value)| value.clone());
        Ok(match (schema, slot) {
            (Some(schema), Some(slot)) => state
                .entries
                .get(&(schema, slot))
                .map(|entry| vec![Zeroizing::new(entry.secret.as_bytes().to_vec())])
                .unwrap_or_default(),
            _ => Vec::new(),
        })
    }

    fn store_secret(
        &mut self,
        label: &str,
        attributes: &[(&'static str, &str)],
        secret: &[u8],
        replace: bool,
    ) -> Result<(), KeyringError> {
        let mut state = self.state.lock().unwrap();
        let pairs: Vec<(String, String)> = attributes
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect();
        let secret_text = String::from_utf8(secret.to_vec()).unwrap();
        state.store_calls.push((
            label.to_string(),
            pairs.clone(),
            secret_text.clone(),
            replace,
        ));
        if let Some(error) = state.store_error {
            return Err(error);
        }
        let schema = pairs
            .iter()
            .find(|(key, _)| key == "xdg:schema")
            .map(|(_, value)| value.clone())
            .unwrap_or_default();
        let slot = pairs
            .iter()
            .find(|(key, _)| key == "slot")
            .map(|(_, value)| value.clone())
            .unwrap_or_default();
        let key = (schema, slot);
        if !replace && state.entries.contains_key(&key) {
            return Err(KeyringError::Failed);
        }
        state.entries.insert(
            key,
            FakeBackendEntry {
                label: label.to_string(),
                secret: secret_text,
            },
        );
        Ok(())
    }

    fn list_items(
        &mut self,
        attributes: &[(&'static str, &str)],
    ) -> Result<Vec<KeyringItem>, KeyringError> {
        let mut state = self.state.lock().unwrap();
        let pairs: Vec<(String, String)> = attributes
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect();
        state.list_calls.push(pairs.clone());
        if let Some(error) = state.find_error {
            return Err(error);
        }
        let mut items = Vec::new();
        for ((schema, slot), entry) in &state.entries {
            let entry_attrs = vec![
                ("xdg:schema".to_string(), schema.clone()),
                ("slot".to_string(), slot.clone()),
            ];
            let matches = pairs
                .iter()
                .all(|(key, value)| entry_attrs.iter().any(|(k, v)| k == key && v == value));
            if matches {
                items.push(KeyringItem {
                    label: entry.label.clone(),
                    attributes: entry_attrs,
                    secret: Zeroizing::new(entry.secret.as_bytes().to_vec()),
                });
            }
        }
        Ok(items)
    }

    fn set_label(
        &mut self,
        attributes: &[(&'static str, &str)],
        label: &str,
    ) -> Result<(), KeyringError> {
        let mut state = self.state.lock().unwrap();
        let pairs: Vec<(String, String)> = attributes
            .iter()
            .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
            .collect();
        state.label_calls.push((pairs.clone(), label.to_string()));
        if let Some(error) = state.label_error {
            return Err(error);
        }
        let schema = pairs
            .iter()
            .find(|(key, _)| key == "xdg:schema")
            .map(|(_, value)| value.clone())
            .unwrap_or_default();
        let slot = pairs
            .iter()
            .find(|(key, _)| key == "slot")
            .map(|(_, value)| value.clone())
            .unwrap_or_default();
        let Some(entry) = state.entries.get_mut(&(schema, slot)) else {
            return Err(KeyringError::Failed);
        };
        entry.label = label.to_string();
        Ok(())
    }
}

fn backend_attrs(slot: Slot) -> Vec<(String, String)> {
    slot_attributes(slot)
        .into_iter()
        .map(|(key, value)| (key.to_string(), value.to_string()))
        .collect()
}

#[test]
fn keyring_store_uses_schema_attributes_and_label_replaces_and_rejects_ambiguity() {
    let (_tmp, _guard) = isolate_env();
    let backend = FakeBackend::new();
    let mut store = SecretServiceStore::with_backend(backend.clone());

    let expected_attrs_a = backend_attrs(Slot::A);
    let expected_attrs_b = backend_attrs(Slot::B);
    assert_eq!(
        expected_attrs_a,
        vec![
            ("xdg:schema".to_string(), SECRET_SCHEMA_NAME.to_string()),
            ("slot".to_string(), "A".to_string()),
        ]
    );
    assert_ne!(expected_attrs_a, expected_attrs_b);

    assert_eq!(store.load(Slot::A).unwrap(), None);
    assert_eq!(backend.find_calls()[0], expected_attrs_a);

    store.save(Slot::A, TOKENS[0].1).unwrap();
    let calls = backend.store_calls();
    assert_eq!(calls[0].0, "OpenCode Go token slot A");
    assert_eq!(calls[0].1, expected_attrs_a);
    assert_eq!(calls[0].2, TOKENS[0].1);
    assert!(calls[0].3, "must replace matching item");
    assert_eq!(
        store.load(Slot::A).unwrap().as_deref().map(String::as_str),
        Some(TOKENS[0].1)
    );
    assert_eq!(store.load(Slot::B).unwrap(), None);

    store.save(Slot::B, TOKENS[1].1).unwrap();
    let calls = backend.store_calls();
    assert_eq!(calls[1].0, "OpenCode Go token slot B");
    assert_eq!(calls[1].1, expected_attrs_b);
    assert_eq!(
        store.load(Slot::A).unwrap().as_deref().map(String::as_str),
        Some(TOKENS[0].1)
    );
    assert_eq!(
        store.load(Slot::B).unwrap().as_deref().map(String::as_str),
        Some(TOKENS[1].1)
    );

    store.save(Slot::A, "sk-replacement-A").unwrap();
    assert_eq!(
        store.load(Slot::A).unwrap().as_deref().map(String::as_str),
        Some("sk-replacement-A")
    );
    assert_eq!(backend.entries().len(), 2);
    assert_eq!(
        store.load(Slot::B).unwrap().as_deref().map(String::as_str),
        Some(TOKENS[1].1)
    );

    backend.set_find_override(Some(vec![
        "sk-first-private".to_string(),
        "sk-second-private".to_string(),
    ]));
    assert_eq!(store.load(Slot::A), Err(KeyringError::Failed));
    let calls_before = backend.store_calls().len();
    assert_eq!(
        store.save(Slot::A, "sk-third-private"),
        Err(KeyringError::Failed)
    );
    assert_eq!(backend.store_calls().len(), calls_before);
    backend.set_find_override(None);

    let attempts_before = backend.store_calls().len();
    assert_eq!(store.save(Slot::A, "bad token"), Err(KeyringError::Failed));
    assert_eq!(backend.store_calls().len(), attempts_before);

    backend.set_store_error(Some(KeyringError::Locked));
    assert_eq!(store.save(Slot::A, TOKENS[0].1), Err(KeyringError::Locked));
    backend.set_store_error(None);

    backend.set_find_error(Some(KeyringError::Unavailable));
    assert_eq!(store.load(Slot::A), Err(KeyringError::Unavailable));
    assert_eq!(store.load(Slot::B), Err(KeyringError::Unavailable));
    backend.set_find_error(None);

    for error in [
        KeyringError::Locked,
        KeyringError::Unavailable,
        KeyringError::Failed,
    ] {
        let message = error.to_string();
        assert!(!message.contains("sk-"));
        assert!(!message.contains(TOKENS[0].1));
    }
}

fn scroll_ancestor(widget: &gtk::Widget) -> Option<gtk::ScrolledWindow> {
    let mut parent = widget.parent();
    while let Some(current) = parent {
        if current.is::<gtk::Window>() {
            break;
        }
        if let Some(scrolled) = current.downcast_ref::<gtk::ScrolledWindow>() {
            return Some(scrolled.clone());
        }
        parent = current.parent();
    }
    None
}

#[test]
fn primary_apply_footer_is_visible_focusable_and_outside_the_scroller() {
    let (_tmp, _guard) = isolate_env();
    run_gtk(|| {
        let store = FakeStore::with_values(&[(Slot::A, TOKENS[0].1)]);
        let dispatch = Arc::new(FakeDispatch::new(make_report(
            FleetResult::Updated,
            Vec::new(),
        )));
        let app = make_app(store, dispatch);
        let _window_guard = WindowGuard(app.window.clone());
        app.select_all_check.clicked();
        drain_events();
        show_app(&app);
        pump_until(
            || {
                app.window.is_realized()
                    && app.apply_button.is_realized()
                    && app.apply_button.allocation().height() > 0
            },
            "realized initial layout",
        );
        assert_eq!(app.window.size(), (1040, 700));
        let content = app.window.child().expect("content child");
        let visible_width = content.allocation().width();
        let visible_height = content.allocation().height();
        let (x, y) = app
            .apply_button
            .translate_coordinates(&content, 0, 0)
            .expect("button coordinates");
        let allocation = app.apply_button.allocation();
        assert!(x >= 0);
        assert!(y >= 0);
        assert!(y + allocation.height() <= visible_height);
        assert!(x + allocation.width() <= visible_width);

        assert!(scroll_ancestor(app.apply_button.upcast_ref::<gtk::Widget>()).is_none());
        assert!(scroll_ancestor(app.apply_hint.upcast_ref::<gtk::Widget>()).is_none());
        assert!(scroll_ancestor(app.feedback_label.upcast_ref::<gtk::Widget>()).is_none());
        let scroller =
            scroll_ancestor(app.device_checks[&DeviceId::Unnamed].upcast_ref::<gtk::Widget>())
                .expect("device controls inside scroller");
        assert_eq!(
            scroll_ancestor(app.results_grid.upcast_ref::<gtk::Widget>()),
            Some(scroller.clone())
        );
        for check in app.device_checks.values() {
            assert_eq!(
                scroll_ancestor(check.upcast_ref::<gtk::Widget>()),
                Some(scroller.clone())
            );
        }
        assert_eq!(
            scroller.policy(),
            (gtk::PolicyType::Automatic, gtk::PolicyType::Automatic)
        );
        assert!(app.apply_button.can_focus());
        assert!(app.apply_button.is_sensitive());
        let classes = app.apply_button.style_context().list_classes();
        assert!(classes
            .iter()
            .any(|class| class.as_str() == "suggested-action"));
        app.apply_button.grab_focus();
        drain_events();
        assert_eq!(
            app.window.focused_widget().as_ref(),
            Some(app.apply_button.upcast_ref::<gtk::Widget>())
        );
        let accessible = app.apply_button.accessible().expect("accessible");
        assert!(accessible.name().unwrap_or_default().contains("Apply"));
    });
}

#[test]
fn locked_unavailable_invalid_and_save_failures_are_safe_and_recoverable() {
    let (_tmp, _guard) = isolate_env();
    run_gtk(|| {
        let store = FakeStore::with_values(&[(Slot::A, TOKENS[0].1)]);
        store.set_load_failure(Some(KeyringError::Locked));
        let app = make_app(store.clone(), Arc::new(FakeDispatch::default()));
        let _window_guard = WindowGuard(app.window.clone());
        show_app(&app);
        let message = app.keyring_message.text().to_string();
        assert!(message.contains("locked"));
        assert!(message.contains("Retry"));
        assert!(gtk::prelude::WidgetExt::is_visible(&app.keyring_message));
        assert!(gtk::prelude::WidgetExt::is_visible(&app.retry_button));
        assert!(!app.add_button.is_sensitive());
        assert!(!app.update_button.is_sensitive());
        assert!(!app.rename_button.is_sensitive());
        assert!(!app.token_entry.is_sensitive());
        assert!(!app.apply_button.is_sensitive());
        assert!(!window_text(&app).contains(TOKENS[0].1));
        assert!(app.account_slots().is_empty());
        assert!(account_rows(&app).is_empty());
        assert!(app.account_state_label("A").is_none());
        assert_eq!(app.selected_account_slot(), "");
        assert_eq!(app.selected_account_name(), None);
        assert_eq!(app.apply_button.label().as_deref(), Some("Apply…"));
        assert!(!window_text(&app).contains("Slot A"));
        assert!(!window_text(&app).contains("No saved accounts yet"));
        assert_eq!(store.load_accounts_calls(), 1);

        store.set_load_failure(None);
        app.retry_button.clicked();
        drain_events();
        assert_eq!(app.account_slots(), vec!["A"]);
        assert_eq!(app.account_names(), vec!["Slot A"]);
        assert_eq!(
            app.account_state_label("A").unwrap().text().as_str(),
            "Saved in keyring"
        );
        assert!(app.account_state_label("B").is_none());
        assert_eq!(app.selected_account_slot(), "A");
        assert!(!gtk::prelude::WidgetExt::is_visible(&app.keyring_message));
        assert!(!gtk::prelude::WidgetExt::is_visible(&app.retry_button));
        assert!(app.add_button.is_sensitive());
        assert!(app.token_entry.is_sensitive());
        drop(_window_guard);

        let private_store = FakeStore::new();
        private_store.set_load_failure(Some(KeyringError::Unavailable));
        let app2 = make_app(private_store, Arc::new(FakeDispatch::default()));
        let _window_guard2 = WindowGuard(app2.window.clone());
        show_app(&app2);
        let text2 = window_text(&app2);
        for fragment in ["private", "/home/secret", TOKENS[0].1, "RuntimeError"] {
            assert!(!text2.contains(fragment));
        }
        assert!(app2.account_slots().is_empty());
        assert!(account_rows(&app2).is_empty());
        assert!(app2.selected_account_name().is_none());
        assert!(!text2.contains("Slot A"));
        assert!(app2
            .keyring_message
            .text()
            .to_lowercase()
            .contains("unavailable"));
        assert!(gtk::prelude::WidgetExt::is_visible(&app2.retry_button));
        drop(_window_guard2);

        let failed_store = FakeStore::new();
        failed_store.set_load_failure(Some(KeyringError::Failed));
        let app_failed = make_app(failed_store, Arc::new(FakeDispatch::default()));
        let _window_guard_failed = WindowGuard(app_failed.window.clone());
        show_app(&app_failed);
        assert!(app_failed.keyring_message.text().contains("failed"));
        assert!(!window_text(&app_failed).contains("private"));
        assert!(app_failed.account_slots().is_empty());
        assert!(app_failed.selected_account_name().is_none());
        drop(_window_guard_failed);

        let bad_store = FakeStore::new();
        bad_store.insert_account("A", "Slot A", "not a valid token private");
        let app3 = make_app(bad_store, Arc::new(FakeDispatch::default()));
        let _window_guard3 = WindowGuard(app3.window.clone());
        show_app(&app3);
        assert_eq!(
            app3.account_state_label("A").unwrap().text().as_str(),
            "Invalid stored value"
        );
        assert!(app3
            .feedback_label
            .text()
            .to_lowercase()
            .contains("invalid"));
        assert!(!window_text(&app3).contains("not a valid token private"));
        assert!(app3.add_button.is_sensitive());
        assert!(app3.update_button.is_sensitive());
        app3.select_all_check.clicked();
        drain_events();
        assert!(!app3.apply_button.is_sensitive());
        assert!(app3
            .apply_hint
            .text()
            .contains("Replace the invalid stored value"));
        app3.apply_button.clicked();
        drain_events();
        assert!(app3.confirm_dialog().is_none());
        app3.token_entry.set_text("sk-fake-repaired");
        app3.update_button.clicked();
        drain_events();
        assert_eq!(
            app3.account_state_label("A").unwrap().text().as_str(),
            "Saved in keyring"
        );
        assert!(app3.apply_button.is_sensitive());
        assert!(!window_text(&app3).contains("not a valid token private"));
        drop(_window_guard3);

        let fail_store = FakeStore::new();
        fail_store.set_save_failure(Some(KeyringError::Failed));
        let app4 = make_app(fail_store.clone(), Arc::new(FakeDispatch::default()));
        let _window_guard4 = WindowGuard(app4.window.clone());
        show_app(&app4);
        app4.new_name_entry.set_text("Backup");
        app4.token_entry.set_text(TOKENS[1].1);
        app4.add_button.clicked();
        drain_events();
        assert_eq!(
            fail_store.create_attempts(),
            vec![("Backup".to_string(), TOKENS[1].1.to_string())]
        );
        assert!(fail_store.account_entry("A").is_none());
        assert!(fail_store.account_entry("B").is_none());
        assert!(app4.account_slots().is_empty());
        assert!(account_rows(&app4).is_empty());
        assert_eq!(app4.selected_account_slot(), "");
        assert!(app4.account_state_label("A").is_none());
        assert_eq!(app4.token_entry.text().as_str(), "");
        let joined = window_text(&app4);
        assert!(!joined.contains(TOKENS[1].1));
        assert!(!joined.contains("private"));
        assert!(!joined.contains("RuntimeError"));
        assert!(!joined.contains("Slot A"));
        assert!(app4.feedback_label.text().contains("not saved"));
        fail_store.set_save_failure(None);
        app4.new_name_entry.set_text("Backup");
        app4.token_entry.set_text(TOKENS[1].1);
        app4.add_button.clicked();
        drain_events();
        let backup_slot = app4.selected_account_slot();
        assert_eq!(
            fail_store.account_entry(&backup_slot).map(|entry| entry.1),
            Some(TOKENS[1].1.to_string())
        );
        assert_active_account(&app4, &backup_slot, "Backup");
        assert_eq!(
            app4.account_state_label(&backup_slot)
                .unwrap()
                .text()
                .as_str(),
            "Saved in keyring"
        );
    });
}

#[test]
fn confirm_dialog_cancels_confirms_and_rejects_snapshot_changes() {
    let (_tmp, _guard) = isolate_env();
    run_gtk(|| {
        let store = FakeStore::with_values(&[(Slot::A, TOKENS[0].1), (Slot::B, TOKENS[1].1)]);
        let report = make_report(
            FleetResult::Updated,
            vec![
                updated_device(DeviceId::Hexatron),
                updated_device(DeviceId::Windows),
            ],
        );
        let dispatch = Arc::new(FakeDispatch::new(report));
        let app = make_app(store, dispatch.clone());
        let _window_guard = WindowGuard(app.window.clone());
        show_app(&app);
        app.device_checks[&DeviceId::Hexatron].set_active(true);
        app.device_checks[&DeviceId::Windows].set_active(true);
        app.username_entries[&DeviceId::Windows].set_text("alice");
        app.username_entries[&DeviceId::MacMini].set_text("bob");
        drain_events();
        assert!(app.apply_button.is_sensitive());
        assert!(app
            .apply_hint
            .text()
            .contains("Ready to apply \"Slot A\" to 2 selected device(s)"));
        assert_eq!(dispatch.call_count(), 0);

        app.apply_button.clicked();
        drain_events();
        let dialog = app.confirm_dialog().expect("confirmation dialog");
        assert!(gtk::prelude::WidgetExt::is_visible(&dialog));
        assert_eq!(dispatch.call_count(), 0);
        let mut texts = Vec::new();
        collect_label_texts(dialog.upcast_ref::<gtk::Widget>(), &mut texts);
        let joined = texts.join("\n");
        assert!(joined.contains("Slot A"));
        assert!(joined.contains("Hexatron — 192.168.1.31"));
        assert!(joined.contains("Windows — 192.168.1.42"));
        assert!(joined.contains("alice"));
        assert!(!joined.contains("bob"));
        assert!(texts.contains(&DESCRIPTION.to_string()));
        assert!(joined.contains("over SSH"));
        assert!(!joined.contains(TOKENS[0].1));
        assert!(!joined.contains(TOKENS[1].1));

        app.apply_button.clicked();
        drain_events();
        assert_eq!(app.confirm_dialog(), Some(dialog.clone()));
        assert_eq!(dispatch.call_count(), 0);
        dialog.response(gtk::ResponseType::Cancel);
        drain_events();
        assert!(app.confirm_dialog().is_none());
        assert_eq!(dispatch.call_count(), 0);
        assert!(app
            .feedback_label
            .text()
            .to_lowercase()
            .contains("cancelled"));
        assert!(app.result_summary.text().contains("No results yet"));

        app.apply_button.clicked();
        drain_events();
        let dialog = app.confirm_dialog().expect("confirmation dialog");
        dialog.response(gtk::ResponseType::Ok);
        pump_until(|| !app.running(), "dispatch completion");
        assert_eq!(dispatch.call_count(), 1);
        let call = &dispatch.calls()[0];
        assert_eq!(call.token, TOKENS[0].1);
        assert_eq!(call.selection, vec!["hexatron", "windows"]);
        assert_eq!(
            call.usernames.get("windows").map(String::as_str),
            Some("alice")
        );
        assert_eq!(call.usernames.len(), 1);
        assert_ne!(call.thread, std::thread::current().id());
        assert!(app.confirm_dialog().is_none());
        assert!(app.result_summary.text().contains("Complete"));
        assert!(!window_text(&app).contains(TOKENS[0].1));

        app.apply_button.clicked();
        drain_events();
        let _dialog = app.confirm_dialog().expect("confirmation dialog");
        app.device_checks[&DeviceId::MacMini].set_active(true);
        drain_events();
        assert_eq!(dispatch.call_count(), 1);
        _dialog.response(gtk::ResponseType::Ok);
        drain_events();
        assert_eq!(dispatch.call_count(), 1);
        assert!(app.confirm_dialog().is_none());
        assert!(app
            .feedback_label
            .text()
            .to_lowercase()
            .contains("cancelled"));

        app.apply_button.clicked();
        drain_events();
        let _dialog = app.confirm_dialog().expect("confirmation dialog");
        select_account(&app, "B");
        assert_active_account(&app, "B", "Slot B");
        _dialog.response(gtk::ResponseType::Ok);
        drain_events();
        assert_eq!(dispatch.call_count(), 1);
        assert!(app
            .feedback_label
            .text()
            .to_lowercase()
            .contains("cancelled"));
    });
}

#[test]
fn all_and_subset_selection_keep_separate_windows_usernames_and_no_phantom_slot() {
    let (_tmp, _guard) = isolate_env();
    run_gtk(|| {
        let store = FakeStore::with_values(&[(Slot::A, TOKENS[0].1), (Slot::B, TOKENS[1].1)]);
        let dispatch = Arc::new(FakeDispatch::new(make_report(
            FleetResult::Updated,
            ALL_IDS.iter().map(|id| updated_device(*id)).collect(),
        )));
        let app = make_app(store, dispatch.clone());
        let _window_guard = WindowGuard(app.window.clone());
        show_app(&app);
        app.select_all_check.clicked();
        drain_events();
        assert!(app.select_all_check.is_active());
        assert!(app.device_checks.values().all(|check| check.is_active()));
        assert!(app
            .apply_hint
            .text()
            .contains("Ready to apply \"Slot A\" to 6 selected device(s)"));
        app.username_entries[&DeviceId::Unnamed].set_text("carol");
        app.username_entries[&DeviceId::MacBookNeo].set_text("dave");
        app.apply_button.clicked();
        drain_events();
        let dialog = app.confirm_dialog().expect("dialog");
        let mut texts = Vec::new();
        collect_label_texts(dialog.upcast_ref::<gtk::Widget>(), &mut texts);
        let joined = texts.join("\n");
        assert!(joined.contains("Selected targets (6):"));
        for target in [
            "Hexatron — 192.168.1.31",
            "Windows — 192.168.1.42",
            "Mac mini — 192.168.1.17",
            "Legion — 192.168.1.149",
            "Windows (.77) — 192.168.1.77",
            "MacBook Neo — 192.168.1.97",
        ] {
            assert!(joined.contains(target), "missing {target}");
        }
        assert!(!joined.contains("192.168.1.60"));
        assert!(joined.contains("SSH username: carol"));
        assert!(joined.contains("SSH username: dave"));
        assert!(joined.contains("local controller"));
        dialog.response(gtk::ResponseType::Ok);
        pump_until(|| !app.running(), "full inventory dispatch");
        let calls = dispatch.calls();
        let last = calls.last().expect("call");
        assert_eq!(
            last.selection,
            vec![
                "hexatron",
                "windows",
                "mac-mini",
                "legion",
                "unnamed",
                "macbook-neo"
            ]
        );
        assert_eq!(
            last.usernames.get("unnamed").map(String::as_str),
            Some("carol")
        );
        assert_eq!(
            last.usernames.get("macbook-neo").map(String::as_str),
            Some("dave")
        );
        assert_eq!(last.usernames.len(), 2);

        dispatch.set_report(make_report(
            FleetResult::Updated,
            vec![
                updated_device(DeviceId::Windows),
                updated_device(DeviceId::Unnamed),
            ],
        ));
        app.select_all_check.clicked();
        drain_events();
        assert!(app.device_checks.values().all(|check| !check.is_active()));
        app.device_checks[&DeviceId::Windows].set_active(true);
        app.device_checks[&DeviceId::Unnamed].set_active(true);
        app.username_entries[&DeviceId::Hexatron].set_text("unused");
        app.username_entries[&DeviceId::Windows].set_text("bob");
        drain_events();
        select_account(&app, "B");
        assert_active_account(&app, "B", "Slot B");
        app.apply_button.clicked();
        drain_events();
        let dialog = app.confirm_dialog().expect("dialog");
        let mut texts = Vec::new();
        collect_label_texts(dialog.upcast_ref::<gtk::Widget>(), &mut texts);
        let joined = texts.join("\n");
        assert!(joined.contains("Slot B"));
        assert!(joined.contains("Windows — 192.168.1.42"));
        assert!(joined.contains("Windows (.77) — 192.168.1.77"));
        assert!(!joined.contains("MacBook Neo"));
        assert!(!joined.contains("unused"));
        assert!(!joined.contains("dave"));
        dialog.response(gtk::ResponseType::Ok);
        pump_until(|| !app.running(), "subset dispatch");
        let calls = dispatch.calls();
        let last = calls.last().expect("call");
        assert_eq!(last.token, TOKENS[1].1);
        assert_eq!(last.selection, vec!["windows", "unnamed"]);
        assert_eq!(
            last.usernames.get("windows").map(String::as_str),
            Some("bob")
        );
        assert_eq!(
            last.usernames.get("unnamed").map(String::as_str),
            Some("carol")
        );
        assert_eq!(last.usernames.len(), 2);

        app.device_checks[&DeviceId::Hexatron].set_active(true);
        app.username_entries[&DeviceId::Hexatron].set_text("bad user!");
        drain_events();
        app.apply_button.clicked();
        drain_events();
        assert!(app.confirm_dialog().is_none());
        assert!(app.feedback_label.text().to_lowercase().contains("invalid"));
        assert_eq!(dispatch.call_count(), 2);
        drop(_window_guard);

        let single_dispatch = Arc::new(FakeDispatch::default());
        let single_app = make_app(
            FakeStore::with_values(&[(Slot::A, TOKENS[0].1)]),
            single_dispatch.clone(),
        );
        let _single_guard = WindowGuard(single_app.window.clone());
        show_app(&single_app);
        assert_eq!(single_app.account_slots(), vec!["A"]);
        assert!(account_row_for(&single_app, "B").is_none());
        assert_active_account(&single_app, "A", "Slot A");
        single_app.select_all_check.clicked();
        drain_events();
        assert!(single_app.apply_button.is_sensitive());
        single_app.select_all_check.clicked();
        drain_events();
        assert!(!single_app.apply_button.is_sensitive());
        assert!(single_app
            .apply_hint
            .text()
            .contains("Select at least one device."));
        single_app.apply_button.clicked();
        drain_events();
        assert!(single_app.confirm_dialog().is_none());
        assert_eq!(single_dispatch.call_count(), 0);
    });
}

fn grid_text(grid: &gtk::Grid, column: i32, row: i32) -> String {
    grid.child_at(column, row)
        .and_then(|widget| widget.downcast::<gtk::Label>().ok())
        .map(|label| label.text().to_string())
        .unwrap_or_default()
}

#[test]
fn results_show_separate_clients_partial_ssh_failure_no_profiles_restart_and_clear() {
    let (_tmp, _guard) = isolate_env();
    run_gtk(|| {
        let store = FakeStore::with_values(&[(Slot::A, TOKENS[0].1)]);
        let hex_clients = Clients {
            pi: client(Status::Updated, Reason::Updated),
            gentle_shell: client(Status::Skipped, Reason::ProfileMissing),
            hermes: client(Status::Failed, Reason::CorruptEnv),
        };
        let hexatron = device_result(
            DeviceId::Hexatron,
            FleetResult::Partial,
            DeviceReason::ClientSkipped,
            Transport::Ssh,
            hex_clients,
        );
        let windows = device_result(
            DeviceId::Windows,
            FleetResult::Failed,
            DeviceReason::SshFailed,
            Transport::Ssh,
            skipped_clients(Reason::NotAttempted),
        );
        let legion = updated_device(DeviceId::Legion);
        let unnamed = device_result(
            DeviceId::Unnamed,
            FleetResult::NoProfiles,
            DeviceReason::NoProfiles,
            Transport::Ssh,
            Clients {
                pi: client(Status::Skipped, Reason::ProfileMissing),
                gentle_shell: client(Status::Skipped, Reason::LinkedToMissingPi),
                hermes: client(Status::Skipped, Reason::ProfileMissing),
            },
        );
        let dispatch = Arc::new(FakeDispatch::new(make_report(
            FleetResult::Partial,
            vec![hexatron, windows, legion, unnamed],
        )));
        let app = make_app(store, dispatch.clone());
        let _window_guard = WindowGuard(app.window.clone());
        show_app(&app);
        app.select_all_check.clicked();
        drain_events();
        app.apply_button.clicked();
        drain_events();
        app.confirm_dialog()
            .expect("confirmation")
            .response(gtk::ResponseType::Ok);
        pump_until(|| !app.running(), "partial dispatch");
        let summary = app.result_summary.text().to_string();
        assert!(summary.contains("Partial"));
        assert!(!summary.contains("Complete"));
        assert!(!summary
            .to_lowercase()
            .contains("all selected clients updated"));
        assert!(app
            .result_detail
            .text()
            .to_lowercase()
            .contains("not full success"));
        let headers: Vec<String> = (0..5)
            .map(|col| grid_text(&app.results_grid, col, 0))
            .collect();
        assert_eq!(
            headers,
            ["Device", "Pi", "Gentle Shell", "Hermes", "Device result"]
        );
        let hexatron_row: Vec<String> = (0..5)
            .map(|col| grid_text(&app.results_grid, col, 1))
            .collect();
        assert!(hexatron_row[0].contains("Hexatron"));
        assert_eq!(hexatron_row[1], "Updated");
        assert_eq!(hexatron_row[2], "Skipped — profile missing");
        assert_eq!(hexatron_row[3], "Failed — corrupt .env");
        assert_eq!(hexatron_row[4], "Partial — some clients skipped");
        let windows_row: Vec<String> = (0..5)
            .map(|col| grid_text(&app.results_grid, col, 2))
            .collect();
        assert_eq!(windows_row[1], "Skipped — not attempted");
        assert_eq!(windows_row[2], "Skipped — not attempted");
        assert_eq!(windows_row[3], "Skipped — not attempted");
        assert_eq!(windows_row[4], "Failed — SSH failed");
        let legion_row: Vec<String> = (0..5)
            .map(|col| grid_text(&app.results_grid, col, 3))
            .collect();
        assert!(legion_row[0].contains("local update"));
        assert_eq!(
            &legion_row[1..],
            ["Updated", "Updated", "Updated", "Updated"]
        );
        let unnamed_row: Vec<String> = (0..5)
            .map(|col| grid_text(&app.results_grid, col, 4))
            .collect();
        assert!(unnamed_row[0].contains("Windows (.77) — 192.168.1.77"));
        assert!(!unnamed_row[0].contains("192.168.1.60"));
        assert_eq!(unnamed_row[2], "Skipped — linked Pi profile missing");
        assert_eq!(unnamed_row[4], "No profiles found");
        let restart = app.result_restart.text().to_string();
        assert!(restart.contains(RESTART_ACTION));
        assert!(restart.to_lowercase().contains("restart"));
        assert!(restart.contains("Hermes gateway"));
        assert!(restart.to_lowercase().contains("new session"));
        let all_text = window_text(&app).to_lowercase();
        assert!(!all_text.contains("online"));
        assert!(!window_text(&app).contains(TOKENS[0].1));

        app.select_all_check.clicked();
        drain_events();
        assert!(app.result_summary.text().contains("No results yet"));
        assert!(app.results_grid.children().is_empty());

        let shared_clients = Clients {
            pi: client(Status::Updated, Reason::Updated),
            gentle_shell: client(Status::Updated, Reason::SharedWithPi),
            hermes: client(Status::Updated, Reason::Updated),
        };
        dispatch.set_report(make_report(
            FleetResult::Updated,
            vec![device_result(
                DeviceId::Hexatron,
                FleetResult::Updated,
                DeviceReason::Updated,
                Transport::Ssh,
                shared_clients,
            )],
        ));
        app.device_checks[&DeviceId::Hexatron].set_active(true);
        drain_events();
        app.apply_button.clicked();
        drain_events();
        app.confirm_dialog()
            .expect("confirmation")
            .response(gtk::ResponseType::Ok);
        pump_until(|| !app.running(), "shared profile dispatch");
        assert_eq!(
            grid_text(&app.results_grid, 2, 1),
            "Updated (shared with Pi profile)"
        );
    });
}

#[test]
fn dispatch_errors_invalid_input_failed_and_no_profiles_are_truthful_and_safe() {
    let (_tmp, _guard) = isolate_env();
    run_gtk(|| {
        let store = FakeStore::with_values(&[(Slot::A, TOKENS[0].1)]);
        let dispatch = Arc::new(FakeDispatch::new(empty_report()));
        dispatch.set_error(true);
        let app = make_app(store, dispatch.clone());
        let _window_guard = WindowGuard(app.window.clone());
        show_app(&app);
        app.device_checks[&DeviceId::Hexatron].set_active(true);
        drain_events();

        app.apply_button.clicked();
        drain_events();
        app.confirm_dialog()
            .expect("confirmation")
            .response(gtk::ResponseType::Ok);
        pump_until(|| !app.running(), "failed dispatch");
        assert!(app.result_summary.text().contains("Dispatch failed"));
        assert!(app.results_grid.children().is_empty());
        let text = window_text(&app);
        for fragment in [
            "private",
            "/home/secret",
            "RuntimeError",
            "sk-leak",
            TOKENS[0].1,
        ] {
            assert!(!text.contains(fragment));
        }

        dispatch.set_error(false);
        dispatch.set_report(make_report(FleetResult::InvalidInput, Vec::new()));
        app.apply_button.clicked();
        drain_events();
        app.confirm_dialog()
            .expect("confirmation")
            .response(gtk::ResponseType::Ok);
        pump_until(|| !app.running(), "invalid input render");
        assert!(app.result_summary.text().contains("Invalid input"));
        assert!(!app.result_summary.text().contains("Complete"));
        assert!(app
            .result_detail
            .text()
            .contains("No device results were returned."));
        assert!(app.result_restart.text().is_empty());

        dispatch.set_report(make_report(
            FleetResult::Failed,
            vec![device_result(
                DeviceId::Windows,
                FleetResult::Failed,
                DeviceReason::SshFailed,
                Transport::Ssh,
                skipped_clients(Reason::NotAttempted),
            )],
        ));
        app.apply_button.clicked();
        drain_events();
        app.confirm_dialog()
            .expect("confirmation")
            .response(gtk::ResponseType::Ok);
        pump_until(|| !app.running(), "failed render");
        assert!(app.result_summary.text().contains("Failed"));
        assert!(!app.result_summary.text().contains("Complete"));
        assert_eq!(grid_text(&app.results_grid, 4, 1), "Failed — SSH failed");

        dispatch.set_report(make_report(
            FleetResult::NoProfiles,
            vec![device_result(
                DeviceId::Windows,
                FleetResult::NoProfiles,
                DeviceReason::NoProfiles,
                Transport::Ssh,
                skipped_clients(Reason::ProfileMissing),
            )],
        ));
        app.apply_button.clicked();
        drain_events();
        app.confirm_dialog()
            .expect("confirmation")
            .response(gtk::ResponseType::Ok);
        pump_until(|| !app.running(), "no profiles render");
        assert!(app.result_summary.text().contains("No profiles found"));
        assert!(!app.result_summary.text().contains("Complete"));
        assert!(!window_text(&app).contains(TOKENS[0].1));
    });
}

#[test]
fn dispatch_runs_on_worker_locks_controls_restores_snapshot_and_ignores_stale_results() {
    let (_tmp, _guard) = isolate_env();
    run_gtk(|| {
        let store = FakeStore::with_values(&[(Slot::A, TOKENS[0].1), (Slot::B, TOKENS[1].1)]);
        let gate = Arc::new(Gate::default());
        let returned = Arc::new(AtomicBool::new(false));
        let dispatch = Arc::new(FakeDispatch::new(make_report(
            FleetResult::Updated,
            vec![
                updated_device(DeviceId::Hexatron),
                updated_device(DeviceId::Windows),
            ],
        )));
        dispatch.set_gate(Some(gate.clone()));
        dispatch.set_returned(Some(returned.clone()));
        let app = make_app(store.clone(), dispatch.clone());
        let _window_guard = WindowGuard(app.window.clone());
        show_app(&app);
        app.device_checks[&DeviceId::Hexatron].set_active(true);
        app.device_checks[&DeviceId::Windows].set_active(true);
        app.username_entries[&DeviceId::Windows].set_text("alice");
        drain_events();
        app.apply_button.clicked();
        drain_events();
        app.confirm_dialog()
            .expect("confirmation")
            .response(gtk::ResponseType::Ok);
        drain_events();
        pump_until(|| dispatch.call_count() == 1, "worker start");
        assert!(app.running());
        for widget in [
            app.apply_button.clone().upcast::<gtk::Widget>(),
            app.add_button.clone().upcast(),
            app.update_button.clone().upcast(),
            app.rename_button.clone().upcast(),
            app.new_name_entry.clone().upcast(),
            app.token_entry.clone().upcast(),
            app.rename_entry.clone().upcast(),
            app.select_all_check.clone().upcast(),
        ] {
            assert!(!widget.is_sensitive());
        }
        for check in app.device_checks.values() {
            assert!(!check.is_sensitive());
        }
        for entry in app.username_entries.values() {
            assert!(!entry.is_sensitive());
        }
        for row in account_rows(&app) {
            assert!(!row.is_sensitive());
        }
        assert!(app
            .result_summary
            .text()
            .contains("Updating 2 selected device(s)"));
        assert!(app.result_detail.text().contains("locked"));
        let idle_flag = Arc::new(AtomicBool::new(false));
        let idle_flag_clone = idle_flag.clone();
        let _ = gtk::glib::idle_add_local_once(move || {
            idle_flag_clone.store(true, Ordering::SeqCst);
        });
        pump_until(
            || idle_flag.load(Ordering::SeqCst),
            "idle callback while worker blocked",
        );

        app.apply_button.clicked();
        app.add_button.clicked();
        app.update_button.clicked();
        app.rename_button.clicked();
        app.select_all_check.clicked();
        app.device_checks[&DeviceId::MacMini].set_active(true);
        select_account(&app, "B");
        app.username_entries[&DeviceId::Windows].set_text("mallory");
        drain_events();
        assert_eq!(dispatch.call_count(), 1);
        assert!(store.save_attempts().is_empty());
        assert_eq!(store.total_write_attempts(), 0);
        assert!(app.confirm_dialog().is_none());
        assert!(!app.device_checks[&DeviceId::MacMini].is_active());
        assert!(app.device_checks[&DeviceId::Hexatron].is_active());
        assert!(app.device_checks[&DeviceId::Windows].is_active());
        assert_active_account(&app, "A", "Slot A");
        assert_eq!(
            app.username_entries[&DeviceId::Windows].text().as_str(),
            "alice"
        );

        gate.release();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !returned.load(Ordering::SeqCst) {
            assert!(Instant::now() < deadline, "worker did not return");
            std::thread::sleep(Duration::from_millis(2));
        }
        assert!(app.running());
        assert!(app
            .result_summary
            .text()
            .contains("Updating 2 selected device(s)"));
        pump_until(|| !app.running(), "main-thread completion");
        assert!(app.result_summary.text().contains("Complete"));
        assert_eq!(
            dispatch.calls()[0]
                .usernames
                .get("windows")
                .map(String::as_str),
            Some("alice")
        );
        assert!(app.apply_button.is_sensitive());
        assert!(app.device_checks[&DeviceId::Hexatron].is_sensitive());
        assert!(account_rows(&app).iter().all(|row| row.is_sensitive()));
        assert_ne!(dispatch.calls()[0].thread, std::thread::current().id());

        let gate2 = Arc::new(Gate::default());
        let returned2 = Arc::new(AtomicBool::new(false));
        dispatch.set_gate(Some(gate2.clone()));
        dispatch.set_returned(Some(returned2.clone()));
        app.select_all_check.clicked();
        drain_events();
        app.apply_button.clicked();
        drain_events();
        app.confirm_dialog()
            .expect("confirmation")
            .response(gtk::ResponseType::Ok);
        pump_until(|| dispatch.call_count() == 2, "second worker start");
        app.window.close();
        drain_events();
        gate2.release();
        pump_until(|| returned2.load(Ordering::SeqCst), "stale worker return");
        drain_events();
        assert!(!app.result_summary.text().contains("Complete"));
        assert!(app.result_summary.text().contains("Updating"));
    });
}

fn make_profiles(home: &Path, old: &str) {
    let pi = home.join(".pi/agent/auth.json");
    fs::create_dir_all(pi.parent().unwrap()).unwrap();
    fs::write(
        &pi,
        serde_json::to_string_pretty(&serde_json::json!({
            "anthropic": {"type": "api_key", "key": "keep-pi"},
            "opencode-go": {"type": "api_key", "key": old},
        }))
        .unwrap(),
    )
    .unwrap();
    let gentle = home.join(".gentle-shell/agent/auth.json");
    fs::create_dir_all(gentle.parent().unwrap()).unwrap();
    fs::write(
        &gentle,
        serde_json::to_string_pretty(&serde_json::json!({
            "openai": {"type": "api_key", "key": "keep-gentle"},
            "opencode-go": {"type": "api_key", "key": old},
        }))
        .unwrap(),
    )
    .unwrap();
    let hermes = home.join(".hermes/.env");
    fs::create_dir_all(hermes.parent().unwrap()).unwrap();
    fs::write(
        &hermes,
        format!("OPENCODE_ZEN_API_KEY=keep-zen\nOPENCODE_GO_API_KEY={old}\nKEEP=1\n"),
    )
    .unwrap();
}

fn key_for(home: &Path) -> (String, String, String) {
    let pi: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(home.join(".pi/agent/auth.json")).unwrap())
            .unwrap();
    let gentle: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(home.join(".gentle-shell/agent/auth.json")).unwrap(),
    )
    .unwrap();
    let hermes = fs::read_to_string(home.join(".hermes/.env")).unwrap();
    (
        pi["opencode-go"]["key"].as_str().unwrap().to_string(),
        gentle["opencode-go"]["key"].as_str().unwrap().to_string(),
        hermes,
    )
}

#[derive(Clone)]
struct RecordedSshCall {
    address: &'static str,
    username: Option<String>,
    platform: Platform,
    remote_command: &'static str,
    payload: Vec<u8>,
}

struct FleetFakeSsh {
    homes: BTreeMap<&'static str, PathBuf>,
    calls: Vec<RecordedSshCall>,
}

impl SshTransport for FleetFakeSsh {
    fn run(&mut self, call: &SshCall<'_>) -> Result<SshOutput, TransportFailure> {
        let payload = call.payload().to_vec();
        self.calls.push(RecordedSshCall {
            address: call.address(),
            username: call.username().map(str::to_owned),
            platform: call.platform(),
            remote_command: call.remote_command(),
            payload: payload.clone(),
        });
        let token = payload
            .split(|byte| *byte == b'\n')
            .next()
            .and_then(|line| std::str::from_utf8(line).ok())
            .unwrap_or("");
        let Some(home) = self.homes.get(call.address()) else {
            return Ok(SshOutput {
                exit_code: 255,
                stdout: Vec::new(),
            });
        };
        let report = receiver::apply(home, token);
        let mut stdout = serde_json::to_vec(&report).unwrap();
        stdout.push(b'\n');
        Ok(SshOutput {
            exit_code: i32::from(report.exit_code),
            stdout,
        })
    }
}

struct RealFleetDispatch {
    local_home: PathBuf,
    local_addresses: Vec<String>,
    ssh: Arc<Mutex<FleetFakeSsh>>,
}

impl Dispatcher for RealFleetDispatch {
    fn dispatch(
        &self,
        token: &str,
        selection: &[String],
        usernames: Option<&Usernames>,
    ) -> Result<FleetReport, ()> {
        let mut ssh = self.ssh.lock().unwrap();
        let options = DispatchOptions {
            local_home: Some(&self.local_home),
            local_addresses: Some(&self.local_addresses),
        };
        Ok(fleet::dispatch_with(
            token, selection, usernames, &options, &mut *ssh,
        ))
    }
}

#[test]
fn integrated_rust_fleet_updates_six_synthetic_homes_and_switches_a_to_b_and_subset() {
    let (_tmp, _guard) = isolate_env();
    run_gtk(|| {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        let remote = [
            ("192.168.1.31", "hexatron"),
            ("192.168.1.42", "windows-42"),
            ("192.168.1.17", "mac-mini"),
            ("192.168.1.77", "windows-77"),
            ("192.168.1.97", "macbook-neo"),
        ];
        let mut homes = BTreeMap::new();
        for (address, slug) in remote {
            let home = base.join("hosts").join(slug);
            make_profiles(&home, "old-key");
            homes.insert(address, home);
        }
        let local_home = base.join("legion-local");
        make_profiles(&local_home, "old-key");
        let ssh = Arc::new(Mutex::new(FleetFakeSsh {
            homes,
            calls: Vec::new(),
        }));
        let dispatcher: Arc<dyn Dispatcher> = Arc::new(RealFleetDispatch {
            local_home: local_home.clone(),
            local_addresses: vec!["192.168.1.149".to_string()],
            ssh: ssh.clone(),
        });
        let store = FakeStore::with_values(&[(Slot::A, TOKENS[0].1), (Slot::B, TOKENS[1].1)]);
        let app = SwitcherApp::with_store_and_dispatch(Box::new(store), dispatcher);
        let _window_guard = WindowGuard(app.window.clone());
        show_app(&app);
        app.select_all_check.clicked();
        drain_events();
        assert!(app
            .apply_hint
            .text()
            .contains("Ready to apply \"Slot A\" to 6 selected device(s)"));
        app.apply_button.clicked();
        drain_events();
        let dialog = app.confirm_dialog().expect("dialog");
        let mut texts = Vec::new();
        collect_label_texts(dialog.upcast_ref::<gtk::Widget>(), &mut texts);
        let joined = texts.join("\n");
        for target in [
            "Hexatron — 192.168.1.31",
            "Windows — 192.168.1.42",
            "Mac mini — 192.168.1.17",
            "Legion — 192.168.1.149",
            "Windows (.77) — 192.168.1.77",
            "MacBook Neo — 192.168.1.97",
        ] {
            assert!(joined.contains(target), "missing {target}");
        }
        assert!(!joined.contains("192.168.1.60"));
        dialog.response(gtk::ResponseType::Ok);
        pump_until(|| !app.running(), "real fleet A full dispatch");
        assert!(app.result_summary.text().contains("Complete"));
        let expected_device_cells = [
            "Hexatron — 192.168.1.31 — SSH at 192.168.1.31",
            "Windows — 192.168.1.42 — SSH at 192.168.1.42",
            "Mac mini — 192.168.1.17 — SSH at 192.168.1.17",
            "Legion — 192.168.1.149 — local update",
            "Windows (.77) — 192.168.1.77 — SSH at 192.168.1.77",
            "MacBook Neo — 192.168.1.97 — SSH at 192.168.1.97",
        ];
        let assert_six_updated = || {
            for (row, expected) in expected_device_cells.iter().enumerate() {
                assert_eq!(grid_text(&app.results_grid, 0, row as i32 + 1), *expected);
                for column in 1..5 {
                    assert_eq!(
                        grid_text(&app.results_grid, column, row as i32 + 1),
                        "Updated"
                    );
                }
            }
        };
        assert_six_updated();
        {
            let ssh = ssh.lock().unwrap();
            assert_eq!(ssh.calls.len(), 5);
            let destinations: Vec<&str> = ssh.calls.iter().map(|call| call.address).collect();
            assert_eq!(
                destinations,
                [
                    "192.168.1.31",
                    "192.168.1.42",
                    "192.168.1.17",
                    "192.168.1.77",
                    "192.168.1.97"
                ]
            );
            for call in &ssh.calls {
                let command = if call.address == "192.168.1.42" || call.address == "192.168.1.77" {
                    assert!(call.platform == Platform::Windows);
                    assert!(call.remote_command.starts_with("py -3 -B -I -c \""));
                    call.remote_command
                } else {
                    assert!(call.platform == Platform::Posix);
                    assert!(call.remote_command.starts_with("python3 -B -I -c '"));
                    call.remote_command
                };
                assert!(!command.contains(TOKENS[0].1));
                assert!(!command.contains("192.168.1.60"));
                assert!(call.username.is_none());
                assert!(!String::from_utf8_lossy(&call.payload).contains("192.168.1.60"));
                assert!(!String::from_utf8_lossy(&call.payload).contains(TOKENS[1].1));
            }
        }
        let all_homes: Vec<PathBuf> = remote
            .iter()
            .map(|(address, _)| ssh.lock().unwrap().homes[*address].clone())
            .chain(std::iter::once(local_home.clone()))
            .collect();
        let assert_all_homes = |token: &str| {
            for home in &all_homes {
                let (pi, gentle, hermes) = key_for(home);
                assert_eq!(pi, token);
                assert_eq!(gentle, token);
                assert!(hermes.contains(&format!("OPENCODE_GO_API_KEY={token}\n")));
                assert!(hermes.contains("OPENCODE_ZEN_API_KEY=keep-zen\n"));
            }
        };
        assert_all_homes(TOKENS[0].1);

        select_account(&app, "B");
        assert_active_account(&app, "B", "Slot B");
        app.apply_button.clicked();
        drain_events();
        let dialog = app.confirm_dialog().expect("dialog");
        let mut texts = Vec::new();
        collect_label_texts(dialog.upcast_ref::<gtk::Widget>(), &mut texts);
        let joined = texts.join("\n");
        assert!(joined.contains("Slot B"));
        for target in [
            "Hexatron — 192.168.1.31",
            "Windows — 192.168.1.42",
            "Mac mini — 192.168.1.17",
            "Legion — 192.168.1.149",
            "Windows (.77) — 192.168.1.77",
            "MacBook Neo — 192.168.1.97",
        ] {
            assert!(joined.contains(target));
        }
        dialog.response(gtk::ResponseType::Ok);
        pump_until(|| !app.running(), "real fleet B full dispatch");
        assert!(app.result_summary.text().contains("Complete"));
        assert_six_updated();
        assert_eq!(ssh.lock().unwrap().calls.len(), 10);
        assert_all_homes(TOKENS[1].1);

        select_account(&app, "A");
        app.select_all_check.clicked();
        drain_events();
        assert!(app.device_checks.values().all(|check| !check.is_active()));
        app.device_checks[&DeviceId::Windows].set_active(true);
        app.device_checks[&DeviceId::Legion].set_active(true);
        drain_events();
        app.apply_button.clicked();
        drain_events();
        let dialog = app.confirm_dialog().expect("dialog");
        let mut texts = Vec::new();
        collect_label_texts(dialog.upcast_ref::<gtk::Widget>(), &mut texts);
        let joined = texts.join("\n");
        assert!(joined.contains("Slot A"));
        assert!(joined.contains("Windows — 192.168.1.42"));
        assert!(!joined.contains("Windows (.77)"));
        assert!(!joined.contains("MacBook Neo"));
        dialog.response(gtk::ResponseType::Ok);
        pump_until(|| !app.running(), "real fleet subset dispatch");
        assert!(app.result_summary.text().contains("Complete"));
        let windows_home = ssh.lock().unwrap().homes["192.168.1.42"].clone();
        for home in [windows_home.clone(), local_home.clone()] {
            let (pi, gentle, hermes) = key_for(&home);
            assert_eq!(pi, TOKENS[0].1);
            assert_eq!(gentle, TOKENS[0].1);
            assert!(hermes.contains(&format!("OPENCODE_GO_API_KEY={}\n", TOKENS[0].1)));
        }
        for (address, _) in remote {
            if address == "192.168.1.42" {
                continue;
            }
            let home = ssh.lock().unwrap().homes[address].clone();
            let (pi, gentle, hermes) = key_for(&home);
            assert_eq!(pi, TOKENS[1].1);
            assert_eq!(gentle, TOKENS[1].1);
            assert!(hermes.contains(&format!("OPENCODE_GO_API_KEY={}\n", TOKENS[1].1)));
        }
        let ssh = ssh.lock().unwrap();
        assert_eq!(ssh.calls.len(), 11);
        assert_eq!(ssh.calls.last().unwrap().address, "192.168.1.42");
        assert!(!ssh
            .calls
            .iter()
            .any(|call| call.address.contains("192.168.1.60")));
        assert!(!window_text(&app).contains(TOKENS[0].1));
        assert!(!window_text(&app).contains(TOKENS[1].1));
    });
}

#[test]
fn keyring_store_rejects_invalid_utf8_and_has_no_plaintext_fallback() {
    let (tmp, _guard) = isolate_env();
    let backend = FakeBackend::with_entry(Slot::A, TOKENS[0].1);
    let mut store = SecretServiceStore::with_backend(backend.clone());
    assert_eq!(
        store.load(Slot::A).unwrap().as_deref().map(String::as_str),
        Some(TOKENS[0].1)
    );
    backend.set_find_raw_override(Some(vec![vec![0xff, 0xfe, 0x00]]));
    assert_eq!(store.load(Slot::A), Err(KeyringError::Failed));
    backend.set_find_raw_override(Some(vec![b"sk-first".to_vec(), b"sk-second".to_vec()]));
    assert_eq!(store.load(Slot::A), Err(KeyringError::Failed));
    backend.set_find_raw_override(None);

    fn walk(root: &Path, out: &mut Vec<PathBuf>) {
        if let Ok(entries) = fs::read_dir(root) {
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                } else {
                    out.push(path);
                }
            }
        }
    }
    let mut files = Vec::new();
    walk(tmp.path(), &mut files);
    assert!(files.is_empty(), "store created plaintext files: {files:?}");
}

#[test]
fn keyring_store_supports_named_accounts_legacy_defaults_renames_and_safe_rejects() {
    let (_tmp, _guard) = isolate_env();
    let backend = FakeBackend::new();
    backend.insert_entry(
        SECRET_SCHEMA_NAME,
        "A",
        "OpenCode Go token slot A",
        TOKENS[0].1,
    );
    backend.insert_entry(SECRET_SCHEMA_NAME, "B", "", TOKENS[1].1);
    backend.insert_entry("org.example.foreign", "A", "Foreign", "sk-foreign-private");
    let mut store = SecretServiceStore::with_backend(backend.clone());

    let accounts = store.load_accounts().expect("load named accounts");
    assert_eq!(
        backend.list_calls()[0],
        vec![("xdg:schema".to_string(), SECRET_SCHEMA_NAME.to_string())]
    );
    let summary: Vec<(&str, &str, Option<&str>)> = accounts
        .iter()
        .map(|account| {
            (
                account.slot.as_str(),
                account.name.as_str(),
                account.token.as_ref().map(|token| token.as_str()),
            )
        })
        .collect();
    assert_eq!(
        summary,
        vec![
            ("A", "Slot A", Some(TOKENS[0].1)),
            ("B", "Slot B", Some(TOKENS[1].1)),
        ]
    );
    assert_eq!(default_account_name("A"), "Slot A");
    assert_eq!(default_account_name("B"), "Slot B");
    assert!(!window_safe_secrets(&accounts).contains("sk-foreign-private"));

    assert_eq!(
        normalize_account_name("  Viaje ñandú  ").unwrap(),
        "Viaje ñandú"
    );
    assert_eq!(normalize_account_name("   "), Err(NameProblem::Blank));
    assert_eq!(normalize_account_name(""), Err(NameProblem::Blank));
    assert_eq!(
        normalize_account_name("Bad\nName"),
        Err(NameProblem::Confusing)
    );
    assert_eq!(
        normalize_account_name("Bad\u{202e}Name"),
        Err(NameProblem::Confusing)
    );
    assert_eq!(
        normalize_account_name(&"x".repeat(ACCOUNT_NAME_MAX_CHARS + 1)),
        Err(NameProblem::TooLong)
    );

    let work_slot = store.create_account("Work", "sk-fake-work").unwrap();
    assert_ne!(work_slot, "A");
    assert_ne!(work_slot, "B");
    assert!(!work_slot.contains("Work"));
    assert!(!work_slot.contains("sk-fake-work"));
    let personal_slot = store
        .create_account("Personal", "sk-fake-personal")
        .unwrap();
    let unicode_slot = store
        .create_account("Viaje ñandú", "sk-fake-viaje")
        .unwrap();
    let unique_slots: std::collections::BTreeSet<&str> = [
        work_slot.as_str(),
        personal_slot.as_str(),
        unicode_slot.as_str(),
    ]
    .into_iter()
    .collect();
    assert_eq!(unique_slots.len(), 3);

    let create_calls = backend.store_calls();
    assert_eq!(create_calls.len(), 3);
    for (index, (name, expected_token, expected_slot)) in [
        ("Work", "sk-fake-work", work_slot.as_str()),
        ("Personal", "sk-fake-personal", personal_slot.as_str()),
        ("Viaje ñandú", "sk-fake-viaje", unicode_slot.as_str()),
    ]
    .iter()
    .enumerate()
    {
        let (label, attrs, secret, replace) = &create_calls[index];
        assert_eq!(label, name);
        assert_eq!(secret, expected_token);
        assert!(!replace, "creating must not overwrite an existing item");
        assert_eq!(
            attrs,
            &vec![
                ("xdg:schema".to_string(), SECRET_SCHEMA_NAME.to_string()),
                ("slot".to_string(), (*expected_slot).to_string()),
            ]
        );
        assert!(!label.contains("sk-fake"));
        assert!(!attrs.iter().any(|(_, value)| value.contains("sk-fake")));
    }

    let accounts = store.load_accounts().unwrap();
    assert_eq!(accounts.len(), 5);
    assert_eq!(
        accounts
            .iter()
            .map(|account| (account.slot.as_str(), account.name.as_str()))
            .collect::<Vec<_>>(),
        vec![
            ("A", "Slot A"),
            ("B", "Slot B"),
            (work_slot.as_str(), "Work"),
            (personal_slot.as_str(), "Personal"),
            (unicode_slot.as_str(), "Viaje ñandú"),
        ]
    );
    assert_eq!(
        backend.label_of("org.example.foreign", "A").as_deref(),
        Some("Foreign")
    );
    assert_eq!(
        backend
            .entries()
            .get(&("org.example.foreign".to_string(), "A".to_string()))
            .map(String::as_str),
        Some("sk-foreign-private")
    );

    let store_writes_before = backend.store_calls().len();
    store.rename_account(&work_slot, "Trabajo").unwrap();
    assert_eq!(backend.store_calls().len(), store_writes_before);
    let label_calls = backend.label_calls();
    assert_eq!(label_calls.len(), 1);
    assert_eq!(label_calls[0].1, "Trabajo");
    assert_eq!(
        label_calls[0].0,
        vec![
            ("xdg:schema".to_string(), SECRET_SCHEMA_NAME.to_string()),
            ("slot".to_string(), work_slot.clone()),
        ]
    );
    assert_eq!(
        backend.label_of(SECRET_SCHEMA_NAME, &work_slot).as_deref(),
        Some("Trabajo")
    );
    let accounts = store.load_accounts().unwrap();
    let names: BTreeMap<&str, (&str, &str)> = accounts
        .iter()
        .map(|account| {
            (
                account.slot.as_str(),
                (
                    account.name.as_str(),
                    account
                        .token
                        .as_ref()
                        .map(|token| token.as_str())
                        .unwrap_or(""),
                ),
            )
        })
        .collect();
    assert_eq!(names[work_slot.as_str()], ("Trabajo", "sk-fake-work"));
    assert_eq!(
        names[personal_slot.as_str()],
        ("Personal", "sk-fake-personal")
    );
    assert_eq!(
        names[unicode_slot.as_str()],
        ("Viaje ñandú", "sk-fake-viaje")
    );
    assert_eq!(names["B"], ("Slot B", TOKENS[1].1));

    store
        .update_account_token(&work_slot, "Trabajo", None, "sk-fake-work-2")
        .unwrap();
    let calls = backend.store_calls();
    assert_eq!(calls.len(), store_writes_before + 1);
    let (label, attrs, secret, replace) = calls.last().unwrap();
    assert_eq!(label, "Trabajo");
    assert_eq!(
        attrs,
        &vec![
            ("xdg:schema".to_string(), SECRET_SCHEMA_NAME.to_string()),
            ("slot".to_string(), work_slot.clone()),
        ]
    );
    assert_eq!(secret, "sk-fake-work-2");
    assert!(
        replace,
        "updating an existing account replaces only that item"
    );
    let accounts = store.load_accounts().unwrap();
    let after_update: BTreeMap<&str, (&str, &str)> = accounts
        .iter()
        .map(|account| {
            (
                account.slot.as_str(),
                (
                    account.name.as_str(),
                    account
                        .token
                        .as_ref()
                        .map(|token| token.as_str())
                        .unwrap_or(""),
                ),
            )
        })
        .collect();
    assert_eq!(
        after_update[work_slot.as_str()],
        ("Trabajo", "sk-fake-work-2")
    );
    assert_eq!(
        after_update[personal_slot.as_str()],
        ("Personal", "sk-fake-personal")
    );

    let writes_before = backend.store_calls().len();
    let labels_before = backend.label_calls().len();
    for bad_name in [
        "",
        "   ",
        "Bad\nName",
        "Bad\u{202e}Name",
        "Bad\u{200b}Name",
        &"x".repeat(ACCOUNT_NAME_MAX_CHARS + 1),
    ] {
        assert_eq!(
            store
                .create_account(bad_name, "sk-fake-reject")
                .unwrap_err(),
            KeyringError::Failed,
            "create name={bad_name:?}"
        );
        assert_eq!(
            store.rename_account(&work_slot, bad_name).unwrap_err(),
            KeyringError::Failed,
            "rename name={bad_name:?}"
        );
    }
    assert_eq!(
        store.rename_account(&personal_slot, "trabajo").unwrap_err(),
        KeyringError::Failed
    );
    assert_eq!(
        store
            .create_account("TRABAJO", "sk-fake-reject")
            .unwrap_err(),
        KeyringError::Failed
    );
    for bad_token in ["", "bad token", &format!("sk-{}", "a".repeat(513))] {
        assert_eq!(
            store.create_account("Another", bad_token).unwrap_err(),
            KeyringError::Failed
        );
        assert_eq!(
            store
                .update_account_token(&work_slot, "Trabajo", None, bad_token)
                .unwrap_err(),
            KeyringError::Failed
        );
    }
    assert_eq!(backend.store_calls().len(), writes_before);
    assert_eq!(backend.label_calls().len(), labels_before);

    backend.set_store_error(Some(KeyringError::Locked));
    assert_eq!(
        store
            .create_account("Blocked", "sk-fake-blocked")
            .unwrap_err(),
        KeyringError::Locked
    );
    assert_eq!(
        store
            .update_account_token(&work_slot, "Trabajo", None, "sk-fake-blocked")
            .unwrap_err(),
        KeyringError::Locked
    );
    backend.set_store_error(None);
    backend.set_label_error(Some(KeyringError::Unavailable));
    assert_eq!(
        store.rename_account(&work_slot, "Unavailable").unwrap_err(),
        KeyringError::Unavailable
    );
    backend.set_label_error(None);
    backend.set_find_error(Some(KeyringError::Unavailable));
    assert!(store.load_accounts().is_err());
    backend.set_find_error(None);

    let accounts = store.load_accounts().unwrap();
    for account in &accounts {
        let name = &account.name;
        let token = account
            .token
            .as_ref()
            .map(|token| token.as_str())
            .unwrap_or("");
        assert!(!name.contains(token));
        assert!(!name.contains("sk-fake"));
    }
    for (label, attrs, secret, _) in backend.store_calls() {
        assert!(!label.contains("sk-fake"));
        assert!(!label.contains(&secret));
        for (key, value) in attrs {
            assert!(!key.contains("sk-fake"));
            assert!(!value.contains("sk-fake"));
            assert!(!value.contains(&secret));
        }
    }
}

fn window_safe_secrets(accounts: &[StoredAccount]) -> String {
    accounts
        .iter()
        .filter_map(|account| account.token.as_ref().map(|token| token.as_str()))
        .collect::<Vec<_>>()
        .join(" ")
}

#[test]
fn named_accounts_add_rename_update_persist_reselect_and_show_name_without_dispatch() {
    let (_tmp, _guard) = isolate_env();
    run_gtk(|| {
        let store = FakeStore::new();
        let report = make_report(
            FleetResult::Updated,
            vec![updated_device(DeviceId::Hexatron)],
        );
        let dispatch = Arc::new(FakeDispatch::new(report));
        let app = make_app(store.clone(), dispatch.clone());
        let _window_guard = WindowGuard(app.window.clone());
        show_app(&app);

        assert!(app.account_slots().is_empty());
        assert!(app.account_names().is_empty());
        assert!(account_rows(&app).is_empty());
        assert!(window_text(&app).contains("No saved accounts yet"));

        let named = [
            ("Alpha", "sk-fake-alpha"),
            ("Trabajo ñandú", "sk-fake-beta"),
            ("Gamma", "sk-fake-gamma"),
        ];
        for (name, token) in named {
            app.new_name_entry.set_text(name);
            app.token_entry.set_text(token);
            app.add_button.clicked();
            drain_events();
            assert_eq!(
                store.create_attempts().last(),
                Some(&(name.to_string(), token.to_string())),
                "create attempt for {name}"
            );
            assert_eq!(app.token_entry.text().as_str(), "");
            assert_eq!(app.new_name_entry.text().as_str(), "");
            assert!(app.account_names().contains(&name.to_string()));
            let text = window_text(&app);
            assert!(text.contains(name), "missing visible name {name}");
            assert!(!text.contains(token), "leaked token {token}");
            assert!(app.feedback_label.text().contains(name));
            assert!(app
                .feedback_label
                .text()
                .contains("not been applied to any device"));
            assert!(dispatch.calls().is_empty());
        }
        let slots = app.account_slots();
        assert_eq!(slots.len(), 3);
        let unique_slots: std::collections::BTreeSet<&str> =
            slots.iter().map(String::as_str).collect();
        assert_eq!(unique_slots.len(), 3);
        assert!(slots.iter().all(|slot| slot != "A" && slot != "B"));
        let slot_for = |name: &str| -> String {
            slots
                .iter()
                .find(|slot| app.account_name_for(slot).as_deref() == Some(name))
                .cloned()
                .unwrap_or_else(|| panic!("missing slot for {name}"))
        };
        let alpha_slot = slot_for("Alpha");
        let beta_slot = slot_for("Trabajo ñandú");
        let gamma_slot = slot_for("Gamma");
        assert_eq!(
            store.account_entry(&alpha_slot).map(|entry| entry.1),
            Some("sk-fake-alpha".to_string())
        );
        assert_eq!(
            store.account_entry(&beta_slot).map(|entry| entry.1),
            Some("sk-fake-beta".to_string())
        );
        assert_eq!(
            store.account_entry(&gamma_slot).map(|entry| entry.1),
            Some("sk-fake-gamma".to_string())
        );

        assert_active_account(&app, &alpha_slot, "Alpha");
        select_account(&app, &beta_slot);
        assert_active_account(&app, &beta_slot, "Trabajo ñandú");
        select_account(&app, &alpha_slot);
        assert_active_account(&app, &alpha_slot, "Alpha");
        assert!(app
            .apply_button
            .label()
            .unwrap_or_default()
            .contains("Alpha"));
        assert!(app
            .apply_hint
            .text()
            .contains("Select at least one device."));
        app.device_checks[&DeviceId::Hexatron].set_active(true);
        drain_events();
        assert!(app.apply_hint.text().contains("Alpha"));
        assert!(dispatch.calls().is_empty());

        app.token_entry.set_text("sk-fake-alpha-2");
        app.update_button.clicked();
        drain_events();
        assert_eq!(
            store.update_attempts(),
            vec![(alpha_slot.clone(), "sk-fake-alpha-2".to_string())]
        );
        assert_eq!(app.token_entry.text().as_str(), "");
        assert_eq!(
            store.account_entry(&alpha_slot),
            Some(("Alpha".to_string(), "sk-fake-alpha-2".to_string()))
        );
        assert_eq!(
            store.account_entry(&beta_slot),
            Some(("Trabajo ñandú".to_string(), "sk-fake-beta".to_string()))
        );
        assert_eq!(
            store.account_entry(&gamma_slot),
            Some(("Gamma".to_string(), "sk-fake-gamma".to_string()))
        );
        assert_eq!(app.selected_account_slot(), alpha_slot);
        let text = window_text(&app);
        assert!(!text.contains("sk-fake-alpha-2"));
        assert!(app.feedback_label.text().contains("Alpha"));
        assert!(app
            .feedback_label
            .text()
            .contains("not been applied to any device"));
        assert!(dispatch.calls().is_empty());

        app.rename_entry.set_text("Alpha Renacida ñ");
        app.rename_button.clicked();
        drain_events();
        assert_eq!(
            store.rename_attempts(),
            vec![(alpha_slot.clone(), "Alpha Renacida ñ".to_string())]
        );
        assert_eq!(app.rename_entry.text().as_str(), "");
        assert_active_account(&app, &alpha_slot, "Alpha Renacida ñ");
        assert_eq!(
            store.account_entry(&alpha_slot),
            Some((
                "Alpha Renacida ñ".to_string(),
                "sk-fake-alpha-2".to_string()
            ))
        );
        assert!(window_text(&app).contains("Alpha Renacida ñ"));
        assert!(dispatch.calls().is_empty());

        let writes_before = store.total_write_attempts();
        let names_before = app.account_names();
        for bad_name in [
            "",
            "   ",
            "gamma",
            "Gamma",
            "Bad\u{202e}Name",
            "Bad\nName",
            "Bad\u{200b}Name",
        ] {
            app.new_name_entry.set_text(bad_name);
            app.token_entry.set_text("sk-fake-rejected");
            app.add_button.clicked();
            drain_events();
            assert_eq!(
                store.total_write_attempts(),
                writes_before,
                "invalid new name must not write: {bad_name:?}"
            );
            assert_eq!(app.token_entry.text().as_str(), "");
            assert_eq!(app.account_names(), names_before);
            assert!(app.feedback_label.text().to_lowercase().contains("name"));
        }
        for bad_name in ["", "   ", "gamma", "Gamma", "Bad\u{202e}Name", "Bad\nName"] {
            app.rename_entry.set_text(bad_name);
            app.rename_button.clicked();
            drain_events();
            assert_eq!(
                store.total_write_attempts(),
                writes_before,
                "invalid rename must not write: {bad_name:?}"
            );
            assert_eq!(
                app.selected_account_name().as_deref(),
                Some("Alpha Renacida ñ")
            );
        }
        for bad_token in [
            "".to_string(),
            "bad token".to_string(),
            format!("sk-{}", "a".repeat(513)),
        ] {
            app.token_entry.set_text(&bad_token);
            app.update_button.clicked();
            drain_events();
            assert_eq!(
                store.total_write_attempts(),
                writes_before,
                "invalid token must not write"
            );
            assert_eq!(app.token_entry.text().as_str(), "");
            assert_eq!(
                store.account_entry(&alpha_slot),
                Some((
                    "Alpha Renacida ñ".to_string(),
                    "sk-fake-alpha-2".to_string()
                ))
            );
            assert!(app.feedback_label.text().contains("not saved"));
        }

        app.device_checks[&DeviceId::Hexatron].set_active(true);
        drain_events();
        app.apply_button.clicked();
        drain_events();
        let dialog = app.confirm_dialog().expect("confirmation dialog");
        let mut texts = Vec::new();
        collect_label_texts(dialog.upcast_ref::<gtk::Widget>(), &mut texts);
        let joined = texts.join("\n");
        assert!(joined.contains("Alpha Renacida ñ"));
        assert!(joined.contains(DESCRIPTION));
        assert!(joined.contains("Hexatron — 192.168.1.31"));
        assert!(!joined.contains("sk-fake-alpha-2"));
        assert!(!joined.contains("sk-fake-beta"));
        dialog.response(gtk::ResponseType::Ok);
        pump_until(|| !app.running(), "named account dispatch");
        let calls = dispatch.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].token, "sk-fake-alpha-2");
        assert_eq!(calls[0].selection, vec!["hexatron"]);
        assert!(app.result_summary.text().contains("Alpha Renacida ñ"));
        assert!(app.result_summary.text().contains("Complete"));
        assert!(!window_text(&app).contains("sk-fake-alpha-2"));

        drop(_window_guard);
        let restarted_dispatch = Arc::new(FakeDispatch::default());
        let app2 = make_app(store.clone(), restarted_dispatch.clone());
        let _window_guard2 = WindowGuard(app2.window.clone());
        show_app(&app2);
        assert_eq!(
            app2.account_names(),
            vec!["Alpha Renacida ñ", "Trabajo ñandú", "Gamma"]
        );
        let reloaded_slots = app2.account_slots();
        assert_eq!(
            reloaded_slots,
            vec![alpha_slot.clone(), beta_slot.clone(), gamma_slot.clone()]
        );
        assert!(!window_text(&app2).contains("Slot A"));
        assert!(!window_text(&app2).contains("Slot B"));
        assert_eq!(
            app2.selected_account_name().as_deref(),
            Some("Alpha Renacida ñ")
        );
        let joined2 = window_text(&app2);
        for secret in [
            "sk-fake-alpha-2",
            "sk-fake-beta",
            "sk-fake-gamma",
            "sk-fake-alpha",
        ] {
            assert!(!joined2.contains(secret), "leaked {secret} after restart");
        }
        select_account(&app2, &gamma_slot);
        assert_active_account(&app2, &gamma_slot, "Gamma");
        app2.device_checks[&DeviceId::Hexatron].set_active(true);
        drain_events();
        app2.apply_button.clicked();
        drain_events();
        let dialog = app2.confirm_dialog().expect("restarted confirmation");
        let mut texts = Vec::new();
        collect_label_texts(dialog.upcast_ref::<gtk::Widget>(), &mut texts);
        let joined = texts.join("\n");
        assert!(joined.contains("Gamma"));
        assert!(joined.contains(DESCRIPTION));
        dialog.response(gtk::ResponseType::Cancel);
        drain_events();
        assert!(restarted_dispatch.calls().is_empty());
        assert_eq!(
            store.account_entry(&gamma_slot).map(|entry| entry.1),
            Some("sk-fake-gamma".to_string())
        );
    });
}

#[test]
fn empty_real_store_shows_prompt_without_phantom_accounts_and_add_selects_first() {
    let (_tmp, _guard) = isolate_env();
    run_gtk(|| {
        let backend = FakeBackend::new();
        let store = SecretServiceStore::with_backend(backend.clone());
        let dispatch = Arc::new(FakeDispatch::default());
        let app = SwitcherApp::with_store_and_dispatch(Box::new(store), dispatch.clone());
        let _window_guard = WindowGuard(app.window.clone());
        show_app(&app);

        assert!(app.account_slots().is_empty());
        assert!(app.account_names().is_empty());
        assert!(account_rows(&app).is_empty());
        assert_eq!(app.selected_account_slot(), "");
        assert_eq!(app.selected_account_name(), None);
        assert_eq!(app.apply_button.label().as_deref(), Some("Apply…"));
        let text = window_text(&app);
        assert!(text.contains("No saved accounts yet"));
        assert!(text.contains("Add account"));
        assert!(!text.contains("Slot A"));
        assert!(!text.contains("Slot B"));
        assert!(text.contains("Active for Apply: none"));
        assert!(app.add_button.is_sensitive());
        assert!(app.new_name_entry.is_sensitive());
        assert!(app.token_entry.is_sensitive());
        assert!(!app.rename_button.is_sensitive());
        assert!(!app.update_button.is_sensitive());
        assert!(!app.apply_button.is_sensitive());

        app.select_all_check.clicked();
        drain_events();
        assert!(!app.apply_button.is_sensitive());
        assert!(app
            .apply_hint
            .text()
            .contains("Add an account and save a token first."));
        app.apply_button.clicked();
        drain_events();
        assert!(app.confirm_dialog().is_none());
        assert!(dispatch.calls().is_empty());

        app.new_name_entry.set_text("First");
        app.token_entry.set_text("sk-fake-first");
        app.add_button.clicked();
        drain_events();
        let first_slot = app.selected_account_slot();
        assert!(!first_slot.is_empty());
        assert_eq!(app.account_names(), vec!["First"]);
        assert_active_account(&app, &first_slot, "First");
        assert_eq!(
            backend.label_of(SECRET_SCHEMA_NAME, &first_slot).as_deref(),
            Some("First")
        );
        assert!(app.apply_button.is_sensitive());
        assert!(dispatch.calls().is_empty());
    });
}

#[test]
fn native_account_list_selects_third_then_another_by_keyboard_and_click_with_confirm_name() {
    let (_tmp, _guard) = isolate_env();
    run_gtk(|| {
        let store = FakeStore::new();
        store.insert_account("u-1", "Alpha", "sk-fake-alpha");
        store.insert_account("u-2", "Bravo", "sk-fake-bravo");
        store.insert_account("u-3", "Charlie", "sk-fake-charlie");
        let dispatch = Arc::new(FakeDispatch::new(make_report(
            FleetResult::Updated,
            vec![updated_device(DeviceId::Hexatron)],
        )));
        let app = make_app(store.clone(), dispatch.clone());
        let _window_guard = WindowGuard(app.window.clone());
        show_app(&app);
        pump_until(
            || {
                app.window.is_realized()
                    && app.account_list.is_realized()
                    && app.account_list.allocation().height() > 0
            },
            "account list realized",
        );

        assert_eq!(app.account_slots(), vec!["u-1", "u-2", "u-3"]);
        assert_eq!(app.account_names(), vec!["Alpha", "Bravo", "Charlie"]);
        assert!(!window_text(&app).contains("Slot A"));
        assert!(!window_text(&app).contains("Slot B"));
        let list = account_list_widget(&app);
        assert_eq!(list.selection_mode(), gtk::SelectionMode::Single);
        assert!(list.activates_on_single_click());
        assert_eq!(account_rows(&app).len(), 3);
        assert_active_account(&app, "u-1", "Alpha");

        list.grab_focus();
        drain_events();
        assert_eq!(
            app.window
                .focused_widget()
                .map(|widget| widget.clone().upcast::<gtk::Widget>()),
            Some(list.clone().upcast::<gtk::Widget>())
        );
        send_key(&app, gtk::gdk::keys::constants::Down);
        assert_active_account(&app, "u-2", "Bravo");
        send_key(&app, gtk::gdk::keys::constants::Down);
        assert_active_account(&app, "u-3", "Charlie");
        send_key(&app, gtk::gdk::keys::constants::Home);
        assert_active_account(&app, "u-1", "Alpha");
        send_key(&app, gtk::gdk::keys::constants::End);
        assert_active_account(&app, "u-3", "Charlie");
        assert!(app
            .apply_button
            .label()
            .unwrap_or_default()
            .contains("Charlie"));

        select_account(&app, "u-2");
        assert_active_account(&app, "u-2", "Bravo");
        for (row, name) in account_rows(&app).iter().zip(["Alpha", "Bravo", "Charlie"]) {
            let labels = row_labels(row);
            let active = labels
                .iter()
                .filter(|label| label.as_str() == "Active")
                .count();
            assert_eq!(active, usize::from(name == "Bravo"), "row {name}");
        }
        assert!(app
            .apply_button
            .label()
            .unwrap_or_default()
            .contains("Bravo"));
        assert_eq!(store.total_write_attempts(), 0);
        assert!(dispatch.calls().is_empty());

        app.device_checks[&DeviceId::Hexatron].set_active(true);
        drain_events();
        assert!(app.apply_hint.text().contains("Ready to apply \"Bravo\""));
        app.apply_button.clicked();
        drain_events();
        let dialog = app.confirm_dialog().expect("confirmation");
        let mut texts = Vec::new();
        collect_label_texts(dialog.upcast_ref::<gtk::Widget>(), &mut texts);
        let joined = texts.join("\n");
        assert!(joined.contains("Bravo"));
        assert!(!joined.contains("Charlie"));
        assert!(!joined.contains("sk-fake"));
        dialog.response(gtk::ResponseType::Cancel);
        drain_events();
        assert_eq!(dispatch.call_count(), 0);
        assert!(app
            .feedback_label
            .text()
            .to_lowercase()
            .contains("cancelled"));
        assert!(app.confirm_dialog().is_none());
        assert_eq!(app.selected_account_slot(), "u-2");
    });
}

#[test]
fn selection_survives_add_rename_and_reload_by_stable_slot_without_phantom() {
    let (_tmp, _guard) = isolate_env();
    run_gtk(|| {
        let backend = FakeBackend::new();
        backend.insert_entry(SECRET_SCHEMA_NAME, "A", "Work", TOKENS[0].1);
        backend.insert_entry(SECRET_SCHEMA_NAME, "B", "Backup", TOKENS[1].1);
        backend.insert_entry(SECRET_SCHEMA_NAME, "u-9", "Gamma", "sk-fake-gamma");
        let store = SecretServiceStore::with_backend(backend.clone());
        let dispatch = Arc::new(FakeDispatch::default());
        let app = SwitcherApp::with_store_and_dispatch(Box::new(store), dispatch.clone());
        let _window_guard = WindowGuard(app.window.clone());
        show_app(&app);

        assert_eq!(app.account_slots(), vec!["A", "B", "u-9"]);
        assert_active_account(&app, "A", "Work");
        select_account(&app, "u-9");
        assert_active_account(&app, "u-9", "Gamma");

        app.new_name_entry.set_text("Delta");
        app.token_entry.set_text("sk-fake-delta");
        app.add_button.clicked();
        drain_events();
        let delta_slot = app
            .account_slots()
            .into_iter()
            .find(|slot| app.account_name_for(slot).as_deref() == Some("Delta"))
            .expect("delta slot");
        assert_ne!(delta_slot, "u-9");
        assert_active_account(&app, "u-9", "Gamma");

        app.rename_entry.set_text("Gamma Renamed");
        app.rename_button.clicked();
        drain_events();
        assert_active_account(&app, "u-9", "Gamma Renamed");

        let mut external = SecretServiceStore::with_backend(backend.clone());
        external.rename_account("u-9", "Gamma External").unwrap();
        backend.set_find_error(Some(KeyringError::Locked));
        app.retry_button.clicked();
        drain_events();
        assert!(app.account_slots().is_empty());
        assert!(account_rows(&app).is_empty());
        assert_eq!(app.selected_account_slot(), "");
        assert_eq!(app.selected_account_name(), None);
        assert_eq!(app.apply_button.label().as_deref(), Some("Apply…"));
        assert!(app.keyring_message.text().contains("locked"));
        assert!(!window_text(&app).contains("Slot A"));
        assert!(!window_text(&app).contains("Gamma"));

        backend.set_find_error(None);
        app.retry_button.clicked();
        drain_events();
        assert_eq!(app.account_slots().len(), 4);
        assert_active_account(&app, "u-9", "Gamma External");
        assert_eq!(dispatch.call_count(), 0);
        assert_eq!(backend.secret("A").as_deref(), Some(TOKENS[0].1));
        assert_eq!(backend.secret("B").as_deref(), Some(TOKENS[1].1));
        assert_eq!(backend.secret("u-9").as_deref(), Some("sk-fake-gamma"));
    });
}

#[test]
fn legacy_ab_entries_keep_slots_default_names_and_label_only_rename_with_real_store() {
    let (_tmp, _guard) = isolate_env();
    run_gtk(|| {
        let backend = FakeBackend::new();
        backend.insert_entry(
            SECRET_SCHEMA_NAME,
            "A",
            "OpenCode Go token slot A",
            TOKENS[0].1,
        );
        backend.insert_entry(SECRET_SCHEMA_NAME, "B", "", TOKENS[1].1);
        backend.insert_entry("org.example.other", "A", "Foreign", "sk-foreign-private");
        let store = SecretServiceStore::with_backend(backend.clone());
        let dispatch = Arc::new(FakeDispatch::new(make_report(
            FleetResult::Updated,
            vec![updated_device(DeviceId::Legion)],
        )));
        let app = SwitcherApp::with_store_and_dispatch(Box::new(store), dispatch.clone());
        let _window_guard = WindowGuard(app.window.clone());
        show_app(&app);

        assert_eq!(app.account_slots(), vec!["A", "B"]);
        assert_eq!(app.account_names(), vec!["Slot A", "Slot B"]);
        assert_eq!(
            app.account_state_label("A").unwrap().text().as_str(),
            "Saved in keyring"
        );
        assert_eq!(
            app.account_state_label("B").unwrap().text().as_str(),
            "Saved in keyring"
        );
        let text = window_text(&app);
        assert!(!text.contains(TOKENS[0].1));
        assert!(!text.contains(TOKENS[1].1));
        assert!(!text.contains("sk-foreign-private"));
        assert!(!text.contains("Foreign"));
        assert_eq!(backend.label_calls().len(), 0);
        assert_eq!(backend.store_calls().len(), 0);

        app.rename_entry.set_text("Trabajo");
        app.rename_button.clicked();
        drain_events();
        assert_eq!(backend.label_calls().len(), 1);
        assert_eq!(backend.label_calls()[0].1, "Trabajo");
        assert_eq!(
            backend.label_calls()[0].0,
            vec![
                ("xdg:schema".to_string(), SECRET_SCHEMA_NAME.to_string()),
                ("slot".to_string(), "A".to_string()),
            ]
        );
        assert_eq!(backend.store_calls().len(), 0);
        assert_eq!(
            backend
                .entries()
                .get(&(SECRET_SCHEMA_NAME.to_string(), "A".to_string()))
                .map(String::as_str),
            Some(TOKENS[0].1)
        );
        assert_eq!(app.account_slots(), vec!["A", "B"]);
        assert_eq!(app.account_names(), vec!["Trabajo", "Slot B"]);
        assert_active_account(&app, "A", "Trabajo");
        assert!(app
            .apply_button
            .label()
            .unwrap_or_default()
            .contains("Trabajo"));
        assert!(!window_text(&app).contains(TOKENS[0].1));

        app.token_entry.set_text("sk-fake-a-updated");
        app.update_button.clicked();
        drain_events();
        let calls = backend.store_calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].0, "Trabajo");
        assert_eq!(
            calls[0].1,
            vec![
                ("xdg:schema".to_string(), SECRET_SCHEMA_NAME.to_string()),
                ("slot".to_string(), "A".to_string()),
            ]
        );
        assert_eq!(calls[0].2, "sk-fake-a-updated");
        assert!(calls[0].3);
        assert_eq!(
            backend
                .entries()
                .get(&(SECRET_SCHEMA_NAME.to_string(), "B".to_string()))
                .map(String::as_str),
            Some(TOKENS[1].1)
        );
        assert_eq!(
            backend
                .entries()
                .get(&(SECRET_SCHEMA_NAME.to_string(), "A".to_string()))
                .map(String::as_str),
            Some("sk-fake-a-updated")
        );
        assert_eq!(
            backend
                .entries()
                .get(&("org.example.other".to_string(), "A".to_string()))
                .map(String::as_str),
            Some("sk-foreign-private")
        );
        let labels_before = backend.label_calls().len();
        app.rename_entry.set_text("slot b");
        app.rename_button.clicked();
        drain_events();
        assert_eq!(backend.label_calls().len(), labels_before);
        assert_eq!(app.account_names(), vec!["Trabajo", "Slot B"]);
        assert!(dispatch.calls().is_empty());
        assert!(!window_text(&app).contains("sk-fake-a-updated"));
    });
}

#[test]
fn many_named_accounts_and_long_names_scroll_with_fixed_footer() {
    let (_tmp, _guard) = isolate_env();
    run_gtk(|| {
        let store = FakeStore::new();
        for index in 0..12 {
            store.insert_account(
                &format!("account-{index:02}"),
                &format!(
                    "Cuenta {index:02} — nombre largo para comprobar el desplazamiento y ajuste {}",
                    "detalle ".repeat(8)
                ),
                &format!("sk-fake-many-{index:02}"),
            );
        }
        let app = make_app(store, Arc::new(FakeDispatch::default()));
        let _window_guard = WindowGuard(app.window.clone());
        show_app(&app);
        pump_until(
            || {
                app.window.is_realized()
                    && app.apply_button.is_realized()
                    && app.apply_button.allocation().height() > 0
            },
            "many accounts layout",
        );
        assert_eq!(app.window.size(), (1040, 700));
        assert_eq!(app.account_slots().len(), 12);
        let names = app.account_names();
        assert_eq!(names.len(), 12);
        assert!(!names
            .iter()
            .any(|name| name == "Slot A" || name == "Slot B"));
        for index in 0..12 {
            assert!(names
                .iter()
                .any(|name| name.starts_with(&format!("Cuenta {index:02} —"))));
        }
        let long_slot = "account-11";
        let row = account_row_for(&app, long_slot).expect("long-name row");
        let accessible = row.accessible().expect("accessible");
        assert!(accessible
            .name()
            .unwrap_or_default()
            .contains("Cuenta 11 —"));
        let scroller = scroll_ancestor(row.upcast_ref::<gtk::Widget>()).expect("account scroller");
        assert_eq!(
            scroller.policy(),
            (gtk::PolicyType::Automatic, gtk::PolicyType::Automatic)
        );
        assert!(
            scroller.vadjustment().upper() > scroller.vadjustment().page_size(),
            "many accounts should scroll instead of expanding unbounded"
        );
        select_account(&app, long_slot);
        assert_active_account(&app, long_slot, &names[11]);
        let name_label = app
            .account_name_label(long_slot)
            .expect("account name label");
        assert!(name_label.is_line_wrap());
        let full_name = name_label.text().to_string();
        assert!(full_name.contains("detalle"));
        scroller
            .vadjustment()
            .set_value(scroller.vadjustment().upper());
        drain_events();
        assert!(window_text(&app).contains(&format!("Active for Apply: \"{full_name}\"")));
        let selected = account_list_widget(&app)
            .selected_row()
            .expect("selected row");
        assert_eq!(
            row_labels(&selected)
                .iter()
                .filter(|label| label.as_str() == "Active")
                .count(),
            1
        );
        assert!(scroll_ancestor(app.apply_button.upcast_ref::<gtk::Widget>()).is_none());
        let content = app.window.child().expect("content child");
        let visible_height = content.allocation().height();
        let (_, y) = app
            .apply_button
            .translate_coordinates(&content, 0, 0)
            .expect("apply coordinates");
        assert!(y >= 0);
        assert!(y + app.apply_button.allocation().height() <= visible_height);
        let text = window_text(&app);
        assert!(!text.contains("sk-fake-many-"));
    });
}

#[test]
fn confirmation_rejects_account_rename_token_update_and_keyring_failure_without_dispatch() {
    let (_tmp, _guard) = isolate_env();
    run_gtk(|| {
        let store = FakeStore::with_values(&[(Slot::A, TOKENS[0].1)]);
        let report = make_report(
            FleetResult::Updated,
            vec![updated_device(DeviceId::Hexatron)],
        );
        let dispatch = Arc::new(FakeDispatch::new(report));
        let app = make_app(store.clone(), dispatch.clone());
        let _window_guard = WindowGuard(app.window.clone());
        show_app(&app);
        app.device_checks[&DeviceId::Hexatron].set_active(true);
        drain_events();

        app.apply_button.clicked();
        drain_events();
        let dialog = app.confirm_dialog().expect("confirmation");
        app.rename_entry.set_text("Renamed While Confirming");
        app.rename_button.clicked();
        drain_events();
        dialog.response(gtk::ResponseType::Ok);
        drain_events();
        assert!(app.confirm_dialog().is_none());
        assert_eq!(dispatch.call_count(), 0);
        assert!(app
            .feedback_label
            .text()
            .to_lowercase()
            .contains("cancelled"));

        app.apply_button.clicked();
        drain_events();
        let dialog = app.confirm_dialog().expect("confirmation after rename");
        app.token_entry.set_text("sk-fake-updated-during-confirm");
        app.update_button.clicked();
        drain_events();
        dialog.response(gtk::ResponseType::Ok);
        drain_events();
        assert!(app.confirm_dialog().is_none());
        assert_eq!(dispatch.call_count(), 0);
        assert!(app
            .feedback_label
            .text()
            .to_lowercase()
            .contains("cancelled"));

        app.apply_button.clicked();
        drain_events();
        let dialog = app
            .confirm_dialog()
            .expect("confirmation before keyring failure");
        store.set_save_failure(Some(KeyringError::Locked));
        app.token_entry.set_text("sk-fake-failed-during-confirm");
        app.update_button.clicked();
        drain_events();
        assert_eq!(app.token_entry.text().as_str(), "");
        dialog.response(gtk::ResponseType::Ok);
        drain_events();
        assert!(app.confirm_dialog().is_none());
        assert_eq!(dispatch.call_count(), 0);
        assert!(app
            .feedback_label
            .text()
            .to_lowercase()
            .contains("cancelled"));

        store.set_save_failure(None);
        app.apply_button.clicked();
        drain_events();
        let dialog = app.confirm_dialog().expect("final confirmation");
        dialog.response(gtk::ResponseType::Ok);
        pump_until(|| !app.running(), "final dispatch after failures");
        assert_eq!(dispatch.call_count(), 1);
        assert_eq!(dispatch.calls()[0].token, "sk-fake-updated-during-confirm");
        assert_eq!(
            store.account_entry("A").map(|entry| entry.1),
            Some("sk-fake-updated-during-confirm".to_string())
        );
        assert!(!window_text(&app).contains("sk-fake-updated-during-confirm"));

        store.set_load_failure(Some(KeyringError::Failed));
        app.apply_button.clicked();
        let stale = app.confirm_dialog().expect("stale read confirmation");
        stale.response(gtk::ResponseType::Ok);
        drain_events();
        assert_eq!(dispatch.call_count(), 1);
        let feedback = app.feedback_label.text().to_lowercase();
        assert!(feedback.contains("cancelled"));
        assert!(app.keyring_message.text().to_lowercase().contains("failed"));
    });
}

#[test]
fn external_account_swap_blocks_stale_update_and_confirmation() {
    let (_tmp, _guard) = isolate_env();
    run_gtk(|| {
        let backend = FakeBackend::new();
        backend.insert_entry(SECRET_SCHEMA_NAME, "A", "Work", TOKENS[0].1);
        backend.insert_entry(SECRET_SCHEMA_NAME, "B", "Backup", TOKENS[1].1);
        let store = SecretServiceStore::with_backend(backend.clone());
        let dispatch = Arc::new(FakeDispatch::default());
        let app = SwitcherApp::with_store_and_dispatch(Box::new(store), dispatch.clone());
        let _window_guard = WindowGuard(app.window.clone());
        show_app(&app);
        app.device_checks[&DeviceId::Hexatron].set_active(true);
        drain_events();
        app.apply_button.clicked();
        let dialog = app.confirm_dialog().expect("confirmation for Work");
        let mut external = SecretServiceStore::with_backend(backend.clone());
        external.rename_account("A", "Personal").unwrap();
        external.rename_account("B", "Work").unwrap();
        let stale = external.update_account_token("B", "Work", Some(TOKENS[0].1), "sk-x");
        assert!(stale.is_err());
        dialog.response(gtk::ResponseType::Ok);
        pump_until(|| !app.running(), "stale confirmation outcome");
        assert_eq!(dispatch.call_count(), 0);
        let feedback = app.feedback_label.text().to_lowercase();
        assert!(feedback.contains("cancelled"));
        app.token_entry.set_text("sk-fake-overwrite");
        app.update_button.clicked();
        drain_events();
        assert_eq!(backend.secret("A").as_deref(), Some(TOKENS[0].1));
        assert_eq!(backend.secret("B").as_deref(), Some(TOKENS[1].1));
        assert_eq!(app.token_entry.text().as_str(), "");
        assert!(!app.feedback_label.text().contains("Token updated"));
        assert_eq!(app.selected_account_name().as_deref(), Some("Work"));
        assert_eq!(dispatch.call_count(), 0);
    });
}

#[test]
fn legacy_label_aliases_and_ambiguous_names_are_rejected() {
    let backend = FakeBackend::new();
    backend.insert_entry(SECRET_SCHEMA_NAME, "A", "", TOKENS[0].1);
    backend.insert_entry(SECRET_SCHEMA_NAME, "B", "", TOKENS[1].1);
    let mut store = SecretServiceStore::with_backend(backend.clone());
    store.rename_account("A", "Work").unwrap();
    store.rename_account("B", "Slot A").unwrap();
    let legacy = "OpenCode Go token slot A";
    assert!(store.rename_account("A", legacy).is_err());
    let label = backend.label_of(SECRET_SCHEMA_NAME, "A");
    assert_eq!(label.as_deref(), Some("Work"));
    assert_eq!(backend.secret("A").as_deref(), Some(TOKENS[0].1));
    assert_eq!(backend.secret("B").as_deref(), Some(TOKENS[1].1));
    backend.insert_entry(SECRET_SCHEMA_NAME, "A", legacy, TOKENS[0].1);
    backend.insert_entry(SECRET_SCHEMA_NAME, "B", "Slot A", TOKENS[1].1);
    assert_eq!(store.load_accounts().err(), Some(KeyringError::Failed));
    let mut empty = SecretServiceStore::with_backend(FakeBackend::new());
    let accounts = empty.load_accounts().unwrap();
    let names: Vec<_> = accounts.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, ["Slot A", "Slot B"]);
    assert!(accounts.iter().all(|account| account.token.is_none()));
}
