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
    slot_attributes, KeyringBackend, KeyringError, SecretServiceStore, Slot, TokenStore,
    SECRET_SCHEMA_NAME,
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

#[derive(Default)]
struct FakeStoreState {
    values: BTreeMap<Slot, String>,
    load_failure: Option<KeyringError>,
    save_failure: Option<KeyringError>,
    load_calls: Vec<Slot>,
    save_attempts: Vec<(Slot, String)>,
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
            store
                .state
                .lock()
                .unwrap()
                .values
                .insert(*slot, (*value).to_string());
        }
        store
    }

    fn values(&self) -> BTreeMap<Slot, String> {
        self.state.lock().unwrap().values.clone()
    }

    fn load_calls(&self) -> Vec<Slot> {
        self.state.lock().unwrap().load_calls.clone()
    }

    fn save_attempts(&self) -> Vec<(Slot, String)> {
        self.state.lock().unwrap().save_attempts.clone()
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
fn initial_window_shows_six_devices_slots_and_no_online_claims() {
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
        assert_eq!(
            app.slot_radios.keys().copied().collect::<Vec<_>>(),
            [Slot::A, Slot::B]
        );
        assert_eq!(app.slot_state_labels[&Slot::A].text().as_str(), "Empty");
        assert_eq!(app.slot_state_labels[&Slot::B].text().as_str(), "Empty");
        assert_eq!(app.apply_button.label().as_deref(), Some("Apply slot A…"));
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
            app.token_entry.clone().upcast(),
            app.save_button.clone().upcast(),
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
            app.slot_radios
                .values()
                .map(|widget| widget.clone().upcast::<gtk::Widget>()),
        );
        for widget in widgets {
            let accessible = widget.accessible().expect("accessible object");
            assert!(!accessible.name().unwrap_or_default().is_empty());
        }
        assert_eq!(app.username_entries.len(), 6);

        app.slot_radios[&Slot::B].set_active(true);
        drain_events();
        assert_eq!(app.save_button.label().as_deref(), Some("Save to slot B"));
        assert_eq!(app.apply_button.label().as_deref(), Some("Apply slot B…"));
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
        app.token_entry.set_text(token_a);
        app.save_button.clicked();
        drain_events();
        assert_eq!(store.save_attempts(), vec![(Slot::A, token_a.to_string())]);
        assert_eq!(
            store.values().get(&Slot::A).map(String::as_str),
            Some(token_a)
        );
        assert_eq!(app.token_entry.text().as_str(), "");
        assert_eq!(
            app.slot_state_labels[&Slot::A].text().as_str(),
            "Saved in keyring"
        );
        let feedback = app.feedback_label.text();
        assert!(feedback.contains("Token saved to slot A"));
        assert!(feedback.contains("not been applied"));
        assert!(!window_text(&app).contains(token_a));

        let replacement = "sk-fake-slot-A2";
        app.token_entry.set_text(replacement);
        app.save_button.clicked();
        drain_events();
        assert_eq!(
            store.values().get(&Slot::A).map(String::as_str),
            Some(replacement)
        );
        assert_eq!(app.token_entry.text().as_str(), "");
        assert!(!window_text(&app).contains(replacement));

        app.slot_radios[&Slot::B].set_active(true);
        drain_events();
        app.token_entry.set_text(token_b);
        app.save_button.clicked();
        drain_events();
        assert_eq!(
            store.values().get(&Slot::B).map(String::as_str),
            Some(token_b)
        );
        assert_eq!(app.token_entry.text().as_str(), "");
        assert!(app.slot_state_labels[&Slot::B].text().contains("Saved"));
        assert!(dispatch.calls().is_empty());

        let attempts_before = store.save_attempts().len();
        for bad in ["", "bad token", &format!("sk-{}", "a".repeat(513)), "sk-ñ"] {
            app.token_entry.set_text(bad);
            app.save_button.clicked();
            drain_events();
            assert_eq!(store.save_attempts().len(), attempts_before, "bad={bad:?}");
            assert_eq!(app.token_entry.text().as_str(), "");
            assert!(app.feedback_label.text().contains("not saved"));
            if !bad.is_empty() {
                assert!(!window_text(&app).contains(bad));
            }
        }

        let _ = &app;
        drop(_window_guard);
        let app2 = make_app(store.clone(), Arc::new(FakeDispatch::default()));
        let _window_guard2 = WindowGuard(app2.window.clone());
        show_app(&app2);
        assert!(app2.slot_state_labels[&Slot::A].text().contains("Saved"));
        assert!(app2.slot_state_labels[&Slot::B].text().contains("Saved"));
        let joined2 = window_text(&app2);
        for secret in [token_a, replacement, token_b] {
            assert!(!joined2.contains(secret));
        }
    });
}

struct FakeBackendState {
    entries: BTreeMap<(String, String, String), String>,
    find_calls: Vec<Vec<(String, String)>>,
    store_calls: Vec<(String, Vec<(String, String)>, String, bool)>,
    find_override: Option<Vec<String>>,
    find_raw_override: Option<Vec<Vec<u8>>>,
    find_error: Option<KeyringError>,
    store_error: Option<KeyringError>,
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
                store_calls: Vec::new(),
                find_override: None,
                find_raw_override: None,
                find_error: None,
                store_error: None,
            })),
        }
    }

    fn with_entry(slot: Slot, secret: &str) -> Self {
        let backend = Self::new();
        let attributes = slot_attributes(slot);
        backend.state.lock().unwrap().entries.insert(
            (
                attributes[0].1.to_string(),
                attributes[1].0.to_string(),
                attributes[1].1.to_string(),
            ),
            secret.to_string(),
        );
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

    fn find_calls(&self) -> Vec<Vec<(String, String)>> {
        self.state.lock().unwrap().find_calls.clone()
    }

    fn store_calls(&self) -> Vec<(String, Vec<(String, String)>, String, bool)> {
        self.state.lock().unwrap().store_calls.clone()
    }

    fn entries(&self) -> BTreeMap<(String, String, String), String> {
        self.state.lock().unwrap().entries.clone()
    }
}

impl KeyringBackend for FakeBackend {
    fn find_secrets(
        &mut self,
        attributes: &[(&'static str, &'static str)],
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
        let key = (pairs[0].1.clone(), pairs[1].0.clone(), pairs[1].1.clone());
        Ok(state
            .entries
            .get(&key)
            .map(|value| vec![Zeroizing::new(value.as_bytes().to_vec())])
            .unwrap_or_default())
    }

    fn store_secret(
        &mut self,
        label: &str,
        attributes: &[(&'static str, &'static str)],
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
        let key = (pairs[0].1.clone(), pairs[1].0.clone(), pairs[1].1.clone());
        if !replace && state.entries.contains_key(&key) {
            return Err(KeyringError::Failed);
        }
        state.entries.insert(key, secret_text);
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
        assert!(!app.save_button.is_sensitive());
        assert!(!app.token_entry.is_sensitive());
        assert!(!app.apply_button.is_sensitive());
        assert!(!window_text(&app).contains(TOKENS[0].1));
        assert_eq!(
            app.slot_state_labels[&Slot::A].text().as_str(),
            "Not loaded"
        );
        assert_eq!(store.load_calls(), vec![Slot::A]);

        store.set_load_failure(None);
        app.retry_button.clicked();
        drain_events();
        assert_eq!(
            app.slot_state_labels[&Slot::A].text().as_str(),
            "Saved in keyring"
        );
        assert_eq!(app.slot_state_labels[&Slot::B].text().as_str(), "Empty");
        assert!(!gtk::prelude::WidgetExt::is_visible(&app.keyring_message));
        assert!(!gtk::prelude::WidgetExt::is_visible(&app.retry_button));
        assert!(app.save_button.is_sensitive());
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
        drop(_window_guard_failed);

        let bad_store = FakeStore::new();
        bad_store
            .state
            .lock()
            .unwrap()
            .values
            .insert(Slot::A, "not a valid token private".to_string());
        let app3 = make_app(bad_store, Arc::new(FakeDispatch::default()));
        let _window_guard3 = WindowGuard(app3.window.clone());
        show_app(&app3);
        assert_eq!(
            app3.slot_state_labels[&Slot::A].text().as_str(),
            "Invalid stored value"
        );
        assert!(app3
            .feedback_label
            .text()
            .to_lowercase()
            .contains("invalid"));
        assert!(!window_text(&app3).contains("not a valid token private"));
        assert!(app3.save_button.is_sensitive());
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
        drop(_window_guard3);

        let fail_store = FakeStore::new();
        fail_store.set_save_failure(Some(KeyringError::Failed));
        let app4 = make_app(fail_store.clone(), Arc::new(FakeDispatch::default()));
        let _window_guard4 = WindowGuard(app4.window.clone());
        show_app(&app4);
        app4.slot_radios[&Slot::B].set_active(true);
        drain_events();
        app4.token_entry.set_text(TOKENS[1].1);
        app4.save_button.clicked();
        drain_events();
        assert_eq!(
            fail_store.save_attempts(),
            vec![(Slot::B, TOKENS[1].1.to_string())]
        );
        assert!(fail_store.values().is_empty());
        assert_eq!(app4.token_entry.text().as_str(), "");
        let joined = window_text(&app4);
        assert!(!joined.contains(TOKENS[1].1));
        assert!(!joined.contains("private"));
        assert!(!joined.contains("RuntimeError"));
        assert!(app4.feedback_label.text().contains("not saved to slot B"));
        assert_eq!(app4.slot_state_labels[&Slot::B].text().as_str(), "Empty");
        fail_store.set_save_failure(None);
        app4.token_entry.set_text(TOKENS[1].1);
        app4.save_button.clicked();
        drain_events();
        assert_eq!(
            fail_store.values().get(&Slot::B).map(String::as_str),
            Some(TOKENS[1].1)
        );
        assert_eq!(
            app4.slot_state_labels[&Slot::B].text().as_str(),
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
            .contains("Ready to apply slot A to 2 selected device(s)"));
        assert_eq!(dispatch.call_count(), 0);

        app.apply_button.clicked();
        drain_events();
        let dialog = app.confirm_dialog().expect("confirmation dialog");
        assert!(gtk::prelude::WidgetExt::is_visible(&dialog));
        assert_eq!(dispatch.call_count(), 0);
        let mut texts = Vec::new();
        collect_label_texts(dialog.upcast_ref::<gtk::Widget>(), &mut texts);
        let joined = texts.join("\n");
        assert!(joined.contains("slot A"));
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
        app.slot_radios[&Slot::B].set_active(true);
        drain_events();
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
fn all_and_subset_selection_keep_separate_windows_usernames_and_empty_slot_guard() {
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
            .contains("Ready to apply slot A to 6 selected device(s)"));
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
        app.slot_radios[&Slot::B].set_active(true);
        drain_events();
        app.apply_button.clicked();
        drain_events();
        let dialog = app.confirm_dialog().expect("dialog");
        let mut texts = Vec::new();
        collect_label_texts(dialog.upcast_ref::<gtk::Widget>(), &mut texts);
        let joined = texts.join("\n");
        assert!(joined.contains("slot B"));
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

        let empty_dispatch = Arc::new(FakeDispatch::default());
        let empty_app = make_app(
            FakeStore::with_values(&[(Slot::A, TOKENS[0].1)]),
            empty_dispatch.clone(),
        );
        let _empty_guard = WindowGuard(empty_app.window.clone());
        show_app(&empty_app);
        empty_app.slot_radios[&Slot::B].set_active(true);
        empty_app.select_all_check.clicked();
        drain_events();
        assert!(!empty_app.apply_button.is_sensitive());
        assert!(empty_app
            .apply_hint
            .text()
            .contains("Save a token to the selected slot first"));
        empty_app.apply_button.clicked();
        drain_events();
        assert!(empty_app.confirm_dialog().is_none());
        assert_eq!(empty_dispatch.call_count(), 0);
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
        let store = FakeStore::with_values(&[(Slot::A, TOKENS[0].1)]);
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
            app.save_button.clone().upcast(),
            app.token_entry.clone().upcast(),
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
        for radio in app.slot_radios.values() {
            assert!(!radio.is_sensitive());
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
        app.save_button.clicked();
        app.select_all_check.clicked();
        app.device_checks[&DeviceId::MacMini].set_active(true);
        app.slot_radios[&Slot::B].set_active(true);
        app.username_entries[&DeviceId::Windows].set_text("mallory");
        drain_events();
        assert_eq!(dispatch.call_count(), 1);
        assert!(store.save_attempts().is_empty());
        assert!(app.confirm_dialog().is_none());
        assert!(!app.device_checks[&DeviceId::MacMini].is_active());
        assert!(app.device_checks[&DeviceId::Hexatron].is_active());
        assert!(app.device_checks[&DeviceId::Windows].is_active());
        assert!(app.slot_radios[&Slot::A].is_active());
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
            .contains("Ready to apply slot A to 6 selected device(s)"));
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

        app.slot_radios[&Slot::B].set_active(true);
        drain_events();
        app.apply_button.clicked();
        drain_events();
        let dialog = app.confirm_dialog().expect("dialog");
        let mut texts = Vec::new();
        collect_label_texts(dialog.upcast_ref::<gtk::Widget>(), &mut texts);
        let joined = texts.join("\n");
        assert!(joined.contains("slot B"));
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

        app.slot_radios[&Slot::A].set_active(true);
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
        assert!(joined.contains("slot A"));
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
