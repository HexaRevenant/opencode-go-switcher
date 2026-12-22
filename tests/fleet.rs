//! Public behavior tests for the Rust fleet inventory and SSH dispatch core.
//!
//! Every test uses disposable synthetic homes, fabricated tokens, and either
//! an in-memory transport or a temporary fake `ssh` executable. No test reads
//! real homes, credentials, SSH configuration, or contacts a real host.

#![cfg(not(windows))]

use opencode_go_switcher::fleet::{
    dispatch, dispatch_with, list_devices, normalize_selection, normalize_usernames, plan_dispatch,
    DeviceId, DeviceReason, DispatchOptions, FleetReport, FleetResult, InvalidInput, Platform,
    SshCall, SshOutput, SshTransport, SystemSsh, Transport, TransportFailure, Usernames,
    MAX_REMOTE_REPORT_BYTES,
};
use opencode_go_switcher::receiver::{apply, Reason, Status};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const EXPECTED_SCHEMA: &str = "opencode-go-switcher.fleet.v3";
const POSIX_REMOTE: &str = r#"python3 -B -I -c 'import sys,io;d=sys.stdin.buffer.read();t,_,s=d.partition(b"\n");sys.stdin=type("_S",(),{"buffer":io.BytesIO(t+b"\n")});exec(compile(s,"receiver.py","exec"),{"__name__":"__main__","__file__":"receiver.py"})'"#;
const WINDOWS_REMOTE: &str = r#"py -3 -B -I -c "import sys,io;d=sys.stdin.buffer.read();t,_,s=d.partition(b'\n');sys.stdin=type('_S',(),{'buffer':io.BytesIO(t+b'\n')});exec(compile(s,'receiver.py','exec'),{'__name__':'__main__','__file__':'receiver.py'})""#;
const RECEIVER_BYTES: &[u8] = include_bytes!("../receiver.py");
const UPDATED_REPORT: &str = r#"{"schema":"opencode-go-switcher.receiver.v3","ok":true,"result":"updated","exit_code":0,"clients":{"pi":{"status":"updated","reason":"updated"},"gentle_shell":{"status":"updated","reason":"updated"},"hermes":{"status":"updated","reason":"updated"},"token_bar":{"status":"updated","reason":"updated"},"opencode":{"status":"updated","reason":"updated"},"rune":{"status":"updated","reason":"updated"}}}"#;
const ALL_ADDRESSES: [&str; 6] = [
    "192.168.1.31",
    "192.168.1.42",
    "192.168.1.17",
    "192.168.1.149",
    "192.168.1.77",
    "192.168.1.97",
];

static PATH_LOCK: Mutex<()> = Mutex::new(());

struct PathGuard {
    original: Option<std::ffi::OsString>,
}

impl PathGuard {
    fn prepend(path: &Path) -> Self {
        let original = std::env::var_os("PATH");
        let mut joined = path.as_os_str().to_os_string();
        if let Some(existing) = &original {
            joined.push(":");
            joined.push(existing);
        }
        std::env::set_var("PATH", joined);
        Self { original }
    }
}

impl Drop for PathGuard {
    fn drop(&mut self) {
        match &self.original {
            Some(value) => std::env::set_var("PATH", value),
            None => std::env::remove_var("PATH"),
        }
    }
}

fn tree_state(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, Vec<u8>>) {
        let mut entries: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        for path in entries {
            let rel = path
                .strip_prefix(root)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.file_type().is_dir() {
                out.insert(format!("{rel}/"), Vec::new());
                walk(root, &path, out);
            } else if meta.file_type().is_file() {
                out.insert(rel, fs::read(&path).unwrap());
            } else {
                out.insert(rel, b"other".to_vec());
            }
        }
    }
    let mut out = BTreeMap::new();
    if root.exists() {
        walk(root, root, &mut out);
    }
    out
}

fn assert_no_tmp_files(root: &Path) {
    if !root.exists() {
        return;
    }
    for entry in fs::read_dir(root).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(!name.starts_with(".tmp-"), "leftover temp file: {name}");
        if entry.file_type().unwrap().is_dir() {
            assert_no_tmp_files(&entry.path());
        }
    }
}

fn make_profiles(home: &Path, pi: bool, gentle: bool, hermes: bool, old: &str) -> PathBuf {
    fs::create_dir_all(home).unwrap();
    if pi {
        let path = home.join(".pi/agent/auth.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            serde_json::to_string_pretty(&json!({
                "anthropic": {"type": "api_key", "key": "sk-keep-me"},
                "opencode-go": {"type": "api_key", "key": old},
            }))
            .unwrap(),
        )
        .unwrap();
    }
    if gentle {
        let path = home.join(".gentle-shell/agent/auth.json");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            serde_json::to_string_pretty(&json!({
                "openai": {"type": "api_key", "key": "sk-keep-gentle"},
                "opencode-go": {"type": "api_key", "key": old},
            }))
            .unwrap(),
        )
        .unwrap();
    }
    if hermes {
        let path = home.join(".hermes/.env");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            path,
            format!("OPENCODE_ZEN_API_KEY=zen-keep\nOPENCODE_GO_API_KEY={old}\nUNRELATED=keep\n"),
        )
        .unwrap();
    }
    let token_bar = home.join(".config/token-bar/credentials.json");
    fs::create_dir_all(token_bar.parent().unwrap()).unwrap();
    fs::write(
        &token_bar,
        serde_json::to_string_pretty(&json!({
            "theme": "dark",
            "preferences": {"nested": true},
            "opencodeGoKey": old,
        }))
        .unwrap(),
    )
    .unwrap();
    let opencode = home.join(".local/share/opencode/auth.json");
    fs::create_dir_all(opencode.parent().unwrap()).unwrap();
    fs::write(
        &opencode,
        serde_json::to_string_pretty(&json!({
            "anthropic": {"type": "api", "key": "sk-keep-opencode"},
            "opencode-go": {
                "type": "api",
                "key": old,
                "metadata": {"account": "shared"},
            },
        }))
        .unwrap(),
    )
    .unwrap();
    home.to_path_buf()
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn pi_key(home: &Path) -> String {
    read_json(&home.join(".pi/agent/auth.json"))["opencode-go"]["key"]
        .as_str()
        .unwrap()
        .to_string()
}

fn gentle_key(home: &Path) -> String {
    read_json(&home.join(".gentle-shell/agent/auth.json"))["opencode-go"]["key"]
        .as_str()
        .unwrap()
        .to_string()
}

fn hermes_env(home: &Path) -> String {
    fs::read_to_string(home.join(".hermes/.env")).unwrap()
}

fn token_bar_key(home: &Path) -> String {
    read_json(&home.join(".config/token-bar/credentials.json"))["opencodeGoKey"]
        .as_str()
        .unwrap()
        .to_string()
}

fn opencode_key(home: &Path) -> String {
    read_json(&home.join(".local/share/opencode/auth.json"))["opencode-go"]["key"]
        .as_str()
        .unwrap()
        .to_string()
}

fn assert_all_clients(home: &Path, token: &str) {
    assert_eq!(pi_key(home), token);
    assert_eq!(gentle_key(home), token);
    let env = hermes_env(home);
    assert!(env.contains(&format!("OPENCODE_GO_API_KEY={token}\n")));
    assert!(env.contains("OPENCODE_ZEN_API_KEY=zen-keep\n"));
    assert!(env.contains("UNRELATED=keep\n"));
    assert_eq!(
        read_json(&home.join(".pi/agent/auth.json"))["anthropic"],
        json!({"type": "api_key", "key": "sk-keep-me"})
    );
    assert_eq!(
        read_json(&home.join(".gentle-shell/agent/auth.json"))["openai"],
        json!({"type": "api_key", "key": "sk-keep-gentle"})
    );
    assert_eq!(token_bar_key(home), token);
    let bar = read_json(&home.join(".config/token-bar/credentials.json"));
    assert_eq!(bar["theme"], "dark");
    assert_eq!(bar["preferences"], json!({"nested": true}));
    assert_eq!(opencode_key(home), token);
    let opencode = read_json(&home.join(".local/share/opencode/auth.json"));
    assert_eq!(
        opencode["opencode-go"],
        json!({"type": "api", "key": token, "metadata": {"account": "shared"}})
    );
    assert_eq!(
        opencode["anthropic"],
        json!({"type": "api", "key": "sk-keep-opencode"})
    );
}

fn assert_clients_updated(report: &FleetReport, index: usize) {
    let clients = &report.devices[index].clients;
    for client in [
        &clients.pi,
        &clients.gentle_shell,
        &clients.hermes,
        &clients.token_bar,
        &clients.opencode,
        &clients.rune,
    ] {
        assert_eq!(client.status, Status::Updated);
        assert_eq!(
            client.reason,
            opencode_go_switcher::receiver::Reason::Updated
        );
    }
}

fn assert_clients_updated_without_rune(report: &FleetReport, index: usize) {
    let clients = &report.devices[index].clients;
    for client in [
        &clients.pi,
        &clients.gentle_shell,
        &clients.hermes,
        &clients.token_bar,
        &clients.opencode,
    ] {
        assert_eq!(client.status, Status::Updated);
        assert_eq!(
            client.reason,
            opencode_go_switcher::receiver::Reason::Updated
        );
    }
    assert_eq!(clients.rune.status, Status::Skipped);
    assert_eq!(
        clients.rune.reason,
        opencode_go_switcher::receiver::Reason::ProfileMissing
    );
}

fn assert_report_shape(report: &FleetReport) -> Value {
    let value = serde_json::to_value(report).unwrap();
    let obj = value.as_object().unwrap();
    let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
    keys.sort();
    assert_eq!(keys, ["devices", "exit_code", "ok", "result", "schema"]);
    assert_eq!(obj["schema"], EXPECTED_SCHEMA);
    assert_eq!(report.ok, report.result == FleetResult::Updated);
    assert_eq!(report.exit_code, report.result.exit_code());
    for (index, device) in report.devices.iter().enumerate() {
        assert_eq!(device.ok, device.result == FleetResult::Updated);
        let device_value = &value["devices"][index];
        let mut keys: Vec<&str> = device_value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "address",
                "clients",
                "id",
                "label",
                "ok",
                "reason",
                "result",
                "transport",
            ]
        );
        let client_keys: Vec<&str> = device_value["clients"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            client_keys,
            [
                "pi",
                "gentle_shell",
                "hermes",
                "token_bar",
                "opencode",
                "rune"
            ]
        );
        for client in device_value["clients"].as_object().unwrap().values() {
            let mut keys: Vec<&str> = client
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            keys.sort();
            assert_eq!(keys, ["reason", "status"]);
            assert!(matches!(
                client["status"].as_str(),
                Some("updated" | "skipped" | "failed")
            ));
        }
    }
    value
}

fn assert_invalid_report(report: &FleetReport) {
    assert_report_shape(report);
    assert_eq!(report.schema, EXPECTED_SCHEMA);
    assert_eq!(report.result, FleetResult::InvalidInput);
    assert!(!report.ok);
    assert_eq!(report.exit_code, 2);
    assert!(report.devices.is_empty());
}

fn assert_no_secret(report: &FleetReport, fragments: &[&str]) {
    let serialized = serde_json::to_string(report).unwrap();
    for fragment in fragments {
        assert!(
            !serialized.contains(fragment),
            "report leaked {fragment:?}: {serialized}"
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RecordedCall {
    address: &'static str,
    username: Option<String>,
    platform: Platform,
    remote_command: &'static str,
    payload: Vec<u8>,
}

enum FakeReply {
    Apply,
    Raw { exit_code: i32, stdout: Vec<u8> },
    Failure(TransportFailure),
}

struct FakeSsh {
    homes: BTreeMap<&'static str, PathBuf>,
    replies: BTreeMap<&'static str, FakeReply>,
    calls: Vec<RecordedCall>,
}

impl FakeSsh {
    fn new(homes: &[(&'static str, PathBuf)]) -> Self {
        Self {
            homes: homes.iter().cloned().collect(),
            replies: BTreeMap::new(),
            calls: Vec::new(),
        }
    }

    fn reply(&mut self, address: &'static str, reply: FakeReply) {
        self.replies.insert(address, reply);
    }

    fn apply_default(&mut self, address: &'static str) {
        self.replies.insert(address, FakeReply::Apply);
    }
}

impl SshTransport for FakeSsh {
    fn run(&mut self, call: &SshCall<'_>) -> Result<SshOutput, TransportFailure> {
        let payload = call.payload().to_vec();
        self.calls.push(RecordedCall {
            address: call.address(),
            username: call.username().map(str::to_owned),
            platform: call.platform(),
            remote_command: call.remote_command(),
            payload: payload.clone(),
        });
        match self.replies.get(call.address()) {
            Some(FakeReply::Failure(failure)) => return Err(*failure),
            Some(FakeReply::Raw { exit_code, stdout }) => {
                return Ok(SshOutput {
                    exit_code: *exit_code,
                    stdout: stdout.clone(),
                })
            }
            Some(FakeReply::Apply) | None => {}
        }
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
        let report = apply(home, token);
        let mut stdout = serde_json::to_vec(&report).unwrap();
        stdout.push(b'\n');
        Ok(SshOutput {
            exit_code: i32::from(report.exit_code),
            stdout,
        })
    }
}

fn payload(token: &str) -> Vec<u8> {
    let mut data = token.as_bytes().to_vec();
    data.push(b'\n');
    data.extend_from_slice(RECEIVER_BYTES);
    data
}

fn homes_for(base: &Path, addresses: &[&'static str]) -> Vec<(&'static str, PathBuf)> {
    addresses
        .iter()
        .map(|address| {
            let home = base.join(format!("host-{address}"));
            fs::create_dir_all(&home).unwrap();
            (*address, home)
        })
        .collect()
}

#[test]
fn inventory_lists_exactly_six_fixed_devices_without_60() {
    let devices = list_devices();
    assert_eq!(devices.len(), 6);
    let expected = [
        (
            DeviceId::Hexatron,
            "hexatron",
            "Hexatron",
            "192.168.1.31",
            Platform::Posix,
            false,
        ),
        (
            DeviceId::Windows,
            "windows",
            "Windows",
            "192.168.1.42",
            Platform::Windows,
            false,
        ),
        (
            DeviceId::MacMini,
            "mac-mini",
            "Mac mini",
            "192.168.1.17",
            Platform::Posix,
            false,
        ),
        (
            DeviceId::Legion,
            "legion",
            "Legion",
            "192.168.1.149",
            Platform::Posix,
            true,
        ),
        (
            DeviceId::Unnamed,
            "unnamed",
            "Windows (.77)",
            "192.168.1.77",
            Platform::Windows,
            false,
        ),
        (
            DeviceId::MacBookNeo,
            "macbook-neo",
            "MacBook Neo",
            "192.168.1.97",
            Platform::Posix,
            false,
        ),
    ];
    assert_eq!(DeviceId::ALL.len(), 6);
    for (index, (id, id_text, label, address, platform, local)) in expected.iter().enumerate() {
        let device = &devices[index];
        assert_eq!(device.id, *id);
        assert_eq!(device.id.as_str(), *id_text);
        assert_eq!(DeviceId::ALL[index], *id);
        assert_eq!(DeviceId::parse(id_text), Some(*id));
        assert_eq!(DeviceId::parse(address), Some(*id));
        assert_eq!(device.label, *label);
        assert_eq!(device.address, *address);
        assert_eq!(device.platform, *platform);
        assert_eq!(device.local_controller, *local);
        assert_eq!(device.identity_source, "assumption");
    }
    assert_eq!(DeviceId::parse("192.168.1.60"), None);
    assert_eq!(DeviceId::parse("10.0.0.9"), None);
    let serialized = serde_json::to_string(devices).unwrap();
    assert!(!serialized.contains("192.168.1.60"));
    let unnamed = serde_json::to_value(&devices[4]).unwrap();
    assert_eq!(unnamed["label"], "Windows (.77)");
    assert_eq!(unnamed["address"], "192.168.1.77");
    assert_eq!(unnamed["platform"], "windows");
    let neo = serde_json::to_value(&devices[5]).unwrap();
    assert_eq!(neo["label"], "MacBook Neo");
    assert_eq!(neo["address"], "192.168.1.97");
    assert_eq!(neo["platform"], "posix");
}

#[test]
fn selection_normalizes_all_subsets_and_rejects_unknown_hosts() {
    assert_eq!(
        normalize_selection(&["all"]).unwrap(),
        DeviceId::ALL.to_vec()
    );
    assert_eq!(
        normalize_selection(&[String::from("all")]).unwrap(),
        DeviceId::ALL.to_vec()
    );
    assert_eq!(
        normalize_selection(&["legion", "hexatron"]).unwrap(),
        vec![DeviceId::Hexatron, DeviceId::Legion]
    );
    assert_eq!(
        normalize_selection(&[
            "192.168.1.77",
            "unnamed",
            "unnamed",
            "windows",
            "192.168.1.42",
            "192.168.1.97",
            "macbook-neo",
        ])
        .unwrap(),
        vec![DeviceId::Windows, DeviceId::Unnamed, DeviceId::MacBookNeo]
    );
    assert_eq!(
        normalize_selection(&["192.168.1.17"]).unwrap(),
        vec![DeviceId::MacMini]
    );
    assert_eq!(
        normalize_selection(&["192.168.1.77"]).unwrap(),
        vec![DeviceId::Unnamed]
    );
    assert_eq!(
        normalize_selection(&["192.168.1.97"]).unwrap(),
        vec![DeviceId::MacBookNeo]
    );
    assert_eq!(
        normalize_selection(&["hexatron", "192.168.1.31", "hexatron"]).unwrap(),
        vec![DeviceId::Hexatron]
    );

    let invalid: &[&[&str]] = &[
        &[],
        &["10.0.0.9"],
        &["-oProxyCommand=id"],
        &["192.168.1.31 "],
        &["evil.example"],
        &["192.168.1.60"],
        &["hexatron", "192.168.1.60"],
        &["all", "hexatron"],
    ];
    for selection in invalid {
        assert_eq!(
            normalize_selection(selection),
            Err(InvalidInput::Selection),
            "{selection:?}"
        );
    }
    assert_eq!(InvalidInput::Selection.reason(), "invalid_selection");
}

#[test]
fn plan_validates_usernames_and_exposes_renderer_fields() {
    let mut usernames = Usernames::new();
    usernames.insert("hexatron".to_string(), "alice".to_string());
    usernames.insert("192.168.1.31".to_string(), "alice".to_string());
    usernames.insert("192.168.1.42".to_string(), "bob".to_string());
    usernames.insert("unnamed".to_string(), "carol".to_string());
    usernames.insert("192.168.1.97".to_string(), "dave".to_string());
    usernames.insert("mac-mini".to_string(), "_service-1".to_string());

    let normalized = normalize_usernames(Some(&usernames)).unwrap();
    assert_eq!(
        normalized.get(&DeviceId::Hexatron).map(String::as_str),
        Some("alice")
    );
    assert_eq!(
        normalized.get(&DeviceId::Windows).map(String::as_str),
        Some("bob")
    );
    assert_eq!(
        normalized.get(&DeviceId::MacMini).map(String::as_str),
        Some("_service-1")
    );
    assert_eq!(
        normalized.get(&DeviceId::Unnamed).map(String::as_str),
        Some("carol")
    );
    assert_eq!(
        normalized.get(&DeviceId::MacBookNeo).map(String::as_str),
        Some("dave")
    );
    assert_eq!(normalized.get(&DeviceId::Legion), None);

    let plan = plan_dispatch(&["all"], Some(&usernames)).unwrap();
    assert_eq!(plan.devices.len(), 6);
    let hex = &plan.devices[0];
    assert_eq!(hex.id, DeviceId::Hexatron);
    assert_eq!(hex.label, "Hexatron");
    assert_eq!(hex.address, "192.168.1.31");
    assert_eq!(hex.platform, Platform::Posix);
    assert!(!hex.local_controller);
    assert_eq!(hex.username.as_deref(), Some("alice"));
    let windows = &plan.devices[1];
    assert_eq!(windows.username.as_deref(), Some("bob"));
    let legion = &plan.devices[3];
    assert!(legion.local_controller);
    assert_eq!(legion.username, None);
    let unnamed = &plan.devices[4];
    assert_eq!(unnamed.label, "Windows (.77)");
    assert_eq!(unnamed.platform, Platform::Windows);
    assert_eq!(unnamed.username.as_deref(), Some("carol"));
    let neo = &plan.devices[5];
    assert_eq!(neo.label, "MacBook Neo");
    assert_eq!(neo.platform, Platform::Posix);
    assert_eq!(neo.username.as_deref(), Some("dave"));

    let mut max_user = Usernames::new();
    max_user.insert("hexatron".to_string(), "a".repeat(64));
    assert!(normalize_usernames(Some(&max_user)).is_ok());

    let invalid = json!([
        {"10.0.0.9": "alice"},
        {"hexatron": "alice -oProxyCommand=id"},
        {"hexatron": "-oProxyCommand"},
        {"hexatron": "bad\nuser"},
        {"hexatron": ""},
        {"hexatron": "a".repeat(65)},
        {"hexatron": "1alice"},
        {"hexatron": ".alice"},
        {"hexatron": "alice", "192.168.1.31": "bob"},
        {"192.168.1.60": "alice"},
        {"unnamed": "alice", "192.168.1.60": "bob"},
    ]);
    for case in invalid.as_array().unwrap() {
        let map: Usernames = serde_json::from_value(case.clone()).unwrap();
        assert_eq!(
            normalize_usernames(Some(&map)),
            Err(InvalidInput::Username),
            "{case}"
        );
        assert_eq!(InvalidInput::Username.reason(), "invalid_username");
    }
    assert_eq!(
        plan_dispatch(&["hexatron", "192.168.1.60"], None).unwrap_err(),
        InvalidInput::Selection
    );
}

#[test]
fn invalid_inputs_return_sanitized_report_before_any_effects() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    let local_home = make_profiles(&base.join("local"), true, true, true, "sk-old");
    let hex_home = make_profiles(&base.join("hex"), true, true, true, "sk-old");
    let homes = vec![("192.168.1.31", hex_home.clone())];
    let mut fake = FakeSsh::new(&homes);
    let local = vec!["192.168.1.149".to_string()];
    let options = DispatchOptions {
        local_home: Some(&local_home),
        local_addresses: Some(&local),
    };
    let before_local = tree_state(&local_home);
    let before_hex = tree_state(&hex_home);

    let invalid_tokens = [
        "",
        "bad token",
        "sk-valid\nsk-second",
        "sk-valid\n",
        " sk-valid",
        "sk-valid$",
    ];
    for token in invalid_tokens {
        let report = dispatch_with(
            token,
            &["hexatron", "legion", "unnamed"],
            None,
            &options,
            &mut fake,
        );
        assert_invalid_report(&report);
        assert_no_secret(&report, &["sk-valid", "bad token"]);
    }
    let long = format!("sk-{}", "a".repeat(520));
    for token in [long.as_str(), "sk-\u{e9}"] {
        let report = dispatch_with(
            token,
            &["hexatron", "legion", "unnamed"],
            None,
            &options,
            &mut fake,
        );
        assert_invalid_report(&report);
        assert!(!serde_json::to_string(&report).unwrap().contains(token));
    }
    assert!(fake.calls.is_empty());
    assert_eq!(tree_state(&local_home), before_local);
    assert_eq!(tree_state(&hex_home), before_hex);

    let invalid_selections: &[&[&str]] = &[
        &[],
        &["10.0.0.9"],
        &["-oProxyCommand=id"],
        &["192.168.1.31 "],
        &["evil.example"],
        &["192.168.1.60"],
        &["hexatron", "192.168.1.60"],
    ];
    for selection in invalid_selections {
        let report = dispatch_with("sk-fabricated-valid", selection, None, &options, &mut fake);
        assert_invalid_report(&report);
        let serialized = serde_json::to_string(&report).unwrap();
        assert!(!serialized.contains("10.0.0.9"));
        assert!(!serialized.contains("ProxyCommand"));
        assert!(!serialized.contains("192.168.1.60"));
    }

    let invalid_usernames = json!([
        {"10.0.0.9": "alice"},
        {"hexatron": "alice -oProxyCommand=id"},
        {"hexatron": "-oProxyCommand"},
        {"hexatron": "bad\nuser"},
        {"hexatron": ""},
        {"hexatron": "a".repeat(65)},
        {"hexatron": "alice", "192.168.1.31": "bob"},
        {"192.168.1.60": "alice"},
        {"unnamed": "alice", "192.168.1.60": "bob"},
    ]);
    for case in invalid_usernames.as_array().unwrap() {
        let map: Usernames = serde_json::from_value(case.clone()).unwrap();
        let report = dispatch_with(
            "sk-fabricated-valid",
            &["hexatron", "legion"],
            Some(&map),
            &options,
            &mut fake,
        );
        assert_invalid_report(&report);
    }
    assert!(fake.calls.is_empty());
    assert_eq!(tree_state(&local_home), before_local);
    assert_eq!(tree_state(&hex_home), before_hex);

    let report = dispatch("bad token", &["hexatron"], None);
    assert_invalid_report(&report);
}

#[test]
fn all_six_ab_dispatch_updates_every_client_once_and_isolates_legion() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    let homes = homes_for(base, &ALL_ADDRESSES);
    let mut fake = FakeSsh::new(&homes);
    let remote_legion_home = homes
        .iter()
        .find(|(address, _)| *address == "192.168.1.149")
        .unwrap()
        .1
        .clone();
    let local_home = make_profiles(&base.join("local-legion"), true, true, true, "sk-old");
    for (_, home) in &homes {
        make_profiles(home, true, true, true, "sk-old");
    }
    let remote_legion_before = tree_state(&remote_legion_home);
    let local = vec!["192.168.1.149".to_string()];
    let options = DispatchOptions {
        local_home: Some(&local_home),
        local_addresses: Some(&local),
    };
    let mut usernames = Usernames::new();
    usernames.insert("hexatron".to_string(), "alice".to_string());
    usernames.insert("192.168.1.31".to_string(), "alice".to_string());
    usernames.insert("192.168.1.42".to_string(), "bob".to_string());
    usernames.insert("192.168.1.77".to_string(), "carol".to_string());
    usernames.insert("macbook-neo".to_string(), "dave".to_string());

    let token_a = "sk-fabricated-token-A";
    let report_a = dispatch_with(token_a, &["all"], Some(&usernames), &options, &mut fake);
    let value = assert_report_shape(&report_a);
    assert_eq!(report_a.result, FleetResult::Partial);
    assert_eq!(report_a.exit_code, 4);
    assert!(!report_a.ok);
    assert_eq!(report_a.devices.len(), 6);
    let ids: Vec<&str> = report_a
        .devices
        .iter()
        .map(|device| device.id.as_str())
        .collect();
    assert_eq!(
        ids,
        [
            "hexatron",
            "windows",
            "mac-mini",
            "legion",
            "unnamed",
            "macbook-neo"
        ]
    );
    for (index, device) in report_a.devices.iter().enumerate() {
        assert_eq!(device.result, FleetResult::Partial);
        assert_eq!(device.reason, DeviceReason::ClientSkipped);
        assert!(!device.ok);
        assert_eq!(
            device.transport,
            if device.id == DeviceId::Legion {
                Transport::Local
            } else {
                Transport::Ssh
            }
        );
        assert_clients_updated_without_rune(&report_a, index);
    }
    assert_eq!(report_a.devices[4].label, "Windows (.77)");
    assert_eq!(report_a.devices[4].address, "192.168.1.77");
    assert_eq!(report_a.devices[5].id, DeviceId::MacBookNeo);
    assert_eq!(report_a.devices[5].label, "MacBook Neo");
    assert_eq!(report_a.devices[5].address, "192.168.1.97");
    assert_no_secret(&report_a, &[token_a, "sk-old", "192.168.1.60"]);
    assert_no_tmp_files(&local_home);

    assert_all_clients(&local_home, token_a);
    for (address, home) in &homes {
        if *address == "192.168.1.149" {
            continue;
        }
        assert_all_clients(home, token_a);
        assert_no_tmp_files(home);
    }
    assert_eq!(tree_state(&remote_legion_home), remote_legion_before);

    assert_eq!(fake.calls.len(), 5);
    let destinations: Vec<&str> = fake.calls.iter().map(|call| call.address).collect();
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
    let users: Vec<Option<&str>> = fake
        .calls
        .iter()
        .map(|call| call.username.as_deref())
        .collect();
    assert_eq!(
        users,
        [
            Some("alice"),
            Some("bob"),
            None,
            Some("carol"),
            Some("dave")
        ]
    );
    let platforms: Vec<Platform> = fake.calls.iter().map(|call| call.platform).collect();
    assert_eq!(
        platforms,
        [
            Platform::Posix,
            Platform::Windows,
            Platform::Posix,
            Platform::Windows,
            Platform::Posix
        ]
    );
    for call in &fake.calls {
        let command = match call.platform {
            Platform::Posix => POSIX_REMOTE,
            Platform::Windows => WINDOWS_REMOTE,
        };
        assert_eq!(call.remote_command, command);
        assert_eq!(call.payload, payload(token_a));
        let payload_text = String::from_utf8_lossy(&call.payload);
        assert!(!payload_text.contains("192.168.1.60"));
        assert!(!call.address.contains("192.168.1.60"));
        assert!(!call.remote_command.contains(token_a));
        assert!(call
            .username
            .as_deref()
            .is_none_or(|user| !user.contains(token_a)));
    }
    assert_eq!(value["result"], "partial");

    let token_b = "sk-fabricated-token-B";
    let report_b = dispatch_with(token_b, &["all"], None, &options, &mut fake);
    assert_report_shape(&report_b);
    assert_eq!(report_b.result, FleetResult::Partial);
    assert_eq!(report_b.exit_code, 4);
    assert_no_secret(&report_b, &[token_b, "192.168.1.60"]);
    assert_all_clients(&local_home, token_b);
    for (address, home) in &homes {
        if *address != "192.168.1.149" {
            assert_all_clients(home, token_b);
        }
    }
    assert_eq!(tree_state(&remote_legion_home), remote_legion_before);
    assert_eq!(fake.calls.len(), 10);
    for (index, call) in fake.calls[5..].iter().enumerate() {
        assert_eq!(call.address, destinations[index]);
        assert_eq!(call.username, None);
        assert_eq!(call.payload, payload(token_b));
    }
}

#[test]
fn subset_selection_deduplicates_and_keeps_unselected_devices_unchanged() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    let homes = homes_for(base, &["192.168.1.31", "192.168.1.42", "192.168.1.17"]);
    let mut fake = FakeSsh::new(&homes);
    for (_, home) in &homes {
        make_profiles(home, true, true, true, "sk-old");
    }
    let options = DispatchOptions {
        local_home: None,
        local_addresses: Some(&[]),
    };
    let hex_home = &homes[0].1;
    let windows_home = &homes[1].1;
    let mac_home = &homes[2].1;

    let token_a = "sk-fabricated-token-A";
    let report = dispatch_with(
        token_a,
        &["hexatron", "192.168.1.31", "hexatron"],
        None,
        &options,
        &mut fake,
    );
    assert_report_shape(&report);
    assert_eq!(report.result, FleetResult::Partial);
    assert_eq!(report.devices.len(), 1);
    assert_eq!(report.devices[0].id, DeviceId::Hexatron);
    assert_eq!(fake.calls.len(), 1);
    assert_eq!(fake.calls[0].address, "192.168.1.31");
    assert_eq!(pi_key(hex_home), token_a);
    assert_eq!(pi_key(windows_home), "sk-old");
    assert_eq!(pi_key(mac_home), "sk-old");

    let token_b = "sk-fabricated-token-B";
    let report = dispatch_with(
        token_b,
        &["windows", "192.168.1.42"],
        None,
        &options,
        &mut fake,
    );
    assert_eq!(report.result, FleetResult::Partial);
    assert_eq!(report.devices.len(), 1);
    assert_eq!(report.devices[0].id, DeviceId::Windows);
    assert_eq!(fake.calls.len(), 2);
    assert_eq!(pi_key(windows_home), token_b);
    assert_eq!(pi_key(hex_home), token_a);
    assert_eq!(pi_key(mac_home), "sk-old");

    let report = dispatch_with(token_a, &["192.168.1.42"], None, &options, &mut fake);
    assert_eq!(report.result, FleetResult::Partial);
    assert_eq!(fake.calls.len(), 3);
    assert_eq!(pi_key(windows_home), token_a);
    assert_eq!(pi_key(mac_home), "sk-old");
}

#[test]
fn windows_77_and_macbook_neo_97_individual_and_together_with_own_usernames() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    let homes = homes_for(base, &ALL_ADDRESSES);
    let mut fake = FakeSsh::new(&homes);
    for (_, home) in &homes {
        make_profiles(home, true, true, true, "sk-old");
    }
    let local_home = make_profiles(&base.join("local"), true, true, true, "sk-old");
    let home_by_address = |address: &str| {
        homes
            .iter()
            .find(|(value, _)| *value == address)
            .unwrap()
            .1
            .clone()
    };
    let home_77 = home_by_address("192.168.1.77");
    let home_97 = home_by_address("192.168.1.97");
    let untouched: Vec<(&str, BTreeMap<String, Vec<u8>>)> = ALL_ADDRESSES
        .iter()
        .filter(|address| **address != "192.168.1.77" && **address != "192.168.1.97")
        .map(|address| (*address, tree_state(&home_by_address(address))))
        .collect();
    let options = DispatchOptions {
        local_home: Some(&local_home),
        local_addresses: Some(&[]),
    };

    let token_77 = "sk-fabricated-77";
    let mut user_77 = Usernames::new();
    user_77.insert("unnamed".to_string(), "carol".to_string());
    let report = dispatch_with(
        token_77,
        &["192.168.1.77"],
        Some(&user_77),
        &options,
        &mut fake,
    );
    assert_report_shape(&report);
    assert_eq!(report.result, FleetResult::Partial);
    assert_eq!(report.devices.len(), 1);
    let device = &report.devices[0];
    assert_eq!(device.id, DeviceId::Unnamed);
    assert_eq!(device.label, "Windows (.77)");
    assert_eq!(device.address, "192.168.1.77");
    assert_eq!(device.transport, Transport::Ssh);
    assert_eq!(device.result, FleetResult::Partial);
    assert_eq!(device.reason, DeviceReason::ClientSkipped);
    assert_clients_updated_without_rune(&report, 0);
    assert_all_clients(&home_77, token_77);
    assert_eq!(fake.calls.len(), 1);
    let call = &fake.calls[0];
    assert_eq!(call.address, "192.168.1.77");
    assert_eq!(call.username.as_deref(), Some("carol"));
    assert_eq!(call.platform, Platform::Windows);
    assert_eq!(call.remote_command, WINDOWS_REMOTE);
    assert_eq!(call.payload, payload(token_77));
    assert!(!call.remote_command.contains("192.168.1.60"));
    assert_no_secret(&report, &[token_77, "192.168.1.60"]);
    for (address, before) in &untouched {
        assert_eq!(tree_state(&home_by_address(address)), *before);
    }

    let token_97 = "sk-fabricated-97";
    let mut user_97 = Usernames::new();
    user_97.insert("macbook-neo".to_string(), "dave".to_string());
    let report = dispatch_with(
        token_97,
        &["192.168.1.97"],
        Some(&user_97),
        &options,
        &mut fake,
    );
    assert_eq!(report.result, FleetResult::Partial);
    assert_eq!(report.devices.len(), 1);
    let device = &report.devices[0];
    assert_eq!(device.id, DeviceId::MacBookNeo);
    assert_eq!(device.label, "MacBook Neo");
    assert_eq!(device.address, "192.168.1.97");
    assert_eq!(device.result, FleetResult::Partial);
    assert_eq!(device.reason, DeviceReason::ClientSkipped);
    assert_clients_updated_without_rune(&report, 0);
    assert_all_clients(&home_97, token_97);
    assert_eq!(pi_key(&home_77), token_77);
    assert_eq!(fake.calls.len(), 2);
    let call = &fake.calls[1];
    assert_eq!(call.address, "192.168.1.97");
    assert_eq!(call.username.as_deref(), Some("dave"));
    assert_eq!(call.platform, Platform::Posix);
    assert_eq!(call.remote_command, POSIX_REMOTE);
    assert_eq!(call.payload, payload(token_97));
    for (address, before) in &untouched {
        assert_eq!(tree_state(&home_by_address(address)), *before);
    }

    let token_both = "sk-fabricated-both";
    let mut user_both = Usernames::new();
    user_both.insert("unnamed".to_string(), "carol".to_string());
    user_both.insert("macbook-neo".to_string(), "dave".to_string());
    let report = dispatch_with(
        token_both,
        &["192.168.1.77", "macbook-neo"],
        Some(&user_both),
        &options,
        &mut fake,
    );
    assert_eq!(report.result, FleetResult::Partial);
    let ids: Vec<DeviceId> = report.devices.iter().map(|device| device.id).collect();
    assert_eq!(ids, [DeviceId::Unnamed, DeviceId::MacBookNeo]);
    let addresses: Vec<&str> = report.devices.iter().map(|device| device.address).collect();
    assert_eq!(addresses, ["192.168.1.77", "192.168.1.97"]);
    assert_all_clients(&home_77, token_both);
    assert_all_clients(&home_97, token_both);
    assert_eq!(fake.calls.len(), 4);
    assert_eq!(fake.calls[2].address, "192.168.1.77");
    assert_eq!(fake.calls[2].username.as_deref(), Some("carol"));
    assert_eq!(fake.calls[2].remote_command, WINDOWS_REMOTE);
    assert_eq!(fake.calls[3].address, "192.168.1.97");
    assert_eq!(fake.calls[3].username.as_deref(), Some("dave"));
    assert_eq!(fake.calls[3].remote_command, POSIX_REMOTE);
    for (address, before) in &untouched {
        assert_eq!(tree_state(&home_by_address(address)), *before);
    }
    for (index, call) in fake.calls.iter().enumerate() {
        let expected_token = match index {
            0 => token_77,
            1 => token_97,
            _ => token_both,
        };
        assert!(!call.address.contains("192.168.1.60"));
        assert!(!call.remote_command.contains(token_both));
        assert_eq!(call.payload, payload(expected_token));
    }
}

#[test]
fn process_default_xdg_child_probe() {
    let Some(root) = std::env::var_os("OGS_FLEET_XDG_PROBE_ROOT").map(PathBuf::from) else {
        return;
    };
    let home = root.join("home");
    let explicit = root.join("explicit");
    let service = root.join("xdg/opencode/service.json");
    let addresses = ["192.168.1.149".to_string()];
    let mut fake = FakeSsh::new(&[]);

    let default = dispatch_with(
        "sk-fabricated-xdg-default",
        &["legion"],
        None,
        &DispatchOptions {
            local_home: None,
            local_addresses: Some(&addresses),
        },
        &mut fake,
    );
    assert_report_shape(&default);
    assert_eq!(
        (default.result, default.exit_code, default.ok),
        (FleetResult::Partial, 4, false)
    );
    let device = &default.devices[0];
    assert_eq!(device.transport, Transport::Local);
    assert_eq!(
        (device.result, device.reason),
        (FleetResult::Partial, DeviceReason::ClientFailed)
    );
    assert_eq!(
        (&device.clients.rune.status, &device.clients.rune.reason),
        (&Status::Failed, &Reason::CorruptJson)
    );
    for client in [
        &device.clients.pi,
        &device.clients.gentle_shell,
        &device.clients.hermes,
        &device.clients.token_bar,
        &device.clients.opencode,
    ] {
        assert_eq!(client.status, Status::Updated);
    }
    assert_all_clients(&home, "sk-fabricated-xdg-default");
    assert!(!home.join(".local/state/opencode").exists());
    assert_eq!(fs::read(&service).unwrap(), b"{broken");

    let explicit_token = "sk-fabricated-xdg-explicit";
    let explicit_report = dispatch_with(
        explicit_token,
        &["legion"],
        None,
        &DispatchOptions {
            local_home: Some(&explicit),
            local_addresses: Some(&addresses),
        },
        &mut fake,
    );
    assert_report_shape(&explicit_report);
    let device = &explicit_report.devices[0];
    assert_eq!(
        (device.result, device.reason),
        (FleetResult::Partial, DeviceReason::ClientSkipped)
    );
    assert_eq!(
        (&device.clients.rune.status, &device.clients.rune.reason),
        (&Status::Skipped, &Reason::ProfileMissing)
    );
    assert_clients_updated_without_rune(&explicit_report, 0);
    assert_all_clients(&explicit, explicit_token);
    assert_eq!(pi_key(&home), "sk-fabricated-xdg-default");
    assert!(fake.calls.is_empty());
    assert_eq!(fs::read(&service).unwrap(), b"{broken");
}

#[test]
fn process_default_without_local_home_uses_external_xdg_rune_registration() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let home = root.join("home");
    let explicit = root.join("explicit");
    make_profiles(&home, true, true, true, "sk-old");
    make_profiles(&explicit, true, true, true, "sk-old");
    let state = root.join("xdg/opencode");
    fs::create_dir_all(&state).unwrap();
    let service = state.join("service.json");
    fs::write(&service, b"{broken").unwrap();
    fs::set_permissions(&service, fs::Permissions::from_mode(0o600)).unwrap();
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .env_clear()
        .env("HOME", &home)
        .env("XDG_STATE_HOME", root.join("xdg"))
        .env("OGS_FLEET_XDG_PROBE_ROOT", root)
        .args([
            "--exact",
            "process_default_xdg_child_probe",
            "--test-threads=1",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "child probe failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn legion_updates_in_process_only_when_149_is_local() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    let homes = homes_for(base, &["192.168.1.149"]);
    let mut fake = FakeSsh::new(&homes);
    let remote_legion = homes[0].1.clone();
    make_profiles(&remote_legion, true, true, true, "sk-old");
    let local_home = make_profiles(&base.join("local"), true, true, true, "sk-old");
    let options_local = DispatchOptions {
        local_home: Some(&local_home),
        local_addresses: Some(&["192.168.1.149".to_string()]),
    };
    let token_a = "sk-fabricated-local-A";
    let report = dispatch_with(
        token_a,
        &["legion", "192.168.1.149"],
        None,
        &options_local,
        &mut fake,
    );
    assert_report_shape(&report);
    assert_eq!(report.result, FleetResult::Partial);
    assert_eq!(report.devices.len(), 1);
    let device = &report.devices[0];
    assert_eq!(device.id, DeviceId::Legion);
    assert_eq!(device.address, "192.168.1.149");
    assert_eq!(device.transport, Transport::Local);
    assert_eq!(device.result, FleetResult::Partial);
    assert_eq!(device.reason, DeviceReason::ClientSkipped);
    assert_clients_updated_without_rune(&report, 0);
    assert!(fake.calls.is_empty());
    assert_all_clients(&local_home, token_a);
    assert_eq!(pi_key(&remote_legion), "sk-old");

    let token_b = "sk-fabricated-local-B";
    make_profiles(&remote_legion, true, true, true, "sk-old");
    let local_before = tree_state(&local_home);
    let options_remote = DispatchOptions {
        local_home: Some(&local_home),
        local_addresses: Some(&["192.168.1.31".to_string()]),
    };
    let report = dispatch_with(token_b, &["legion"], None, &options_remote, &mut fake);
    assert_eq!(report.result, FleetResult::Partial);
    let device = &report.devices[0];
    assert_eq!(device.transport, Transport::Ssh);
    assert_eq!(device.address, "192.168.1.149");
    assert_eq!(fake.calls.len(), 1);
    assert_eq!(fake.calls[0].address, "192.168.1.149");
    assert_eq!(tree_state(&local_home), local_before);
    assert_eq!(pi_key(&local_home), token_a);
    assert_all_clients(&remote_legion, token_b);
}

#[test]
fn only_all_five_clients_updated_is_complete_and_partial_outcomes_are_typed() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    let homes = homes_for(
        base,
        &[
            "192.168.1.31",
            "192.168.1.42",
            "192.168.1.17",
            "192.168.1.97",
        ],
    );
    let home_by_address = |address: &str| {
        homes
            .iter()
            .find(|(value, _)| *value == address)
            .unwrap()
            .1
            .clone()
    };
    let hex_home = home_by_address("192.168.1.31");
    let windows_home = home_by_address("192.168.1.42");
    let mac_home = home_by_address("192.168.1.17");
    let neo_home = home_by_address("192.168.1.97");
    make_profiles(&hex_home, false, false, true, "sk-old");
    make_profiles(&windows_home, false, true, true, "sk-old");
    let corrupt_pi = windows_home.join(".pi/agent/auth.json");
    fs::create_dir_all(corrupt_pi.parent().unwrap()).unwrap();
    fs::write(&corrupt_pi, b"{\"opencode-go\":").unwrap();
    fs::create_dir_all(&neo_home).unwrap();
    let neo_corrupt = neo_home.join(".pi/agent/auth.json");
    fs::create_dir_all(neo_corrupt.parent().unwrap()).unwrap();
    fs::write(&neo_corrupt, b"{\"opencode-go\":").unwrap();
    let local_home = make_profiles(&base.join("local"), false, false, true, "sk-old");
    let mut fake = FakeSsh::new(&homes);
    let options = DispatchOptions {
        local_home: Some(&local_home),
        local_addresses: Some(&["192.168.1.149".to_string()]),
    };
    let token = "sk-fabricated-outcomes";

    let report = dispatch_with(token, &["hexatron"], None, &options, &mut fake);
    assert_report_shape(&report);
    assert_eq!(report.result, FleetResult::Partial);
    assert_eq!(report.exit_code, 4);
    assert!(!report.ok);
    let device = &report.devices[0];
    assert_eq!(device.result, FleetResult::Partial);
    assert_eq!(device.reason, DeviceReason::ClientSkipped);
    assert_eq!(device.clients.pi.status, Status::Skipped);
    assert_eq!(
        device.clients.pi.reason,
        opencode_go_switcher::receiver::Reason::ProfileMissing
    );
    assert_eq!(device.clients.gentle_shell.status, Status::Skipped);
    assert_eq!(device.clients.hermes.status, Status::Updated);
    assert_eq!(device.clients.token_bar.status, Status::Updated);
    assert_eq!(device.clients.opencode.status, Status::Updated);
    assert!(!hex_home.join(".pi").exists());
    assert!(!hex_home.join(".gentle-shell").exists());

    let report = dispatch_with(token, &["windows"], None, &options, &mut fake);
    assert_eq!(report.result, FleetResult::Partial);
    let device = &report.devices[0];
    assert_eq!(device.result, FleetResult::Partial);
    assert_eq!(device.reason, DeviceReason::ClientFailed);
    assert_eq!(device.clients.pi.status, Status::Failed);
    assert_eq!(
        device.clients.pi.reason,
        opencode_go_switcher::receiver::Reason::CorruptJson
    );
    assert_eq!(device.clients.gentle_shell.status, Status::Updated);
    assert_eq!(device.clients.hermes.status, Status::Updated);
    assert_eq!(device.clients.token_bar.status, Status::Updated);
    assert_eq!(device.clients.opencode.status, Status::Updated);

    let before_mac = tree_state(&mac_home);
    let report = dispatch_with(token, &["mac-mini"], None, &options, &mut fake);
    assert_eq!(report.result, FleetResult::NoProfiles);
    assert_eq!(report.exit_code, 3);
    assert!(!report.ok);
    let device = &report.devices[0];
    assert_eq!(device.result, FleetResult::NoProfiles);
    assert_eq!(device.reason, DeviceReason::NoProfiles);
    for client in [
        &device.clients.pi,
        &device.clients.gentle_shell,
        &device.clients.hermes,
        &device.clients.token_bar,
        &device.clients.opencode,
        &device.clients.rune,
    ] {
        assert_eq!(client.status, Status::Skipped);
        assert_eq!(
            client.reason,
            opencode_go_switcher::receiver::Reason::ProfileMissing
        );
    }
    assert_eq!(tree_state(&mac_home), before_mac);

    let report = dispatch_with(token, &["macbook-neo"], None, &options, &mut fake);
    assert_eq!(report.result, FleetResult::Failed);
    assert_eq!(report.exit_code, 1);
    let device = &report.devices[0];
    assert_eq!(device.result, FleetResult::Failed);
    assert_eq!(device.reason, DeviceReason::ClientFailed);
    assert_eq!(device.clients.pi.status, Status::Failed);

    let report = dispatch_with(token, &["legion"], None, &options, &mut fake);
    assert_eq!(report.result, FleetResult::Partial);
    let device = &report.devices[0];
    assert_eq!(device.transport, Transport::Local);
    assert_eq!(device.result, FleetResult::Partial);
    assert_eq!(device.reason, DeviceReason::ClientSkipped);
    assert_eq!(device.clients.hermes.status, Status::Updated);
    assert_eq!(device.clients.token_bar.status, Status::Updated);
    assert_eq!(device.clients.opencode.status, Status::Updated);
    assert_eq!(device.clients.pi.status, Status::Skipped);
    assert_eq!(device.clients.rune.status, Status::Skipped);
    assert_eq!(
        device.clients.rune.reason,
        opencode_go_switcher::receiver::Reason::ProfileMissing
    );
    assert!(hermes_env(&local_home).contains(token));
    assert!(!local_home.join(".pi").exists());

    let spoofed_partial = UPDATED_REPORT
        .replace(
            r#""gentle_shell":{"status":"updated","reason":"updated"}"#,
            r#""gentle_shell":{"status":"skipped","reason":"profile_missing"}"#,
        )
        .replace(
            r#""hermes":{"status":"updated","reason":"updated"}"#,
            r#""hermes":{"status":"skipped","reason":"profile_missing"}"#,
        );
    fake.reply(
        "192.168.1.31",
        FakeReply::Raw {
            exit_code: 0,
            stdout: spoofed_partial.as_bytes().to_vec(),
        },
    );
    let report = dispatch_with(token, &["hexatron"], None, &options, &mut fake);
    assert_report_shape(&report);
    assert_eq!(report.result, FleetResult::Partial);
    assert_eq!(report.exit_code, 4);
    assert_eq!(report.devices[0].result, FleetResult::Partial);
    assert_eq!(report.devices[0].reason, DeviceReason::ClientSkipped);
}

#[test]
fn only_new_clients_or_missing_new_clients_never_full_success() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    let homes = homes_for(base, &["192.168.1.31", "192.168.1.42"]);
    let mut fake = FakeSsh::new(&homes);
    let options = DispatchOptions {
        local_home: None,
        local_addresses: Some(&[]),
    };
    let token = "sk-fabricated-only-new-outcome";
    let hex_home = homes[0].1.clone();
    fs::create_dir_all(hex_home.join(".config/token-bar")).unwrap();
    fs::create_dir_all(hex_home.join(".local/share/opencode")).unwrap();

    let report = dispatch_with(token, &["hexatron"], None, &options, &mut fake);
    assert_report_shape(&report);
    assert_eq!(report.result, FleetResult::Partial);
    assert_eq!(report.exit_code, 4);
    assert!(!report.ok);
    let device = &report.devices[0];
    assert_eq!(device.result, FleetResult::Partial);
    assert_eq!(device.reason, DeviceReason::ClientSkipped);
    assert!(!device.ok);
    for client in [
        &device.clients.pi,
        &device.clients.gentle_shell,
        &device.clients.hermes,
        &device.clients.rune,
    ] {
        assert_eq!(client.status, Status::Skipped);
        assert_eq!(
            client.reason,
            opencode_go_switcher::receiver::Reason::ProfileMissing
        );
    }
    for client in [&device.clients.token_bar, &device.clients.opencode] {
        assert_eq!(client.status, Status::Updated);
        assert_eq!(
            client.reason,
            opencode_go_switcher::receiver::Reason::Updated
        );
    }
    assert_eq!(
        read_json(&hex_home.join(".config/token-bar/credentials.json")),
        json!({"opencodeGoKey": token})
    );
    assert_eq!(
        read_json(&hex_home.join(".local/share/opencode/auth.json")),
        json!({"opencode-go": {"type": "api", "key": token}})
    );
    for directory in [".pi", ".gentle-shell", ".hermes"] {
        assert!(!hex_home.join(directory).exists());
    }
    assert_no_secret(&report, &[token]);
    assert_eq!(fake.calls.len(), 1);

    let windows_home = homes[1].1.clone();
    for (path, content) in [
        (
            windows_home.join(".pi/agent/auth.json"),
            json!({"opencode-go": {"type": "api_key", "key": "sk-old"}}),
        ),
        (
            windows_home.join(".gentle-shell/agent/auth.json"),
            json!({"opencode-go": {"type": "api_key", "key": "sk-old"}}),
        ),
    ] {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, serde_json::to_string_pretty(&content).unwrap()).unwrap();
    }
    let hermes_path = windows_home.join(".hermes/.env");
    fs::create_dir_all(hermes_path.parent().unwrap()).unwrap();
    fs::write(&hermes_path, "OPENCODE_GO_API_KEY=sk-old\n").unwrap();

    let report = dispatch_with(token, &["windows"], None, &options, &mut fake);
    assert_report_shape(&report);
    assert_eq!(report.result, FleetResult::Partial);
    assert_eq!(report.exit_code, 4);
    assert!(!report.ok);
    let device = &report.devices[0];
    assert_eq!(device.result, FleetResult::Partial);
    assert_eq!(device.reason, DeviceReason::ClientSkipped);
    for client in [
        &device.clients.pi,
        &device.clients.gentle_shell,
        &device.clients.hermes,
    ] {
        assert_eq!(client.status, Status::Updated);
    }
    for client in [&device.clients.token_bar, &device.clients.opencode] {
        assert_eq!(client.status, Status::Skipped);
        assert_eq!(
            client.reason,
            opencode_go_switcher::receiver::Reason::ProfileMissing
        );
    }
    assert_eq!(device.clients.rune.status, Status::Skipped);
    assert_eq!(
        device.clients.rune.reason,
        opencode_go_switcher::receiver::Reason::ProfileMissing
    );
    assert!(!windows_home.join(".config").exists());
    assert!(!windows_home.join(".local").exists());
    assert_no_secret(&report, &[token]);

    let local_home = base.join("local-only-new");
    fs::create_dir_all(local_home.join(".config/token-bar")).unwrap();
    fs::create_dir_all(local_home.join(".local/share/opencode")).unwrap();
    let local_options = DispatchOptions {
        local_home: Some(&local_home),
        local_addresses: Some(&["192.168.1.149".to_string()]),
    };
    let report = dispatch_with(token, &["legion"], None, &local_options, &mut fake);
    assert_report_shape(&report);
    assert_eq!(report.result, FleetResult::Partial);
    let device = &report.devices[0];
    assert_eq!(device.transport, Transport::Local);
    assert_eq!(device.reason, DeviceReason::ClientSkipped);
    assert_eq!(device.clients.token_bar.status, Status::Updated);
    assert_eq!(device.clients.opencode.status, Status::Updated);
    assert_eq!(
        read_json(&local_home.join(".config/token-bar/credentials.json")),
        json!({"opencodeGoKey": token})
    );
    assert_eq!(
        read_json(&local_home.join(".local/share/opencode/auth.json")),
        json!({"opencode-go": {"type": "api", "key": token}})
    );
    assert!(!local_home.join(".pi").exists());
}

#[test]
fn hostile_unreachable_and_inconsistent_remote_replies_are_rejected_without_leaks() {
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    let homes = homes_for(base, &["192.168.1.31", "192.168.1.17"]);
    let hex_home = homes[0].1.clone();
    let mac_home = homes[1].1.clone();
    make_profiles(&hex_home, true, true, true, "sk-old");
    make_profiles(&mac_home, true, true, true, "sk-old");
    let mut fake = FakeSsh::new(&homes);
    let options = DispatchOptions {
        local_home: None,
        local_addresses: Some(&[]),
    };
    let token = "sk-fabricated-hostile-token";
    let before_hex = tree_state(&hex_home);
    let before_mac = tree_state(&mac_home);
    let valid_clients = json!({
        "pi": {"status": "updated", "reason": "updated"},
        "gentle_shell": {"status": "updated", "reason": "updated"},
        "hermes": {"status": "updated", "reason": "updated"},
        "token_bar": {"status": "updated", "reason": "updated"},
        "opencode": {"status": "updated", "reason": "updated"},
        "rune": {"status": "updated", "reason": "updated"},
    });
    let injected_reason = json!({
        "schema": "opencode-go-switcher.receiver.v3",
        "ok": true,
        "result": "updated",
        "exit_code": 0,
        "clients": {
            "pi": {"status": "updated", "reason": format!("{token} HOSTILE_MARKER")},
            "gentle_shell": {"status": "updated", "reason": "updated"},
            "hermes": {"status": "updated", "reason": "updated"},
            "token_bar": {"status": "updated", "reason": "updated"},
            "opencode": {"status": "updated", "reason": "updated"},
            "rune": {"status": "updated", "reason": "updated"},
        },
    });
    let extra_field = json!({
        "schema": "opencode-go-switcher.receiver.v3",
        "ok": true,
        "result": "updated",
        "exit_code": 0,
        "clients": valid_clients,
        "extra": format!("HOSTILE_MARKER {token}"),
    });
    let missing_client = json!({
        "schema": "opencode-go-switcher.receiver.v3",
        "ok": true,
        "result": "updated",
        "exit_code": 0,
        "clients": {
            "pi": {"status": "updated", "reason": "updated"},
            "gentle_shell": {"status": "updated", "reason": "updated"},
        },
    });
    let missing_new_client = json!({
        "schema": "opencode-go-switcher.receiver.v3",
        "ok": true,
        "result": "updated",
        "exit_code": 0,
        "clients": {
            "pi": {"status": "updated", "reason": "updated"},
            "gentle_shell": {"status": "updated", "reason": "updated"},
            "hermes": {"status": "updated", "reason": "updated"},
            "token_bar": {"status": "updated", "reason": "updated"},
        },
    });
    let mut extra_client = json!({
        "schema": "opencode-go-switcher.receiver.v3",
        "ok": true,
        "result": "updated",
        "exit_code": 0,
        "clients": valid_clients,
    });
    extra_client["clients"].as_object_mut().unwrap().insert(
        "extra".to_string(),
        json!({"status": "updated", "reason": "updated"}),
    );
    let stale_v1 = json!({
        "schema": "opencode-go-switcher.receiver.v1",
        "ok": true,
        "result": "updated",
        "exit_code": 0,
        "clients": valid_clients,
    });
    let stale_v2 = json!({
        "schema": "opencode-go-switcher.receiver.v2",
        "ok": true,
        "result": "updated",
        "exit_code": 0,
        "clients": {
            "pi": {"status": "updated", "reason": "updated"},
            "gentle_shell": {"status": "updated", "reason": "updated"},
            "hermes": {"status": "updated", "reason": "updated"},
            "token_bar": {"status": "updated", "reason": "updated"},
            "opencode": {"status": "updated", "reason": "updated"},
        },
    });
    let bad_status = json!({
        "schema": "opencode-go-switcher.receiver.v3",
        "ok": true,
        "result": "updated",
        "exit_code": 0,
        "clients": {
            "pi": {"status": [], "reason": "updated"},
            "gentle_shell": {"status": "updated", "reason": "updated"},
            "hermes": {"status": "updated", "reason": "updated"},
            "token_bar": {"status": "updated", "reason": "updated"},
            "opencode": {"status": "updated", "reason": "updated"},
            "rune": {"status": "updated", "reason": "updated"},
        },
    });
    let bad_result = json!({
        "schema": "opencode-go-switcher.receiver.v3",
        "ok": true,
        "result": [],
        "exit_code": 0,
        "clients": valid_clients,
    });
    let inconsistent_ok = json!({
        "schema": "opencode-go-switcher.receiver.v3",
        "ok": false,
        "result": "updated",
        "exit_code": 0,
        "clients": valid_clients,
    });
    let bad_exit_field = json!({
        "schema": "opencode-go-switcher.receiver.v3",
        "ok": true,
        "result": "updated",
        "exit_code": 4,
        "clients": valid_clients,
    });
    let invalid_utf8 = vec![0xff, 0xfe];
    let mut two_lines = UPDATED_REPORT.as_bytes().to_vec();
    two_lines.extend_from_slice(b"\nEXTRA\n");
    let mut oversized = UPDATED_REPORT.as_bytes().to_vec();
    oversized.resize(MAX_REMOTE_REPORT_BYTES + 1, b' ');
    let cases: Vec<(&str, FakeReply, DeviceReason)> = vec![
        (
            "invalid-json",
            FakeReply::Raw {
                exit_code: 0,
                stdout: format!("{{\"HOSTILE_MARKER\":\"{token}\",").into_bytes(),
            },
            DeviceReason::InvalidResponse,
        ),
        (
            "missing-client",
            FakeReply::Raw {
                exit_code: 0,
                stdout: missing_client.to_string().into_bytes(),
            },
            DeviceReason::InvalidResponse,
        ),
        (
            "missing-new-client",
            FakeReply::Raw {
                exit_code: 0,
                stdout: missing_new_client.to_string().into_bytes(),
            },
            DeviceReason::InvalidResponse,
        ),
        (
            "extra-client",
            FakeReply::Raw {
                exit_code: 0,
                stdout: extra_client.to_string().into_bytes(),
            },
            DeviceReason::InvalidResponse,
        ),
        (
            "stale-v1",
            FakeReply::Raw {
                exit_code: 0,
                stdout: stale_v1.to_string().into_bytes(),
            },
            DeviceReason::InvalidResponse,
        ),
        (
            "stale-v2",
            FakeReply::Raw {
                exit_code: 0,
                stdout: stale_v2.to_string().into_bytes(),
            },
            DeviceReason::InvalidResponse,
        ),
        (
            "injected-reason",
            FakeReply::Raw {
                exit_code: 0,
                stdout: injected_reason.to_string().into_bytes(),
            },
            DeviceReason::InvalidResponse,
        ),
        (
            "extra-field",
            FakeReply::Raw {
                exit_code: 0,
                stdout: extra_field.to_string().into_bytes(),
            },
            DeviceReason::InvalidResponse,
        ),
        (
            "bad-status-type",
            FakeReply::Raw {
                exit_code: 0,
                stdout: bad_status.to_string().into_bytes(),
            },
            DeviceReason::InvalidResponse,
        ),
        (
            "bad-result-type",
            FakeReply::Raw {
                exit_code: 0,
                stdout: bad_result.to_string().into_bytes(),
            },
            DeviceReason::InvalidResponse,
        ),
        (
            "inconsistent-ok",
            FakeReply::Raw {
                exit_code: 0,
                stdout: inconsistent_ok.to_string().into_bytes(),
            },
            DeviceReason::InvalidResponse,
        ),
        (
            "bad-exit-field",
            FakeReply::Raw {
                exit_code: 0,
                stdout: bad_exit_field.to_string().into_bytes(),
            },
            DeviceReason::InvalidResponse,
        ),
        (
            "exit-mismatch",
            FakeReply::Raw {
                exit_code: 4,
                stdout: UPDATED_REPORT.as_bytes().to_vec(),
            },
            DeviceReason::InvalidResponse,
        ),
        (
            "exit-255",
            FakeReply::Raw {
                exit_code: 255,
                stdout: format!("{token} HOSTILE_MARKER").into_bytes(),
            },
            DeviceReason::SshFailed,
        ),
        (
            "invalid-utf8",
            FakeReply::Raw {
                exit_code: 0,
                stdout: invalid_utf8,
            },
            DeviceReason::InvalidResponse,
        ),
        (
            "two-lines",
            FakeReply::Raw {
                exit_code: 0,
                stdout: two_lines,
            },
            DeviceReason::InvalidResponse,
        ),
        (
            "oversized",
            FakeReply::Raw {
                exit_code: 0,
                stdout: oversized,
            },
            DeviceReason::InvalidResponse,
        ),
        (
            "timeout",
            FakeReply::Failure(TransportFailure::Timeout),
            DeviceReason::Timeout,
        ),
        (
            "ssh-failed",
            FakeReply::Failure(TransportFailure::SshFailed),
            DeviceReason::SshFailed,
        ),
    ];

    for (name, reply, reason) in cases {
        let before_calls = fake.calls.len();
        fake.reply("192.168.1.31", reply);
        let report = dispatch_with(token, &["hexatron"], None, &options, &mut fake);
        assert_report_shape(&report);
        assert_eq!(report.result, FleetResult::Failed, "{name}");
        assert_eq!(report.exit_code, 1, "{name}");
        assert!(!report.ok, "{name}");
        let device = &report.devices[0];
        assert_eq!(device.result, FleetResult::Failed, "{name}");
        assert_eq!(device.reason, reason, "{name}");
        for client in [
            &device.clients.pi,
            &device.clients.gentle_shell,
            &device.clients.hermes,
            &device.clients.token_bar,
            &device.clients.opencode,
            &device.clients.rune,
        ] {
            assert_eq!(client.status, Status::Skipped, "{name}");
            assert_eq!(
                client.reason,
                opencode_go_switcher::receiver::Reason::NotAttempted,
                "{name}"
            );
        }
        assert_eq!(fake.calls.len(), before_calls + 1, "{name}: no retry");
        assert_no_secret(&report, &[token, "HOSTILE_MARKER", "STDERR_MARKER"]);
        assert_eq!(tree_state(&hex_home), before_hex, "{name}");
    }

    fake.apply_default("192.168.1.31");
    fake.reply(
        "192.168.1.17",
        FakeReply::Failure(TransportFailure::SshFailed),
    );
    let before_calls = fake.calls.len();
    let report = dispatch_with(token, &["hexatron", "mac-mini"], None, &options, &mut fake);
    assert_report_shape(&report);
    assert_eq!(report.result, FleetResult::Partial);
    assert_eq!(report.exit_code, 4);
    assert!(!report.ok);
    assert_eq!(report.devices[0].result, FleetResult::Partial);
    assert_eq!(report.devices[0].reason, DeviceReason::ClientSkipped);
    assert_eq!(report.devices[1].result, FleetResult::Failed);
    assert_eq!(report.devices[1].reason, DeviceReason::SshFailed);
    assert_eq!(fake.calls.len(), before_calls + 2);
    assert_all_clients(&hex_home, token);
    assert_eq!(tree_state(&mac_home), before_mac);
    assert_no_secret(&report, &[token, "HOSTILE_MARKER", "STDERR_MARKER"]);
}

fn shell_quote(path: &Path) -> String {
    format!("'{}'", path.to_string_lossy().replace('\'', "'\\''"))
}

fn wait_for_file(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap()
}

#[test]
fn ssh_subprocess_runner_enforces_strict_command_stdin_timeout_and_bounds() {
    let _lock = PATH_LOCK.lock().unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let base = tmp.path();
    let fakebin = base.join("bin");
    fs::create_dir_all(&fakebin).unwrap();
    let stdin_log = base.join("ssh-stdin.bin");
    let args_log = base.join("ssh-args.txt");
    let runs_log = base.join("ssh-runs.txt");
    let argv_flag = base.join("token-in-argv.txt");
    let env_flag = base.join("token-in-env.txt");
    let out_file = base.join("ssh-out.txt");
    let exit_file = base.join("ssh-exit.txt");
    let mode_file = base.join("ssh-mode.txt");
    let script = format!(
        r#"#!/bin/sh
printf 'run\n' >> {runs}
cat > {stdin}
: > {args}
for arg in "$@"; do printf '%s\n' "$arg" >> {args}; done
token=$(head -n 1 {stdin})
argv_hit=no
for arg in "$@"; do
  case "$arg" in *"$token"*) argv_hit=yes ;; esac
done
printf '%s\n' "$argv_hit" > {argv_flag}
envs=$(env)
env_hit=no
case "$envs" in *"$token"*) env_hit=yes ;; esac
printf '%s\n' "$env_hit" > {env_flag}
if [ "$(cat {mode})" = "sleep" ]; then
  exec sleep 10
fi
cat {out} 2>/dev/null
printf 'STDERR_MARKER %s\n' "$token" >&2
exit "$(cat {exit})"
"#,
        runs = shell_quote(&runs_log),
        stdin = shell_quote(&stdin_log),
        args = shell_quote(&args_log),
        argv_flag = shell_quote(&argv_flag),
        env_flag = shell_quote(&env_flag),
        mode = shell_quote(&mode_file),
        out = shell_quote(&out_file),
        exit = shell_quote(&exit_file),
    );
    let ssh_path = fakebin.join("ssh");
    fs::write(&ssh_path, script).unwrap();
    fs::set_permissions(&ssh_path, fs::Permissions::from_mode(0o755)).unwrap();
    let _path_guard = PathGuard::prepend(&fakebin);

    let set_reply = |stdout: &[u8], exit_code: i32, mode: &str| {
        fs::write(&out_file, stdout).unwrap();
        fs::write(&exit_file, exit_code.to_string()).unwrap();
        fs::write(&mode_file, mode).unwrap();
    };

    let token = "sk-fabricated-subprocess";
    let local_addresses: Vec<String> = Vec::new();
    let options = DispatchOptions {
        local_home: None,
        local_addresses: Some(&local_addresses),
    };
    let mut usernames = Usernames::new();
    usernames.insert("unnamed".to_string(), "carol".to_string());

    set_reply(UPDATED_REPORT.as_bytes(), 0, "reply");
    let mut ssh = SystemSsh::new(Duration::from_secs(3));
    let report = dispatch_with(
        token,
        &["192.168.1.77"],
        Some(&usernames),
        &options,
        &mut ssh,
    );
    assert_report_shape(&report);
    assert_eq!(report.result, FleetResult::Updated);
    assert_eq!(report.exit_code, 0);
    assert_eq!(report.devices[0].id, DeviceId::Unnamed);
    assert_eq!(report.devices[0].address, "192.168.1.77");
    assert_eq!(report.devices[0].reason, DeviceReason::Updated);
    assert_clients_updated(&report, 0);
    assert_eq!(wait_for_file(&runs_log), b"run\n");
    assert_eq!(wait_for_file(&stdin_log), payload(token));
    assert_eq!(wait_for_file(&argv_flag), b"no\n");
    assert_eq!(wait_for_file(&env_flag), b"no\n");
    let args: Vec<String> = String::from_utf8(wait_for_file(&args_log))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(
        args,
        vec![
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ForwardAgent=no",
            "-o",
            "ForwardX11=no",
            "-o",
            "ClearAllForwardings=yes",
            "-o",
            "ConnectTimeout=10",
            "-o",
            "ServerAliveInterval=10",
            "-o",
            "ServerAliveCountMax=2",
            "-o",
            "NumberOfPasswordPrompts=0",
            "-l",
            "carol",
            "192.168.1.77",
            WINDOWS_REMOTE,
        ]
    );
    assert!(!args.iter().any(|arg| arg.contains(token)));
    assert!(!args.iter().any(|arg| arg.contains("HostKeyAlias")));
    assert!(!args.iter().any(|arg| arg.contains("192.168.1.60")));
    assert_no_secret(&report, &[token, "STDERR_MARKER", "HOSTILE_MARKER"]);

    let mut mac_user = Usernames::new();
    mac_user.insert("macbook-neo".to_string(), "dave".to_string());
    let report = dispatch_with(
        token,
        &["192.168.1.97"],
        Some(&mac_user),
        &options,
        &mut ssh,
    );
    assert_eq!(report.result, FleetResult::Updated);
    assert_eq!(wait_for_file(&runs_log), b"run\nrun\n");
    let args: Vec<String> = String::from_utf8(wait_for_file(&args_log))
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(args[19], "-l");
    assert_eq!(args[20], "dave");
    assert_eq!(args[21], "192.168.1.97");
    assert_eq!(args[22], POSIX_REMOTE);
    assert_eq!(wait_for_file(&argv_flag), b"no\n");
    assert_eq!(wait_for_file(&env_flag), b"no\n");

    set_reply(UPDATED_REPORT.as_bytes(), 4, "reply");
    let report = dispatch_with(
        token,
        &["192.168.1.77"],
        Some(&usernames),
        &options,
        &mut ssh,
    );
    assert_eq!(report.result, FleetResult::Failed);
    assert_eq!(report.devices[0].reason, DeviceReason::InvalidResponse);
    assert_eq!(wait_for_file(&runs_log), b"run\nrun\nrun\n");

    set_reply(format!("{token} HOSTILE_MARKER").as_bytes(), 255, "reply");
    let report = dispatch_with(
        token,
        &["192.168.1.77"],
        Some(&usernames),
        &options,
        &mut ssh,
    );
    assert_eq!(report.result, FleetResult::Failed);
    assert_eq!(report.devices[0].reason, DeviceReason::SshFailed);
    assert_eq!(wait_for_file(&runs_log), b"run\nrun\nrun\nrun\n");
    assert_no_secret(&report, &[token, "HOSTILE_MARKER", "STDERR_MARKER"]);

    let mut max_report = UPDATED_REPORT.as_bytes().to_vec();
    max_report.resize(MAX_REMOTE_REPORT_BYTES, b' ');
    set_reply(&max_report, 0, "reply");
    let report = dispatch_with(
        token,
        &["192.168.1.77"],
        Some(&usernames),
        &options,
        &mut ssh,
    );
    assert_eq!(report.result, FleetResult::Updated);
    assert_eq!(wait_for_file(&runs_log), b"run\nrun\nrun\nrun\nrun\n");

    let mut oversized = UPDATED_REPORT.as_bytes().to_vec();
    oversized.resize(MAX_REMOTE_REPORT_BYTES + 1, b' ');
    set_reply(&oversized, 0, "reply");
    let report = dispatch_with(
        token,
        &["192.168.1.77"],
        Some(&usernames),
        &options,
        &mut ssh,
    );
    assert_eq!(report.result, FleetResult::Failed);
    assert_eq!(report.devices[0].reason, DeviceReason::InvalidResponse);
    assert_eq!(wait_for_file(&runs_log), b"run\nrun\nrun\nrun\nrun\nrun\n");

    set_reply(b"", 0, "sleep");
    let mut fast_ssh = SystemSsh::new(Duration::from_millis(150));
    let started = Instant::now();
    let report = dispatch_with(
        token,
        &["192.168.1.77"],
        Some(&usernames),
        &options,
        &mut fast_ssh,
    );
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_secs(2), "timeout took {elapsed:?}");
    assert_eq!(report.result, FleetResult::Failed);
    assert_eq!(report.devices[0].reason, DeviceReason::Timeout);
    for client in [
        &report.devices[0].clients.pi,
        &report.devices[0].clients.gentle_shell,
        &report.devices[0].clients.hermes,
        &report.devices[0].clients.token_bar,
        &report.devices[0].clients.opencode,
        &report.devices[0].clients.rune,
    ] {
        assert_eq!(client.status, Status::Skipped);
        assert_eq!(
            client.reason,
            opencode_go_switcher::receiver::Reason::NotAttempted
        );
    }
    assert_eq!(
        wait_for_file(&runs_log),
        b"run\nrun\nrun\nrun\nrun\nrun\nrun\n"
    );
    assert_no_secret(&report, &[token, "HOSTILE_MARKER", "STDERR_MARKER"]);
}
