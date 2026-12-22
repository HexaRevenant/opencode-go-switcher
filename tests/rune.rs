//! Public behavior tests for the native Rust Rune receiver adapter.
//!
//! Every test uses a disposable synthetic home, a fabricated token, and an
//! isolated loopback mock service bound to an ephemeral port. No test reads a
//! real profile, service registration, keyring, or credential.

#![cfg(not(windows))]

use opencode_go_switcher::fleet::{
    dispatch_with, DispatchOptions, FleetResult, SshCall, SshOutput, SshTransport, TransportFailure,
};
use opencode_go_switcher::receiver::{
    apply, apply_rune, ClientReport, Reason, Report, Status, MAX_FILE_BYTES,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::os::unix::io::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tempfile::TempDir;

const PASSWORD: &str = "synthetic-service-password";
const VERSION: &str = "2.0.0-synthetic";
const LABEL: &str = "OpenCode Go Switcher";

fn current_pid() -> u64 {
    u64::from(std::process::id())
}

fn fresh_home() -> (TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir(&home).unwrap();
    (tmp, home)
}

fn registration(url: &str, pid: u64, password: &str) -> Value {
    json!({
        "id": "synthetic-service-id",
        "password": password,
        "pid": pid,
        "version": VERSION,
        "url": url,
    })
}

fn write_service_bytes(state_base: &Path, raw: &[u8], mode: u32) -> PathBuf {
    let dir = state_base.join("opencode");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join("service.json");
    fs::write(&path, raw).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    path
}

fn write_registration(home: &Path, payload: &Value, mode: u32) -> PathBuf {
    write_service_bytes(
        &home.join(".local").join("state"),
        serde_json::to_string(payload).unwrap().as_bytes(),
        mode,
    )
}

fn write_registration_raw(home: &Path, raw: &[u8], mode: u32) -> PathBuf {
    write_service_bytes(&home.join(".local").join("state"), raw, mode)
}

fn write_five_profiles(home: &Path, old: &str) {
    let files: [(&str, String); 5] = [
        (
            ".pi/agent/auth.json",
            serde_json::to_string_pretty(&json!({
                "anthropic": {"type": "api_key", "key": "keep-pi"},
                "opencode-go": {"type": "api_key", "key": old},
            }))
            .unwrap(),
        ),
        (
            ".gentle-shell/agent/auth.json",
            serde_json::to_string_pretty(&json!({
                "openai": {"type": "api_key", "key": "keep-gentle"},
                "opencode-go": {"type": "api_key", "key": old},
            }))
            .unwrap(),
        ),
        (
            ".hermes/.env",
            format!("OPENCODE_ZEN_API_KEY=keep-zen\nOPENCODE_GO_API_KEY={old}\n"),
        ),
        (
            ".config/token-bar/credentials.json",
            serde_json::to_string_pretty(&json!({
                "theme": "dark",
                "opencodeGoKey": old,
            }))
            .unwrap(),
        ),
        (
            ".local/share/opencode/auth.json",
            serde_json::to_string_pretty(&json!({
                "anthropic": {"type": "api", "key": "keep-opencode"},
                "opencode-go": {"type": "api", "key": old, "metadata": {"account": "shared"}},
            }))
            .unwrap(),
        ),
    ];
    for (relative, content) in files {
        let path = home.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }
}

struct NoSsh;

impl SshTransport for NoSsh {
    fn run(&mut self, _call: &SshCall<'_>) -> Result<SshOutput, TransportFailure> {
        Err(TransportFailure::SshFailed)
    }
}

fn assert_result(report: &ClientReport, status: Status, reason: Reason) {
    assert_eq!(report.status, status);
    assert_eq!(report.reason, reason);
    let value = serde_json::to_value(report).unwrap();
    assert_eq!(value.as_object().unwrap().len(), 2);
    assert!(value.get("status").is_some());
    assert!(value.get("reason").is_some());
}

// -- missing service, token validation, and unsafe registration paths --------

#[test]
fn missing_registration_is_skipped() {
    let (_tmp, home) = fresh_home();
    assert_result(
        &apply_rune(&home, "sk-synthetic-valid"),
        Status::Skipped,
        Reason::ProfileMissing,
    );
}

#[test]
fn corrupt_oversized_symlinked_and_nonprivate_registrations_fail() {
    let tmp = tempfile::tempdir().unwrap();
    let cases: Vec<(&str, Vec<u8>, Reason)> = vec![
        ("malformed", b"{broken".to_vec(), Reason::CorruptJson),
        (
            "duplicate",
            br#"{"pid":1,"pid":2}"#.to_vec(),
            Reason::CorruptJson,
        ),
        ("non-object", b"[]".to_vec(), Reason::CorruptJson),
    ];
    for (name, raw, reason) in cases {
        let home = tmp.path().join(name);
        fs::create_dir(&home).unwrap();
        write_registration_raw(&home, &raw, 0o600);
        assert_result(
            &apply_rune(&home, "sk-synthetic-valid"),
            Status::Failed,
            reason,
        );
    }
    let home = tmp.path().join("too-large");
    fs::create_dir(&home).unwrap();
    let raw = vec![b'a'; MAX_FILE_BYTES + 16];
    write_registration_raw(&home, &raw, 0o600);
    assert_result(
        &apply_rune(&home, "sk-synthetic-valid"),
        Status::Failed,
        Reason::FileTooLarge,
    );
    let home = tmp.path().join("bad-mode");
    fs::create_dir(&home).unwrap();
    write_registration(
        &home,
        &registration("http://127.0.0.1:1", current_pid(), PASSWORD),
        0o644,
    );
    assert_result(
        &apply_rune(&home, "sk-synthetic-valid"),
        Status::Failed,
        Reason::UnsafeServiceRegistration,
    );
    let home = tmp.path().join("link-file");
    fs::create_dir(&home).unwrap();
    let outside = tmp.path().join("outside.json");
    fs::write(
        &outside,
        serde_json::to_string(&registration("http://127.0.0.1:1", current_pid(), PASSWORD))
            .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o600)).unwrap();
    let dir = home.join(".local").join("state").join("opencode");
    fs::create_dir_all(&dir).unwrap();
    symlink(&outside, dir.join("service.json")).unwrap();
    assert_result(
        &apply_rune(&home, "sk-synthetic-valid"),
        Status::Failed,
        Reason::SymlinkRefused,
    );
    let home = tmp.path().join("link-dir");
    fs::create_dir(&home).unwrap();
    let state = home.join(".local").join("state");
    fs::create_dir_all(&state).unwrap();
    symlink(tmp.path(), state.join("opencode")).unwrap();
    assert_result(
        &apply_rune(&home, "sk-synthetic-valid"),
        Status::Failed,
        Reason::SymlinkRefused,
    );
    let home = tmp.path().join("directory");
    fs::create_dir(&home).unwrap();
    let dir = home.join(".local").join("state").join("opencode");
    fs::create_dir_all(dir.join("service.json")).unwrap();
    assert_result(
        &apply_rune(&home, "sk-synthetic-valid"),
        Status::Failed,
        Reason::NotRegularFile,
    );
}

#[test]
fn legacy_v2_reports_still_reject_new_rune_reasons() {
    let rune_report = ClientReport {
        status: Status::Failed,
        reason: Reason::ServiceUnavailable,
    };
    assert_eq!(
        serde_json::to_string(&rune_report).unwrap(),
        r#"{"status":"failed","reason":"service_unavailable"}"#
    );
    let legacy_with_rune_reason = json!({
        "schema": "opencode-go-switcher.receiver.v3",
        "ok": false,
        "result": "failed",
        "exit_code": 1,
        "clients": {
            "pi": {"status": "failed", "reason": "service_unavailable"},
            "gentle_shell": {"status": "skipped", "reason": "profile_missing"},
            "hermes": {"status": "skipped", "reason": "profile_missing"},
            "token_bar": {"status": "skipped", "reason": "profile_missing"},
            "opencode": {"status": "skipped", "reason": "profile_missing"},
            "rune": {"status": "skipped", "reason": "profile_missing"},
        },
    });
    assert!(serde_json::from_value::<Report>(legacy_with_rune_reason.clone()).is_err());
    let mut stale_v2 = legacy_with_rune_reason;
    stale_v2["schema"] = json!("opencode-go-switcher.receiver.v2");
    assert!(serde_json::from_value::<Report>(stale_v2).is_err());
    let valid_legacy_v2 = json!({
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
    assert!(serde_json::from_value::<Report>(valid_legacy_v2).is_err());
    let rune_legacy_reason = json!({
        "schema": "opencode-go-switcher.receiver.v3",
        "ok": false,
        "result": "failed",
        "exit_code": 1,
        "clients": {
            "pi": {"status": "skipped", "reason": "profile_missing"},
            "gentle_shell": {"status": "skipped", "reason": "profile_missing"},
            "hermes": {"status": "skipped", "reason": "profile_missing"},
            "token_bar": {"status": "skipped", "reason": "profile_missing"},
            "opencode": {"status": "skipped", "reason": "profile_missing"},
            "rune": {"status": "failed", "reason": "shared_with_pi"},
        },
    });
    assert!(serde_json::from_value::<Report>(rune_legacy_reason).is_err());
    let valid_v3 = json!({
        "schema": "opencode-go-switcher.receiver.v3",
        "ok": true,
        "result": "updated",
        "exit_code": 0,
        "clients": {
            "pi": {"status": "updated", "reason": "updated"},
            "gentle_shell": {"status": "updated", "reason": "updated"},
            "hermes": {"status": "updated", "reason": "updated"},
            "token_bar": {"status": "updated", "reason": "updated"},
            "opencode": {"status": "updated", "reason": "updated"},
            "rune": {"status": "updated", "reason": "updated"},
        },
    });
    let parsed: Report = serde_json::from_value(valid_v3.clone()).unwrap();
    assert!(parsed.is_consistent());
    let mut rune_failure = valid_v3;
    rune_failure["ok"] = json!(false);
    rune_failure["result"] = json!("failed");
    rune_failure["exit_code"] = json!(1);
    for name in ["pi", "gentle_shell", "hermes", "token_bar", "opencode"] {
        rune_failure["clients"][name] = json!({"status": "skipped", "reason": "profile_missing"});
    }
    rune_failure["clients"]["rune"] = json!({"status": "failed", "reason": "service_unavailable"});
    let parsed: Report = serde_json::from_value(rune_failure).unwrap();
    assert!(parsed.is_consistent());
}

// -- synthetic loopback fixture and server-backed tests ---------------------

const ID_DOMAIN: &[u8] = b"opencode-go-switcher:rune:v1\0";

fn rune_id(token: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(ID_DOMAIN);
    hasher.update(token.as_bytes());
    let digest = hasher.finalize();
    let mut id = String::from("cred_ogs_");
    for byte in digest.iter() {
        id.push_str(&format!("{byte:02x}"));
    }
    id
}

fn test_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let n = ((chunk[0] as u32) << 16)
            | ((*chunk.get(1).unwrap_or(&0) as u32) << 8)
            | (*chunk.get(2).unwrap_or(&0) as u32);
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 63) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 63) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq)]
struct Cred {
    id: String,
    label: String,
    key: String,
    active: bool,
}

impl Cred {
    fn new(id: &str, label: &str, key: &str, active: bool) -> Self {
        Self {
            id: id.to_string(),
            label: label.to_string(),
            key: key.to_string(),
            active,
        }
    }
}

#[derive(Clone, Copy)]
enum AfterActivate {
    None,
    Reverse,
    RemoveFirst,
}

#[derive(Default)]
struct TestService {
    password: String,
    pid: u64,
    version: String,
    integration_exists: bool,
    credentials: Vec<Cred>,
    info_override: Option<(u16, Vec<u8>)>,
    integration_override: Option<(u16, Vec<u8>)>,
    missing_override: Option<(u16, Vec<u8>)>,
    create_override: Option<(u16, Vec<u8>)>,
    activate_override: Option<(u16, Vec<u8>)>,
    after_activate: Option<AfterActivate>,
    close_after_request: bool,
    omit_204_length: bool,
    requests: Vec<(String, String, Vec<u8>)>,
    tcp_connections: usize,
}

impl TestService {
    fn new() -> Self {
        Self {
            password: PASSWORD.to_string(),
            pid: current_pid(),
            version: VERSION.to_string(),
            integration_exists: true,
            credentials: Vec::new(),
            info_override: None,
            integration_override: None,
            missing_override: None,
            create_override: None,
            activate_override: None,
            after_activate: None,
            close_after_request: false,
            omit_204_length: false,
            requests: Vec::new(),
            tcp_connections: 0,
        }
    }

    fn respond(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
        headers: &BTreeMap<String, String>,
    ) -> (u16, Vec<u8>) {
        let expected = format!(
            "Basic {}",
            test_base64(format!("opencode:{}", self.password).as_bytes())
        );
        if headers.get("authorization") != Some(&expected) {
            return (
                401,
                json_bytes(&json!({"name": "Unauthorized", "data": {}})),
            );
        }
        match (method, path) {
            ("GET", "/api/info") => {
                if let Some(response) = &self.info_override {
                    return response.clone();
                }
                (
                    200,
                    json_bytes(&json!({"data": {"pid": self.pid, "version": self.version}})),
                )
            }
            ("GET", "/api/integration/opencode-go") => {
                if !self.integration_exists {
                    if let Some(response) = &self.missing_override {
                        return response.clone();
                    }
                }
                if let Some(response) = &self.integration_override {
                    return response.clone();
                }
                if !self.integration_exists {
                    return (
                        404,
                        json_bytes(&json!({
                            "name": "IntegrationNotFoundError",
                            "data": {"integrationID": "opencode-go"},
                        })),
                    );
                }
                let connections: Vec<Value> = self
                    .credentials
                    .iter()
                    .map(|cred| {
                        json!({
                            "type": "credential",
                            "id": cred.id,
                            "method": "key",
                            "label": cred.label,
                        })
                    })
                    .collect();
                (
                    200,
                    json_bytes(&json!({"data": {
                        "id": "opencode-go",
                        "connections": connections,
                    }})),
                )
            }
            ("POST", "/api/credential") => {
                if let Some(response) = &self.create_override {
                    return response.clone();
                }
                let payload: Value = serde_json::from_slice(body).unwrap();
                let id = payload["id"].as_str().unwrap().to_string();
                if self.credentials.iter().any(|cred| cred.id == id) {
                    return (
                        409,
                        json_bytes(&json!({"name": "ConflictError", "data": {}})),
                    );
                }
                let value = &payload["value"];
                let cred = Cred::new(
                    &id,
                    payload["label"].as_str().unwrap(),
                    value["key"].as_str().unwrap(),
                    payload["activate"] == Value::Bool(true),
                );
                if cred.active {
                    self.credentials.insert(0, cred.clone());
                } else {
                    self.credentials.push(cred.clone());
                }
                self.integration_exists = true;
                (
                    200,
                    json_bytes(&json!({"data": {
                        "id": cred.id,
                        "integrationID": payload["integrationID"],
                        "label": cred.label,
                        "active": cred.active,
                        "value": {"type": value["type"], "key": cred.key},
                    }})),
                )
            }
            ("POST", path)
                if path.starts_with("/api/credential/") && path.ends_with("/activate") =>
            {
                if let Some(response) = &self.activate_override {
                    return response.clone();
                }
                let id = &path["/api/credential/".len()..path.len() - "/activate".len()];
                if let Some(index) = self.credentials.iter().position(|cred| cred.id == id) {
                    let cred = self.credentials.remove(index);
                    self.credentials.insert(0, cred);
                    match self.after_activate {
                        Some(AfterActivate::Reverse) => self.credentials.reverse(),
                        Some(AfterActivate::RemoveFirst) => {
                            self.credentials.remove(0);
                        }
                        _ => {}
                    }
                    (204, Vec::new())
                } else {
                    (
                        404,
                        json_bytes(&json!({"name": "NotFoundError", "data": {}})),
                    )
                }
            }
            _ => (
                404,
                json_bytes(&json!({"name": "NotFoundError", "data": {}})),
            ),
        }
    }
}

fn json_bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn raw_override(status: u16, value: Value) -> Option<(u16, Vec<u8>)> {
    Some((status, json_bytes(&value)))
}

fn accept_with_timeout(
    listener: &TcpListener,
    timeout: Duration,
) -> Option<(TcpStream, SocketAddr)> {
    listener.set_nonblocking(true).unwrap();
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok(connection) => return Some(connection),
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return None;
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(_) => return None,
        }
    }
}

fn handle_connection(stream: TcpStream, state: Arc<Mutex<TestService>>) {
    let mut stream = stream;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut buffer: Vec<u8> = Vec::new();
    let mut received = 0usize;
    loop {
        let request = match read_http_request(&mut stream, &mut buffer, &mut received) {
            Ok(Some(request)) => request,
            _ => break,
        };
        let (response, close) = {
            let mut guard = state.lock().unwrap();
            guard.requests.push((
                request.method.clone(),
                request.path.clone(),
                request.body.clone(),
            ));
            let response = guard.respond(
                &request.method,
                &request.path,
                &request.body,
                &request.headers,
            );
            (response, guard.close_after_request)
        };
        let (status, payload) = response;
        let reason = match status {
            200 => "OK",
            204 => "No Content",
            401 => "Unauthorized",
            404 => "Not Found",
            409 => "Conflict",
            _ => "Status",
        };
        let omit_length = status == 204 && state.lock().unwrap().omit_204_length;
        let mut head = format!(
            "HTTP/1.1 {status} {reason}\r\nConnection: {}\r\n",
            if close { "close" } else { "keep-alive" }
        );
        if status != 204 {
            head.push_str("Content-Type: application/json\r\n");
        }
        if !omit_length {
            head.push_str(&format!("Content-Length: {}\r\n", payload.len()));
        }
        head.push_str("\r\n");
        if stream.write_all(head.as_bytes()).is_err() || stream.write_all(&payload).is_err() {
            break;
        }
        if close {
            break;
        }
    }
}

struct Request {
    method: String,
    path: String,
    body: Vec<u8>,
    headers: BTreeMap<String, String>,
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn read_http_request(
    stream: &mut TcpStream,
    buffer: &mut Vec<u8>,
    received: &mut usize,
) -> Result<Option<Request>, ()> {
    loop {
        if let Some(head_end) = find_header_end(buffer) {
            let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
            let mut lines = head.split("\r\n");
            let request_line = lines.next().ok_or(())?;
            let mut parts = request_line.split(' ');
            let method = parts.next().ok_or(())?.to_string();
            let path = parts.next().ok_or(())?.to_string();
            let version = parts.next().ok_or(())?;
            if version != "HTTP/1.1" {
                return Err(());
            }
            let mut headers = BTreeMap::new();
            for line in lines {
                let (name, value) = line.split_once(':').ok_or(())?;
                headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
            }
            let length: usize = headers
                .get("content-length")
                .and_then(|value| value.parse().ok())
                .unwrap_or(0);
            let body_start = head_end + 4;
            while buffer.len() < body_start + length {
                let mut chunk = [0u8; 4096];
                match stream.read(&mut chunk) {
                    Ok(0) => return Ok(None),
                    Ok(n) => {
                        *received += n;
                        buffer.extend_from_slice(&chunk[..n]);
                    }
                    Err(_) => return Ok(None),
                }
            }
            let body = buffer[body_start..body_start + length].to_vec();
            buffer.drain(..body_start + length);
            return Ok(Some(Request {
                method,
                path,
                body,
                headers,
            }));
        }
        let mut chunk = [0u8; 4096];
        match stream.read(&mut chunk) {
            Ok(0) => return Ok(None),
            Ok(n) => {
                *received += n;
                buffer.extend_from_slice(&chunk[..n]);
            }
            Err(_) => return Ok(None),
        }
    }
}

struct TestServer {
    addr: SocketAddr,
    state: Arc<Mutex<TestService>>,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl TestServer {
    fn start(service: TestService) -> Self {
        Self::from_listener(TcpListener::bind("127.0.0.1:0").unwrap(), service)
    }

    fn from_listener(listener: TcpListener, service: TestService) -> Self {
        let addr = listener.local_addr().unwrap();
        let state = Arc::new(Mutex::new(service));
        let stop = Arc::new(AtomicBool::new(false));
        let thread_state = Arc::clone(&state);
        let thread_stop = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while let Ok((stream, _)) = listener.accept() {
                if thread_stop.load(Ordering::SeqCst) {
                    break;
                }
                thread_state.lock().unwrap().tcp_connections += 1;
                handle_connection(stream, Arc::clone(&thread_state));
            }
        });
        Self {
            addr,
            state,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self) -> String {
        if self.addr.is_ipv6() {
            format!("http://[::1]:{}", self.addr.port())
        } else {
            format!("http://127.0.0.1:{}", self.addr.port())
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn snapshot(&self) -> TestSnapshot {
        let guard = self.state.lock().unwrap();
        TestSnapshot {
            requests: guard.requests.clone(),
            tcp_connections: guard.tcp_connections,
            credentials: guard.credentials.clone(),
        }
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect_timeout(&self.addr, Duration::from_millis(250));
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

struct TestSnapshot {
    requests: Vec<(String, String, Vec<u8>)>,
    tcp_connections: usize,
    credentials: Vec<Cred>,
}

impl TestSnapshot {
    fn count(&self) -> Vec<(String, String)> {
        self.requests
            .iter()
            .map(|(method, path, _)| (method.clone(), path.clone()))
            .collect()
    }
}

fn write_raw_state_registration(home: &Path, payload: &Value) {
    write_registration(home, payload, 0o600);
}

fn assert_no_secrets(report: &ClientReport, secrets: &[&str]) {
    let text = serde_json::to_string(report).unwrap();
    let debug = format!("{report:?}");
    for secret in secrets {
        assert!(!text.contains(secret), "report leaked {secret}");
        assert!(!debug.contains(secret), "debug leaked {secret}");
    }
}

#[test]
fn invalid_token_does_no_io() {
    let (_tmp, home) = fresh_home();
    let server = TestServer::start(TestService::new());
    write_raw_state_registration(&home, &registration(&server.url(), current_pid(), PASSWORD));
    let report = apply_rune(&home, "bad token");
    assert_result(&report, Status::Skipped, Reason::NotAttempted);
    let snapshot = server.snapshot();
    assert!(snapshot.requests.is_empty());
    assert_eq!(snapshot.tcp_connections, 0);
    assert_no_secrets(&report, &["bad token", PASSWORD]);
}

#[test]
fn invalid_registrations_are_refused_without_connecting() {
    let server = TestServer::start(TestService::new());
    let base = registration(&server.url(), current_pid(), PASSWORD);
    let reg_with = |change: &dyn Fn(&mut Value)| {
        let mut value = base.clone();
        change(&mut value);
        value
    };
    let cases: Vec<(&str, Value)> = vec![
        (
            "remote",
            reg_with(&|v| v["url"] = json!("http://192.0.2.1:4242")),
        ),
        (
            "hostname",
            reg_with(&|v| v["url"] = json!(format!("http://localhost:{}", server.port()))),
        ),
        (
            "userinfo",
            reg_with(&|v| v["url"] = json!(format!("http://user@127.0.0.1:{}", server.port()))),
        ),
        (
            "path",
            reg_with(&|v| v["url"] = json!(format!("http://127.0.0.1:{}/api", server.port()))),
        ),
        (
            "query",
            reg_with(&|v| v["url"] = json!(format!("http://127.0.0.1:{}?x=1", server.port()))),
        ),
        (
            "fragment",
            reg_with(&|v| v["url"] = json!(format!("http://127.0.0.1:{}#x", server.port()))),
        ),
        (
            "https",
            reg_with(&|v| v["url"] = json!(format!("https://127.0.0.1:{}", server.port()))),
        ),
        (
            "ipv6-zone",
            reg_with(&|v| v["url"] = json!(format!("http://[::1%lo]:{}", server.port()))),
        ),
        (
            "port-zero",
            reg_with(&|v| v["url"] = json!("http://127.0.0.1:0")),
        ),
        (
            "port-high",
            reg_with(&|v| v["url"] = json!("http://127.0.0.1:65536")),
        ),
        ("password-empty", reg_with(&|v| v["password"] = json!(""))),
        (
            "password-newline",
            reg_with(&|v| v["password"] = json!("bad\nsecret")),
        ),
        ("pid-zero", reg_with(&|v| v["pid"] = json!(0))),
        ("pid-bool", reg_with(&|v| v["pid"] = json!(true))),
        ("pid-string", reg_with(&|v| v["pid"] = json!("42"))),
        (
            "version-missing",
            reg_with(&|v| {
                v.as_object_mut().unwrap().remove("version");
            }),
        ),
        ("version-empty", reg_with(&|v| v["version"] = json!(""))),
        ("id-invalid", reg_with(&|v| v["id"] = json!(7))),
        (
            "url-missing",
            reg_with(&|v| {
                v.as_object_mut().unwrap().remove("url");
            }),
        ),
    ];
    let tmp = tempfile::tempdir().unwrap();
    for (name, payload) in cases {
        let home = tmp.path().join(format!("bad-{name}"));
        fs::create_dir(&home).unwrap();
        write_raw_state_registration(&home, &payload);
        assert_result(
            &apply_rune(&home, "sk-synthetic-valid"),
            Status::Failed,
            Reason::InvalidServiceRegistration,
        );
    }
    let snapshot = server.snapshot();
    assert!(snapshot.requests.is_empty());
    assert_eq!(snapshot.tcp_connections, 0);
}

// -- identity checks before token use and protocol logic ---------------------

#[test]
fn identity_mismatch_malformed_or_unavailable_fails_before_token() {
    let token = "sk-synthetic-secret-token";
    let cases: Vec<(&str, Option<(u16, Vec<u8>)>, &str, Reason)> = vec![
        (
            "pid",
            raw_override(
                200,
                json!({"data": {"pid": current_pid() + 1, "version": VERSION}}),
            ),
            "none",
            Reason::ServiceMismatch,
        ),
        (
            "version",
            raw_override(
                200,
                json!({"data": {"pid": current_pid(), "version": "9.9.9"}}),
            ),
            "none",
            Reason::ServiceMismatch,
        ),
        (
            "malformed",
            raw_override(200, json!({"data": []})),
            "none",
            Reason::ServiceProtocolError,
        ),
        ("auth", None, "wrong-password", Reason::ServiceUnavailable),
    ];
    let tmp = tempfile::tempdir().unwrap();
    for (name, override_value, mode, reason) in cases {
        let mut service = TestService::new();
        service.info_override = override_value;
        if mode == "wrong-password" {
            service.password = "different-synthetic-password".to_string();
        }
        let server = TestServer::start(service);
        let home = tmp.path().join(format!("info-{name}"));
        fs::create_dir(&home).unwrap();
        write_registration(
            &home,
            &registration(&server.url(), current_pid(), PASSWORD),
            0o600,
        );
        let report = apply_rune(&home, token);
        assert_result(&report, Status::Failed, reason);
        let snapshot = server.snapshot();
        assert_eq!(
            snapshot.count(),
            vec![("GET".to_string(), "/api/info".to_string())]
        );
        assert!(snapshot.credentials.is_empty());
        assert!(!snapshot.requests[0]
            .2
            .windows(token.len())
            .any(|w| w == token.as_bytes()));
        assert_no_secrets(&report, &[token, PASSWORD, &server.url()]);
    }
}

#[test]
fn toggle_a_b_a_is_idempotent_and_preserves_unrelated_accounts() {
    let token_a = "sk-synthetic-rune-A";
    let token_b = "sk-synthetic-rune-B";
    let mut service = TestService::new();
    service.omit_204_length = true;
    let server = TestServer::start(service);
    let unrelated = Cred::new(
        "cred_other_synthetic",
        "Unrelated Synthetic Account",
        "unrelated-synthetic-key",
        true,
    );
    server.state.lock().unwrap().credentials = vec![unrelated.clone()];
    let (_tmp, home) = fresh_home();
    write_registration(
        &home,
        &registration(&server.url(), current_pid(), PASSWORD),
        0o600,
    );

    // First selection creates id A and puts it first.
    let report_a = apply_rune(&home, token_a);
    assert_result(&report_a, Status::Updated, Reason::Updated);
    let snapshot = server.snapshot();
    assert_eq!(snapshot.credentials.len(), 2);
    assert_eq!(snapshot.credentials[1], unrelated);
    let created_a = snapshot.credentials[0].id.clone();
    assert_eq!(created_a, rune_id(token_a));
    assert_eq!(snapshot.credentials[0].label, LABEL);
    let payload: Value = serde_json::from_slice(&snapshot.requests[2].2).unwrap();
    assert_eq!(payload["id"], created_a);
    assert_eq!(payload["integrationID"], "opencode-go");
    assert_eq!(payload["label"], LABEL);
    assert_eq!(payload["value"], json!({"type": "key", "key": token_a}));
    assert_eq!(payload["activate"], json!(true));
    assert_eq!(
        snapshot.count(),
        vec![
            ("GET".to_string(), "/api/info".to_string()),
            (
                "GET".to_string(),
                "/api/integration/opencode-go".to_string()
            ),
            ("POST".to_string(), "/api/credential".to_string()),
            (
                "GET".to_string(),
                "/api/integration/opencode-go".to_string()
            ),
        ]
    );

    // B creates a second credential and selects it first.
    let report_b = apply_rune(&home, token_b);
    assert_result(&report_b, Status::Updated, Reason::Updated);
    let snapshot = server.snapshot();
    assert_eq!(snapshot.credentials.len(), 3);
    assert_eq!(snapshot.credentials[2], unrelated);
    let created_b = snapshot.credentials[0].id.clone();
    assert_eq!(created_b, rune_id(token_b));
    assert_ne!(created_b, created_a);

    // Switching back to A activates the existing credential without duplicates.
    server.state.lock().unwrap().requests.clear();
    server.state.lock().unwrap().tcp_connections = 0;
    let report_a2 = apply_rune(&home, token_a);
    assert_result(&report_a2, Status::Updated, Reason::Updated);
    let snapshot = server.snapshot();
    assert_eq!(snapshot.credentials.len(), 3);
    assert_eq!(snapshot.credentials[0].id, created_a);
    assert_eq!(snapshot.credentials[1].id, created_b);
    assert_eq!(snapshot.credentials[2], unrelated);
    assert_eq!(snapshot.tcp_connections, 1);
    assert_eq!(
        snapshot.count(),
        vec![
            ("GET".to_string(), "/api/info".to_string()),
            (
                "GET".to_string(),
                "/api/integration/opencode-go".to_string()
            ),
            (
                "POST".to_string(),
                format!("/api/credential/{created_a}/activate")
            ),
            (
                "GET".to_string(),
                "/api/integration/opencode-go".to_string()
            ),
        ]
    );
    assert!(snapshot.requests[2].2.is_empty());

    // A already first: only status reads, no write, one connection.
    server.state.lock().unwrap().requests.clear();
    server.state.lock().unwrap().tcp_connections = 0;
    let report_a3 = apply_rune(&home, token_a);
    assert_result(&report_a3, Status::Updated, Reason::Updated);
    let snapshot = server.snapshot();
    assert_eq!(snapshot.tcp_connections, 1);
    assert_eq!(
        snapshot.count(),
        vec![
            ("GET".to_string(), "/api/info".to_string()),
            (
                "GET".to_string(),
                "/api/integration/opencode-go".to_string()
            ),
        ]
    );
    assert_eq!(snapshot.credentials[2], unrelated);
    for report in [&report_a, &report_b, &report_a2, &report_a3] {
        assert_no_secrets(
            report,
            &[token_a, token_b, &created_a, &created_b, PASSWORD],
        );
    }
}

#[test]
fn first_launch_404_accepts_only_opencode_go_shapes_and_bad_shapes_fail() {
    let token = "sk-synthetic-first-launch";
    let tmp = tempfile::tempdir().unwrap();

    for (name, missing) in [
        ("legacy", None),
        (
            "tagged",
            Some(json!({
                "_tag": "IntegrationNotFoundError",
                "integrationID": "opencode-go",
                "message": "Integration not found: opencode-go",
            })),
        ),
    ] {
        let mut service = TestService::new();
        service.integration_exists = false;
        if let Some(value) = missing {
            service.missing_override = raw_override(404, value);
        }
        let server = TestServer::start(service);
        let home = tmp.path().join(format!("first-{name}"));
        fs::create_dir(&home).unwrap();
        write_registration(
            &home,
            &registration(&server.url(), current_pid(), PASSWORD),
            0o600,
        );
        let report = apply_rune(&home, token);
        assert_result(&report, Status::Updated, Reason::Updated);
        let snapshot = server.snapshot();
        assert_eq!(snapshot.credentials.len(), 1);
        assert!(snapshot.credentials[0].active);
        assert_eq!(snapshot.credentials[0].key, token);
    }

    let bad_bodies = vec![
        (
            "wrong-name",
            json!({"name": "OtherNotFound", "data": {"integrationID": "opencode-go"}}),
        ),
        (
            "wrong-integration",
            json!({"name": "IntegrationNotFoundError", "data": {"integrationID": "other"}}),
        ),
        ("missing-data", json!({"name": "IntegrationNotFoundError"})),
        (
            "top-level-wrong-tag",
            json!({"_tag": "OtherNotFound", "integrationID": "opencode-go", "message": "x"}),
        ),
        (
            "top-level-wrong-integration",
            json!({"_tag": "IntegrationNotFoundError", "integrationID": "other", "message": "x"}),
        ),
        (
            "top-level-missing-message",
            json!({"_tag": "IntegrationNotFoundError", "integrationID": "opencode-go"}),
        ),
        (
            "top-level-missing-tag",
            json!({"integrationID": "opencode-go", "message": "x"}),
        ),
        (
            "mixed-same",
            json!({"_tag": "IntegrationNotFoundError", "integrationID": "opencode-go", "message": "x", "name": "IntegrationNotFoundError", "data": {"integrationID": "opencode-go"}}),
        ),
        (
            "mixed-conflict",
            json!({"_tag": "IntegrationNotFoundError", "integrationID": "other", "message": "x", "name": "IntegrationNotFoundError", "data": {"integrationID": "opencode-go"}}),
        ),
        (
            "legacy-with-top-level-id",
            json!({"name": "IntegrationNotFoundError", "data": {"integrationID": "opencode-go"}, "integrationID": "opencode-go"}),
        ),
        (
            "top-level-with-data",
            json!({"_tag": "IntegrationNotFoundError", "integrationID": "opencode-go", "message": "x", "data": {"integrationID": "opencode-go"}}),
        ),
    ];
    for (name, body) in bad_bodies {
        let mut service = TestService::new();
        service.integration_exists = false;
        service.integration_override = raw_override(404, body);
        let server = TestServer::start(service);
        let home = tmp.path().join(format!("404-{name}"));
        fs::create_dir(&home).unwrap();
        write_registration(
            &home,
            &registration(&server.url(), current_pid(), PASSWORD),
            0o600,
        );
        let report = apply_rune(&home, token);
        assert_result(&report, Status::Failed, Reason::ServiceProtocolError);
        let snapshot = server.snapshot();
        assert!(snapshot.credentials.is_empty());
        assert!(snapshot.count().iter().all(|(method, _)| method != "POST"));
    }
}

#[test]
fn create_conflict_and_rejected_writes_do_not_fallback_or_leak() {
    let token = "sk-synthetic-rejected-token";
    let id = "cred_ogs_placeholder";
    let response = |changes: Value| {
        let mut data = json!({
            "id": id,
            "integrationID": "opencode-go",
            "active": true,
            "value": {"type": "key", "key": token},
        });
        for (key, value) in changes.as_object().unwrap() {
            data.as_object_mut()
                .unwrap()
                .insert(key.clone(), value.clone());
        }
        (200, json_bytes(&json!({"data": data})))
    };
    let cases: Vec<(&str, (u16, Vec<u8>), Reason)> = vec![
        (
            "conflict",
            (
                409,
                json_bytes(&json!({"name": "ConflictError", "data": {}})),
            ),
            Reason::CredentialConflict,
        ),
        (
            "server-error",
            (500, json_bytes(&json!({"name": "Internal", "data": {}}))),
            Reason::CredentialRejected,
        ),
        (
            "bad-json",
            (200, b"{raw-bad".to_vec()),
            Reason::CredentialRejected,
        ),
        (
            "wrong-id",
            response(json!({"id": "wrong"})),
            Reason::CredentialRejected,
        ),
        (
            "wrong-integration",
            response(json!({"integrationID": "other"})),
            Reason::CredentialRejected,
        ),
        (
            "inactive",
            response(json!({"active": false})),
            Reason::CredentialRejected,
        ),
        (
            "wrong-method",
            response(json!({"value": {"type": "oauth", "key": token}})),
            Reason::CredentialRejected,
        ),
        (
            "wrong-key",
            response(json!({"value": {"type": "key", "key": "wrong-secret"}})),
            Reason::CredentialRejected,
        ),
    ];
    let tmp = tempfile::tempdir().unwrap();
    for (name, override_value, reason) in cases {
        let mut service = TestService::new();
        let other = Cred::new("cred_other", "Other", "other-secret", true);
        service.credentials = vec![other.clone()];
        service.create_override = Some(override_value);
        let server = TestServer::start(service);
        let home = tmp.path().join(format!("write-{name}"));
        fs::create_dir(&home).unwrap();
        write_registration(
            &home,
            &registration(&server.url(), current_pid(), PASSWORD),
            0o600,
        );
        let report = apply_rune(&home, token);
        assert_result(&report, Status::Failed, reason);
        let snapshot = server.snapshot();
        assert_eq!(snapshot.credentials, vec![other]);
        assert_eq!(
            snapshot.count(),
            vec![
                ("GET".to_string(), "/api/info".to_string()),
                (
                    "GET".to_string(),
                    "/api/integration/opencode-go".to_string()
                ),
                ("POST".to_string(), "/api/credential".to_string()),
            ]
        );
        assert_no_secrets(&report, &[token, PASSWORD, "raw-bad", "wrong-secret"]);
    }
}

#[test]
fn activation_failure_and_postcheck_failures_are_reported() {
    let token = "sk-synthetic-activate";
    let cred_id = rune_id(token);
    let tmp = tempfile::tempdir().unwrap();
    let cases: Vec<(&str, Option<(u16, Vec<u8>)>, AfterActivate, Reason, bool)> = vec![
        (
            "activate-rejected",
            Some((500, json_bytes(&json!({"name": "Error", "data": {}})))),
            AfterActivate::None,
            Reason::ActivationFailed,
            false,
        ),
        (
            "postcheck-inactive",
            None,
            AfterActivate::Reverse,
            Reason::CredentialUnverified,
            true,
        ),
        (
            "postcheck-removed",
            None,
            AfterActivate::RemoveFirst,
            Reason::CredentialUnverified,
            true,
        ),
    ];
    for (name, override_value, after, reason, has_postcheck) in cases {
        let mut service = TestService::new();
        service.credentials = vec![
            Cred::new("cred_other", "Other", "other-secret", false),
            Cred::new(&cred_id, LABEL, token, false),
        ];
        service.activate_override = override_value;
        service.after_activate = Some(after);
        let server = TestServer::start(service);
        let home = tmp.path().join(format!("act-{name}"));
        fs::create_dir(&home).unwrap();
        write_registration(
            &home,
            &registration(&server.url(), current_pid(), PASSWORD),
            0o600,
        );
        let report = apply_rune(&home, token);
        assert_result(&report, Status::Failed, reason);
        let snapshot = server.snapshot();
        let mut expected = vec![
            ("GET".to_string(), "/api/info".to_string()),
            (
                "GET".to_string(),
                "/api/integration/opencode-go".to_string(),
            ),
            (
                "POST".to_string(),
                format!("/api/credential/{cred_id}/activate"),
            ),
        ];
        if has_postcheck {
            expected.push((
                "GET".to_string(),
                "/api/integration/opencode-go".to_string(),
            ));
        }
        assert_eq!(snapshot.count(), expected);
        assert!(snapshot.requests[2].2.is_empty());
        assert_no_secrets(&report, &[token, PASSWORD, "other-secret"]);
    }
}

#[test]
fn protocol_errors_do_not_retry_or_open_a_second_socket() {
    let token = "sk-synthetic-protocol";
    let tmp = tempfile::tempdir().unwrap();
    let overrides: Vec<(&str, Option<(u16, Vec<u8>)>)> = vec![
        (
            "wrong-id",
            raw_override(200, json!({"data": {"id": "other", "connections": []}})),
        ),
        (
            "bad-connections",
            raw_override(
                200,
                json!({"data": {"id": "opencode-go", "connections": "bad"}}),
            ),
        ),
        (
            "bad-row",
            raw_override(
                200,
                json!({"data": {"id": "opencode-go", "connections": [
                    {"type": "credential", "id": 5}
                ]}}),
            ),
        ),
    ];
    for (name, integration_override) in overrides {
        let mut service = TestService::new();
        service.integration_override = integration_override;
        let server = TestServer::start(service);
        let home = tmp.path().join(format!("proto-{name}"));
        fs::create_dir(&home).unwrap();
        write_registration(
            &home,
            &registration(&server.url(), current_pid(), PASSWORD),
            0o600,
        );
        let report = apply_rune(&home, token);
        assert_result(&report, Status::Failed, Reason::ServiceProtocolError);
        let snapshot = server.snapshot();
        assert!(snapshot.count().iter().all(|(method, _)| method != "POST"));
        assert_no_secrets(&report, &[token]);
    }

    let mut service = TestService::new();
    service.close_after_request = true;
    let server = TestServer::start(service);
    let home = tmp.path().join("pinned-close");
    fs::create_dir(&home).unwrap();
    write_registration(
        &home,
        &registration(&server.url(), current_pid(), PASSWORD),
        0o600,
    );
    let report = apply_rune(&home, token);
    assert_result(&report, Status::Failed, Reason::ServiceUnavailable);
    let snapshot = server.snapshot();
    assert_eq!(snapshot.tcp_connections, 1);
    assert_eq!(
        snapshot.count(),
        vec![("GET".to_string(), "/api/info".to_string())]
    );

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let unused_port = listener.local_addr().unwrap().port();
    drop(listener);
    let home = tmp.path().join("unavailable");
    fs::create_dir(&home).unwrap();
    write_registration(
        &home,
        &registration(
            &format!("http://127.0.0.1:{unused_port}"),
            current_pid(),
            PASSWORD,
        ),
        0o600,
    );
    let report = apply_rune(&home, token);
    assert_result(&report, Status::Failed, Reason::ServiceUnavailable);
    assert_no_secrets(&report, &[token, PASSWORD]);
}

// -- transport identity and bounded framing ---------------------------------

#[test]
fn stale_reassigned_port_receives_zero_bytes_before_peer_verification() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    let handle = thread::spawn(move || {
        let mut total = 0usize;
        if let Some((mut stream, _)) = accept_with_timeout(&listener, Duration::from_secs(2)) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut chunk = [0u8; 1024];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => total += n,
                    Err(_) => break,
                }
            }
        }
        let _ = tx.send(total);
    });
    let (_tmp, home) = fresh_home();
    let wrong_pid = u64::from(std::os::unix::process::parent_id());
    write_registration(
        &home,
        &registration(&format!("http://127.0.0.1:{port}"), wrong_pid, PASSWORD),
        0o600,
    );
    let token = "sk-synthetic-stale-port";
    let started = Instant::now();
    let report = apply_rune(&home, token);
    let received = rx.recv_timeout(Duration::from_secs(6)).unwrap();
    let _ = handle.join();
    assert_result(&report, Status::Failed, Reason::ServiceUnavailable);
    assert_eq!(received, 0, "stale port must receive no bytes at all");
    assert!(started.elapsed() < Duration::from_secs(6));
    assert_no_secrets(&report, &[token, PASSWORD]);
}

#[test]
fn deferred_accept_is_verified_within_bounded_deadline() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let one: libc::c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            listener.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_DEFER_ACCEPT,
            &one as *const _ as *const libc::c_void,
            std::mem::size_of_val(&one) as libc::socklen_t,
        )
    };
    assert_eq!(rc, 0);
    let server = TestServer::from_listener(listener, TestService::new());
    let (_tmp, home) = fresh_home();
    write_registration(
        &home,
        &registration(&server.url(), current_pid(), PASSWORD),
        0o600,
    );
    let token = "sk-synthetic-deferred-accept";
    let report = apply_rune(&home, token);
    assert_result(&report, Status::Updated, Reason::Updated);
    let snapshot = server.snapshot();
    assert_eq!(snapshot.credentials.len(), 1);
    assert_eq!(snapshot.credentials[0].key, token);
}

#[test]
fn ipv6_loopback_registration_with_optional_slash() {
    let listener = match TcpListener::bind("[::1]:0") {
        Ok(listener) => listener,
        Err(_) => return,
    };
    let addr = listener.local_addr().unwrap();
    let server = TestServer::from_listener(listener, TestService::new());
    let (_tmp, home) = fresh_home();
    write_registration(
        &home,
        &registration(
            &format!("http://[::1]:{}/", addr.port()),
            current_pid(),
            PASSWORD,
        ),
        0o600,
    );
    let token = "sk-synthetic-ipv6";
    let report = apply_rune(&home, token);
    assert_result(&report, Status::Updated, Reason::Updated);
    assert_eq!(server.snapshot().credentials.len(), 1);
}

#[test]
fn ambiguous_or_malformed_http_framing_fails_closed() {
    let token = "sk-synthetic-framing";
    let tmp = tempfile::tempdir().unwrap();
    let info = format!(
        r#"{{"data":{{"pid":{},"version":"{VERSION}"}}}}"#,
        current_pid()
    );
    let bodies: Vec<(&str, Vec<u8>)> = vec![
        (
            "missing-content-length",
            format!("HTTP/1.1 200 OK\r\nConnection: keep-alive\r\n\r\n{info}").into_bytes(),
        ),
        (
            "transfer-encoding-conflict",
            format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: {}\r\n\r\n{}",
                info.len(),
                info
            )
            .into_bytes(),
        ),
        (
            "duplicate-content-length",
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Length: {}\r\n\r\n{}",
                info.len(),
                info.len(),
                info
            )
            .into_bytes(),
        ),
        (
            "oversized-content-length",
            b"HTTP/1.1 200 OK\r\nContent-Length: 70000\r\n\r\n".to_vec(),
        ),
        ("oversized-headers", {
            let mut raw = b"HTTP/1.1 200 OK\r\nX-Fill: ".to_vec();
            raw.extend(std::iter::repeat(b'a').take(70_000));
            raw.extend_from_slice(b"\r\n\r\n");
            raw
        }),
    ];
    for (name, response) in bodies {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let handle = thread::spawn(move || {
            let Some((mut stream, _)) = accept_with_timeout(&listener, Duration::from_secs(2))
            else {
                return Vec::new();
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut buffer = Vec::new();
            let mut chunk = [0u8; 4096];
            while find_header_end(&buffer).is_none() {
                match stream.read(&mut chunk) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => buffer.extend_from_slice(&chunk[..n]),
                }
            }
            let _ = stream.write_all(&response);
            let _ = stream.shutdown(std::net::Shutdown::Both);
            buffer
        });
        let home = tmp.path().join(name);
        fs::create_dir(&home).unwrap();
        write_registration(
            &home,
            &registration(&format!("http://127.0.0.1:{port}"), current_pid(), PASSWORD),
            0o600,
        );
        let report = apply_rune(&home, token);
        assert_result(&report, Status::Failed, Reason::ServiceProtocolError);
        let request_bytes = handle.join().unwrap();
        assert!(request_bytes.starts_with(b"GET /api/info HTTP/1.1\r\n"));
        assert!(!request_bytes
            .windows(token.len())
            .any(|w| w == token.as_bytes()));
        assert_no_secrets(&report, &[token]);
    }
}

#[test]
fn trickle_response_times_out_and_is_bounded() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = thread::spawn(move || {
        let Some((mut stream, _)) = accept_with_timeout(&listener, Duration::from_secs(2)) else {
            return;
        };
        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buffer = Vec::new();
        let mut chunk = [0u8; 4096];
        while find_header_end(&buffer).is_none() {
            match stream.read(&mut chunk) {
                Ok(0) | Err(_) => return,
                Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            }
        }
        let _ = stream.write_all(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n",
        );
        for _ in 0..40 {
            thread::sleep(Duration::from_millis(150));
            if stream.write_all(b" ").is_err() {
                break;
            }
        }
    });
    let (_tmp, home) = fresh_home();
    write_registration(
        &home,
        &registration(&format!("http://127.0.0.1:{port}"), current_pid(), PASSWORD),
        0o600,
    );
    let started = Instant::now();
    let report = apply_rune(&home, "sk-synthetic-trickle");
    let elapsed = started.elapsed();
    assert_result(&report, Status::Failed, Reason::ServiceUnavailable);
    assert!(elapsed < Duration::from_secs(5), "trickle took {elapsed:?}");
    let _ = handle.join();
}

// -- XDG, overrides, and legacy strict validation ---------------------------

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn with_env<T>(set: &[(&str, Option<&str>)], f: impl FnOnce() -> T) -> T {
    let _guard = ENV_LOCK.lock().unwrap();
    let saved: Vec<(String, Option<std::ffi::OsString>)> = set
        .iter()
        .map(|(key, _)| (key.to_string(), std::env::var_os(key)))
        .collect();
    for (key, value) in set {
        match value {
            Some(value) => std::env::set_var(key, value),
            None => std::env::remove_var(key),
        }
    }
    let result = f();
    for (key, value) in saved {
        match value {
            Some(value) => std::env::set_var(key, value),
            None => std::env::remove_var(key),
        }
    }
    result
}

#[test]
fn process_home_supports_absolute_xdg_but_synthetic_homes_ignore_it() {
    let tmp = tempfile::tempdir().unwrap();
    let actual_home = tmp.path().join("actual-home");
    fs::create_dir_all(&actual_home).unwrap();
    let synthetic_home = tmp.path().join("synthetic-home");
    fs::create_dir_all(&synthetic_home).unwrap();
    let xdg_state = tmp.path().join("xdg-state").join("custom-state");
    let server = TestServer::start(TestService::new());
    write_service_bytes(
        &xdg_state,
        serde_json::to_string(&registration(&server.url(), current_pid(), PASSWORD))
            .unwrap()
            .as_bytes(),
        0o600,
    );
    let actual_clone = actual_home.clone();
    let xdg_clone = xdg_state.clone();
    let synthetic_clone = synthetic_home.clone();
    let token = "sk-synthetic-xdg";
    let report = with_env(
        &[
            ("HOME", Some(actual_clone.to_str().unwrap())),
            ("USERPROFILE", Some(actual_clone.to_str().unwrap())),
            ("XDG_STATE_HOME", Some(xdg_clone.to_str().unwrap())),
            ("OPENCODE_SERVER_URL", None),
            ("OPENCODE_CHANNEL", None),
        ],
        || {
            let updated = apply_rune(&actual_home, token);
            assert_result(&updated, Status::Updated, Reason::Updated);
            let before = server.snapshot();
            let skipped = apply_rune(&synthetic_home, token);
            assert_result(&skipped, Status::Skipped, Reason::ProfileMissing);
            let after = server.snapshot();
            assert_eq!(after.tcp_connections, before.tcp_connections);
            assert_eq!(after.requests.len(), before.requests.len());
            updated
        },
    );
    assert_eq!(server.snapshot().tcp_connections, 1);
    assert_no_secrets(&report, &[token, PASSWORD]);
    assert!(actual_clone.exists() && synthetic_clone.exists());
}

#[test]
fn receiver_apply_integrates_rune_and_missing_registration_is_not_full_fleet_success() {
    let token_a = "sk-fabricated-integrated-A";
    let token_b = "sk-fabricated-integrated-B";
    let server = TestServer::start(TestService::new());
    let (_tmp, home) = fresh_home();
    write_five_profiles(&home, "sk-fabricated-old");
    write_registration(
        &home,
        &registration(&server.url(), current_pid(), PASSWORD),
        0o600,
    );
    let report_a = apply(&home, token_a);
    let value_a = serde_json::to_value(&report_a).unwrap();
    assert_eq!(value_a["schema"], "opencode-go-switcher.receiver.v3");
    assert_eq!(value_a["result"], "updated");
    assert_eq!(value_a["exit_code"], 0);
    assert_eq!(
        value_a["clients"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        [
            "pi",
            "gentle_shell",
            "hermes",
            "token_bar",
            "opencode",
            "rune"
        ]
    );
    for client in value_a["clients"].as_object().unwrap().values() {
        assert_eq!(client["status"], "updated");
        assert_eq!(client["reason"], "updated");
    }
    let snapshot = server.snapshot();
    assert_eq!(snapshot.credentials.len(), 1);
    assert_eq!(snapshot.credentials[0].id, rune_id(token_a));
    assert!(snapshot.credentials[0].active);
    assert!(!serde_json::to_string(&report_a).unwrap().contains(token_a));

    let report_b = apply(&home, token_b);
    assert_eq!(
        report_b.result,
        opencode_go_switcher::receiver::ReportResult::Updated
    );
    assert_eq!(server.snapshot().credentials[0].id, rune_id(token_b));
    assert_eq!(server.snapshot().credentials.len(), 2);
    assert_eq!(
        fs::read_to_string(home.join(".hermes/.env")).unwrap(),
        format!("OPENCODE_ZEN_API_KEY=keep-zen\nOPENCODE_GO_API_KEY={token_b}\n")
    );

    let options = DispatchOptions {
        local_home: Some(&home),
        local_addresses: Some(&["192.168.1.149".to_string()]),
    };
    let fleet_report = dispatch_with(token_a, &["legion"], None, &options, &mut NoSsh);
    assert_eq!(fleet_report.result, FleetResult::Updated);
    assert_eq!(fleet_report.exit_code, 0);

    let (_tmp2, missing_home) = fresh_home();
    write_five_profiles(&missing_home, "sk-fabricated-old");
    let missing = apply(&missing_home, token_a);
    let missing_value = serde_json::to_value(&missing).unwrap();
    assert_eq!(
        missing_value["clients"]["rune"],
        json!({"status": "skipped", "reason": "profile_missing"})
    );
    for client in ["pi", "gentle_shell", "hermes", "token_bar", "opencode"] {
        assert_eq!(missing_value["clients"][client]["status"], "updated");
    }
    let options_missing = DispatchOptions {
        local_home: Some(&missing_home),
        local_addresses: Some(&["192.168.1.149".to_string()]),
    };
    let partial = dispatch_with(token_a, &["legion"], None, &options_missing, &mut NoSsh);
    assert_eq!(partial.result, FleetResult::Partial);
    assert_eq!(partial.exit_code, 4);
    assert!(!partial.ok);
    assert_eq!(partial.devices[0].result, FleetResult::Partial);
    assert_eq!(
        partial.devices[0].reason,
        opencode_go_switcher::fleet::DeviceReason::ClientSkipped
    );
    let partial_value = serde_json::to_value(&partial).unwrap();
    assert_eq!(
        partial_value["devices"][0]["clients"]["rune"],
        json!({"status": "skipped", "reason": "profile_missing"})
    );
}

#[test]
fn process_home_overrides_fail_closed_without_connecting() {
    let tmp = tempfile::tempdir().unwrap();
    let actual_home = tmp.path().join("override-home");
    fs::create_dir_all(&actual_home).unwrap();
    let state_root = tmp.path().join("override-state");
    let server = TestServer::start(TestService::new());
    write_service_bytes(
        &state_root,
        serde_json::to_string(&registration(&server.url(), current_pid(), PASSWORD))
            .unwrap()
            .as_bytes(),
        0o600,
    );
    let token = "sk-synthetic-override";
    let home_text = actual_home.to_str().unwrap().to_string();
    let state_text = state_root.to_str().unwrap().to_string();
    for (key, value) in [
        (
            "OPENCODE_SERVER_URL",
            format!("http://127.0.0.1:{}", server.port()),
        ),
        ("OPENCODE_CHANNEL", "beta".to_string()),
        ("OPENCODE_CHANNEL", "dev".to_string()),
    ] {
        let home_value = home_text.clone();
        let state_value = state_text.clone();
        let report = with_env(
            &[
                ("HOME", Some(&home_value)),
                ("USERPROFILE", Some(&home_value)),
                ("XDG_STATE_HOME", Some(&state_value)),
                ("OPENCODE_SERVER_URL", None),
                ("OPENCODE_CHANNEL", None),
                (key, Some(&value)),
            ],
            || apply_rune(&actual_home, token),
        );
        assert_result(&report, Status::Failed, Reason::UnsupportedOverride);
        assert_no_secrets(&report, &[token, PASSWORD]);
        let snapshot = server.snapshot();
        assert!(snapshot.requests.is_empty());
        assert_eq!(snapshot.tcp_connections, 0);
    }
}
