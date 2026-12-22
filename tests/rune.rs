//! Public behavior tests for the native Rust Rune receiver adapter.
//!
//! Every test uses a disposable synthetic home, a fabricated token, and an
//! isolated loopback mock service bound to an ephemeral port. No test reads a
//! real profile, service registration, keyring, or credential.

use opencode_go_switcher::receiver::{
    apply_rune, ClientReport, Reason, Report, Status, MAX_FILE_BYTES,
};
use serde_json::{json, Value};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const PASSWORD: &str = "synthetic-service-password";
const VERSION: &str = "2.0.0-synthetic";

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
        "schema": "opencode-go-switcher.receiver.v2",
        "ok": false,
        "result": "failed",
        "exit_code": 1,
        "clients": {
            "pi": {"status": "failed", "reason": "service_unavailable"},
            "gentle_shell": {"status": "skipped", "reason": "profile_missing"},
            "hermes": {"status": "skipped", "reason": "profile_missing"},
            "token_bar": {"status": "skipped", "reason": "profile_missing"},
            "opencode": {"status": "skipped", "reason": "profile_missing"},
        },
    });
    assert!(serde_json::from_value::<Report>(legacy_with_rune_reason).is_err());
    let valid_legacy = json!({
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
    assert!(serde_json::from_value::<Report>(valid_legacy).is_ok());
}
