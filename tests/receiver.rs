//! Public behavior tests for the Rust local OpenCode Go receiver.
//!
//! Every test uses disposable synthetic homes and fabricated tokens only. No
//! test reads or writes a real home, profile, keyring, or credential file.

#![cfg(not(windows))]

use opencode_go_switcher::receiver::{
    apply, valid_token, ClientReport, Reason, Report, ReportResult, Schema, Status, MAX_FILE_BYTES,
    MAX_TOKEN_BYTES, SCHEMA,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

const ALLOWED_TOKEN_CHARS: &str =
    "-ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789._~+/:@=";

const INVALID_REPORT_LINE: &str = r#"{"schema":"opencode-go-switcher.receiver.v3","ok":false,"result":"invalid_input","exit_code":2,"clients":{"pi":{"status":"skipped","reason":"not_attempted"},"gentle_shell":{"status":"skipped","reason":"not_attempted"},"hermes":{"status":"skipped","reason":"not_attempted"},"token_bar":{"status":"skipped","reason":"not_attempted"},"opencode":{"status":"skipped","reason":"not_attempted"},"rune":{"status":"skipped","reason":"not_attempted"}}}"#;

#[derive(Debug, PartialEq, Eq)]
enum TreeEntry {
    Link(PathBuf),
    Dir(u32),
    File(u32, Vec<u8>),
    Other(u32),
}

fn tree_state(root: &Path) -> BTreeMap<String, TreeEntry> {
    fn walk(root: &Path, dir: &Path, out: &mut BTreeMap<String, TreeEntry>) {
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
            let mode = meta.permissions().mode() & 0o7777;
            let file_type = meta.file_type();
            if file_type.is_symlink() {
                out.insert(rel, TreeEntry::Link(fs::read_link(&path).unwrap()));
            } else if file_type.is_dir() {
                out.insert(rel.clone(), TreeEntry::Dir(mode));
                walk(root, &path, out);
            } else if file_type.is_file() {
                out.insert(rel, TreeEntry::File(mode, fs::read(&path).unwrap()));
            } else {
                out.insert(rel, TreeEntry::Other(mode));
            }
        }
    }
    let mut out = BTreeMap::new();
    if root.exists() {
        walk(root, root, &mut out);
    }
    out
}

fn fresh_home() -> (TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    fs::create_dir(&home).unwrap();
    (tmp, home)
}

fn pi_dir(home: &Path) -> PathBuf {
    home.join(".pi").join("agent")
}

fn pi_auth(home: &Path) -> PathBuf {
    pi_dir(home).join("auth.json")
}

fn gentle_root(home: &Path) -> PathBuf {
    home.join(".gentle-shell")
}

fn gentle_dir(home: &Path) -> PathBuf {
    gentle_root(home).join("agent")
}

fn gentle_auth(home: &Path) -> PathBuf {
    gentle_dir(home).join("auth.json")
}

fn gentle_config(home: &Path) -> PathBuf {
    gentle_root(home).join("config.json")
}

fn hermes_dir(home: &Path) -> PathBuf {
    home.join(".hermes")
}

fn hermes_env(home: &Path) -> PathBuf {
    hermes_dir(home).join(".env")
}

fn token_bar_dir(home: &Path) -> PathBuf {
    home.join(".config").join("token-bar")
}

fn token_bar_credentials(home: &Path) -> PathBuf {
    token_bar_dir(home).join("credentials.json")
}

fn opencode_dir(home: &Path) -> PathBuf {
    home.join(".local").join("share").join("opencode")
}

fn opencode_auth(home: &Path) -> PathBuf {
    opencode_dir(home).join("auth.json")
}

fn make_pi(home: &Path, data: Value) -> PathBuf {
    let path = pi_auth(home);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, serde_json::to_string_pretty(&data).unwrap()).unwrap();
    path
}

fn make_pi_raw(home: &Path, raw: &[u8]) -> PathBuf {
    let path = pi_auth(home);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, raw).unwrap();
    path
}

fn make_gentle(home: &Path, data: Value) -> PathBuf {
    let path = gentle_auth(home);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, serde_json::to_string_pretty(&data).unwrap()).unwrap();
    path
}

fn make_gentle_raw(home: &Path, raw: &[u8]) -> PathBuf {
    let path = gentle_auth(home);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, raw).unwrap();
    path
}

fn make_hermes(home: &Path, text: &str) -> PathBuf {
    make_hermes_raw(home, text.as_bytes())
}

fn make_hermes_raw(home: &Path, raw: &[u8]) -> PathBuf {
    let path = hermes_env(home);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, raw).unwrap();
    path
}

fn make_token_bar(home: &Path, data: Value) -> PathBuf {
    let path = token_bar_credentials(home);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, serde_json::to_string_pretty(&data).unwrap()).unwrap();
    path
}

fn make_token_bar_raw(home: &Path, raw: &[u8]) -> PathBuf {
    let path = token_bar_credentials(home);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, raw).unwrap();
    path
}

fn make_opencode(home: &Path, data: Value) -> PathBuf {
    let path = opencode_auth(home);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, serde_json::to_string_pretty(&data).unwrap()).unwrap();
    path
}

fn make_opencode_raw(home: &Path, raw: &[u8]) -> PathBuf {
    let path = opencode_auth(home);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, raw).unwrap();
    path
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

fn chmod(path: &Path, mode: u32) {
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn file_mode(path: &Path) -> u32 {
    fs::symlink_metadata(path).unwrap().permissions().mode() & 0o7777
}

fn assert_client(report: &Report, name: &str, status: Status, reason: Reason) {
    let client: &ClientReport = match name {
        "pi" => &report.clients.pi,
        "gentle_shell" => &report.clients.gentle_shell,
        "hermes" => &report.clients.hermes,
        "token_bar" => &report.clients.token_bar,
        "opencode" => &report.clients.opencode,
        "rune" => &report.clients.rune,
        other => panic!("unknown client {other}"),
    };
    assert_eq!(client.status, status, "{name} status");
    assert_eq!(client.reason, reason, "{name} reason");
}

fn assert_no_tmp_files(dir: &Path) {
    if !dir.exists() {
        return;
    }
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().to_string_lossy().into_owned();
        assert!(!name.starts_with(".tmp-"), "leftover temp file: {name}");
        if entry.file_type().unwrap().is_dir() {
            assert_no_tmp_files(&entry.path());
        }
    }
}

fn report_json(report: &Report) -> String {
    serde_json::to_string(report).unwrap()
}

#[test]
fn valid_token_accepts_exact_alphabet_and_512_byte_limit() {
    let token: String = ALLOWED_TOKEN_CHARS
        .chars()
        .cycle()
        .take(MAX_TOKEN_BYTES)
        .collect();
    assert_eq!(token.len(), 512);
    assert!(valid_token(&token));
    for ch in ALLOWED_TOKEN_CHARS.chars() {
        assert!(valid_token(&ch.to_string()), "expected valid char {ch:?}");
    }
    assert!(!valid_token(""));
    assert!(!valid_token(&"a".repeat(MAX_TOKEN_BYTES + 1)));
    for bad in [
        " ", "a b", "a\nb", "a\rb", "a\0b", "a\"b", "a'b", "a$b", "a!b", "a;b", "a,b", "a\\b", "é",
        "sk-é",
    ] {
        assert!(!valid_token(bad), "expected invalid token {bad:?}");
    }
}

#[test]
fn toggle_a_to_b_updates_all_five_clients_without_leaks() {
    let (_tmp, home) = fresh_home();
    let old_a = "sk-fabricated-old-A";
    let new_b = "sk-fabricated-new-B";
    let pi = make_pi(
        &home,
        json!({
            "anthropic": {"type": "api_key", "key": "sk-keep-anthropic"},
            "opencode-go": {"type": "api_key", "key": old_a},
        }),
    );
    let gentle = make_gentle(
        &home,
        json!({
            "opencode-go": {"type": "api_key", "key": old_a},
            "openai": {"type": "api_key", "key": "sk-keep-openai"},
        }),
    );
    let hermes = make_hermes(
        &home,
        &format!(
            "# synthetic comment\nOPENCODE_ZEN_API_KEY=zen-keep\nOPENCODE_GO_API_KEY={old_a}\nOTHER_VAR=keep\n"
        ),
    );
    let token_bar = make_token_bar(
        &home,
        json!({
            "theme": "dark",
            "preferences": {"nested": {"enabled": true, "levels": [1, 2]}},
            "opencodeGoKey": old_a,
        }),
    );
    let opencode = make_opencode(
        &home,
        json!({
            "anthropic": {
                "type": "api",
                "key": "sk-keep-opencode",
                "metadata": {"region": "eu"},
            },
            "opencode-go": {
                "type": "api",
                "key": old_a,
                "metadata": {"account": "shared"},
            },
            "oauth-provider": {
                "type": "oauth",
                "access": "access-keep",
                "refresh": "refresh-keep",
                "expires": 1234567890,
            },
        }),
    );

    let report = apply(&home, new_b);
    assert_eq!(report.schema, Schema::V3);
    assert_eq!(report.result, ReportResult::Updated);
    assert!(report.ok);
    assert_eq!(report.exit_code, 0);
    assert!(report.is_consistent());
    for client in ["pi", "gentle_shell", "hermes", "token_bar", "opencode"] {
        assert_client(&report, client, Status::Updated, Reason::Updated);
    }
    assert_client(&report, "rune", Status::Skipped, Reason::ProfileMissing);
    let serialized = report_json(&report);
    assert!(!serialized.contains(new_b));
    assert!(!serialized.contains(old_a));
    assert!(!serialized.contains(&home.to_string_lossy().to_string()));

    assert_eq!(
        read_json(&pi)["opencode-go"],
        json!({"type": "api_key", "key": new_b})
    );
    assert_eq!(
        read_json(&pi)["anthropic"],
        json!({"type": "api_key", "key": "sk-keep-anthropic"})
    );
    assert_eq!(
        read_json(&gentle)["opencode-go"],
        json!({"type": "api_key", "key": new_b})
    );
    assert_eq!(
        read_json(&gentle)["openai"],
        json!({"type": "api_key", "key": "sk-keep-openai"})
    );
    let env_text = fs::read_to_string(&hermes).unwrap();
    assert!(env_text.contains("OPENCODE_ZEN_API_KEY=zen-keep\n"));
    assert!(env_text.contains(&format!("OPENCODE_GO_API_KEY={new_b}\n")));
    assert!(env_text.contains("OTHER_VAR=keep\n"));
    assert!(env_text.contains("# synthetic comment\n"));
    let token_bar_data = read_json(&token_bar);
    assert_eq!(
        token_bar_data
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["theme", "preferences", "opencodeGoKey"]
    );
    assert_eq!(token_bar_data["theme"], "dark");
    assert_eq!(
        token_bar_data["preferences"],
        json!({"nested": {"enabled": true, "levels": [1, 2]}})
    );
    assert_eq!(token_bar_data["opencodeGoKey"], new_b);
    let opencode_data = read_json(&opencode);
    assert_eq!(
        opencode_data
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["anthropic", "opencode-go", "oauth-provider"]
    );
    assert_eq!(
        opencode_data["opencode-go"],
        json!({"type": "api", "key": new_b, "metadata": {"account": "shared"}})
    );
    assert_eq!(
        opencode_data["anthropic"],
        json!({"type": "api", "key": "sk-keep-opencode", "metadata": {"region": "eu"}})
    );
    assert_eq!(
        opencode_data["oauth-provider"],
        json!({"type": "oauth", "access": "access-keep", "refresh": "refresh-keep", "expires": 1234567890})
    );
    for path in [&pi, &gentle, &hermes, &token_bar, &opencode] {
        assert_eq!(file_mode(path), 0o600);
    }
    assert_no_tmp_files(&home);

    let report = apply(&home, old_a);
    assert_eq!(report.result, ReportResult::Updated);
    assert!(report.ok);
    assert_eq!(
        read_json(&pi)["opencode-go"],
        json!({"type": "api_key", "key": old_a})
    );
    assert_eq!(
        read_json(&gentle)["opencode-go"],
        json!({"type": "api_key", "key": old_a})
    );
    let env_text = fs::read_to_string(&hermes).unwrap();
    assert!(env_text.contains(&format!("OPENCODE_GO_API_KEY={old_a}\n")));
    assert!(!env_text.contains(new_b));
    assert_eq!(read_json(&token_bar)["opencodeGoKey"], old_a);
    assert_eq!(
        read_json(&token_bar)["preferences"],
        json!({"nested": {"enabled": true, "levels": [1, 2]}})
    );
    assert_eq!(
        read_json(&opencode)["opencode-go"],
        json!({"type": "api", "key": old_a, "metadata": {"account": "shared"}})
    );
    assert!(!fs::read_to_string(&token_bar).unwrap().contains(new_b));
    assert!(!fs::read_to_string(&opencode).unwrap().contains(new_b));
}

#[test]
fn independent_profiles_create_missing_credential_files_with_private_modes() {
    let (_tmp, home) = fresh_home();
    fs::create_dir_all(pi_dir(&home)).unwrap();
    fs::create_dir_all(gentle_dir(&home)).unwrap();
    fs::create_dir_all(hermes_dir(&home)).unwrap();
    fs::create_dir_all(token_bar_dir(&home)).unwrap();
    fs::create_dir_all(opencode_dir(&home)).unwrap();

    let token = "sk-fabricated-created";
    let report = apply(&home, token);
    assert_eq!(report.result, ReportResult::Updated);
    assert_eq!(report.exit_code, 0);
    for client in ["pi", "gentle_shell", "hermes", "token_bar", "opencode"] {
        assert_client(&report, client, Status::Updated, Reason::Updated);
    }
    assert_client(&report, "rune", Status::Skipped, Reason::ProfileMissing);
    assert_eq!(
        read_json(&pi_auth(&home))["opencode-go"],
        json!({"type": "api_key", "key": token})
    );
    assert_eq!(
        read_json(&gentle_auth(&home))["opencode-go"],
        json!({"type": "api_key", "key": token})
    );
    assert_eq!(
        fs::read_to_string(hermes_env(&home)).unwrap(),
        format!("OPENCODE_GO_API_KEY={token}\n")
    );
    assert_eq!(
        read_json(&token_bar_credentials(&home)),
        json!({"opencodeGoKey": token})
    );
    assert_eq!(
        read_json(&opencode_auth(&home)),
        json!({"opencode-go": {"type": "api", "key": token}})
    );
    for path in [
        pi_auth(&home),
        gentle_auth(&home),
        hermes_env(&home),
        token_bar_credentials(&home),
        opencode_auth(&home),
    ] {
        assert_eq!(file_mode(&path), 0o600);
    }
    assert_no_tmp_files(&home);
}

#[test]
fn existing_loose_permissions_are_restricted_to_private_modes() {
    let (_tmp, home) = fresh_home();
    let pi = make_pi(
        &home,
        json!({"opencode-go": {"type": "api_key", "key": "sk-old"}}),
    );
    let gentle = make_gentle(
        &home,
        json!({"opencode-go": {"type": "api_key", "key": "sk-old"}}),
    );
    let hermes = make_hermes(&home, "OPENCODE_GO_API_KEY=sk-old\n");
    let token_bar = make_token_bar(&home, json!({"opencodeGoKey": "sk-old"}));
    let opencode = make_opencode(
        &home,
        json!({"opencode-go": {"type": "api", "key": "sk-old"}}),
    );
    for path in [&pi, &gentle, &hermes, &token_bar, &opencode] {
        chmod(path, 0o644);
    }

    let report = apply(&home, "sk-new-token");
    assert_eq!(report.result, ReportResult::Updated);
    for path in [&pi, &gentle, &hermes, &token_bar, &opencode] {
        assert_eq!(file_mode(path), 0o600);
    }
}

#[test]
fn missing_profiles_are_skipped_without_creating_directories() {
    let (_tmp, home) = fresh_home();
    make_hermes(&home, "OPENCODE_ZEN_API_KEY=zen-keep\n");
    fs::create_dir_all(home.join(".pi")).unwrap();

    let report = apply(&home, "sk-fabricated-hermes-only");
    assert_eq!(report.result, ReportResult::Updated);
    assert_eq!(report.exit_code, 0);
    assert_client(&report, "pi", Status::Skipped, Reason::ProfileMissing);
    assert_client(
        &report,
        "gentle_shell",
        Status::Skipped,
        Reason::ProfileMissing,
    );
    assert_client(&report, "hermes", Status::Updated, Reason::Updated);
    for client in ["token_bar", "opencode"] {
        assert_client(&report, client, Status::Skipped, Reason::ProfileMissing);
    }
    assert!(!pi_dir(&home).exists());
    assert!(!gentle_root(&home).exists());
    assert!(!home.join(".config").exists());
    assert!(!home.join(".local").exists());
    assert_eq!(
        fs::read_to_string(hermes_env(&home)).unwrap(),
        "OPENCODE_ZEN_API_KEY=zen-keep\nOPENCODE_GO_API_KEY=sk-fabricated-hermes-only\n"
    );
}

#[test]
fn no_existing_profiles_returns_no_profiles_without_side_effects() {
    let (_tmp, home) = fresh_home();
    let before = tree_state(&home);

    let report = apply(&home, "sk-fabricated-nobody");
    assert_eq!(report.result, ReportResult::NoProfiles);
    assert_eq!(report.exit_code, 3);
    assert!(!report.ok);
    assert!(report.is_consistent());
    for client in [
        "pi",
        "gentle_shell",
        "hermes",
        "token_bar",
        "opencode",
        "rune",
    ] {
        assert_client(&report, client, Status::Skipped, Reason::ProfileMissing);
    }
    assert_eq!(tree_state(&home), before);
}

#[test]
fn gentle_link_config_shares_pi_profile() {
    let (_tmp, home) = fresh_home();
    let pi = make_pi(
        &home,
        json!({"opencode-go": {"type": "api_key", "key": "sk-old"}}),
    );
    let config = gentle_config(&home);
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(&config, "{\"home\": \"link\"}\n").unwrap();

    let report = apply(&home, "sk-fabricated-shared");
    assert_eq!(report.result, ReportResult::Updated);
    assert_eq!(report.exit_code, 0);
    assert_client(&report, "pi", Status::Updated, Reason::Updated);
    assert_client(
        &report,
        "gentle_shell",
        Status::Updated,
        Reason::SharedWithPi,
    );
    assert_client(&report, "hermes", Status::Skipped, Reason::ProfileMissing);
    for client in ["token_bar", "opencode"] {
        assert_client(&report, client, Status::Skipped, Reason::ProfileMissing);
    }
    assert_eq!(
        read_json(&pi)["opencode-go"],
        json!({"type": "api_key", "key": "sk-fabricated-shared"})
    );
    assert!(!gentle_dir(&home).exists());
    assert!(!home.join(".config").exists());
    assert!(!home.join(".local").exists());
    assert_eq!(
        fs::read_to_string(&config).unwrap(),
        "{\"home\": \"link\"}\n"
    );
}

#[test]
fn gentle_link_config_without_pi_skips_linked_to_missing_pi() {
    let (_tmp, home) = fresh_home();
    let config = gentle_config(&home);
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(&config, "{\"home\": \"link\"}\n").unwrap();
    let before = tree_state(&home);

    let report = apply(&home, "sk-fabricated-shared-missing");
    assert_eq!(report.result, ReportResult::NoProfiles);
    assert_eq!(report.exit_code, 3);
    assert_client(&report, "pi", Status::Skipped, Reason::ProfileMissing);
    assert_client(
        &report,
        "gentle_shell",
        Status::Skipped,
        Reason::LinkedToMissingPi,
    );
    assert_client(&report, "hermes", Status::Skipped, Reason::ProfileMissing);
    for client in ["token_bar", "opencode"] {
        assert_client(&report, client, Status::Skipped, Reason::ProfileMissing);
    }
    assert_eq!(tree_state(&home), before);
}

#[test]
fn gentle_symlink_to_pi_profile_is_shared_without_following_link() {
    let (_tmp, home) = fresh_home();
    let pi = make_pi(&home, json!({}));
    fs::create_dir_all(gentle_root(&home)).unwrap();
    symlink(pi_dir(&home), gentle_dir(&home)).unwrap();
    assert!(fs::symlink_metadata(gentle_dir(&home))
        .unwrap()
        .file_type()
        .is_symlink());

    let report = apply(&home, "sk-fabricated-symlink-share");
    assert_eq!(report.result, ReportResult::Updated);
    assert_client(&report, "pi", Status::Updated, Reason::Updated);
    assert_client(
        &report,
        "gentle_shell",
        Status::Updated,
        Reason::SharedWithPi,
    );
    assert!(fs::symlink_metadata(gentle_dir(&home))
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(
        read_json(&pi)["opencode-go"],
        json!({"type": "api_key", "key": "sk-fabricated-symlink-share"})
    );
}

#[test]
fn gentle_auth_symlink_alias_to_pi_auth_is_shared_without_following_link() {
    let (_tmp, home) = fresh_home();
    let pi = make_pi(
        &home,
        json!({"opencode-go": {"type": "api_key", "key": "sk-old"}}),
    );
    fs::create_dir_all(gentle_dir(&home)).unwrap();
    symlink(&pi, gentle_auth(&home)).unwrap();

    let report = apply(&home, "sk-fabricated-auth-alias");
    assert_eq!(report.result, ReportResult::Updated);
    assert_client(&report, "pi", Status::Updated, Reason::Updated);
    assert_client(
        &report,
        "gentle_shell",
        Status::Updated,
        Reason::SharedWithPi,
    );
    assert!(fs::symlink_metadata(gentle_auth(&home))
        .unwrap()
        .file_type()
        .is_symlink());
    assert_eq!(
        read_json(&pi)["opencode-go"],
        json!({"type": "api_key", "key": "sk-fabricated-auth-alias"})
    );
}

#[test]
fn gentle_custom_home_and_invalid_config_fail_without_writes() {
    let (_tmp, home) = fresh_home();
    make_gentle(
        &home,
        json!({"opencode-go": {"type": "api_key", "key": "sk-old"}}),
    );
    let config = gentle_config(&home);
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(&config, "{\"home\": \"~/elsewhere\"}\n").unwrap();
    let before = tree_state(&gentle_root(&home));

    let report = apply(&home, "sk-fabricated-custom");
    assert_eq!(report.result, ReportResult::Failed);
    assert_eq!(report.exit_code, 1);
    assert_client(
        &report,
        "gentle_shell",
        Status::Failed,
        Reason::UnsupportedCustomHome,
    );
    assert_eq!(tree_state(&gentle_root(&home)), before);

    for (name, raw) in [
        ("invalid-json", "{broken"),
        ("non-object", "[]"),
        ("non-string-home", "{\"home\": 1}"),
        ("empty-home", "{\"home\": \"\"}"),
        (
            "duplicate-home",
            "{\"home\": \"link\", \"home\": \"isolated\"}",
        ),
    ] {
        let (_tmp, home) = fresh_home();
        make_gentle(
            &home,
            json!({"opencode-go": {"type": "api_key", "key": "sk-old"}}),
        );
        let config = gentle_config(&home);
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        fs::write(&config, raw).unwrap();
        let before = tree_state(&gentle_root(&home));
        let report = apply(&home, "sk-fabricated-configbad");
        assert_eq!(report.result, ReportResult::Failed, "{name}");
        assert_eq!(report.exit_code, 1, "{name}");
        assert_client(
            &report,
            "gentle_shell",
            Status::Failed,
            Reason::ConfigInvalid,
        );
        assert_eq!(tree_state(&gentle_root(&home)), before, "{name}");
    }
}

#[test]
fn gentle_default_and_isolated_config_update_independent_profile() {
    for config_text in [
        None,
        Some("{\"home\": \"isolated\"}\n"),
        Some("{\"home\": \"default\"}\n"),
        Some("{}\n"),
    ] {
        let (_tmp, home) = fresh_home();
        let gentle = make_gentle(
            &home,
            json!({"opencode-go": {"type": "api_key", "key": "sk-old"}}),
        );
        if let Some(raw) = config_text {
            let config = gentle_config(&home);
            fs::create_dir_all(config.parent().unwrap()).unwrap();
            fs::write(&config, raw).unwrap();
        }
        let report = apply(&home, "sk-fabricated-independent");
        assert_eq!(report.result, ReportResult::Updated);
        assert_client(&report, "pi", Status::Skipped, Reason::ProfileMissing);
        assert_client(&report, "gentle_shell", Status::Updated, Reason::Updated);
        assert_eq!(
            read_json(&gentle)["opencode-go"],
            json!({"type": "api_key", "key": "sk-fabricated-independent"})
        );
    }
}

#[test]
fn partial_failure_updates_good_profiles_and_leaves_corrupt_untouched() {
    let (_tmp, home) = fresh_home();
    let pi = make_pi(
        &home,
        json!({"opencode-go": {"type": "api_key", "key": "sk-old"}}),
    );
    make_gentle_raw(&home, b"{not-json");
    let hermes = make_hermes(&home, "OPENCODE_GO_API_KEY=sk-old\n");
    let gentle_before = tree_state(&gentle_dir(&home));

    let report = apply(&home, "sk-fabricated-partial");
    assert_eq!(report.result, ReportResult::Partial);
    assert_eq!(report.exit_code, 4);
    assert!(!report.ok);
    assert!(report.is_consistent());
    assert_client(&report, "pi", Status::Updated, Reason::Updated);
    assert_client(&report, "gentle_shell", Status::Failed, Reason::CorruptJson);
    assert_client(&report, "hermes", Status::Updated, Reason::Updated);
    for client in ["token_bar", "opencode"] {
        assert_client(&report, client, Status::Skipped, Reason::ProfileMissing);
    }
    assert_eq!(
        read_json(&pi)["opencode-go"],
        json!({"type": "api_key", "key": "sk-fabricated-partial"})
    );
    assert_eq!(
        fs::read_to_string(&hermes).unwrap(),
        "OPENCODE_GO_API_KEY=sk-fabricated-partial\n"
    );
    assert_eq!(tree_state(&gentle_dir(&home)), gentle_before);
    assert!(!report_json(&report).contains("sk-fabricated-partial"));
}

#[test]
fn all_failed_returns_failed_with_unchanged_files() {
    let (_tmp, home) = fresh_home();
    make_pi_raw(&home, b"[]");
    make_gentle_raw(&home, br#"{"opencode-go": "not-an-object"}"#);
    make_hermes(&home, "OPENCODE_GO_API_KEY=a\nOPENCODE_GO_API_KEY=b\n");
    let before = tree_state(&home);

    let report = apply(&home, "sk-fabricated-allfail");
    assert_eq!(report.result, ReportResult::Failed);
    assert_eq!(report.exit_code, 1);
    assert!(!report.ok);
    assert_client(&report, "pi", Status::Failed, Reason::CorruptJson);
    assert_client(&report, "gentle_shell", Status::Failed, Reason::CorruptJson);
    assert_client(&report, "hermes", Status::Failed, Reason::AmbiguousEnvKey);
    for client in ["token_bar", "opencode"] {
        assert_client(&report, client, Status::Skipped, Reason::ProfileMissing);
    }
    assert_eq!(tree_state(&home), before);
}

#[test]
fn failed_pi_profile_fails_shared_gentle_shell() {
    let (_tmp, home) = fresh_home();
    make_pi_raw(&home, b"corrupt");
    let config = gentle_config(&home);
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(&config, "{\"home\": \"link\"}\n").unwrap();

    let report = apply(&home, "sk-fabricated-shared-fail");
    assert_eq!(report.result, ReportResult::Failed);
    assert_eq!(report.exit_code, 1);
    assert_client(&report, "pi", Status::Failed, Reason::CorruptJson);
    assert_client(
        &report,
        "gentle_shell",
        Status::Failed,
        Reason::SharedProfileFailed,
    );
    for client in ["hermes", "token_bar", "opencode"] {
        assert_client(&report, client, Status::Skipped, Reason::ProfileMissing);
    }
}

#[test]
fn malformed_credentials_and_duplicate_json_keys_are_refused() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "duplicate-provider",
            br#"{"opencode-go":{"type":"api_key","key":"a"},"opencode-go":{"type":"api_key","key":"b"}}"#.to_vec(),
        ),
        (
            "duplicate-nested",
            br#"{"other":{"type":"api_key","key":"a","env":{"A":"1","A":"2"}}}"#.to_vec(),
        ),
        (
            "bad-credential",
            br#"{"opencode-go":{"type":"api_key","key":"a"},"other":"oops"}"#.to_vec(),
        ),
        ("missing-type", br#"{"other":{"key":"a"}}"#.to_vec()),
        (
            "bad-oauth-missing",
            br#"{"other":{"type":"oauth","access":"a","refresh":"r"}}"#.to_vec(),
        ),
        (
            "bad-oauth-expires",
            br#"{"other":{"type":"oauth","access":"a","refresh":"r","expires":"soon"}}"#.to_vec(),
        ),
        (
            "bad-oauth-bool",
            br#"{"other":{"type":"oauth","access":"a","refresh":"r","expires":true}}"#.to_vec(),
        ),
        (
            "bad-api-key-type",
            br#"{"other":{"type":"api_key","key":5}}"#.to_vec(),
        ),
        (
            "bad-env",
            br#"{"other":{"type":"api_key","env":{"A":1}}}"#.to_vec(),
        ),
        (
            "invalid-utf8",
            b"{\"other\":{\"type\":\"api_key\",\"key\":\"\xff\"}}".to_vec(),
        ),
        (
            "nul-byte",
            b"{\"other\":{\"type\":\"api_key\",\"key\":\"a\x00b\"}}".to_vec(),
        ),
        ("empty-whitespace", b"   \n".to_vec()),
        ("bom-only", b"\xef\xbb\xbf".to_vec()),
        ("non-object", b"[]".to_vec()),
        (
            "non-finite",
            br#"{"other":{"type":"api_key","key":NaN}}"#.to_vec(),
        ),
        (
            "trailing-garbage",
            br#"{"opencode-go":{"type":"api_key","key":"a"}} extra"#.to_vec(),
        ),
    ];
    for (name, raw) in cases {
        let (_tmp, home) = fresh_home();
        let auth = make_pi_raw(&home, &raw);
        let before = tree_state(auth.parent().unwrap());
        let report = apply(&home, "sk-fabricated-malformed");
        assert_eq!(report.result, ReportResult::Failed, "{name}");
        assert_eq!(report.exit_code, 1, "{name}");
        assert_client(&report, "pi", Status::Failed, Reason::CorruptJson);
        assert_eq!(tree_state(auth.parent().unwrap()), before, "{name}");
    }
}

#[test]
fn corrupt_hermes_env_is_refused() {
    let cases: Vec<(&str, &[u8], Reason)> = vec![
        (
            "duplicate",
            b"OPENCODE_GO_API_KEY=a\nOPENCODE_GO_API_KEY=b\n",
            Reason::AmbiguousEnvKey,
        ),
        (
            "quoted-key",
            b"\"OPENCODE_GO_API_KEY\"=a\n",
            Reason::AmbiguousEnvKey,
        ),
        (
            "single-quoted-key",
            b"'OPENCODE_GO_API_KEY'=a\n",
            Reason::AmbiguousEnvKey,
        ),
        (
            "export-quoted",
            b"export \"OPENCODE_GO_API_KEY\"=a\n",
            Reason::AmbiguousEnvKey,
        ),
        (
            "case-insensitive-duplicate",
            b"opencode_go_api_key=a\nOPENCODE_GO_API_KEY=b\n",
            Reason::AmbiguousEnvKey,
        ),
        (
            "unclosed-quote",
            b"OTHER=\"unterminated\nOPENCODE_GO_API_KEY=a\n",
            Reason::CorruptEnv,
        ),
        (
            "trailing-after-quote",
            b"OTHER=\"ok\" trailing\n",
            Reason::CorruptEnv,
        ),
        (
            "nul-byte",
            b"OPENCODE_GO_API_KEY=a\x00b\n",
            Reason::CorruptEnv,
        ),
        (
            "invalid-utf8",
            b"OPENCODE_GO_API_KEY=\xff\n",
            Reason::CorruptEnv,
        ),
        ("lone-cr", b"OPENCODE_GO_API_KEY=a\rb\n", Reason::CorruptEnv),
        (
            "double-cr",
            b"OPENCODE_GO_API_KEY=a\r\r\n",
            Reason::CorruptEnv,
        ),
    ];
    for (name, raw, expected_reason) in cases {
        let (_tmp, home) = fresh_home();
        let env_path = make_hermes_raw(&home, raw);
        let before = tree_state(env_path.parent().unwrap());
        let report = apply(&home, "sk-fabricated-malformed");
        assert_eq!(report.result, ReportResult::Failed, "{name}");
        assert_eq!(report.exit_code, 1, "{name}");
        assert_client(&report, "hermes", Status::Failed, expected_reason);
        assert_eq!(tree_state(env_path.parent().unwrap()), before, "{name}");
    }
}

#[test]
fn hermes_preserves_unrelated_lines_no_final_newline_and_crlf_bom() {
    let (_tmp, home) = fresh_home();
    let raw = b"\xef\xbb\xbf# comment\r\nOPENCODE_ZEN_API_KEY=zen-keep\r\nexport OTHER_PROVIDER=keep-me\r\nOPENCODE_GO_API_KEY=old-a\r\nLAST_VAR=no-final-newline";
    let env_path = make_hermes_raw(&home, raw);

    let report = apply(&home, "sk-fabricated-crlf");
    assert_eq!(report.result, ReportResult::Updated);
    let updated = fs::read(&env_path).unwrap();
    let expected = b"\xef\xbb\xbf# comment\r\nOPENCODE_ZEN_API_KEY=zen-keep\r\nexport OTHER_PROVIDER=keep-me\r\nOPENCODE_GO_API_KEY=sk-fabricated-crlf\r\nLAST_VAR=no-final-newline";
    assert_eq!(updated, expected);
    assert!(!updated.windows(5).any(|window| window == b"old-a"));

    fs::write(&env_path, b"OTHER=keep\nLAST=no-newline").unwrap();
    let report = apply(&home, "sk-fabricated-append");
    assert_eq!(report.result, ReportResult::Updated);
    assert_eq!(
        fs::read(&env_path).unwrap(),
        b"OTHER=keep\nLAST=no-newline\nOPENCODE_GO_API_KEY=sk-fabricated-append\n"
    );

    fs::write(&env_path, b"OTHER=keep\r\nLAST=no-newline").unwrap();
    let report = apply(&home, "sk-fabricated-crlf-append");
    assert_eq!(report.result, ReportResult::Updated);
    assert_eq!(
        fs::read(&env_path).unwrap(),
        b"OTHER=keep\r\nLAST=no-newline\r\nOPENCODE_GO_API_KEY=sk-fabricated-crlf-append\r\n"
    );

    fs::write(&env_path, b"OTHER=keep\n  export OPENCODE_GO_API_KEY=old").unwrap();
    let report = apply(&home, "sk-fabricated-replace-no-newline");
    assert_eq!(report.result, ReportResult::Updated);
    assert_eq!(
        fs::read(&env_path).unwrap(),
        b"OTHER=keep\nOPENCODE_GO_API_KEY=sk-fabricated-replace-no-newline"
    );

    fs::write(&env_path, b"").unwrap();
    let report = apply(&home, "sk-fabricated-empty-env");
    assert_eq!(report.result, ReportResult::Updated);
    assert_eq!(
        fs::read(&env_path).unwrap(),
        b"OPENCODE_GO_API_KEY=sk-fabricated-empty-env\n"
    );
}

#[test]
fn pi_preserves_unrelated_provider_entries_and_insertion_shape() {
    let (_tmp, home) = fresh_home();
    let auth = make_pi(
        &home,
        json!({
            "first": {"type": "api_key", "key": "keep-first", "env": {"Z": "1", "A": "2"}},
            "opencode-go": {"type": "api_key", "key": "old"},
            "oauth-provider": {
                "type": "oauth",
                "access": "access-keep",
                "refresh": "refresh-keep",
                "expires": 1234567890,
            },
        }),
    );
    make_gentle(
        &home,
        json!({"opencode-go": {"type": "api_key", "key": "old"}}),
    );

    let report = apply(&home, "sk-fabricated-preserve-pi");
    assert_eq!(report.result, ReportResult::Updated);
    let data = read_json(&auth);
    let keys: Vec<&str> = data
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, ["first", "opencode-go", "oauth-provider"]);
    assert_eq!(
        data["first"],
        json!({"type": "api_key", "key": "keep-first", "env": {"Z": "1", "A": "2"}})
    );
    let env_keys: Vec<&str> = data["first"]["env"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(env_keys, ["Z", "A"]);
    assert_eq!(
        data["oauth-provider"],
        json!({
            "type": "oauth",
            "access": "access-keep",
            "refresh": "refresh-keep",
            "expires": 1234567890,
        })
    );
    assert_eq!(
        data["opencode-go"],
        json!({"type": "api_key", "key": "sk-fabricated-preserve-pi"})
    );

    let (_tmp2, home2) = fresh_home();
    let auth2 = make_pi(
        &home2,
        json!({"anthropic": {"type": "api_key", "key": "keep-anthropic"}}),
    );
    let report = apply(&home2, "sk-fabricated-append-provider");
    assert_eq!(report.result, ReportResult::Updated);
    let data2 = read_json(&auth2);
    let keys2: Vec<&str> = data2
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys2, ["anthropic", "opencode-go"]);
}

#[test]
fn symlinked_credential_and_profile_paths_are_refused() {
    {
        let (tmp, home) = fresh_home();
        let outside = tmp.path().join("outside-sentinel");
        fs::write(&outside, b"OPENCODE_GO_API_KEY=sentinel-outside\n").unwrap();
        fs::create_dir_all(hermes_dir(&home)).unwrap();
        symlink(&outside, hermes_env(&home)).unwrap();
        let before = tree_state(&hermes_dir(&home));
        let outside_before = fs::read(&outside).unwrap();
        let report = apply(&home, "sk-fabricated-symlink-refused");
        assert_eq!(report.result, ReportResult::Failed);
        assert_eq!(report.exit_code, 1);
        assert_client(&report, "hermes", Status::Failed, Reason::SymlinkRefused);
        assert_eq!(fs::read(&outside).unwrap(), outside_before);
        assert_eq!(tree_state(&hermes_dir(&home)), before);
    }
    {
        let (tmp, home) = fresh_home();
        let target = tmp.path().join("outside-profile");
        fs::create_dir_all(&target).unwrap();
        fs::write(
            target.join("auth.json"),
            br#"{"opencode-go":{"type":"api_key","key":"old"}}"#,
        )
        .unwrap();
        let before = tree_state(&target);
        fs::create_dir_all(home.join(".pi")).unwrap();
        symlink(&target, pi_dir(&home)).unwrap();
        let report = apply(&home, "sk-fabricated-dirlink");
        assert_eq!(report.result, ReportResult::Failed);
        assert_client(&report, "pi", Status::Failed, Reason::SymlinkRefused);
        assert_eq!(tree_state(&target), before);
    }
    {
        let (tmp, home) = fresh_home();
        let outside = tmp.path().join("outside-gentle-auth.json");
        fs::write(
            &outside,
            br#"{"opencode-go":{"type":"api_key","key":"old"}}"#,
        )
        .unwrap();
        fs::create_dir_all(gentle_dir(&home)).unwrap();
        symlink(&outside, gentle_auth(&home)).unwrap();
        let before = tree_state(&gentle_dir(&home));
        let outside_before = fs::read(&outside).unwrap();
        let report = apply(&home, "sk-fabricated-gentle-symlink");
        assert_eq!(report.result, ReportResult::Failed);
        assert_client(
            &report,
            "gentle_shell",
            Status::Failed,
            Reason::SymlinkRefused,
        );
        assert_eq!(fs::read(&outside).unwrap(), outside_before);
        assert_eq!(tree_state(&gentle_dir(&home)), before);
    }
    {
        let (tmp, home) = fresh_home();
        let target = tmp.path().join("outside-gentle-dir");
        fs::create_dir_all(&target).unwrap();
        fs::write(
            target.join("auth.json"),
            br#"{"opencode-go":{"type":"api_key","key":"old"}}"#,
        )
        .unwrap();
        let before = tree_state(&target);
        fs::create_dir_all(gentle_root(&home)).unwrap();
        symlink(&target, gentle_dir(&home)).unwrap();
        let report = apply(&home, "sk-fabricated-gentle-dirlink");
        assert_eq!(report.result, ReportResult::Failed);
        assert_client(
            &report,
            "gentle_shell",
            Status::Failed,
            Reason::SymlinkRefused,
        );
        assert_eq!(tree_state(&target), before);
    }
    {
        let (tmp, home) = fresh_home();
        let outside = tmp.path().join("outside-config.json");
        fs::write(&outside, "{\"home\": \"link\"}\n").unwrap();
        fs::create_dir_all(gentle_root(&home)).unwrap();
        symlink(&outside, gentle_config(&home)).unwrap();
        let before = tree_state(&gentle_root(&home));
        let outside_before = fs::read(&outside).unwrap();
        let report = apply(&home, "sk-fabricated-config-symlink");
        assert_eq!(report.result, ReportResult::Failed);
        assert_client(
            &report,
            "gentle_shell",
            Status::Failed,
            Reason::SymlinkRefused,
        );
        assert_eq!(fs::read(&outside).unwrap(), outside_before);
        assert_eq!(tree_state(&gentle_root(&home)), before);
    }
}

#[test]
fn only_new_client_profiles_update_without_creating_old_profiles() {
    let (_tmp, home) = fresh_home();
    fs::create_dir_all(token_bar_dir(&home)).unwrap();
    fs::create_dir_all(opencode_dir(&home)).unwrap();
    let before = tree_state(&home);
    let token_a = "sk-fabricated-new-only-A";

    let report = apply(&home, token_a);
    assert_eq!(report.schema, Schema::V3);
    assert_eq!(report.result, ReportResult::Updated);
    assert!(report.ok);
    assert_eq!(report.exit_code, 0);
    assert!(report.is_consistent());
    for client in ["pi", "gentle_shell", "hermes"] {
        assert_client(&report, client, Status::Skipped, Reason::ProfileMissing);
    }
    for client in ["token_bar", "opencode"] {
        assert_client(&report, client, Status::Updated, Reason::Updated);
    }
    assert_client(&report, "rune", Status::Skipped, Reason::ProfileMissing);
    assert_eq!(
        read_json(&token_bar_credentials(&home)),
        json!({"opencodeGoKey": token_a})
    );
    assert_eq!(
        read_json(&opencode_auth(&home)),
        json!({"opencode-go": {"type": "api", "key": token_a}})
    );
    for path in [token_bar_credentials(&home), opencode_auth(&home)] {
        assert_eq!(file_mode(&path), 0o600);
    }
    for directory in [".pi", ".gentle-shell", ".hermes"] {
        assert!(!home.join(directory).exists());
    }
    assert!(!report_json(&report).contains(token_a));
    assert!(!report_json(&report).contains(&home.to_string_lossy().to_string()));
    let after = tree_state(&home);
    let mut expected_keys: Vec<String> = before.keys().cloned().collect();
    expected_keys.push(".config/token-bar/credentials.json".to_string());
    expected_keys.push(".local/share/opencode/auth.json".to_string());
    expected_keys.sort();
    assert_eq!(after.keys().cloned().collect::<Vec<_>>(), expected_keys);

    let token_b = "sk-fabricated-new-only-B";
    let report = apply(&home, token_b);
    assert_eq!(report.result, ReportResult::Updated);
    assert_eq!(
        read_json(&token_bar_credentials(&home)),
        json!({"opencodeGoKey": token_b})
    );
    assert_eq!(
        read_json(&opencode_auth(&home)),
        json!({"opencode-go": {"type": "api", "key": token_b}})
    );
    assert!(!report_json(&report).contains(token_b));
}

#[test]
fn missing_new_profile_dirs_are_skipped_without_extra_dirs_or_partial_side_effects() {
    {
        let (_tmp, home) = fresh_home();
        fs::create_dir_all(home.join(".config")).unwrap();
        fs::create_dir_all(home.join(".local").join("share")).unwrap();
        let before = tree_state(&home);
        let report = apply(&home, "sk-fabricated-no-new-profiles");
        assert_eq!(report.result, ReportResult::NoProfiles);
        assert_eq!(report.exit_code, 3);
        for client in [
            "pi",
            "gentle_shell",
            "hermes",
            "token_bar",
            "opencode",
            "rune",
        ] {
            assert_client(&report, client, Status::Skipped, Reason::ProfileMissing);
        }
        assert_eq!(tree_state(&home), before);
        assert!(!token_bar_dir(&home).exists());
        assert!(!opencode_dir(&home).exists());
    }
    {
        let (_tmp, home) = fresh_home();
        fs::create_dir_all(token_bar_dir(&home)).unwrap();
        let before = tree_state(&home);
        let token = "sk-fabricated-only-token-bar";
        let report = apply(&home, token);
        assert_eq!(report.result, ReportResult::Updated);
        assert_eq!(report.exit_code, 0);
        assert_client(&report, "token_bar", Status::Updated, Reason::Updated);
        for client in ["pi", "gentle_shell", "hermes", "opencode", "rune"] {
            assert_client(&report, client, Status::Skipped, Reason::ProfileMissing);
        }
        assert_eq!(
            read_json(&token_bar_credentials(&home)),
            json!({"opencodeGoKey": token})
        );
        assert!(!home.join(".local").exists());
        let mut expected_keys: Vec<String> = before.keys().cloned().collect();
        expected_keys.push(".config/token-bar/credentials.json".to_string());
        expected_keys.sort();
        assert_eq!(
            tree_state(&home).keys().cloned().collect::<Vec<_>>(),
            expected_keys
        );
        assert!(!report_json(&report).contains(token));
    }
}

#[test]
fn new_client_corrupt_or_incompatible_json_is_refused_without_writes() {
    let cases: Vec<(&str, &str, Vec<u8>)> = vec![
        ("token_bar", "malformed", b"{broken".to_vec()),
        (
            "token_bar",
            "duplicate",
            br#"{"opencodeGoKey":"a","opencodeGoKey":"b"}"#.to_vec(),
        ),
        (
            "token_bar",
            "duplicate-nested",
            br#"{"preferences":{"x":1,"x":2},"opencodeGoKey":"a"}"#.to_vec(),
        ),
        ("token_bar", "non-object", b"[]".to_vec()),
        (
            "token_bar",
            "non-string-key",
            br#"{"opencodeGoKey":123}"#.to_vec(),
        ),
        (
            "token_bar",
            "null-key",
            br#"{"opencodeGoKey":null}"#.to_vec(),
        ),
        (
            "token_bar",
            "invalid-utf8",
            b"{\"opencodeGoKey\":\"\xff\"}".to_vec(),
        ),
        (
            "token_bar",
            "nul-byte",
            b"{\"opencodeGoKey\":\"a\x00b\"}".to_vec(),
        ),
        ("opencode", "malformed", b"{broken".to_vec()),
        (
            "opencode",
            "duplicate",
            br#"{"opencode-go":{"type":"api","key":"a"},"opencode-go":{"type":"api","key":"b"}}"#
                .to_vec(),
        ),
        (
            "opencode",
            "duplicate-nested",
            br#"{"opencode-go":{"type":"api","key":"a","metadata":{"x":1,"x":2}}}"#.to_vec(),
        ),
        (
            "opencode",
            "metadata-null",
            br#"{"opencode-go":{"type":"api","key":"a","metadata":null}}"#.to_vec(),
        ),
        (
            "opencode",
            "metadata-not-object",
            br#"{"opencode-go":{"type":"api","key":"a","metadata":["bad"]}}"#.to_vec(),
        ),
        (
            "opencode",
            "metadata-non-string-value",
            br#"{"opencode-go":{"type":"api","key":"a","metadata":{"account":5}}}"#.to_vec(),
        ),
        ("opencode", "non-object", b"[]".to_vec()),
        (
            "opencode",
            "oauth-entry",
            br#"{"opencode-go":{"type":"oauth","access":"a","refresh":"r","expires":123}}"#
                .to_vec(),
        ),
        (
            "opencode",
            "pi-api-key-entry",
            br#"{"opencode-go":{"type":"api_key","key":"old"}}"#.to_vec(),
        ),
        (
            "opencode",
            "missing-key",
            br#"{"opencode-go":{"type":"api"}}"#.to_vec(),
        ),
        (
            "opencode",
            "non-string-key",
            br#"{"opencode-go":{"type":"api","key":5}}"#.to_vec(),
        ),
        (
            "opencode",
            "non-object-entry",
            br#"{"opencode-go":"bad"}"#.to_vec(),
        ),
        (
            "opencode",
            "null-entry",
            br#"{"opencode-go":null}"#.to_vec(),
        ),
        (
            "opencode",
            "invalid-utf8",
            b"{\"opencode-go\":{\"type\":\"api\",\"key\":\"\xff\"}}".to_vec(),
        ),
        (
            "opencode",
            "nul-byte",
            b"{\"opencode-go\":{\"type\":\"api\",\"key\":\"a\x00b\"}}".to_vec(),
        ),
    ];
    for (client, name, raw) in cases {
        let (_tmp, home) = fresh_home();
        let path = if client == "token_bar" {
            make_token_bar_raw(&home, &raw)
        } else {
            make_opencode_raw(&home, &raw)
        };
        let before = tree_state(path.parent().unwrap());
        let report = apply(&home, "sk-fabricated-new-malformed");
        assert_eq!(report.result, ReportResult::Failed, "{client}/{name}");
        assert_eq!(report.exit_code, 1, "{client}/{name}");
        assert_client(&report, client, Status::Failed, Reason::CorruptJson);
        assert_eq!(
            tree_state(path.parent().unwrap()),
            before,
            "{client}/{name}"
        );
        assert!(!report_json(&report).contains("sk-fabricated-new-malformed"));
    }
}

#[test]
fn new_client_path_components_reject_symlinks_without_outside_writes() {
    let cases = [
        "token-config-dir",
        "token-leaf-dir",
        "token-file",
        "opencode-local-dir",
        "opencode-share-dir",
        "opencode-leaf-dir",
        "opencode-file",
    ];
    for case in cases {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        let home = base.join("home");
        fs::create_dir_all(&home).unwrap();
        let outside = base.join("outside");
        fs::create_dir_all(&outside).unwrap();
        let client = if case.starts_with("token") {
            "token_bar"
        } else {
            "opencode"
        };
        if client == "token_bar" {
            let sentinel = outside.join("credentials.json");
            fs::write(&sentinel, br#"{"opencodeGoKey":"outside"}"#).unwrap();
            let target_dir = outside.join("token-bar");
            fs::create_dir_all(&target_dir).unwrap();
            fs::write(
                target_dir.join("credentials.json"),
                br#"{"opencodeGoKey":"outside"}"#,
            )
            .unwrap();
            match case {
                "token-config-dir" => {
                    symlink(&outside, home.join(".config")).unwrap();
                }
                "token-leaf-dir" => {
                    fs::create_dir_all(home.join(".config")).unwrap();
                    symlink(&target_dir, home.join(".config").join("token-bar")).unwrap();
                }
                _ => {
                    fs::create_dir_all(token_bar_dir(&home)).unwrap();
                    symlink(&sentinel, token_bar_credentials(&home)).unwrap();
                }
            }
        } else {
            let sentinel = outside.join("auth.json");
            fs::write(
                &sentinel,
                br#"{"opencode-go":{"type":"api","key":"outside"}}"#,
            )
            .unwrap();
            let target_dir = outside.join("opencode");
            fs::create_dir_all(&target_dir).unwrap();
            fs::write(
                target_dir.join("auth.json"),
                br#"{"opencode-go":{"type":"api","key":"outside"}}"#,
            )
            .unwrap();
            match case {
                "opencode-local-dir" => {
                    symlink(&outside, home.join(".local")).unwrap();
                }
                "opencode-share-dir" => {
                    fs::create_dir_all(home.join(".local")).unwrap();
                    symlink(&outside, home.join(".local").join("share")).unwrap();
                }
                "opencode-leaf-dir" => {
                    fs::create_dir_all(home.join(".local").join("share")).unwrap();
                    symlink(
                        &target_dir,
                        home.join(".local").join("share").join("opencode"),
                    )
                    .unwrap();
                }
                _ => {
                    fs::create_dir_all(opencode_dir(&home)).unwrap();
                    symlink(&sentinel, opencode_auth(&home)).unwrap();
                }
            }
        }
        let home_before = tree_state(&home);
        let outside_before = tree_state(&outside);
        let report = apply(&home, "sk-fabricated-new-link");
        assert_eq!(report.result, ReportResult::Failed, "{case}");
        assert_client(&report, client, Status::Failed, Reason::SymlinkRefused);
        assert_eq!(tree_state(&home), home_before, "{case}");
        assert_eq!(tree_state(&outside), outside_before, "{case}");
    }
}

#[test]
fn new_client_non_regular_and_size_limits_are_refused() {
    {
        let (_tmp, home) = fresh_home();
        fs::create_dir_all(token_bar_credentials(&home)).unwrap();
        fs::create_dir_all(opencode_auth(&home)).unwrap();
        let before = tree_state(&home);
        let report = apply(&home, "sk-fabricated-new-nonreg");
        assert_eq!(report.result, ReportResult::Failed);
        assert_client(&report, "token_bar", Status::Failed, Reason::NotRegularFile);
        assert_client(&report, "opencode", Status::Failed, Reason::NotRegularFile);
        assert_eq!(tree_state(&home), before);
    }
    {
        let (_tmp, home) = fresh_home();
        fs::write(home.join(".config"), b"not a directory").unwrap();
        fs::write(home.join(".local"), b"not a directory").unwrap();
        let before = tree_state(&home);
        let report = apply(&home, "sk-fabricated-new-notdir");
        assert_eq!(report.result, ReportResult::Failed);
        assert_client(&report, "token_bar", Status::Failed, Reason::NotADirectory);
        assert_client(&report, "opencode", Status::Failed, Reason::NotADirectory);
        assert_eq!(tree_state(&home), before);
    }
    for client in ["token_bar", "opencode"] {
        let (_tmp, home) = fresh_home();
        let path = if client == "token_bar" {
            make_token_bar_raw(&home, br#"{"padding":""#)
        } else {
            make_opencode_raw(&home, br#"{"padding":""#)
        };
        let mut raw = fs::read(&path).unwrap();
        raw.resize(MAX_FILE_BYTES + 1, b'a');
        fs::write(&path, &raw).unwrap();
        let before = tree_state(path.parent().unwrap());
        let report = apply(&home, "sk-fabricated-new-large");
        assert_eq!(report.result, ReportResult::Failed, "{client}");
        assert_client(&report, client, Status::Failed, Reason::FileTooLarge);
        assert_eq!(tree_state(path.parent().unwrap()), before, "{client}");
    }
}

#[test]
fn size_boundaries_are_enforced_for_files_and_tokens() {
    {
        let (_tmp, home) = fresh_home();
        let pi = make_pi(&home, json!({}));
        let token: String = ALLOWED_TOKEN_CHARS
            .chars()
            .cycle()
            .take(MAX_TOKEN_BYTES)
            .collect();
        let report = apply(&home, &token);
        assert_eq!(report.result, ReportResult::Updated);
        assert_eq!(
            read_json(&pi)["opencode-go"],
            json!({"type": "api_key", "key": token})
        );
    }
    {
        let (_tmp, home) = fresh_home();
        let auth = pi_auth(&home);
        fs::create_dir_all(auth.parent().unwrap()).unwrap();
        let mut raw = br#"{"opencode-go":{"type":"api_key","key":"old"}}"#.to_vec();
        raw.resize(MAX_FILE_BYTES, b' ');
        assert_eq!(raw.len(), MAX_FILE_BYTES);
        fs::write(&auth, &raw).unwrap();
        let report = apply(&home, "sk-fabricated-max-auth");
        assert_eq!(report.result, ReportResult::Updated);
        assert_eq!(
            read_json(&auth)["opencode-go"],
            json!({"type": "api_key", "key": "sk-fabricated-max-auth"})
        );
    }
    {
        let (_tmp, home) = fresh_home();
        let auth = pi_auth(&home);
        fs::create_dir_all(auth.parent().unwrap()).unwrap();
        let mut raw = br#"{"opencode-go":{"type":"api_key","key":"old"}}"#.to_vec();
        raw.resize(MAX_FILE_BYTES + 1, b' ');
        fs::write(&auth, &raw).unwrap();
        let before = tree_state(auth.parent().unwrap());
        let report = apply(&home, "sk-fabricated-too-large");
        assert_eq!(report.result, ReportResult::Failed);
        assert_eq!(report.exit_code, 1);
        assert_client(&report, "pi", Status::Failed, Reason::FileTooLarge);
        assert_eq!(tree_state(auth.parent().unwrap()), before);
    }
    {
        let (_tmp, home) = fresh_home();
        let env_path = hermes_env(&home);
        fs::create_dir_all(env_path.parent().unwrap()).unwrap();
        let target_line = b"OPENCODE_GO_API_KEY=old\n";
        let filler_len = MAX_FILE_BYTES - 1 - target_line.len();
        let mut raw = vec![b'#'; filler_len];
        raw.push(b'\n');
        raw.extend_from_slice(target_line);
        assert_eq!(raw.len(), MAX_FILE_BYTES);
        fs::write(&env_path, &raw).unwrap();
        let report = apply(&home, "sk-fabricated-max-env");
        assert_eq!(report.result, ReportResult::Updated);
        let mut expected = vec![b'#'; filler_len];
        expected.push(b'\n');
        expected.extend_from_slice(b"OPENCODE_GO_API_KEY=sk-fabricated-max-env\n");
        assert_eq!(fs::read(&env_path).unwrap(), expected);
    }
    {
        let (_tmp, home) = fresh_home();
        let env_path = hermes_env(&home);
        fs::create_dir_all(env_path.parent().unwrap()).unwrap();
        let raw = vec![b'#'; MAX_FILE_BYTES + 1];
        fs::write(&env_path, &raw).unwrap();
        let before = tree_state(env_path.parent().unwrap());
        let report = apply(&home, "sk-fabricated-env-too-large");
        assert_eq!(report.result, ReportResult::Failed);
        assert_client(&report, "hermes", Status::Failed, Reason::FileTooLarge);
        assert_eq!(tree_state(env_path.parent().unwrap()), before);
    }
    {
        let (_tmp, home) = fresh_home();
        make_gentle(
            &home,
            json!({"opencode-go": {"type": "api_key", "key": "old"}}),
        );
        let config = gentle_config(&home);
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        let mut raw = br#"{"home":"default"}"#.to_vec();
        raw.resize(MAX_FILE_BYTES + 1, b' ');
        fs::write(&config, &raw).unwrap();
        let before = tree_state(&gentle_root(&home));
        let report = apply(&home, "sk-fabricated-config-too-large");
        assert_eq!(report.result, ReportResult::Failed);
        assert_client(
            &report,
            "gentle_shell",
            Status::Failed,
            Reason::FileTooLarge,
        );
        assert_eq!(tree_state(&gentle_root(&home)), before);
    }
}

#[test]
fn path_shape_errors_are_reported_without_writes() {
    {
        let (_tmp, home) = fresh_home();
        fs::write(home.join(".pi"), b"not a directory").unwrap();
        let before = tree_state(&home);
        let report = apply(&home, "sk-fabricated-not-dir");
        assert_eq!(report.result, ReportResult::Failed);
        assert_client(&report, "pi", Status::Failed, Reason::NotADirectory);
        assert_eq!(tree_state(&home), before);
    }
    {
        let (_tmp, home) = fresh_home();
        fs::write(home.join(".hermes"), b"not a directory").unwrap();
        let before = tree_state(&home);
        let report = apply(&home, "sk-fabricated-hermes-not-dir");
        assert_eq!(report.result, ReportResult::Failed);
        assert_client(&report, "hermes", Status::Failed, Reason::NotADirectory);
        assert_eq!(tree_state(&home), before);
    }
    {
        let (_tmp, home) = fresh_home();
        fs::create_dir_all(pi_auth(&home)).unwrap();
        let before = tree_state(&pi_dir(&home));
        let report = apply(&home, "sk-fabricated-pi-not-regular");
        assert_eq!(report.result, ReportResult::Failed);
        assert_client(&report, "pi", Status::Failed, Reason::NotRegularFile);
        assert_eq!(tree_state(&pi_dir(&home)), before);
    }
    {
        let (_tmp, home) = fresh_home();
        fs::create_dir_all(hermes_env(&home)).unwrap();
        let before = tree_state(&hermes_dir(&home));
        let report = apply(&home, "sk-fabricated-hermes-not-regular");
        assert_eq!(report.result, ReportResult::Failed);
        assert_client(&report, "hermes", Status::Failed, Reason::NotRegularFile);
        assert_eq!(tree_state(&hermes_dir(&home)), before);
    }
    {
        let (_tmp, home) = fresh_home();
        make_gentle(
            &home,
            json!({"opencode-go": {"type": "api_key", "key": "old"}}),
        );
        fs::create_dir_all(gentle_config(&home)).unwrap();
        let before = tree_state(&gentle_root(&home));
        let report = apply(&home, "sk-fabricated-config-not-regular");
        assert_eq!(report.result, ReportResult::Failed);
        assert_client(
            &report,
            "gentle_shell",
            Status::Failed,
            Reason::NotRegularFile,
        );
        assert_eq!(tree_state(&gentle_root(&home)), before);
    }
}

#[test]
fn write_failure_reports_fixed_reason_and_cleans_up_temporary_file() {
    let (tmp, home) = fresh_home();
    let probe_dir = tmp.path().join("probe");
    fs::create_dir(&probe_dir).unwrap();
    chmod(&probe_dir, 0o500);
    let privileged = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(probe_dir.join("probe"))
        .is_ok();
    chmod(&probe_dir, 0o700);
    if privileged {
        return;
    }
    let pi = pi_dir(&home);
    fs::create_dir_all(&pi).unwrap();
    let hermes = make_hermes(&home, "OPENCODE_GO_API_KEY=sk-old\n");
    chmod(&pi, 0o500);
    let report = apply(&home, "sk-fabricated-write-fail");
    chmod(&pi, 0o700);
    assert_eq!(report.result, ReportResult::Partial);
    assert_eq!(report.exit_code, 4);
    assert_client(&report, "pi", Status::Failed, Reason::WriteFailed);
    assert_client(
        &report,
        "gentle_shell",
        Status::Skipped,
        Reason::ProfileMissing,
    );
    assert_client(&report, "hermes", Status::Updated, Reason::Updated);
    assert!(!pi_auth(&home).exists());
    assert_no_tmp_files(&pi);
    assert_eq!(
        fs::read_to_string(&hermes).unwrap(),
        "OPENCODE_GO_API_KEY=sk-fabricated-write-fail\n"
    );
}

#[test]
fn read_failure_reports_read_failed_without_changes() {
    let (_tmp, home) = fresh_home();
    let auth = make_pi(
        &home,
        json!({"opencode-go": {"type": "api_key", "key": "sk-old"}}),
    );
    let before = fs::read(&auth).unwrap();
    chmod(&auth, 0o000);
    let privileged = fs::read(&auth).is_ok();
    if privileged {
        chmod(&auth, 0o600);
        return;
    }
    let report = apply(&home, "sk-fabricated-read-fail");
    chmod(&auth, 0o600);
    assert_eq!(report.result, ReportResult::Failed);
    assert_eq!(report.exit_code, 1);
    assert_client(&report, "pi", Status::Failed, Reason::ReadFailed);
    assert_eq!(fs::read(&auth).unwrap(), before);
}

#[test]
fn invalid_token_returns_fixed_report_without_echo_or_side_effects() {
    let (_tmp, home) = fresh_home();
    make_pi(
        &home,
        json!({"opencode-go": {"type": "api_key", "key": "sk-old-a"}}),
    );
    make_gentle(
        &home,
        json!({"opencode-go": {"type": "api_key", "key": "sk-old-a"}}),
    );
    make_hermes(&home, "OPENCODE_GO_API_KEY=sk-old-a\n");
    make_token_bar(&home, json!({"opencodeGoKey": "sk-old-a"}));
    make_opencode(
        &home,
        json!({"opencode-go": {"type": "api", "key": "sk-old-a"}}),
    );
    let before = tree_state(&home);
    let too_long = "a".repeat(MAX_TOKEN_BYTES + 1);
    let invalid_inputs = [
        "",
        "\n",
        "sk-valid\nsk-second\n",
        "sk-valid\n\n",
        " sk-valid\n",
        "sk-valid \n",
        "sk-valid\r",
        "sk-bad token\n",
        "sk-bad\0token\n",
        "sk-\"quoted\"\n",
        "sk-$ENV\n",
        "!command\n",
        "sk-é\n",
        too_long.as_str(),
    ];
    for payload in invalid_inputs {
        let report = apply(&home, payload);
        assert_eq!(report.result, ReportResult::InvalidInput);
        assert_eq!(report.exit_code, 2);
        assert!(!report.ok);
        assert_eq!(report.schema, Schema::V3);
        assert!(report.is_consistent());
        for client in [
            "pi",
            "gentle_shell",
            "hermes",
            "token_bar",
            "opencode",
            "rune",
        ] {
            assert_client(&report, client, Status::Skipped, Reason::NotAttempted);
        }
        assert_eq!(report_json(&report), INVALID_REPORT_LINE);
        assert!(!report_json(&report).contains("sk-valid"));
        assert!(!report_json(&report).contains("sk-bad"));
        assert!(!report_json(&report).contains("sk-old-a"));
        assert!(!report_json(&report).contains("command"));
        assert!(!report_json(&report).contains(&home.to_string_lossy().to_string()));
        assert_eq!(tree_state(&home), before);
    }
}

#[test]
fn typed_report_round_trips_and_strict_deserialization_rejects_unknowns() {
    let (_tmp, home) = fresh_home();
    make_pi(&home, json!({}));
    make_gentle(&home, json!({}));
    make_hermes(&home, "OPENCODE_GO_API_KEY=old\n");
    make_token_bar(&home, json!({"opencodeGoKey": "old"}));
    make_opencode(&home, json!({"opencode-go": {"type": "api", "key": "old"}}));
    let report = apply(&home, "sk-fabricated-typed");
    assert_eq!(report.result, ReportResult::Updated);
    let json_text = report_json(&report);
    let parsed: Report = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed, report);
    assert!(parsed.is_consistent());
    let value: Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(
        value
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["schema", "ok", "result", "exit_code", "clients"]
    );
    assert_eq!(value["schema"], SCHEMA);
    assert_eq!(
        value["clients"]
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
    for client in ["pi", "gentle_shell", "hermes", "token_bar", "opencode"] {
        assert_eq!(
            value["clients"][client]
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            ["status", "reason"]
        );
        assert_eq!(value["clients"][client]["status"], "updated");
        assert_eq!(value["clients"][client]["reason"], "updated");
    }
    assert_eq!(
        value["clients"]["rune"],
        json!({"status": "skipped", "reason": "profile_missing"})
    );

    let invalid = apply(&home, "bad token");
    assert_eq!(invalid.result, ReportResult::InvalidInput);
    assert!(invalid.is_consistent());
    let parsed_invalid: Report = serde_json::from_str(&report_json(&invalid)).unwrap();
    assert_eq!(parsed_invalid, invalid);

    let mut extra_top = value.clone();
    extra_top
        .as_object_mut()
        .unwrap()
        .insert("extra".to_string(), Value::Bool(true));
    assert!(serde_json::from_value::<Report>(extra_top).is_err());

    let mut bad_schema = value.clone();
    bad_schema["schema"] = json!("opencode-go-switcher.receiver.v1");
    assert!(serde_json::from_value::<Report>(bad_schema).is_err());

    let mut bad_result = value.clone();
    bad_result["result"] = json!("unknown");
    assert!(serde_json::from_value::<Report>(bad_result).is_err());

    let mut bad_status = value.clone();
    bad_status["clients"]["pi"]["status"] = json!("unknown");
    assert!(serde_json::from_value::<Report>(bad_status).is_err());

    let mut bad_reason = value.clone();
    bad_reason["clients"]["pi"]["reason"] = json!("unknown_reason");
    assert!(serde_json::from_value::<Report>(bad_reason).is_err());

    let mut extra_client = value.clone();
    extra_client["clients"].as_object_mut().unwrap().insert(
        "extra".to_string(),
        json!({"status":"updated","reason":"updated"}),
    );
    assert!(serde_json::from_value::<Report>(extra_client).is_err());

    let mut missing_client = value.clone();
    missing_client["clients"]
        .as_object_mut()
        .unwrap()
        .remove("hermes");
    assert!(serde_json::from_value::<Report>(missing_client).is_err());

    for missing in ["token_bar", "opencode", "rune"] {
        let mut missing_new = value.clone();
        missing_new["clients"]
            .as_object_mut()
            .unwrap()
            .remove(missing);
        assert!(serde_json::from_value::<Report>(missing_new).is_err());
    }

    let mut stale_v1 = value.clone();
    stale_v1["schema"] = json!("opencode-go-switcher.receiver.v1");
    assert!(serde_json::from_value::<Report>(stale_v1).is_err());

    let mut stale_v2 = value.clone();
    stale_v2["schema"] = json!("opencode-go-switcher.receiver.v2");
    assert!(serde_json::from_value::<Report>(stale_v2).is_err());

    let mut old_field_rune_reason = value.clone();
    old_field_rune_reason["clients"]["pi"] =
        json!({"status": "failed", "reason": "service_unavailable"});
    old_field_rune_reason["result"] = json!("partial");
    old_field_rune_reason["exit_code"] = json!(4);
    old_field_rune_reason["ok"] = json!(false);
    assert!(serde_json::from_value::<Report>(old_field_rune_reason).is_err());

    let mut rune_legacy_reason = value.clone();
    rune_legacy_reason["clients"]["rune"] = json!({"status": "failed", "reason": "shared_with_pi"});
    rune_legacy_reason["result"] = json!("partial");
    rune_legacy_reason["exit_code"] = json!(4);
    rune_legacy_reason["ok"] = json!(false);
    assert!(serde_json::from_value::<Report>(rune_legacy_reason).is_err());

    let mut rune_skipped_failed_reason = value.clone();
    rune_skipped_failed_reason["clients"]["rune"] =
        json!({"status": "skipped", "reason": "service_unavailable"});
    assert!(serde_json::from_value::<Report>(rune_skipped_failed_reason).is_err());

    let mut old_updated_missing_reason = value.clone();
    old_updated_missing_reason["clients"]["pi"] =
        json!({"status": "updated", "reason": "profile_missing"});
    assert!(serde_json::from_value::<Report>(old_updated_missing_reason).is_err());

    let mut old_failed_shared_reason = value.clone();
    old_failed_shared_reason["clients"]["pi"] =
        json!({"status": "failed", "reason": "shared_with_pi"});
    assert!(serde_json::from_value::<Report>(old_failed_shared_reason).is_err());

    let mut valid_rune_reason = value.clone();
    valid_rune_reason["clients"]["rune"] =
        json!({"status": "failed", "reason": "service_unavailable"});
    valid_rune_reason["result"] = json!("updated");
    valid_rune_reason["ok"] = json!(true);
    valid_rune_reason["exit_code"] = json!(0);
    assert!(serde_json::from_value::<Report>(valid_rune_reason.clone()).is_ok());
    let valid_rune_report: Report = serde_json::from_value(valid_rune_reason).unwrap();
    assert!(!valid_rune_report.is_consistent());

    let mut extra_field = value.clone();
    extra_field["clients"]["pi"]["detail"] = json!("secret");
    assert!(serde_json::from_value::<Report>(extra_field).is_err());

    let mut bad_exit = value.clone();
    bad_exit["exit_code"] = json!("0");
    assert!(serde_json::from_value::<Report>(bad_exit).is_err());

    let duplicate = json_text.replacen(
        "\"schema\":",
        "\"schema\":\"opencode-go-switcher.receiver.v3\",\"schema\":",
        1,
    );
    assert!(serde_json::from_str::<Report>(&duplicate).is_err());

    let mut inconsistent = report.clone();
    inconsistent.ok = false;
    assert!(!inconsistent.is_consistent());
    inconsistent = report.clone();
    inconsistent.exit_code = 1;
    assert!(!inconsistent.is_consistent());
    inconsistent = report.clone();
    inconsistent.result = ReportResult::Partial;
    assert!(!inconsistent.is_consistent());
    inconsistent = report.clone();
    inconsistent.clients.pi.status = Status::Failed;
    assert!(!inconsistent.is_consistent());
    inconsistent = report.clone();
    inconsistent.clients.token_bar.status = Status::Failed;
    assert!(!inconsistent.is_consistent());
    inconsistent = report.clone();
    inconsistent.clients.opencode.status = Status::Failed;
    assert!(!inconsistent.is_consistent());
    inconsistent = report.clone();
    inconsistent.clients.rune.status = Status::Failed;
    assert!(!inconsistent.is_consistent());

    assert_eq!(ReportResult::Updated.exit_code(), 0);
    assert_eq!(ReportResult::Failed.exit_code(), 1);
    assert_eq!(ReportResult::InvalidInput.exit_code(), 2);
    assert_eq!(ReportResult::NoProfiles.exit_code(), 3);
    assert_eq!(ReportResult::Partial.exit_code(), 4);
}

#[test]
fn baseline_fixtures_match_established_receiver_output() {
    const A2B_REPORT: &str = r#"{"schema":"opencode-go-switcher.receiver.v3","ok":true,"result":"updated","exit_code":0,"clients":{"pi":{"status":"updated","reason":"updated"},"gentle_shell":{"status":"updated","reason":"updated"},"hermes":{"status":"updated","reason":"updated"},"token_bar":{"status":"updated","reason":"updated"},"opencode":{"status":"updated","reason":"updated"},"rune":{"status":"skipped","reason":"profile_missing"}}}"#;
    const A2B_PI: &str = r#"{
  "anthropic": {
    "type": "api_key",
    "key": "sk-keep-anthropic"
  },
  "opencode-go": {
    "type": "api_key",
    "key": "sk-fabricated-new-B"
  }
}"#;
    const A2B_GENTLE: &str = r#"{
  "opencode-go": {
    "type": "api_key",
    "key": "sk-fabricated-new-B"
  },
  "openai": {
    "type": "api_key",
    "key": "sk-keep-openai"
  }
}"#;
    const A2B_TOKEN_BAR: &str = r#"{
  "theme": "dark",
  "opencodeGoKey": "sk-fabricated-new-B"
}"#;
    const A2B_OPENCODE: &str = r#"{
  "anthropic": {
    "type": "api",
    "key": "sk-keep-opencode"
  },
  "opencode-go": {
    "type": "api",
    "key": "sk-fabricated-new-B"
  }
}"#;
    {
        let (_tmp, home) = fresh_home();
        let pi = make_pi(
            &home,
            json!({
                "anthropic": {"type": "api_key", "key": "sk-keep-anthropic"},
                "opencode-go": {"type": "api_key", "key": "sk-fabricated-old-A"},
            }),
        );
        let gentle = make_gentle(
            &home,
            json!({
                "opencode-go": {"type": "api_key", "key": "sk-fabricated-old-A"},
                "openai": {"type": "api_key", "key": "sk-keep-openai"},
            }),
        );
        let hermes = make_hermes(
            &home,
            "# synthetic comment\nOPENCODE_ZEN_API_KEY=zen-keep\nOPENCODE_GO_API_KEY=sk-fabricated-old-A\nOTHER_VAR=keep\n",
        );
        let token_bar = make_token_bar(
            &home,
            json!({"theme": "dark", "opencodeGoKey": "sk-fabricated-old-A"}),
        );
        let opencode = make_opencode(
            &home,
            json!({
                "anthropic": {"type": "api", "key": "sk-keep-opencode"},
                "opencode-go": {"type": "api", "key": "sk-fabricated-old-A"},
            }),
        );
        let report = apply(&home, "sk-fabricated-new-B");
        assert_eq!(report_json(&report), A2B_REPORT);
        assert_eq!(fs::read_to_string(&pi).unwrap(), A2B_PI);
        assert_eq!(fs::read_to_string(&gentle).unwrap(), A2B_GENTLE);
        assert_eq!(
            fs::read_to_string(&hermes).unwrap(),
            "# synthetic comment\nOPENCODE_ZEN_API_KEY=zen-keep\nOPENCODE_GO_API_KEY=sk-fabricated-new-B\nOTHER_VAR=keep\n"
        );
        assert_eq!(fs::read_to_string(&token_bar).unwrap(), A2B_TOKEN_BAR);
        assert_eq!(fs::read_to_string(&opencode).unwrap(), A2B_OPENCODE);
    }
    {
        let (_tmp, home) = fresh_home();
        let pi = make_pi(
            &home,
            json!({"opencode-go": {"type": "api_key", "key": "sk-old"}}),
        );
        make_gentle_raw(&home, b"{not-json");
        let hermes = make_hermes(&home, "OPENCODE_GO_API_KEY=sk-old\n");
        let report = apply(&home, "sk-fabricated-partial");
        assert_eq!(
            report_json(&report),
            r#"{"schema":"opencode-go-switcher.receiver.v3","ok":false,"result":"partial","exit_code":4,"clients":{"pi":{"status":"updated","reason":"updated"},"gentle_shell":{"status":"failed","reason":"corrupt_json"},"hermes":{"status":"updated","reason":"updated"},"token_bar":{"status":"skipped","reason":"profile_missing"},"opencode":{"status":"skipped","reason":"profile_missing"},"rune":{"status":"skipped","reason":"profile_missing"}}}"#
        );
        assert_eq!(
            fs::read_to_string(&pi).unwrap(),
            "{\n  \"opencode-go\": {\n    \"type\": \"api_key\",\n    \"key\": \"sk-fabricated-partial\"\n  }\n}"
        );
        assert_eq!(
            fs::read_to_string(&hermes).unwrap(),
            "OPENCODE_GO_API_KEY=sk-fabricated-partial\n"
        );
    }
    {
        let (_tmp, home) = fresh_home();
        let pi = make_pi(
            &home,
            json!({"opencode-go": {"type": "api_key", "key": "sk-old"}}),
        );
        let config = gentle_config(&home);
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        fs::write(&config, "{\"home\": \"link\"}\n").unwrap();
        let report = apply(&home, "sk-fabricated-shared");
        assert_eq!(
            report_json(&report),
            r#"{"schema":"opencode-go-switcher.receiver.v3","ok":true,"result":"updated","exit_code":0,"clients":{"pi":{"status":"updated","reason":"updated"},"gentle_shell":{"status":"updated","reason":"shared_with_pi"},"hermes":{"status":"skipped","reason":"profile_missing"},"token_bar":{"status":"skipped","reason":"profile_missing"},"opencode":{"status":"skipped","reason":"profile_missing"},"rune":{"status":"skipped","reason":"profile_missing"}}}"#
        );
        assert_eq!(
            fs::read_to_string(&pi).unwrap(),
            "{\n  \"opencode-go\": {\n    \"type\": \"api_key\",\n    \"key\": \"sk-fabricated-shared\"\n  }\n}"
        );
    }
    {
        let (_tmp, home) = fresh_home();
        let hermes = make_hermes_raw(
            &home,
            b"\xef\xbb\xbf# comment\r\nOPENCODE_ZEN_API_KEY=zen-keep\r\nexport OTHER_PROVIDER=keep-me\r\nOPENCODE_GO_API_KEY=old-a\r\nLAST_VAR=no-final-newline",
        );
        let report = apply(&home, "sk-fabricated-crlf");
        assert_eq!(
            report_json(&report),
            r#"{"schema":"opencode-go-switcher.receiver.v3","ok":true,"result":"updated","exit_code":0,"clients":{"pi":{"status":"skipped","reason":"profile_missing"},"gentle_shell":{"status":"skipped","reason":"profile_missing"},"hermes":{"status":"updated","reason":"updated"},"token_bar":{"status":"skipped","reason":"profile_missing"},"opencode":{"status":"skipped","reason":"profile_missing"},"rune":{"status":"skipped","reason":"profile_missing"}}}"#
        );
        assert_eq!(
            fs::read(&hermes).unwrap(),
            b"\xef\xbb\xbf# comment\r\nOPENCODE_ZEN_API_KEY=zen-keep\r\nexport OTHER_PROVIDER=keep-me\r\nOPENCODE_GO_API_KEY=sk-fabricated-crlf\r\nLAST_VAR=no-final-newline"
        );
    }
}
