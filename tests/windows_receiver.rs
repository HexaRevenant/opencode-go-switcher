//! Public behavior tests for the Windows-local Rust receiver and Rune seam.
//!
//! Every test uses disposable synthetic homes, fabricated tokens, and an
//! isolated loopback mock service. No test reads or writes a real profile,
//! registration, keyring, or credential.

#![cfg(windows)]

use opencode_go_switcher::receiver::{
    apply, apply_current_user, apply_rune, current_user_profile_dir, ClientReport, Reason, Report,
    ReportResult, Status, MAX_FILE_BYTES,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::fs::{symlink_dir, symlink_file, MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, RawHandle};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::{
    AclSizeInformation, AddAccessAllowedAceEx, CreateWellKnownSid, EqualSid, GetAce,
    GetAclInformation, GetKernelObjectSecurity, GetLengthSid, GetSecurityDescriptorDacl,
    GetSecurityDescriptorOwner, GetTokenInformation, InitializeAcl, InitializeSecurityDescriptor,
    IsValidAcl, IsValidSecurityDescriptor, IsValidSid, IsWellKnownSid,
    SetSecurityDescriptorControl, SetSecurityDescriptorDacl, SetSecurityDescriptorOwner, TokenUser,
    WinBuiltinAdministratorsSid, WinLocalSystemSid, WinWorldSid, ACCESS_ALLOWED_ACE, ACE_HEADER,
    ACL, ACL_REVISION, ACL_SIZE_INFORMATION, CONTAINER_INHERIT_ACE, DACL_SECURITY_INFORMATION,
    OBJECT_INHERIT_ACE, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
    WELL_KNOWN_SID_TYPE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, CreateFileW, CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY, FILE_SHARE_DELETE,
    FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const PASSWORD: &str = "synthetic-service-password";
const VERSION: &str = "2.0.0-synthetic";
const LABEL: &str = "OpenCode Go Switcher";
const FILE_SHARE_READ: u32 = 1;
const FULL_ACCESS: u32 = 0x001f01ff;
const READ_ACCESS: u32 = 0x001200a9;
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(5);

fn current_pid() -> u64 {
    u64::from(std::process::id())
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

fn hermes_dir(home: &Path) -> PathBuf {
    home.join("AppData").join("Local").join("hermes")
}

fn hermes_env(home: &Path) -> PathBuf {
    hermes_dir(home).join(".env")
}

fn legacy_hermes_dir(home: &Path) -> PathBuf {
    home.join(".hermes")
}

fn legacy_hermes_env(home: &Path) -> PathBuf {
    legacy_hermes_dir(home).join(".env")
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

fn write_file(path: &Path, content: &[u8]) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

struct TestSid(Vec<u64>);

impl TestSid {
    fn ptr(&self) -> PSID {
        self.0.as_ptr() as PSID
    }
}

fn token_sid() -> TestSid {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        assert_ne!(
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token),
            0
        );
        let mut needed = 0u32;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
        assert_ne!(
            GetTokenInformation(
                token,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                (buffer.len() * 8) as u32,
                &mut needed
            ),
            0
        );
        let sid = (*(buffer.as_ptr() as *const TOKEN_USER)).User.Sid;
        let length = GetLengthSid(sid) as usize;
        let mut data = vec![0u64; length.div_ceil(8)];
        std::ptr::copy_nonoverlapping(sid.cast::<u8>(), data.as_mut_ptr().cast(), length);
        CloseHandle(token);
        TestSid(data)
    }
}

fn known_sid(kind: WELL_KNOWN_SID_TYPE) -> TestSid {
    let mut data = vec![0u64; 9];
    let mut length = (data.len() * 8) as u32;
    assert_ne!(
        unsafe {
            CreateWellKnownSid(
                kind,
                std::ptr::null_mut(),
                data.as_mut_ptr().cast(),
                &mut length,
            )
        },
        0
    );
    TestSid(data)
}

unsafe fn build_security_descriptor(
    entries: &[(&TestSid, u32, u32)],
    owner: &TestSid,
) -> (SECURITY_DESCRIPTOR, Vec<u64>) {
    let ace_prefix = std::mem::size_of::<ACCESS_ALLOWED_ACE>() - std::mem::size_of::<u32>();
    let mut size = std::mem::size_of::<ACL>();
    for (sid, _, _) in entries {
        size += ace_prefix + GetLengthSid(sid.ptr()) as usize;
    }
    let mut acl = vec![0u64; size.div_ceil(8)];
    assert_ne!(
        InitializeAcl(acl.as_mut_ptr().cast(), size as u32, ACL_REVISION),
        0
    );
    for (sid, mask, flags) in entries {
        assert_ne!(
            AddAccessAllowedAceEx(
                acl.as_mut_ptr().cast(),
                ACL_REVISION,
                *flags,
                *mask,
                sid.ptr()
            ),
            0
        );
    }
    let mut descriptor = SECURITY_DESCRIPTOR::default();
    let pointer = &mut descriptor as *mut _ as PSECURITY_DESCRIPTOR;
    assert_ne!(InitializeSecurityDescriptor(pointer, 1), 0);
    assert_ne!(SetSecurityDescriptorOwner(pointer, owner.ptr(), 0), 0);
    assert_ne!(
        SetSecurityDescriptorDacl(pointer, 1, acl.as_ptr().cast(), 0),
        0
    );
    assert_ne!(
        SetSecurityDescriptorControl(pointer, SE_DACL_PROTECTED, SE_DACL_PROTECTED),
        0
    );
    (descriptor, acl)
}

fn write_file_with_acl(
    path: &Path,
    content: &[u8],
    entries: &[(&TestSid, u32, u32)],
    owner: &TestSid,
) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let (mut descriptor, _acl) = unsafe { build_security_descriptor(entries, owner) };
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: &mut descriptor as *mut _ as *mut c_void,
        bInheritHandle: 0,
    };
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &attributes,
            CREATE_NEW,
            FILE_ATTRIBUTE_TEMPORARY,
            std::ptr::null_mut(),
        )
    };
    assert_ne!(
        handle,
        INVALID_HANDLE_VALUE,
        "create {:?}: {}",
        path,
        std::io::Error::last_os_error()
    );
    let mut file = unsafe { File::from_raw_handle(handle as RawHandle) };
    file.write_all(content).unwrap();
    file.sync_all().unwrap();
}

fn create_dir_with_acl(path: &Path, entries: &[(&TestSid, u32, u32)], owner: &TestSid) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let (mut descriptor, _acl) = unsafe { build_security_descriptor(entries, owner) };
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: &mut descriptor as *mut _ as *mut c_void,
        bInheritHandle: 0,
    };
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    assert_ne!(
        unsafe { CreateDirectoryW(wide.as_ptr(), &attributes) },
        0,
        "create dir {:?}: {}",
        path,
        std::io::Error::last_os_error()
    );
}

fn is_private_acl(path: &Path) -> bool {
    let user = token_sid();
    let Ok(file) = File::open(path) else {
        return false;
    };
    unsafe {
        let information = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let mut needed = 0u32;
        let first = GetKernelObjectSecurity(
            file.as_raw_handle() as HANDLE,
            information,
            std::ptr::null_mut(),
            0,
            &mut needed,
        );
        if first != 0 || needed == 0 {
            return false;
        }
        let mut storage = vec![0u64; (needed as usize).div_ceil(8)];
        let length = (storage.len() * 8) as u32;
        if GetKernelObjectSecurity(
            file.as_raw_handle() as HANDLE,
            information,
            storage.as_mut_ptr().cast(),
            length,
            &mut needed,
        ) == 0
        {
            return false;
        }
        let descriptor = storage.as_ptr() as PSECURITY_DESCRIPTOR;
        if IsValidSecurityDescriptor(descriptor) == 0 {
            return false;
        }
        let mut owner: PSID = std::ptr::null_mut();
        let mut defaulted = 0i32;
        if GetSecurityDescriptorOwner(descriptor, &mut owner, &mut defaulted) == 0
            || owner.is_null()
            || IsValidSid(owner) == 0
            || EqualSid(owner, user.ptr()) == 0
        {
            return false;
        }
        let mut present = 0i32;
        let mut dacl: *mut ACL = std::ptr::null_mut();
        if GetSecurityDescriptorDacl(descriptor, &mut present, &mut dacl, &mut defaulted) == 0
            || present == 0
            || dacl.is_null()
            || IsValidAcl(dacl) == 0
        {
            return false;
        }
        let mut info: ACL_SIZE_INFORMATION = std::mem::zeroed();
        if GetAclInformation(
            dacl,
            &mut info as *mut _ as *mut c_void,
            std::mem::size_of::<ACL_SIZE_INFORMATION>() as u32,
            AclSizeInformation,
        ) == 0
        {
            return false;
        }
        let mut user_allowed = false;
        for index in 0..info.AceCount {
            let mut raw: *mut c_void = std::ptr::null_mut();
            if GetAce(dacl, index, &mut raw) == 0 || raw.is_null() {
                return false;
            }
            let header = raw as *const ACE_HEADER;
            let size = (*header).AceSize as usize;
            if (*header).AceType != 0 || size < 16 || size > info.AclBytesInUse as usize {
                return false;
            }
            let sid = (raw as *const u8).add(8) as PSID;
            let sid_length = GetLengthSid(sid) as usize;
            if IsValidSid(sid) == 0 || sid_length == 0 || sid_length + 8 > size {
                return false;
            }
            let trusted = EqualSid(sid, user.ptr()) != 0
                || IsWellKnownSid(sid, WinLocalSystemSid) != 0
                || IsWellKnownSid(sid, WinBuiltinAdministratorsSid) != 0;
            if !trusted {
                return false;
            }
            if EqualSid(sid, user.ptr()) != 0 {
                user_allowed = true;
            }
        }
        user_allowed
    }
}

fn write_private_file(path: &Path, content: &[u8]) {
    let user = token_sid();
    write_file_with_acl(path, content, &[(&user, FULL_ACCESS, 0)], &user);
}

fn accept_bounded(listener: &TcpListener, timeout: Duration) -> Option<TcpStream> {
    let deadline = Instant::now() + timeout;
    loop {
        match listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(false).unwrap();
                return Some(stream);
            }
            Err(error) if error.kind() == ErrorKind::WouldBlock => {
                let now = Instant::now();
                if now >= deadline {
                    return None;
                }
                thread::sleep((deadline - now).min(Duration::from_millis(10)));
            }
            Err(_) => return None,
        }
    }
}

fn assert_no_pending_connection(listener: &TcpListener) {
    match listener.accept() {
        Err(error) if error.kind() == ErrorKind::WouldBlock => {}
        Ok(_) => panic!("rejected registration contacted the service"),
        Err(error) => panic!("accept failed: {error}"),
    }
}

fn make_pi(home: &Path, data: Value) -> PathBuf {
    let path = pi_auth(home);
    write_file(
        &path,
        serde_json::to_string_pretty(&data).unwrap().as_bytes(),
    );
    path
}

fn make_hermes(home: &Path, text: &str) -> PathBuf {
    let path = hermes_env(home);
    write_file(&path, text.as_bytes());
    path
}

fn make_token_bar(home: &Path, data: Value) -> PathBuf {
    let path = token_bar_credentials(home);
    write_file(
        &path,
        serde_json::to_string_pretty(&data).unwrap().as_bytes(),
    );
    path
}

fn make_opencode(home: &Path, data: Value) -> PathBuf {
    let path = opencode_auth(home);
    write_file(
        &path,
        serde_json::to_string_pretty(&data).unwrap().as_bytes(),
    );
    path
}

fn read_json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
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

fn assert_report_has_no_secret(report: &Report, secrets: &[&str]) {
    let rendered = serde_json::to_string(report).unwrap();
    for secret in secrets {
        assert!(
            !rendered.contains(secret),
            "report leaked secret {secret:?}: {rendered}"
        );
    }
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
            "AppData/Local/hermes/.env",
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
        write_file(&home.join(relative), content.as_bytes());
    }
}

fn write_registration(home: &Path, payload: &Value) -> PathBuf {
    write_registration_raw(home, serde_json::to_string(payload).unwrap().as_bytes())
}

fn write_registration_raw(home: &Path, raw: &[u8]) -> PathBuf {
    let dir = home.join(".local").join("state").join("opencode");
    let path = dir.join("service.json");
    write_private_file(&path, raw);
    path
}

fn create_dir_reparse(target: &Path, link: &Path) {
    if let Some(parent) = link.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    symlink_dir(target, link).unwrap();
    let metadata = fs::symlink_metadata(link)
        .expect("the platform did not create the directory reparse entry");
    assert!(
        metadata.file_attributes() & 0x400 != 0,
        "the created directory entry is not a reparse point"
    );
}

fn create_file_reparse(target: &Path, link: &Path) {
    if let Some(parent) = link.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    symlink_file(target, link).unwrap();
    let metadata =
        fs::symlink_metadata(link).expect("the platform did not create the file reparse entry");
    assert!(
        metadata.file_attributes() & 0x400 != 0,
        "the created file entry is not a reparse point"
    );
}

fn with_env<T>(set: &[(&str, Option<&str>)], f: impl FnOnce() -> T) -> T {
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

fn registration(url: &str, pid: u64, password: &str) -> Value {
    json!({
        "id": "synthetic-service-id",
        "password": password,
        "pid": pid,
        "version": VERSION,
        "url": url,
    })
}

// -- Windows-local profile outcomes and safety ------------------------------

#[test]
fn windows_synthetic_home_updates_five_profiles_and_preserves_unrelated_values() {
    let (_tmp, home) = fresh_home();
    let old = "sk-fabricated-old";
    let new = "sk-fabricated-new";
    write_five_profiles(&home, old);

    let report = apply(&home, new);
    assert_eq!(report.result, ReportResult::Updated);
    assert_eq!(report.exit_code, 0);
    assert!(report.ok);
    assert!(report.is_consistent());
    for client in ["pi", "gentle_shell", "hermes", "token_bar", "opencode"] {
        assert_client(&report, client, Status::Updated, Reason::Updated);
    }
    assert_client(&report, "rune", Status::Skipped, Reason::ProfileMissing);
    assert_eq!(
        read_json(&pi_auth(&home))["anthropic"],
        json!({"type": "api_key", "key": "keep-pi"})
    );
    assert_eq!(
        read_json(&pi_auth(&home))["opencode-go"],
        json!({"type": "api_key", "key": new})
    );
    assert_eq!(
        read_json(&gentle_auth(&home))["openai"],
        json!({"type": "api_key", "key": "keep-gentle"})
    );
    assert_eq!(
        fs::read_to_string(hermes_env(&home)).unwrap(),
        format!("OPENCODE_ZEN_API_KEY=keep-zen\nOPENCODE_GO_API_KEY={new}\n")
    );
    assert_eq!(read_json(&token_bar_credentials(&home))["theme"], "dark");
    assert_eq!(
        read_json(&token_bar_credentials(&home))["opencodeGoKey"],
        new
    );
    assert_eq!(
        read_json(&opencode_auth(&home))["anthropic"],
        json!({"type": "api", "key": "keep-opencode"})
    );
    assert_eq!(
        read_json(&opencode_auth(&home))["opencode-go"],
        json!({"type": "api", "key": new, "metadata": {"account": "shared"}})
    );
    for dir in [
        pi_dir(&home),
        gentle_dir(&home),
        hermes_dir(&home),
        token_bar_dir(&home),
        opencode_dir(&home),
    ] {
        assert_no_tmp_files(&dir);
    }
    assert_report_has_no_secret(&report, &[old, new, home.to_string_lossy().as_ref()]);
}

#[test]
fn windows_hermes_prefers_localappdata_and_falls_back_to_dot_hermes() {
    let (_tmp, home) = fresh_home();
    let local_env = hermes_env(&home);
    write_file(&local_env, b"OPENCODE_GO_API_KEY=old-local\n");
    let legacy_env = legacy_hermes_env(&home);
    write_file(&legacy_env, b"OPENCODE_GO_API_KEY=old-legacy\n");

    let report = apply(&home, "sk-fabricated-windows-hermes-local");

    assert_eq!(report.result, ReportResult::Updated);
    assert_client(&report, "hermes", Status::Updated, Reason::Updated);
    assert_eq!(
        fs::read_to_string(&local_env).unwrap(),
        "OPENCODE_GO_API_KEY=sk-fabricated-windows-hermes-local\n"
    );
    assert_eq!(
        fs::read_to_string(&legacy_env).unwrap(),
        "OPENCODE_GO_API_KEY=old-legacy\n"
    );

    let (_tmp_fallback, home_fallback) = fresh_home();
    let fallback_env = legacy_hermes_env(&home_fallback);
    write_file(
        &fallback_env,
        b"OPENCODE_GO_API_KEY=old-fallback\n",
    );
    let report = apply(&home_fallback, "sk-fabricated-windows-hermes-fallback");
    assert_eq!(report.result, ReportResult::Updated);
    assert_client(&report, "hermes", Status::Updated, Reason::Updated);
    assert_eq!(
        fs::read_to_string(&fallback_env).unwrap(),
        "OPENCODE_GO_API_KEY=sk-fabricated-windows-hermes-fallback\n"
    );
    assert!(!hermes_dir(&home_fallback).exists());
}

#[test]
fn windows_varied_home_path_with_spaces_updates_profiles() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("Perfil con espacios").join("cuenta");
    fs::create_dir_all(&home).unwrap();
    make_pi(
        &home,
        json!({"opencode-go": {"type": "api_key", "key": "old"}}),
    );
    make_hermes(&home, "OPENCODE_GO_API_KEY=old\n");

    let report = apply(&home, "sk-fabricated-spaces");
    assert_eq!(report.result, ReportResult::Updated);
    assert_client(&report, "pi", Status::Updated, Reason::Updated);
    assert_client(&report, "hermes", Status::Updated, Reason::Updated);
    assert_eq!(
        read_json(&pi_auth(&home))["opencode-go"],
        json!({"type": "api_key", "key": "sk-fabricated-spaces"})
    );
}

#[test]
fn windows_partial_update_preserves_malformed_profile_without_leaking_secrets() {
    let (_tmp, home) = fresh_home();
    let new = "sk-fabricated-partial-new";
    make_pi(
        &home,
        json!({"opencode-go": {"type": "api_key", "key": "old"}}),
    );
    let corrupt = b"OPENCODE_GO_API_KEY=\"unterminated-secret-old-A\n";
    let hermes = hermes_env(&home);
    write_file(&hermes, corrupt);
    make_token_bar(&home, json!({"theme": "light", "opencodeGoKey": "old"}));
    make_opencode(&home, json!({"opencode-go": {"type": "api", "key": "old"}}));

    let report = apply(&home, new);
    assert_eq!(report.result, ReportResult::Partial);
    assert_eq!(report.exit_code, 4);
    assert!(!report.ok);
    assert!(report.is_consistent());
    assert_client(&report, "pi", Status::Updated, Reason::Updated);
    assert_client(
        &report,
        "gentle_shell",
        Status::Skipped,
        Reason::ProfileMissing,
    );
    assert_client(&report, "hermes", Status::Failed, Reason::CorruptEnv);
    assert_client(&report, "token_bar", Status::Updated, Reason::Updated);
    assert_client(&report, "opencode", Status::Updated, Reason::Updated);
    assert_client(&report, "rune", Status::Skipped, Reason::ProfileMissing);
    assert_eq!(fs::read(&hermes).unwrap(), corrupt);
    assert_eq!(read_json(&pi_auth(&home))["opencode-go"]["key"], new);
    assert_eq!(
        read_json(&token_bar_credentials(&home))["opencodeGoKey"],
        new
    );
    assert_report_has_no_secret(
        &report,
        &[
            "unterminated-secret-old-A",
            new,
            home.to_string_lossy().as_ref(),
        ],
    );
}

#[test]
fn windows_missing_profiles_return_no_profiles_without_side_effects() {
    let (_tmp, home) = fresh_home();
    let before: Vec<PathBuf> = fs::read_dir(&home)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    let report = apply(&home, "sk-fabricated-missing");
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
    let after: Vec<PathBuf> = fs::read_dir(&home)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    assert_eq!(after, before);
}

#[test]
fn windows_non_regular_target_and_share_locks_report_fixed_errors_and_preserve_data() {
    // A directory where a credential file is expected is refused as non-regular.
    {
        let (_tmp, home) = fresh_home();
        fs::create_dir_all(pi_auth(&home)).unwrap();
        let report = apply(&home, "sk-fabricated-not-regular");
        assert_eq!(report.result, ReportResult::Failed);
        assert_eq!(report.exit_code, 1);
        assert_client(&report, "pi", Status::Failed, Reason::NotRegularFile);
        assert_no_tmp_files(&pi_dir(&home));
        assert_report_has_no_secret(&report, &["sk-fabricated-not-regular"]);
    }

    // Holding the file without sharing denies the read and leaves bytes intact.
    {
        let (_tmp, home) = fresh_home();
        let pi = make_pi(
            &home,
            json!({"opencode-go": {"type": "api_key", "key": "sk-old-share"}}),
        );
        let before = fs::read(&pi).unwrap();
        let lock = OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&pi)
            .unwrap();
        let token = "sk-fabricated-read-locked";
        let report = apply(&home, token);
        assert_eq!(report.result, ReportResult::Failed);
        assert_eq!(report.exit_code, 1);
        assert_client(&report, "pi", Status::Failed, Reason::ReadFailed);
        drop(lock);
        assert_eq!(fs::read(&pi).unwrap(), before);
        assert_report_has_no_secret(&report, &["sk-old-share", token]);
    }

    // A read-only share allows reading but rejects replacement, cleaning temps.
    {
        let (_tmp, home) = fresh_home();
        let pi = make_pi(
            &home,
            json!({"opencode-go": {"type": "api_key", "key": "sk-old-write"}}),
        );
        let before = fs::read(&pi).unwrap();
        let lock = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&pi)
            .unwrap();
        let token = "sk-fabricated-write-locked";
        let report = apply(&home, token);
        assert_eq!(report.result, ReportResult::Failed);
        assert_eq!(report.exit_code, 1);
        assert_client(&report, "pi", Status::Failed, Reason::WriteFailed);
        drop(lock);
        assert_eq!(fs::read(&pi).unwrap(), before);
        assert_no_tmp_files(&pi_dir(&home));
        assert_report_has_no_secret(&report, &["sk-old-write", token]);
    }
}

#[test]
fn windows_refuses_remote_device_and_relative_home_paths_before_profile_io() {
    let token = "sk-fabricated-unsafe-home";
    for home in [
        PathBuf::from(r"\\127.0.0.1\ogs-no-share\home"),
        PathBuf::from(r"\\?\UNC\127.0.0.1\ogs-no-share\home"),
        PathBuf::from(r"\\.\pipe\ogs-no-pipe\home"),
        PathBuf::from("relative-ogs-home"),
    ] {
        let report = apply(&home, token);
        assert_eq!(report.result, ReportResult::Failed, "home {:?}", home);
        assert_eq!(report.exit_code, 1, "home {:?}", home);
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
            assert_client(&report, client, Status::Failed, Reason::SymlinkRefused);
        }
        assert_report_has_no_secret(&report, &[token, home.to_string_lossy().as_ref()]);
    }
}

#[test]
fn windows_reparse_profile_and_non_pi_gentle_link_are_refused_without_outside_writes() {
    let (_tmp, home) = fresh_home();
    let outside = tempfile::tempdir().unwrap();
    let outside_env = outside.path().join(".env");
    fs::write(&outside_env, b"OPENCODE_GO_API_KEY=sentinel-outside\n").unwrap();
    create_dir_reparse(outside.path(), &hermes_dir(&home));

    let report = apply(&home, "sk-fabricated-reparse");
    assert_eq!(report.result, ReportResult::Failed);
    assert_client(&report, "hermes", Status::Failed, Reason::SymlinkRefused);
    assert_eq!(
        fs::read(&outside_env).unwrap(),
        b"OPENCODE_GO_API_KEY=sentinel-outside\n"
    );
    assert_no_tmp_files(&home);

    let (_tmp2, home2) = fresh_home();
    let outside2 = tempfile::tempdir().unwrap();
    let sentinel = outside2.path().join("auth.json");
    fs::write(
        &sentinel,
        b"{\"opencode-go\":{\"type\":\"api_key\",\"key\":\"outside\"}}",
    )
    .unwrap();
    fs::create_dir_all(gentle_root(&home2)).unwrap();
    create_dir_reparse(outside2.path(), &gentle_dir(&home2));
    let report = apply(&home2, "sk-fabricated-gentle-not-pi");
    assert_client(
        &report,
        "gentle_shell",
        Status::Failed,
        Reason::SymlinkRefused,
    );
    assert_eq!(
        fs::read(&sentinel).unwrap(),
        b"{\"opencode-go\":{\"type\":\"api_key\",\"key\":\"outside\"}}"
    );
}

#[test]
fn windows_gentle_shell_exact_pi_symlink_aliases_are_shared_without_following_links() {
    {
        let (_tmp, home) = fresh_home();
        let pi = make_pi(
            &home,
            json!({"opencode-go": {"type": "api_key", "key": "old"}}),
        );
        fs::create_dir_all(gentle_root(&home)).unwrap();
        create_dir_reparse(&pi_dir(&home), &gentle_dir(&home));
        let token = "sk-fabricated-dir-alias";
        let report = apply(&home, token);
        assert_eq!(report.result, ReportResult::Updated);
        assert_client(&report, "pi", Status::Updated, Reason::Updated);
        assert_client(
            &report,
            "gentle_shell",
            Status::Updated,
            Reason::SharedWithPi,
        );
        assert_eq!(read_json(&pi)["opencode-go"]["key"], token);
        assert!(fs::symlink_metadata(gentle_dir(&home))
            .unwrap()
            .file_type()
            .is_symlink());
    }
    {
        let (_tmp, home) = fresh_home();
        let pi = make_pi(
            &home,
            json!({"opencode-go": {"type": "api_key", "key": "old"}}),
        );
        fs::create_dir_all(gentle_dir(&home)).unwrap();
        create_file_reparse(&pi, &gentle_auth(&home));
        let token = "sk-fabricated-file-alias";
        let report = apply(&home, token);
        assert_eq!(report.result, ReportResult::Updated);
        assert_client(&report, "pi", Status::Updated, Reason::Updated);
        assert_client(
            &report,
            "gentle_shell",
            Status::Updated,
            Reason::SharedWithPi,
        );
        assert_eq!(read_json(&pi)["opencode-go"]["key"], token);
        assert!(fs::symlink_metadata(gentle_auth(&home))
            .unwrap()
            .file_type()
            .is_symlink());
    }
}

#[test]
fn windows_current_user_profile_dir_ignores_foreign_home_env() {
    let tmp = tempfile::tempdir().unwrap();
    let decoy = tmp.path().join("foreign-home-decoy");
    let decoy_pi = decoy.join(".pi").join("agent").join("auth.json");
    write_file(
        &decoy_pi,
        br#"{"opencode-go":{"type":"api_key","key":"sk-decoy-untouched"}}"#,
    );
    let decoy_text = decoy.to_string_lossy().into_owned();
    let decoy_clone = decoy.clone();
    let token = "sk-bad token-not-valid";
    let (profile, report, decoy_after) = with_env(
        &[
            ("HOME", Some(&decoy_text)),
            ("USERPROFILE", Some(&decoy_text)),
        ],
        || {
            let profile = current_user_profile_dir().expect("current user profile path");
            let report = apply_current_user(token);
            let decoy_after = fs::read(decoy_clone.join(".pi/agent/auth.json")).unwrap();
            (profile, report, decoy_after)
        },
    );
    assert!(profile.is_absolute());
    let profile_text = profile.to_string_lossy();
    assert_eq!(profile_text.as_bytes().get(1), Some(&b':'));
    assert!(
        fs::metadata(&profile).unwrap().is_dir(),
        "resolved profile must exist: {profile_text}"
    );
    assert!(
        !profile_text
            .to_ascii_lowercase()
            .contains("foreign-home-decoy"),
        "foreign HOME was used: {profile_text}"
    );
    assert_eq!(report.result, ReportResult::InvalidInput);
    assert_eq!(report.exit_code, 2);
    assert_report_has_no_secret(&report, &[token, &decoy_text]);
    assert_eq!(
        decoy_after,
        br#"{"opencode-go":{"type":"api_key","key":"sk-decoy-untouched"}}"#
    );
}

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

#[derive(Clone)]
struct TestCredential {
    id: String,
    label: String,
    key: String,
}

#[derive(Default)]
struct TestServiceState {
    credentials: Vec<TestCredential>,
    requests: Vec<(String, String, Vec<u8>)>,
}

impl TestServiceState {
    fn respond(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
        headers: &BTreeMap<String, String>,
    ) -> (u16, Vec<u8>) {
        let expected = format!(
            "Basic {}",
            test_base64(format!("opencode:{PASSWORD}").as_bytes())
        );
        if headers.get("authorization") != Some(&expected) {
            return (
                401,
                json_bytes(&json!({"name": "Unauthorized", "data": {}})),
            );
        }
        match (method, path) {
            ("GET", "/api/info") => (
                200,
                json_bytes(&json!({"data": {"pid": current_pid(), "version": VERSION}})),
            ),
            ("GET", "/api/integration/opencode-go") => {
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
                let payload: Value = serde_json::from_slice(body).unwrap();
                let cred = TestCredential {
                    id: payload["id"].as_str().unwrap().to_string(),
                    label: payload["label"].as_str().unwrap().to_string(),
                    key: payload["value"]["key"].as_str().unwrap().to_string(),
                };
                self.credentials.insert(0, cred.clone());
                let active = payload["activate"] == Value::Bool(true);
                (
                    200,
                    json_bytes(&json!({"data": {
                        "id": cred.id,
                        "integrationID": payload["integrationID"],
                        "label": cred.label,
                        "active": active,
                        "value": {"type": payload["value"]["type"], "key": cred.key},
                    }})),
                )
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

struct TestServer {
    url: String,
    state: Arc<Mutex<TestServiceState>>,
    handle: Option<JoinHandle<()>>,
}

fn spawn_service(listener: TcpListener, state: Arc<Mutex<TestServiceState>>) -> JoinHandle<()> {
    listener.set_nonblocking(true).unwrap();
    thread::spawn(move || {
        if let Some(stream) = accept_bounded(&listener, ACCEPT_TIMEOUT) {
            handle_connection(stream, state);
        }
    })
}

impl TestServer {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let state = Arc::new(Mutex::new(TestServiceState::default()));
        let handle = spawn_service(listener, Arc::clone(&state));
        Self {
            url: format!("http://127.0.0.1:{port}"),
            state,
            handle: Some(handle),
        }
    }

    fn snapshot(&self) -> (Vec<TestCredential>, Vec<(String, String, Vec<u8>)>) {
        let guard = self.state.lock().unwrap();
        (guard.credentials.clone(), guard.requests.clone())
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn handle_connection(stream: TcpStream, state: Arc<Mutex<TestServiceState>>) {
    let mut stream = stream;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut buffer: Vec<u8> = Vec::new();
    loop {
        let request = match read_http_request(&mut stream, &mut buffer) {
            Ok(Some(request)) => request,
            _ => break,
        };
        let response = {
            let mut guard = state.lock().unwrap();
            guard.requests.push((
                request.method.clone(),
                request.path.clone(),
                request.body.clone(),
            ));
            guard.respond(
                &request.method,
                &request.path,
                &request.body,
                &request.headers,
            )
        };
        let (status, payload) = response;
        let reason = match status {
            200 => "OK",
            204 => "No Content",
            401 => "Unauthorized",
            404 => "Not Found",
            _ => "Status",
        };
        let mut head = format!("HTTP/1.1 {status} {reason}\r\nConnection: keep-alive\r\n");
        if status != 204 {
            head.push_str("Content-Type: application/json\r\n");
        }
        head.push_str(&format!("Content-Length: {}\r\n\r\n", payload.len()));
        if stream.write_all(head.as_bytes()).is_err() || stream.write_all(&payload).is_err() {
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

fn read_http_request(stream: &mut TcpStream, buffer: &mut Vec<u8>) -> Result<Option<Request>, ()> {
    loop {
        if let Some(head_end) = find_header_end(buffer) {
            let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
            let mut lines = head.split("\r\n");
            let request_line = lines.next().ok_or(())?;
            let mut parts = request_line.split(' ');
            let method = parts.next().ok_or(())?.to_string();
            let path = parts.next().ok_or(())?.to_string();
            let mut headers = BTreeMap::new();
            for line in lines {
                let (name, value) = line.split_once(':').ok_or(())?;
                headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
            }
            let length = headers
                .get("content-length")
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or(0);
            let total = head_end + 4 + length;
            while buffer.len() < total {
                let mut chunk = [0u8; 4096];
                let read = stream.read(&mut chunk).map_err(|_| ())?;
                if read == 0 {
                    return Err(());
                }
                buffer.extend_from_slice(&chunk[..read]);
            }
            let body = buffer[head_end + 4..total].to_vec();
            buffer.drain(..total);
            return Ok(Some(Request {
                method,
                path,
                body,
                headers,
            }));
        }
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk).map_err(|_| ())?;
        if read == 0 {
            return Ok(None);
        }
        buffer.extend_from_slice(&chunk[..read]);
    }
}

#[test]
fn windows_rune_peer_verification_updates_using_registered_pid() {
    let server = TestServer::start();
    let (_tmp, home) = fresh_home();
    write_registration(&home, &registration(&server.url, current_pid(), PASSWORD));
    let token = "sk-synthetic-windows-peer";
    let report = apply_rune(&home, token);
    assert_eq!(report.status, Status::Updated, "{report:?}");
    assert_eq!(report.reason, Reason::Updated);
    let (credentials, requests) = server.snapshot();
    assert_eq!(credentials.len(), 1);
    assert_eq!(credentials[0].id, rune_id(token));
    assert_eq!(credentials[0].label, LABEL);
    assert_eq!(credentials[0].key, token);
    assert_eq!(requests.len(), 4);
    let rendered = serde_json::to_string(&report).unwrap();
    assert!(!rendered.contains(token));
    assert!(!rendered.contains(PASSWORD));
}

#[test]
fn windows_rune_ipv6_peer_verification_updates_using_registered_pid() {
    let listener = TcpListener::bind("[::1]:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let state = Arc::new(Mutex::new(TestServiceState::default()));
    let handle = spawn_service(listener, Arc::clone(&state));
    let (_tmp, home) = fresh_home();
    write_registration(
        &home,
        &registration(&format!("http://[::1]:{port}"), current_pid(), PASSWORD),
    );
    let token = "sk-synthetic-windows-ipv6";
    let report = apply_rune(&home, token);
    let _ = handle.join();
    assert_eq!(report.status, Status::Updated, "{report:?}");
    assert_eq!(report.reason, Reason::Updated);
    let guard = state.lock().unwrap();
    assert_eq!(guard.credentials.len(), 1);
    assert_eq!(guard.credentials[0].key, token);
    assert_eq!(guard.requests.len(), 4);
}

#[test]
fn windows_rune_wrong_pid_receives_zero_bytes_before_verification() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let handle = thread::spawn(move || {
        let mut total = 0usize;
        if let Some(mut stream) = accept_bounded(&listener, ACCEPT_TIMEOUT) {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
            let mut chunk = [0u8; 1024];
            loop {
                match stream.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(n) => total += n,
                    Err(_) => break,
                }
            }
            let _ = tx.send(total);
        }
    });
    let (_tmp, home) = fresh_home();
    write_registration(
        &home,
        &registration(
            &format!("http://127.0.0.1:{port}"),
            current_pid() + 1,
            PASSWORD,
        ),
    );
    let token = "sk-synthetic-windows-wrong-pid";
    let started = Instant::now();
    let report = apply_rune(&home, token);
    let received = rx.recv_timeout(Duration::from_secs(6)).unwrap();
    let _ = handle.join();
    assert_eq!(report.status, Status::Failed, "{report:?}");
    assert_eq!(report.reason, Reason::ServiceUnavailable);
    assert_eq!(received, 0, "wrong-owner peer must receive zero bytes");
    assert!(started.elapsed() < Duration::from_secs(6));
    let rendered = serde_json::to_string(&report).unwrap();
    assert!(!rendered.contains(token));
    assert!(!rendered.contains(PASSWORD));
}

#[test]
fn windows_rune_corrupt_nonregular_and_oversized_registrations_fail_closed() {
    let token = "sk-synthetic-windows-registration";
    for (name, raw, reason) in [
        ("malformed", b"{broken".to_vec(), Reason::CorruptJson),
        (
            "duplicate",
            br#"{"pid":1,"pid":2}"#.to_vec(),
            Reason::CorruptJson,
        ),
        ("non-object", b"[]".to_vec(), Reason::CorruptJson),
        (
            "oversized",
            vec![b'a'; MAX_FILE_BYTES + 16],
            Reason::FileTooLarge,
        ),
    ] {
        let (_tmp, home) = fresh_home();
        write_registration_raw(&home, &raw);
        let report = apply_rune(&home, token);
        assert_eq!(report.status, Status::Failed, "{name}");
        assert_eq!(report.reason, reason, "{name}");
        let rendered = serde_json::to_string(&report).unwrap();
        assert!(!rendered.contains(token));
        assert!(!rendered.contains(PASSWORD));
    }
    let (_tmp, home) = fresh_home();
    let dir = home.join(".local").join("state").join("opencode");
    fs::create_dir_all(dir.join("service.json")).unwrap();
    let report = apply_rune(&home, token);
    assert_eq!(report.status, Status::Failed);
    assert_eq!(report.reason, Reason::NotRegularFile);
}

#[test]
fn windows_rune_untrusted_registration_grant_is_rejected_without_contact() {
    let user = token_sid();
    let everyone = known_sid(WinWorldSid);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let port = listener.local_addr().unwrap().port();
    let (_tmp, home) = fresh_home();
    let path = home
        .join(".local")
        .join("state")
        .join("opencode")
        .join("service.json");
    let raw = serde_json::to_string(&registration(
        &format!("http://127.0.0.1:{port}"),
        current_pid(),
        PASSWORD,
    ))
    .unwrap();
    write_file_with_acl(
        &path,
        raw.as_bytes(),
        &[(&user, FULL_ACCESS, 0), (&everyone, READ_ACCESS, 0)],
        &user,
    );
    assert!(!is_private_acl(&path), "fixture must be broad");
    let token = "sk-synthetic-untrusted-registration";
    let report = apply_rune(&home, token);
    assert_eq!(report.status, Status::Failed, "{report:?}");
    assert_eq!(
        report.reason,
        Reason::UnsafeServiceRegistration,
        "{report:?}"
    );
    assert_no_pending_connection(&listener);
    let rendered = serde_json::to_string(&report).unwrap();
    assert!(!rendered.contains(token));
    assert!(!rendered.contains(PASSWORD));
}

#[test]
fn windows_broad_profile_directory_replacement_stays_private() {
    let user = token_sid();
    let everyone = known_sid(WinWorldSid);
    let (_tmp, home) = fresh_home();
    let dir = token_bar_dir(&home);
    fs::create_dir_all(dir.parent().unwrap()).unwrap();
    let inherit = OBJECT_INHERIT_ACE | CONTAINER_INHERIT_ACE;
    create_dir_with_acl(
        &dir,
        &[
            (&user, FULL_ACCESS, inherit),
            (&everyone, READ_ACCESS, inherit),
        ],
        &user,
    );
    let probe = dir.join("inherited-probe.txt");
    write_file(&probe, b"probe");
    assert!(
        !is_private_acl(&probe),
        "directory fixture must be broadly inheritable"
    );
    let credentials = token_bar_credentials(&home);
    let old = serde_json::to_string(&json!({
        "theme": "dark",
        "opencodeGoKey": "synthetic-old",
    }))
    .unwrap();
    write_file_with_acl(
        &credentials,
        old.as_bytes(),
        &[(&user, FULL_ACCESS, 0)],
        &user,
    );
    assert!(
        is_private_acl(&credentials),
        "existing credential fixture must be private"
    );
    let token = "sk-synthetic-broad-dir-replacement";
    let report = apply(&home, token);
    assert_eq!(report.result, ReportResult::Updated, "{report:?}");
    assert_eq!(report.exit_code, 0);
    assert_client(&report, "token_bar", Status::Updated, Reason::Updated);
    assert!(
        is_private_acl(&credentials),
        "replacement credential broadened ACL"
    );
    let written = read_json(&credentials);
    assert_eq!(written["opencodeGoKey"], token);
    assert_eq!(written["theme"], "dark");
    assert_no_tmp_files(&dir);
    assert_report_has_no_secret(&report, &[token, "synthetic-old"]);
}

#[test]
fn windows_rune_remote_and_relative_xdg_overrides_fail_closed() {
    let profile = current_user_profile_dir().expect("current user profile path");
    let token = "sk-synthetic-windows-xdg";
    for xdg in [
        r"\\127.0.0.1\ogs-no-share\state",
        r"\\?\UNC\127.0.0.1\ogs-no-share\state",
        r"\\.\pipe\ogs-no-pipe",
        "relative-ogs-state",
    ] {
        let report = with_env(
            &[
                ("XDG_STATE_HOME", Some(xdg)),
                ("OPENCODE_SERVER_URL", None),
                ("OPENCODE_CHANNEL", None),
            ],
            || apply_rune(&profile, token),
        );
        assert_eq!(report.status, Status::Failed, "{xdg}");
        assert_eq!(report.reason, Reason::UnsupportedOverride, "{xdg}");
        let rendered = serde_json::to_string(&report).unwrap();
        assert!(!rendered.contains(token));
        assert!(!rendered.contains(PASSWORD));
        assert!(!rendered.contains(xdg));
    }
}
