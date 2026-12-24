//! Per-device OpenCode Go credential receiver.
//!
//! This module is the Rust local implementation of the receiver protocol. It
//! updates existing Pi, Gentle Shell, Hermes, Token Bar, OpenCode, and Rune
//! profiles under a caller supplied home directory without printing or returning the
//! token.
//!
//! The protocol is the same as the shipped Python remote payload
//! (`receiver.py`): `apply` validates one token, updates only the existing
//! client credentials or registered Rune service selection, and returns a fixed
//! typed [`Report`]. Reports contain only fixed statuses and reason codes; they
//! never contain tokens, paths, or raw error text.

use serde::de::{self, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use std::fmt;
use std::fs;
use std::io::{ErrorKind, Read, Write};
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use zeroize::Zeroizing;

pub const SCHEMA: &str = "opencode-go-switcher.receiver.v3";
pub const MAX_TOKEN_BYTES: usize = 512;
pub const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
pub const PROVIDER_ID: &str = "opencode-go";
pub const HERMES_ENV_KEY: &str = "OPENCODE_GO_API_KEY";
pub const TOKEN_BAR_KEY: &str = "opencodeGoKey";

const HERMES_ENV_KEY_CF: &str = "opencode_go_api_key";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Schema {
    #[serde(rename = "opencode-go-switcher.receiver.v3")]
    V3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ReportResult {
    #[serde(rename = "updated")]
    Updated,
    #[serde(rename = "partial")]
    Partial,
    #[serde(rename = "failed")]
    Failed,
    #[serde(rename = "no_profiles")]
    NoProfiles,
    #[serde(rename = "invalid_input")]
    InvalidInput,
}

impl ReportResult {
    pub fn exit_code(self) -> u8 {
        match self {
            ReportResult::Updated => 0,
            ReportResult::Failed => 1,
            ReportResult::InvalidInput => 2,
            ReportResult::NoProfiles => 3,
            ReportResult::Partial => 4,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Status {
    #[serde(rename = "updated")]
    Updated,
    #[serde(rename = "skipped")]
    Skipped,
    #[serde(rename = "failed")]
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Reason {
    #[serde(rename = "updated")]
    Updated,
    #[serde(rename = "shared_with_pi")]
    SharedWithPi,
    #[serde(rename = "profile_missing")]
    ProfileMissing,
    #[serde(rename = "linked_to_missing_pi")]
    LinkedToMissingPi,
    #[serde(rename = "corrupt_json")]
    CorruptJson,
    #[serde(rename = "corrupt_env")]
    CorruptEnv,
    #[serde(rename = "ambiguous_credential")]
    AmbiguousCredential,
    #[serde(rename = "ambiguous_env_key")]
    AmbiguousEnvKey,
    #[serde(rename = "symlink_refused")]
    SymlinkRefused,
    #[serde(rename = "unsupported_custom_home")]
    UnsupportedCustomHome,
    #[serde(rename = "config_invalid")]
    ConfigInvalid,
    #[serde(rename = "shared_profile_failed")]
    SharedProfileFailed,
    #[serde(rename = "not_attempted")]
    NotAttempted,
    #[serde(rename = "read_failed")]
    ReadFailed,
    #[serde(rename = "write_failed")]
    WriteFailed,
    #[serde(rename = "not_a_directory")]
    NotADirectory,
    #[serde(rename = "not_regular_file")]
    NotRegularFile,
    #[serde(rename = "file_too_large")]
    FileTooLarge,
    #[serde(rename = "internal_error")]
    InternalError,
    #[serde(rename = "unsupported_override")]
    UnsupportedOverride,
    #[serde(rename = "invalid_service_registration")]
    InvalidServiceRegistration,
    #[serde(rename = "unsafe_service_registration")]
    UnsafeServiceRegistration,
    #[serde(rename = "service_unavailable")]
    ServiceUnavailable,
    #[serde(rename = "service_mismatch")]
    ServiceMismatch,
    #[serde(rename = "service_protocol_error")]
    ServiceProtocolError,
    #[serde(rename = "credential_rejected")]
    CredentialRejected,
    #[serde(rename = "credential_conflict")]
    CredentialConflict,
    #[serde(rename = "activation_failed")]
    ActivationFailed,
    #[serde(rename = "credential_unverified")]
    CredentialUnverified,
}

impl Reason {
    /// Reasons accepted by the existing five-client receiver reports.
    ///
    /// Rune-only reason codes are returned by [`apply_rune`] in a
    /// [`ClientReport`] but must not be accepted for the five legacy client
    /// fields.
    pub fn is_legacy_v2(self) -> bool {
        matches!(
            self,
            Reason::Updated
                | Reason::SharedWithPi
                | Reason::ProfileMissing
                | Reason::LinkedToMissingPi
                | Reason::CorruptJson
                | Reason::CorruptEnv
                | Reason::AmbiguousCredential
                | Reason::AmbiguousEnvKey
                | Reason::SymlinkRefused
                | Reason::UnsupportedCustomHome
                | Reason::ConfigInvalid
                | Reason::SharedProfileFailed
                | Reason::NotAttempted
                | Reason::ReadFailed
                | Reason::WriteFailed
                | Reason::NotADirectory
                | Reason::NotRegularFile
                | Reason::FileTooLarge
                | Reason::InternalError
        )
    }

    /// Reasons emitted by the Rune adapter for the `rune` client field.
    pub fn is_rune(self) -> bool {
        matches!(
            self,
            Reason::Updated
                | Reason::ProfileMissing
                | Reason::NotAttempted
                | Reason::UnsupportedOverride
                | Reason::CorruptJson
                | Reason::SymlinkRefused
                | Reason::NotADirectory
                | Reason::NotRegularFile
                | Reason::FileTooLarge
                | Reason::ReadFailed
                | Reason::InternalError
                | Reason::InvalidServiceRegistration
                | Reason::UnsafeServiceRegistration
                | Reason::ServiceUnavailable
                | Reason::ServiceMismatch
                | Reason::ServiceProtocolError
                | Reason::CredentialRejected
                | Reason::CredentialConflict
                | Reason::ActivationFailed
                | Reason::CredentialUnverified
        )
    }
}

fn valid_client(name: &str, client: &ClientReport) -> bool {
    let allowed = if name == "rune" {
        client.reason.is_rune()
    } else {
        client.reason.is_legacy_v2()
    };
    if !allowed {
        return false;
    }
    match client.status {
        Status::Updated => {
            client.reason == Reason::Updated
                || (name == "gentle_shell" && client.reason == Reason::SharedWithPi)
        }
        Status::Skipped => {
            matches!(client.reason, Reason::ProfileMissing | Reason::NotAttempted)
                || (name == "gentle_shell" && client.reason == Reason::LinkedToMissingPi)
        }
        Status::Failed => !matches!(
            client.reason,
            Reason::Updated
                | Reason::SharedWithPi
                | Reason::ProfileMissing
                | Reason::LinkedToMissingPi
                | Reason::NotAttempted
        ),
    }
}

macro_rules! deserialize_client_field {
    ($function:ident, $name:literal) => {
        fn $function<'de, D>(deserializer: D) -> Result<ClientReport, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            let client = ClientReport::deserialize(deserializer)?;
            if valid_client($name, &client) {
                Ok(client)
            } else {
                Err(de::Error::custom("invalid client reason"))
            }
        }
    };
}

deserialize_client_field!(deserialize_pi, "pi");
deserialize_client_field!(deserialize_gentle_shell, "gentle_shell");
deserialize_client_field!(deserialize_hermes, "hermes");
deserialize_client_field!(deserialize_token_bar, "token_bar");
deserialize_client_field!(deserialize_opencode, "opencode");
deserialize_client_field!(deserialize_rune, "rune");

pub mod rune;
pub use rune::apply_rune;

#[cfg(any(windows, test))]
mod windows;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientReport {
    pub status: Status,
    pub reason: Reason,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Clients {
    #[serde(deserialize_with = "deserialize_pi")]
    pub pi: ClientReport,
    #[serde(deserialize_with = "deserialize_gentle_shell")]
    pub gentle_shell: ClientReport,
    #[serde(deserialize_with = "deserialize_hermes")]
    pub hermes: ClientReport,
    #[serde(deserialize_with = "deserialize_token_bar")]
    pub token_bar: ClientReport,
    #[serde(deserialize_with = "deserialize_opencode")]
    pub opencode: ClientReport,
    #[serde(deserialize_with = "deserialize_rune")]
    pub rune: ClientReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    pub schema: Schema,
    pub ok: bool,
    pub result: ReportResult,
    pub exit_code: u8,
    pub clients: Clients,
}

impl Report {
    /// Validate the fixed report invariants used by strict dispatch parsers.
    ///
    /// This checks `ok`, `exit_code`, and the relation between the top-level
    /// result and per-client statuses. Serde's typed enums and
    /// `deny_unknown_fields` reject unknown schemas, statuses, reasons, and
    /// extra fields during deserialization.
    pub fn is_consistent(&self) -> bool {
        if self.ok != (self.result == ReportResult::Updated) {
            return false;
        }
        if self.exit_code != self.result.exit_code() {
            return false;
        }
        let clients = [
            ("pi", &self.clients.pi),
            ("gentle_shell", &self.clients.gentle_shell),
            ("hermes", &self.clients.hermes),
            ("token_bar", &self.clients.token_bar),
            ("opencode", &self.clients.opencode),
            ("rune", &self.clients.rune),
        ];
        if clients
            .iter()
            .any(|(name, client)| !valid_client(name, client))
        {
            return false;
        }
        if self.result == ReportResult::InvalidInput {
            return clients.iter().all(|(_, client)| {
                client.status == Status::Skipped && client.reason == Reason::NotAttempted
            });
        }
        let has_updated = clients
            .iter()
            .any(|(_, client)| client.status == Status::Updated);
        let has_failed = clients
            .iter()
            .any(|(_, client)| client.status == Status::Failed);
        let expected = if has_updated && has_failed {
            ReportResult::Partial
        } else if has_failed {
            ReportResult::Failed
        } else if has_updated {
            ReportResult::Updated
        } else {
            ReportResult::NoProfiles
        };
        self.result == expected
    }
}

/// Return true when `token` matches the receiver's strict ASCII token format.
pub fn valid_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= MAX_TOKEN_BYTES
        && bytes.iter().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(
                    byte,
                    b'-' | b'.' | b'_' | b'~' | b'+' | b'/' | b':' | b'@' | b'='
                )
        })
}

/// Validate `token` and update existing profiles under `home`.
///
/// Returns the fixed typed report; rejected input and per-client failures
/// never raise and never echo the token or filesystem paths.
pub fn apply(home: &Path, token: &str) -> Report {
    apply_with_rune_home(home, home, token)
}

/// Resolve the real current Windows user profile directory.
///
/// This uses the current process token, never a foreign `HOME` or
/// `USERPROFILE` environment override.
#[cfg(windows)]
pub fn current_user_profile_dir() -> Option<std::path::PathBuf> {
    windows::current_profile_dir()
}

/// Validate `token` and update profiles under the real current Windows user
/// profile directory.
///
/// Rejected input and per-client failures never raise and never echo tokens,
/// paths, or raw error text. Rune uses the registered authenticated local
/// service under the same process-home state policy (including a validated
/// absolute `XDG_STATE_HOME` override).
#[cfg(windows)]
pub fn apply_current_user(token: &str) -> Report {
    if !valid_token(token) {
        return invalid_report();
    }
    let Some(home) = windows::current_profile_dir() else {
        return all_failed_report(Reason::InternalError);
    };
    if let Err(reason) = windows::check_root_dir(&home) {
        return all_failed_report(reason);
    }
    apply_with_rune_home(&home, Path::new("~"), token)
}

#[cfg(windows)]
fn all_failed_report(reason: Reason) -> Report {
    build_report(Clients {
        pi: failed(reason),
        gentle_shell: failed(reason),
        hermes: failed(reason),
        token_bar: failed(reason),
        opencode: failed(reason),
        rune: failed(reason),
    })
}

/// Local fleet entry point: update the five file clients under `home`.
///
/// For an omitted local home (`process_default == true`), Rune receives the
/// adapter's explicit process-home selector `Path::new("~")`: the adapter
/// resolves that marker to the process home, honors an absolute
/// `XDG_STATE_HOME`, and enforces OpenCode override checks without relying on
/// lexical path equality. Explicit synthetic homes pass `false` and stay
/// isolated from process state and services.
#[cfg(not(windows))]
pub(crate) fn apply_local(home: &Path, token: &str, process_default: bool) -> Report {
    let rune_home = if process_default {
        Path::new("~")
    } else {
        home
    };
    apply_with_rune_home(home, rune_home, token)
}

fn apply_with_rune_home(home: &Path, rune_home: &Path, token: &str) -> Report {
    if !valid_token(token) {
        return invalid_report();
    }
    let (pi_result, pi_dir_exists) = process_pi(home, token);
    let gentle_result = process_gentle(home, token, &pi_result, pi_dir_exists);
    let hermes_result = process_hermes(home, token);
    let token_bar_result = process_token_bar(home, token);
    let opencode_result = process_opencode(home, token);
    let rune_result = rune::apply_rune(rune_home, token);
    build_report(Clients {
        pi: pi_result,
        gentle_shell: gentle_result,
        hermes: hermes_result,
        token_bar: token_bar_result,
        opencode: opencode_result,
        rune: rune_result,
    })
}

fn invalid_report() -> Report {
    let skipped = ClientReport {
        status: Status::Skipped,
        reason: Reason::NotAttempted,
    };
    Report {
        schema: Schema::V3,
        ok: false,
        result: ReportResult::InvalidInput,
        exit_code: ReportResult::InvalidInput.exit_code(),
        clients: Clients {
            pi: skipped.clone(),
            gentle_shell: skipped.clone(),
            hermes: skipped.clone(),
            token_bar: skipped.clone(),
            opencode: skipped.clone(),
            rune: skipped,
        },
    }
}

fn build_report(clients: Clients) -> Report {
    let statuses = [
        clients.pi.status,
        clients.gentle_shell.status,
        clients.hermes.status,
        clients.token_bar.status,
        clients.opencode.status,
        clients.rune.status,
    ];
    let has_updated = statuses.contains(&Status::Updated);
    let has_failed = statuses.contains(&Status::Failed);
    let result = if has_failed && has_updated {
        ReportResult::Partial
    } else if has_failed {
        ReportResult::Failed
    } else if has_updated {
        ReportResult::Updated
    } else {
        ReportResult::NoProfiles
    };
    Report {
        schema: Schema::V3,
        ok: result == ReportResult::Updated,
        result,
        exit_code: result.exit_code(),
        clients,
    }
}

fn client(status: Status, reason: Reason) -> ClientReport {
    ClientReport { status, reason }
}

fn updated() -> ClientReport {
    client(Status::Updated, Reason::Updated)
}

fn skipped(reason: Reason) -> ClientReport {
    client(Status::Skipped, reason)
}

fn failed(reason: Reason) -> ClientReport {
    client(Status::Failed, reason)
}

fn lstat_or_none(path: &Path) -> Result<Option<fs::Metadata>, Reason> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
            Ok(None)
        }
        #[cfg(windows)]
        Err(error) if matches!(error.raw_os_error(), Some(2 | 3 | 267)) => Ok(None),
        Err(_) => Err(Reason::ReadFailed),
    }
}

#[cfg(windows)]
fn is_link_like(metadata: &fs::Metadata) -> bool {
    windows::is_reparse_metadata(metadata)
}

#[cfg(not(windows))]
fn is_link_like(metadata: &fs::Metadata) -> bool {
    metadata.file_type().is_symlink()
}

fn ensure_safe_profile_dir(path: &Path, home: &Path) -> Result<bool, Reason> {
    #[cfg(windows)]
    windows::check_root_dir(home)?;
    let relative = path
        .strip_prefix(home)
        .map_err(|_| Reason::SymlinkRefused)?;
    let mut current = home.to_path_buf();
    for component in relative.components() {
        let Component::Normal(part) = component else {
            return Err(Reason::SymlinkRefused);
        };
        current.push(part);
        let Some(info) = lstat_or_none(&current)? else {
            return Ok(false);
        };
        if is_link_like(&info) {
            return Err(Reason::SymlinkRefused);
        }
        if !info.file_type().is_dir() {
            return Err(Reason::NotADirectory);
        }
    }
    Ok(true)
}

#[cfg(windows)]
fn ensure_safe_absolute_profile_dir(path: &Path) -> Result<bool, Reason> {
    windows::safe_absolute_dir_exists(path)
}

#[cfg(not(windows))]
fn ensure_safe_absolute_profile_dir(path: &Path) -> Result<bool, Reason> {
    if !path.is_absolute() {
        return Err(Reason::SymlinkRefused);
    }
    let mut current = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir => {
                current.push(component);
            }
            Component::Normal(part) => {
                current.push(part);
                let Some(info) = lstat_or_none(&current)? else {
                    return Ok(false);
                };
                if is_link_like(&info) {
                    return Err(Reason::SymlinkRefused);
                }
                if !info.file_type().is_dir() {
                    return Err(Reason::NotADirectory);
                }
            }
            _ => return Err(Reason::SymlinkRefused),
        }
    }
    Ok(true)
}

#[cfg(not(windows))]
fn is_alias_path(path: &Path, target: &Path) -> bool {
    if fs::symlink_metadata(path).is_err() {
        return false;
    }
    if fs::metadata(path).is_err() {
        return false;
    }
    match (fs::canonicalize(path), fs::canonicalize(target)) {
        (Ok(path), Ok(target)) => path == target,
        _ => false,
    }
}

#[cfg(windows)]
fn is_alias_path(path: &Path, target: &Path) -> bool {
    windows::is_safe_alias(path, target)
}

fn read_optional_regular(path: &Path) -> Result<Option<Vec<u8>>, Reason> {
    let Some(info) = lstat_or_none(path)? else {
        return Ok(None);
    };
    if is_link_like(&info) {
        return Err(Reason::SymlinkRefused);
    }
    if !info.file_type().is_file() {
        return Err(Reason::NotRegularFile);
    }
    if info.len() > MAX_FILE_BYTES as u64 {
        return Err(Reason::FileTooLarge);
    }
    #[cfg(windows)]
    let file = match windows::open_read_no_follow(path) {
        Ok(Some(file)) => file,
        Ok(None) => return Ok(None),
        Err(reason) => return Err(reason),
    };
    #[cfg(not(windows))]
    let file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(Reason::ReadFailed),
    };
    #[cfg(windows)]
    {
        let metadata = file.metadata().map_err(|_| Reason::ReadFailed)?;
        if windows::is_reparse_metadata(&metadata) {
            return Err(Reason::SymlinkRefused);
        }
        if !metadata.file_type().is_file() {
            return Err(Reason::NotRegularFile);
        }
        if metadata.len() > MAX_FILE_BYTES as u64 {
            return Err(Reason::FileTooLarge);
        }
    }
    let mut data = Vec::new();
    let limit = (MAX_FILE_BYTES + 1) as u64;
    file.take(limit)
        .read_to_end(&mut data)
        .map_err(|_| Reason::ReadFailed)?;
    if data.len() > MAX_FILE_BYTES {
        return Err(Reason::FileTooLarge);
    }
    Ok(Some(data))
}

#[cfg(not(windows))]
fn atomic_write(path: &Path, content: &[u8]) -> Result<(), Reason> {
    let parent = path.parent().ok_or(Reason::WriteFailed)?;
    let mut temp = tempfile::Builder::new()
        .prefix(".tmp-")
        .tempfile_in(parent)
        .map_err(|_| Reason::WriteFailed)?;
    temp.as_file()
        .set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|_| Reason::WriteFailed)?;
    temp.as_file_mut()
        .write_all(content)
        .map_err(|_| Reason::WriteFailed)?;
    temp.as_file().sync_all().map_err(|_| Reason::WriteFailed)?;
    temp.persist(path).map_err(|_| Reason::WriteFailed)?;
    if let Ok(directory) = fs::File::open(parent) {
        let _ = directory.sync_all();
    }
    Ok(())
}

#[cfg(windows)]
fn atomic_write(path: &Path, content: &[u8]) -> Result<(), Reason> {
    let parent = path.parent().ok_or(Reason::WriteFailed)?;
    let mut temp = windows::create_private_temp(parent)?;
    temp.as_file_mut()
        .write_all(content)
        .map_err(|_| Reason::WriteFailed)?;
    temp.as_file().sync_all().map_err(|_| Reason::WriteFailed)?;
    if let Some(info) = lstat_or_none(path)? {
        if is_link_like(&info) {
            return Err(Reason::SymlinkRefused);
        }
        if !info.file_type().is_file() {
            return Err(Reason::NotRegularFile);
        }
    }
    temp.persist(path).map_err(|_| Reason::WriteFailed)?;
    if !windows::open_read_no_follow(path)?.is_some_and(|file| windows::handle_is_private(&file)) {
        return Err(Reason::WriteFailed);
    }
    Ok(())
}

struct UniqueValue(Value);

impl<'de> Deserialize<'de> for UniqueValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        deserializer.deserialize_any(UniqueVisitor)
    }
}

struct UniqueVisitor;

impl<'de> Visitor<'de> for UniqueVisitor {
    type Value = UniqueValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value without duplicate object keys")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Number(Number::from(value))))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Number(Number::from(value))))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Number::from_f64(value)
            .map(|number| UniqueValue(Value::Number(number)))
            .ok_or_else(|| E::custom("non-finite number"))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::String(value.to_owned())))
    }

    fn visit_string<E>(self, value: String) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::String(value)))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Null))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(UniqueValue(Value::Null))
    }

    fn visit_some<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: de::Deserializer<'de>,
    {
        UniqueValue::deserialize(deserializer)
    }

    fn visit_seq<A>(self, mut sequence: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut values = Vec::new();
        while let Some(value) = sequence.next_element::<UniqueValue>()? {
            values.push(value.0);
        }
        Ok(UniqueValue(Value::Array(values)))
    }

    fn visit_map<A>(self, mut access: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut map = Map::new();
        while let Some(key) = access.next_key::<String>()? {
            if map.contains_key(&key) {
                return Err(de::Error::custom("duplicate key"));
            }
            let value = access.next_value::<UniqueValue>()?;
            map.insert(key, value.0);
        }
        Ok(UniqueValue(Value::Object(map)))
    }
}

fn parse_json_object(raw: &[u8], reason: Reason) -> Result<Map<String, Value>, Reason> {
    let raw = if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        &raw[3..]
    } else {
        raw
    };
    if raw.contains(&0) {
        return Err(reason);
    }
    let text = std::str::from_utf8(raw).map_err(|_| reason)?;
    if text.trim().is_empty() {
        return Err(reason);
    }
    let unique: UniqueValue = serde_json::from_str(text).map_err(|_| reason)?;
    match unique.0 {
        Value::Object(map) => Ok(map),
        _ => Err(reason),
    }
}

fn validate_credentials(data: &Map<String, Value>) -> Result<(), Reason> {
    for credential in data.values() {
        let object = credential.as_object().ok_or(Reason::CorruptJson)?;
        let kind = object.get("type").and_then(Value::as_str);
        match kind {
            Some("api_key") => {
                if let Some(key) = object.get("key") {
                    if !key.is_string() {
                        return Err(Reason::CorruptJson);
                    }
                }
                if let Some(env) = object.get("env") {
                    let env = env.as_object().ok_or(Reason::CorruptJson)?;
                    if env.values().any(|value| !value.is_string()) {
                        return Err(Reason::CorruptJson);
                    }
                }
            }
            Some("oauth") => {
                if !object.get("access").is_some_and(Value::is_string)
                    || !object.get("refresh").is_some_and(Value::is_string)
                {
                    return Err(Reason::CorruptJson);
                }
                let valid_expires = match object.get("expires") {
                    Some(Value::Number(number)) => number.as_f64().is_some_and(f64::is_finite),
                    _ => false,
                };
                if !valid_expires {
                    return Err(Reason::CorruptJson);
                }
            }
            _ => return Err(Reason::CorruptJson),
        }
    }
    Ok(())
}

fn update_auth_json(auth_path: &Path, token: &str) -> Result<(), Reason> {
    let raw = read_optional_regular(auth_path)?;
    let mut data = match raw {
        Some(raw) => parse_json_object(&raw, Reason::CorruptJson)?,
        None => Map::new(),
    };
    validate_credentials(&data)?;
    let mut credential = Map::new();
    credential.insert("type".to_string(), Value::String("api_key".to_string()));
    credential.insert("key".to_string(), Value::String(token.to_owned()));
    data.insert(PROVIDER_ID.to_string(), Value::Object(credential));
    let content =
        serde_json::to_string_pretty(&Value::Object(data)).map_err(|_| Reason::InternalError)?;
    atomic_write(auth_path, Zeroizing::new(content).as_bytes())
}

fn update_token_bar_credentials(credentials_path: &Path, token: &str) -> Result<(), Reason> {
    let raw = read_optional_regular(credentials_path)?;
    let mut data = match raw {
        Some(raw) => parse_json_object(&raw, Reason::CorruptJson)?,
        None => Map::new(),
    };
    if let Some(existing) = data.get(TOKEN_BAR_KEY) {
        if !existing.is_string() {
            return Err(Reason::CorruptJson);
        }
    }
    data.insert(TOKEN_BAR_KEY.to_string(), Value::String(token.to_owned()));
    let content =
        serde_json::to_string_pretty(&Value::Object(data)).map_err(|_| Reason::InternalError)?;
    atomic_write(credentials_path, Zeroizing::new(content).as_bytes())
}

fn update_opencode_auth_json(auth_path: &Path, token: &str) -> Result<(), Reason> {
    let raw = read_optional_regular(auth_path)?;
    let mut data = match raw {
        Some(raw) => parse_json_object(&raw, Reason::CorruptJson)?,
        None => Map::new(),
    };
    let credential = match data.get(PROVIDER_ID) {
        Some(existing) => {
            let object = existing.as_object().ok_or(Reason::CorruptJson)?;
            if object.get("type").and_then(Value::as_str) != Some("api") {
                return Err(Reason::CorruptJson);
            }
            if !object.get("key").is_some_and(Value::is_string) {
                return Err(Reason::CorruptJson);
            }
            if let Some(metadata) = object.get("metadata") {
                let metadata = metadata.as_object().ok_or(Reason::CorruptJson)?;
                if metadata.values().any(|value| !value.is_string()) {
                    return Err(Reason::CorruptJson);
                }
            }
            let mut credential = object.clone();
            credential.insert("key".to_string(), Value::String(token.to_owned()));
            credential
        }
        None => {
            let mut credential = Map::new();
            credential.insert("type".to_string(), Value::String("api".to_string()));
            credential.insert("key".to_string(), Value::String(token.to_owned()));
            credential
        }
    };
    data.insert(PROVIDER_ID.to_string(), Value::Object(credential));
    let content =
        serde_json::to_string_pretty(&Value::Object(data)).map_err(|_| Reason::InternalError)?;
    atomic_write(auth_path, Zeroizing::new(content).as_bytes())
}

fn process_pi(home: &Path, token: &str) -> (ClientReport, bool) {
    let pi_dir = home.join(".pi").join("agent");
    let exists = match ensure_safe_profile_dir(&pi_dir, home) {
        Ok(exists) => exists,
        Err(reason) => return (failed(reason), false),
    };
    if !exists {
        return (skipped(Reason::ProfileMissing), false);
    }
    match update_auth_json(&pi_dir.join("auth.json"), token) {
        Ok(()) => (updated(), true),
        Err(reason) => (failed(reason), true),
    }
}

fn shared_with_pi(pi_result: &ClientReport) -> ClientReport {
    match pi_result.status {
        Status::Updated => client(Status::Updated, Reason::SharedWithPi),
        Status::Failed => client(Status::Failed, Reason::SharedProfileFailed),
        Status::Skipped => client(Status::Skipped, Reason::LinkedToMissingPi),
    }
}

enum GentleMode {
    Default,
    Link,
    Custom,
}

fn gentle_config_mode(gentle_root: &Path) -> Result<GentleMode, Reason> {
    let Some(root_info) = lstat_or_none(gentle_root)? else {
        return Ok(GentleMode::Default);
    };
    let root_type = root_info.file_type();
    if is_link_like(&root_info) {
        return Ok(GentleMode::Default);
    }
    if !root_type.is_dir() {
        return Err(Reason::NotADirectory);
    }
    let config_path = gentle_root.join("config.json");
    let Some(config_info) = lstat_or_none(&config_path)? else {
        return Ok(GentleMode::Default);
    };
    let config_type = config_info.file_type();
    if is_link_like(&config_info) {
        return Err(Reason::SymlinkRefused);
    }
    if !config_type.is_file() {
        return Err(Reason::NotRegularFile);
    }
    let Some(raw) = read_optional_regular(&config_path)? else {
        return Ok(GentleMode::Default);
    };
    let data = parse_json_object(&raw, Reason::ConfigInvalid)?;
    let Some(value) = data.get("home") else {
        return Ok(GentleMode::Default);
    };
    let Some(value) = value.as_str() else {
        return Err(Reason::ConfigInvalid);
    };
    match value {
        "isolated" | "default" => Ok(GentleMode::Default),
        "link" => Ok(GentleMode::Link),
        "" => Err(Reason::ConfigInvalid),
        _ => Ok(GentleMode::Custom),
    }
}

fn process_gentle(
    home: &Path,
    token: &str,
    pi_result: &ClientReport,
    pi_dir_exists: bool,
) -> ClientReport {
    #[cfg(windows)]
    if let Err(reason) = windows::check_root_dir(home) {
        return failed(reason);
    }
    let gentle_root = home.join(".gentle-shell");
    let gentle_dir = gentle_root.join("agent");
    let pi_dir = home.join(".pi").join("agent");
    let mode = match gentle_config_mode(&gentle_root) {
        Ok(mode) => mode,
        Err(reason) => return failed(reason),
    };
    match mode {
        GentleMode::Link => return shared_with_pi(pi_result),
        GentleMode::Custom => return failed(Reason::UnsupportedCustomHome),
        GentleMode::Default => {}
    }
    if pi_dir_exists && is_alias_path(&gentle_dir, &pi_dir) {
        return shared_with_pi(pi_result);
    }
    let exists = match ensure_safe_profile_dir(&gentle_dir, home) {
        Ok(exists) => exists,
        Err(reason) => return failed(reason),
    };
    if !exists {
        return skipped(Reason::ProfileMissing);
    }
    let auth_path = gentle_dir.join("auth.json");
    match lstat_or_none(&auth_path) {
        Ok(Some(info)) if is_link_like(&info) => {
            let pi_auth = pi_dir.join("auth.json");
            if pi_dir_exists && is_alias_path(&auth_path, &pi_auth) {
                return shared_with_pi(pi_result);
            }
            return failed(Reason::SymlinkRefused);
        }
        Ok(_) => {}
        Err(reason) => return failed(reason),
    }
    match update_auth_json(&auth_path, token) {
        Ok(()) => updated(),
        Err(reason) => failed(reason),
    }
}

enum TargetName {
    None,
    Target,
    Ambiguous,
}

fn check_quoted_value(value: &str) -> Result<(), Reason> {
    let stripped = value.trim_start_matches(|c| c == ' ' || c == '\t');
    let Some(quote) = stripped.chars().next().filter(|c| *c == '\'' || *c == '"') else {
        return Ok(());
    };
    let mut escaped = false;
    let mut close_index = None;
    for (index, character) in stripped.char_indices().skip(1) {
        if escaped {
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == quote {
            close_index = Some(index);
            break;
        }
    }
    let Some(close_index) = close_index else {
        return Err(Reason::CorruptEnv);
    };
    let trailer = stripped[close_index + 1..].trim();
    if !trailer.is_empty() && !trailer.starts_with('#') {
        return Err(Reason::CorruptEnv);
    }
    Ok(())
}

fn target_name(name_part: &str) -> TargetName {
    let mut stripped = name_part.trim();
    if stripped.starts_with("export") {
        let rest = &stripped[6..];
        if rest.is_empty() || rest.chars().next().is_some_and(char::is_whitespace) {
            stripped = rest.trim();
        }
    }
    if stripped.is_empty() {
        return TargetName::None;
    }
    if stripped.contains('\'') || stripped.contains('"') {
        let trimmed = stripped.trim_matches(|c| c == '\'' || c == '"');
        if trimmed.to_lowercase() == HERMES_ENV_KEY_CF {
            return TargetName::Ambiguous;
        }
        return TargetName::None;
    }
    if stripped.to_lowercase() == HERMES_ENV_KEY_CF {
        TargetName::Target
    } else {
        TargetName::None
    }
}

fn has_lone_cr(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\r' {
            if index + 1 < bytes.len() && bytes[index + 1] == b'\n' {
                index += 2;
                continue;
            }
            return true;
        }
        index += 1;
    }
    false
}

fn split_env_lines(text: &str) -> Vec<(&str, &str)> {
    let mut lines = Vec::new();
    let mut start = 0;
    for (index, character) in text.char_indices() {
        if character == '\n' {
            let line = &text[start..index + 1];
            if let Some(body) = line.strip_suffix("\r\n") {
                lines.push((body, "\r\n"));
            } else {
                lines.push((&line[..line.len() - 1], "\n"));
            }
            start = index + 1;
        }
    }
    if start < text.len() {
        lines.push((&text[start..], ""));
    }
    lines
}

fn update_hermes_env(raw: Option<&[u8]>, token: &str) -> Result<Zeroizing<String>, Reason> {
    let Some(raw) = raw else {
        return Ok(Zeroizing::new(format!("{HERMES_ENV_KEY}={token}\n")));
    };
    let (had_bom, body) = if raw.starts_with(&[0xEF, 0xBB, 0xBF]) {
        (true, &raw[3..])
    } else {
        (false, raw)
    };
    if body.contains(&0) {
        return Err(Reason::CorruptEnv);
    }
    let text = std::str::from_utf8(body).map_err(|_| Reason::CorruptEnv)?;
    if has_lone_cr(text) {
        return Err(Reason::CorruptEnv);
    }
    let mut lines = split_env_lines(text);
    let mut target_index = None;
    for (index, (line_body, _ending)) in lines.iter().enumerate() {
        let stripped = line_body.trim_start_matches(|c| c == ' ' || c == '\t');
        if stripped.is_empty() || stripped.starts_with('#') || !line_body.contains('=') {
            continue;
        }
        let (name_part, value_part) = match line_body.split_once('=') {
            Some(parts) => parts,
            None => continue,
        };
        check_quoted_value(value_part)?;
        match target_name(name_part) {
            TargetName::Ambiguous => return Err(Reason::AmbiguousEnvKey),
            TargetName::Target => {
                if target_index.is_some() {
                    return Err(Reason::AmbiguousEnvKey);
                }
                target_index = Some(index);
            }
            TargetName::None => {}
        }
    }
    let new_line = Zeroizing::new(format!("{HERMES_ENV_KEY}={token}"));
    let mut result = if let Some(index) = target_index {
        let ending = lines[index].1;
        lines[index] = (new_line.as_str(), ending);
        lines
            .into_iter()
            .map(|(line, ending)| format!("{line}{ending}"))
            .collect::<String>()
    } else if lines.is_empty() {
        format!("{}\n", new_line.as_str())
    } else {
        let newline = if text.contains("\r\n") { "\r\n" } else { "\n" };
        if text.ends_with('\n') {
            format!("{text}{}{newline}", new_line.as_str())
        } else {
            format!("{text}{newline}{}{newline}", new_line.as_str())
        }
    };
    if had_bom {
        result.insert(0, '\u{feff}');
    }
    Ok(Zeroizing::new(result))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(dead_code)]
enum HermesPlatform {
    Posix,
    Windows,
}

fn process_hermes(home: &Path, token: &str) -> ClientReport {
    #[cfg(windows)]
    {
        let hermes_home = std::env::var_os("HERMES_HOME");
        process_hermes_for(
            home,
            token,
            HermesPlatform::Windows,
            hermes_home.as_deref(),
        )
    }
    #[cfg(not(windows))]
    {
        process_hermes_for(home, token, HermesPlatform::Posix, None)
    }
}

fn process_hermes_for(
    home: &Path,
    token: &str,
    platform: HermesPlatform,
    hermes_home: Option<&std::ffi::OsStr>,
) -> ClientReport {
    let explicit_override = platform == HermesPlatform::Windows
        && hermes_home.is_some_and(|value| !value.is_empty());
    let candidates: Vec<PathBuf> = if explicit_override {
        vec![PathBuf::from(hermes_home.unwrap())]
    } else if platform == HermesPlatform::Windows {
        vec![
            home.join("AppData").join("Local").join("hermes"),
            home.join(".hermes"),
        ]
    } else {
        vec![home.join(".hermes")]
    };
    let mut hermes_dir = None;
    for candidate in candidates {
        let exists = if explicit_override {
            ensure_safe_absolute_profile_dir(&candidate)
        } else {
            ensure_safe_profile_dir(&candidate, home)
        };
        match exists {
            Ok(true) => {
                hermes_dir = Some(candidate);
                break;
            }
            Ok(false) => {}
            Err(reason) => return failed(reason),
        }
    }
    let Some(hermes_dir) = hermes_dir else {
        return skipped(Reason::ProfileMissing);
    };
    let env_path = hermes_dir.join(".env");
    let result = (|| -> Result<(), Reason> {
        let raw = read_optional_regular(&env_path)?;
        let content = update_hermes_env(raw.as_deref(), token)?;
        atomic_write(&env_path, content.as_bytes())
    })();
    match result {
        Ok(()) => updated(),
        Err(reason) => failed(reason),
    }
}

fn process_token_bar(home: &Path, token: &str) -> ClientReport {
    let token_bar_dir = home.join(".config").join("token-bar");
    let exists = match ensure_safe_profile_dir(&token_bar_dir, home) {
        Ok(exists) => exists,
        Err(reason) => return failed(reason),
    };
    if !exists {
        return skipped(Reason::ProfileMissing);
    }
    match update_token_bar_credentials(&token_bar_dir.join("credentials.json"), token) {
        Ok(()) => updated(),
        Err(reason) => failed(reason),
    }
}

fn process_opencode(home: &Path, token: &str) -> ClientReport {
    let opencode_dir = home.join(".local").join("share").join("opencode");
    let exists = match ensure_safe_profile_dir(&opencode_dir, home) {
        Ok(exists) => exists,
        Err(reason) => return failed(reason),
    };
    if !exists {
        return skipped(Reason::ProfileMissing);
    }
    match update_opencode_auth_json(&opencode_dir.join("auth.json"), token) {
        Ok(()) => updated(),
        Err(reason) => failed(reason),
    }
}

#[cfg(all(test, not(windows)))]
mod hermes_windows_resolution_tests {
    use super::*;
    use std::ffi::OsStr;
    use std::os::unix::fs::{symlink, PermissionsExt};
    use std::path::PathBuf;

    fn fresh_home() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let home = tmp.path().join("home");
        fs::create_dir(&home).unwrap();
        (tmp, home)
    }

    fn appdata_hermes(home: &Path) -> PathBuf {
        home.join("AppData").join("Local").join("hermes")
    }

    fn legacy_hermes(home: &Path) -> PathBuf {
        home.join(".hermes")
    }

    fn write_env(dir: &Path, raw: &[u8]) -> PathBuf {
        fs::create_dir_all(dir).unwrap();
        let path = dir.join(".env");
        fs::write(&path, raw).unwrap();
        path
    }

    fn assert_report(report: ClientReport, status: Status, reason: Reason) {
        assert_eq!(report.status, status);
        assert_eq!(report.reason, reason);
    }

    fn windows_process(
        home: &Path,
        token: &str,
        hermes_home: Option<&OsStr>,
    ) -> ClientReport {
        process_hermes_for(home, token, HermesPlatform::Windows, hermes_home)
    }

    #[test]
    fn windows_prefers_localappdata_and_preserves_env_format_when_both_exist() {
        let (tmp, home) = fresh_home();
        let local_dir = appdata_hermes(&home);
        let raw = b"\xef\xbb\xbf# keep\r\nOPENCODE_ZEN_API_KEY=keep-zen\r\nOPENCODE_GO_API_KEY=old-local\r\n";
        let local_env = write_env(&local_dir, raw);
        let legacy_env = write_env(&legacy_hermes(&home), b"OPENCODE_GO_API_KEY=old-legacy\n");
        let token = "sk-fabricated-windows-local";

        let report = windows_process(&home, token, None);

        assert_report(report, Status::Updated, Reason::Updated);
        assert_eq!(
            fs::read(&local_env).unwrap(),
            b"\xef\xbb\xbf# keep\r\nOPENCODE_ZEN_API_KEY=keep-zen\r\nOPENCODE_GO_API_KEY=sk-fabricated-windows-local\r\n"
        );
        assert_eq!(
            fs::read(&legacy_env).unwrap(),
            b"OPENCODE_GO_API_KEY=old-legacy\n"
        );
        assert_eq!(
            fs::metadata(&local_env).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let _ = tmp;
    }

    #[test]
    fn windows_empty_hermes_home_falls_back_to_localappdata_preference() {
        let (_tmp, home) = fresh_home();
        let local_env = write_env(
            &appdata_hermes(&home),
            b"OPENCODE_GO_API_KEY=old-local\n",
        );
        let legacy_env = write_env(&legacy_hermes(&home), b"OPENCODE_GO_API_KEY=old-legacy\n");
        let token = "sk-fabricated-windows-empty-home";

        let report = windows_process(&home, token, Some(OsStr::new("")));

        assert_report(report, Status::Updated, Reason::Updated);
        assert_eq!(
            fs::read_to_string(&local_env).unwrap(),
            format!("OPENCODE_GO_API_KEY={token}\n")
        );
        assert_eq!(
            fs::read_to_string(&legacy_env).unwrap(),
            "OPENCODE_GO_API_KEY=old-legacy\n"
        );
    }

    #[test]
    fn windows_falls_back_to_dot_hermes_when_localappdata_is_missing() {
        let (_tmp, home) = fresh_home();
        let env_path = write_env(&legacy_hermes(&home), b"OPENCODE_GO_API_KEY=old\n");

        let report = windows_process(&home, "sk-fabricated-windows-fallback", None);

        assert_report(report, Status::Updated, Reason::Updated);
        assert_eq!(
            fs::read_to_string(&env_path).unwrap(),
            "OPENCODE_GO_API_KEY=sk-fabricated-windows-fallback\n"
        );
    }

    #[test]
    fn windows_missing_hermes_returns_profile_missing_without_creating_it() {
        let (_tmp, home) = fresh_home();

        let report = windows_process(&home, "sk-fabricated-windows-missing", None);

        assert_report(report, Status::Skipped, Reason::ProfileMissing);
        assert!(!appdata_hermes(&home).exists());
        assert!(!legacy_hermes(&home).exists());
    }

    #[test]
    fn windows_hermes_home_uses_only_override_path() {
        let (tmp, home) = fresh_home();
        let local_env = write_env(
            &appdata_hermes(&home),
            b"OPENCODE_GO_API_KEY=old-local\n",
        );
        let legacy_env = write_env(&legacy_hermes(&home), b"OPENCODE_GO_API_KEY=old-legacy\n");
        let custom_dir = tmp.path().join("custom-hermes");
        let custom_env = write_env(&custom_dir, b"OPENCODE_GO_API_KEY=old-custom\n");

        let report = windows_process(
            &home,
            "sk-fabricated-windows-override",
            Some(custom_dir.as_os_str()),
        );

        assert_report(report, Status::Updated, Reason::Updated);
        assert_eq!(
            fs::read_to_string(&custom_env).unwrap(),
            "OPENCODE_GO_API_KEY=sk-fabricated-windows-override\n"
        );
        assert_eq!(
            fs::read_to_string(&local_env).unwrap(),
            "OPENCODE_GO_API_KEY=old-local\n"
        );
        assert_eq!(
            fs::read_to_string(&legacy_env).unwrap(),
            "OPENCODE_GO_API_KEY=old-legacy\n"
        );
    }

    #[test]
    fn windows_hermes_home_missing_skips_without_falling_back() {
        let (tmp, home) = fresh_home();
        let local_env = write_env(
            &appdata_hermes(&home),
            b"OPENCODE_GO_API_KEY=old-local\n",
        );
        let legacy_env = write_env(&legacy_hermes(&home), b"OPENCODE_GO_API_KEY=old-legacy\n");
        let missing = tmp.path().join("missing-hermes");

        let report = windows_process(
            &home,
            "sk-fabricated-windows-missing-override",
            Some(missing.as_os_str()),
        );

        assert_report(report, Status::Skipped, Reason::ProfileMissing);
        assert_eq!(
            fs::read_to_string(&local_env).unwrap(),
            "OPENCODE_GO_API_KEY=old-local\n"
        );
        assert_eq!(
            fs::read_to_string(&legacy_env).unwrap(),
            "OPENCODE_GO_API_KEY=old-legacy\n"
        );
        assert!(!missing.exists());
    }

    #[test]
    fn windows_hermes_home_rejects_unsafe_and_non_directory_without_fallback() {
        let (tmp, home) = fresh_home();
        let local_env = write_env(
            &appdata_hermes(&home),
            b"OPENCODE_GO_API_KEY=old-local\n",
        );
        let legacy_env = write_env(&legacy_hermes(&home), b"OPENCODE_GO_API_KEY=old-legacy\n");
        let token = "sk-fabricated-windows-unsafe";

        let file_path = tmp.path().join("hermes-file");
        fs::write(&file_path, b"not a directory").unwrap();
        let report = windows_process(&home, token, Some(file_path.as_os_str()));
        assert_report(report, Status::Failed, Reason::NotADirectory);
        assert_eq!(fs::read(&file_path).unwrap(), b"not a directory");

        let report = windows_process(&home, token, Some(OsStr::new("relative/hermes")));
        assert_report(report, Status::Failed, Reason::SymlinkRefused);

        let target_dir = tmp.path().join("hermes-target");
        let target_env = write_env(&target_dir, b"OPENCODE_GO_API_KEY=old-target\n");
        let link_path = tmp.path().join("hermes-link");
        symlink(&target_dir, &link_path).unwrap();
        let report = windows_process(&home, token, Some(link_path.as_os_str()));
        assert_report(report, Status::Failed, Reason::SymlinkRefused);
        assert_eq!(
            fs::read_to_string(&target_env).unwrap(),
            "OPENCODE_GO_API_KEY=old-target\n"
        );
        assert_eq!(
            fs::read_to_string(&local_env).unwrap(),
            "OPENCODE_GO_API_KEY=old-local\n"
        );
        assert_eq!(
            fs::read_to_string(&legacy_env).unwrap(),
            "OPENCODE_GO_API_KEY=old-legacy\n"
        );
    }

    #[test]
    fn windows_reparse_localappdata_fails_without_falling_back_to_dot_hermes() {
        let (tmp, home) = fresh_home();
        let legacy_env = write_env(&legacy_hermes(&home), b"OPENCODE_GO_API_KEY=old-legacy\n");
        let target = tmp.path().join("outside-hermes");
        let target_env = write_env(&target, b"OPENCODE_GO_API_KEY=outside\n");
        let local_dir = appdata_hermes(&home);
        fs::create_dir_all(local_dir.parent().unwrap()).unwrap();
        symlink(&target, &local_dir).unwrap();

        let report = windows_process(&home, "sk-fabricated-windows-reparse", None);

        assert_report(report, Status::Failed, Reason::SymlinkRefused);
        assert_eq!(
            fs::read_to_string(&legacy_env).unwrap(),
            "OPENCODE_GO_API_KEY=old-legacy\n"
        );
        assert_eq!(
            fs::read_to_string(&target_env).unwrap(),
            "OPENCODE_GO_API_KEY=outside\n"
        );
    }

    #[test]
    fn posix_hermes_resolution_stays_dot_hermes_and_ignores_windows_inputs() {
        let (tmp, home) = fresh_home();
        let legacy_env = write_env(&legacy_hermes(&home), b"OPENCODE_GO_API_KEY=old-legacy\n");
        let local_env = write_env(
            &appdata_hermes(&home),
            b"OPENCODE_GO_API_KEY=old-local\n",
        );
        let custom_dir = tmp.path().join("custom-hermes");
        let custom_env = write_env(&custom_dir, b"OPENCODE_GO_API_KEY=old-custom\n");

        let report = process_hermes_for(
            &home,
            "sk-fabricated-posix-hermes",
            HermesPlatform::Posix,
            Some(custom_dir.as_os_str()),
        );

        assert_report(report, Status::Updated, Reason::Updated);
        assert_eq!(
            fs::read_to_string(&legacy_env).unwrap(),
            "OPENCODE_GO_API_KEY=sk-fabricated-posix-hermes\n"
        );
        assert_eq!(
            fs::read_to_string(&local_env).unwrap(),
            "OPENCODE_GO_API_KEY=old-local\n"
        );
        assert_eq!(
            fs::read_to_string(&custom_env).unwrap(),
            "OPENCODE_GO_API_KEY=old-custom\n"
        );
    }
}
