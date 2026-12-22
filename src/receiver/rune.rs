//! Native Rust Rune local-service adapter.
//!
//! This is the Linux controller parity implementation of the T13 Python
//! adapter. It validates one token, reads the private local Rune v2 service
//! registration under the supplied home, verifies the connected TCP peer
//! belongs to the registered PID before sending any bytes, performs the
//! info/status/write requests on one HTTP/1.1 keep-alive connection, and
//! returns one fixed [`ClientReport`] without exposing secrets or raw replies.

use super::{
    ensure_safe_profile_dir, lstat_or_none, parse_json_object, valid_token, ClientReport, Reason,
    Status, MAX_FILE_BYTES, PROVIDER_ID,
};
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
#[cfg(target_os = "linux")]
use std::collections::BTreeSet;
use std::env;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::io::{ErrorKind, Read, Write};
#[cfg(target_os = "linux")]
use std::net::IpAddr;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpStream};
#[cfg(target_os = "linux")]
use std::os::unix::fs::FileTypeExt;
#[cfg(not(windows))]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(not(windows))]
use std::path::Component;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

const RUNE_CREDENTIAL_PREFIX: &str = "cred_ogs_";
const RUNE_CREDENTIAL_DOMAIN: &[u8] = b"opencode-go-switcher:rune:v1\0";
const RUNE_LABEL: &str = "OpenCode Go Switcher";
const RUNE_MAX_RESPONSE_BYTES: usize = 64 * 1024;
const RUNE_MAX_HEADER_BYTES: usize = 64 * 1024;
const RUNE_MAX_HEADERS: usize = 100;
const RUNE_IO_TIMEOUT: Duration = Duration::from_secs(3);
const RUNE_TOTAL_TIMEOUT: Duration = Duration::from_secs(8);
const RUNE_PEER_TIMEOUT: Duration = Duration::from_millis(2800);
const RUNE_MAX_PASSWORD_CHARS: usize = 4096;
const RUNE_MAX_VERSION_CHARS: usize = 512;
const RUNE_MAX_ID_CHARS: usize = 512;
const RUNE_MAX_CONNECTIONS: usize = 1024;

#[cfg(any(windows, test))]
mod windows;

/// Update Rune's OpenCode Go selection through the authenticated private local
/// service registration under `home`.
///
/// Invalid tokens are rejected before any filesystem or network access.
/// Returns `skipped`/`profile_missing` when no registration exists, or a fixed
/// `failed` reason for unsafe registrations, transport/protocol failures, and
/// rejected writes. A process-home call honors an absolute `XDG_STATE_HOME`
/// and rejects unsupported OpenCode overrides; synthetic homes ignore process
/// environment state.
pub fn apply_rune(home: &Path, token: &str) -> ClientReport {
    if !valid_token(token) {
        return client(Status::Skipped, Reason::NotAttempted);
    }
    match apply_rune_inner(home, token) {
        Ok(report) => report,
        Err(reason) => client(Status::Failed, reason),
    }
}

fn client(status: Status, reason: Reason) -> ClientReport {
    ClientReport { status, reason }
}

fn apply_rune_inner(home: &Path, token: &str) -> Result<ClientReport, Reason> {
    let resolved_home = resolve_home(home);
    let process_home = process_home();
    let is_process_home = process_home.as_deref() == Some(resolved_home.as_path());
    if is_process_home && rune_override_active() {
        return Err(Reason::UnsupportedOverride);
    }
    let Some(registration) = load_registration(&resolved_home, is_process_home)? else {
        return Ok(client(Status::Skipped, Reason::ProfileMissing));
    };
    let mut service = ServiceClient::connect(&registration)?;
    apply_service(&mut service, &registration, token)?;
    Ok(client(Status::Updated, Reason::Updated))
}

struct Registration {
    password: Zeroizing<String>,
    pid: u64,
    version: String,
    host: Host,
    port: u16,
}

enum Host {
    V4(Ipv4Addr),
    V6(Ipv6Addr),
}

impl Host {
    fn socket_addr(&self, port: u16) -> SocketAddr {
        match self {
            Host::V4(address) => SocketAddr::V4(SocketAddrV4::new(*address, port)),
            Host::V6(address) => SocketAddr::V6(SocketAddrV6::new(*address, port, 0, 0)),
        }
    }

    fn host_header(&self, port: u16) -> String {
        match self {
            Host::V4(address) => format!("{address}:{port}"),
            Host::V6(address) => format!("[{address}]:{port}"),
        }
    }
}

impl Registration {
    fn socket_addr(&self) -> SocketAddr {
        self.host.socket_addr(self.port)
    }

    fn host_header(&self) -> String {
        self.host.host_header(self.port)
    }
}

fn validate_registration(mut object: Map<String, Value>) -> Result<Registration, Reason> {
    let password = match object.remove("password") {
        Some(Value::String(value)) => Zeroizing::new(value),
        _ => return Err(Reason::InvalidServiceRegistration),
    };
    if password.is_empty()
        || password.chars().count() > RUNE_MAX_PASSWORD_CHARS
        || password.contains('\0')
        || password.contains('\r')
        || password.contains('\n')
    {
        return Err(Reason::InvalidServiceRegistration);
    }
    let pid = match object.remove("pid") {
        Some(Value::Number(number)) => number
            .as_u64()
            .filter(|pid| *pid > 0)
            .ok_or(Reason::InvalidServiceRegistration)?,
        _ => return Err(Reason::InvalidServiceRegistration),
    };
    let version = match object.remove("version") {
        Some(Value::String(value)) => value,
        _ => return Err(Reason::InvalidServiceRegistration),
    };
    if version.is_empty() || version.chars().count() > RUNE_MAX_VERSION_CHARS {
        return Err(Reason::InvalidServiceRegistration);
    }
    if let Some(id_value) = object.remove("id") {
        let Some(id) = id_value.as_str() else {
            return Err(Reason::InvalidServiceRegistration);
        };
        if id.is_empty() || id.chars().count() > RUNE_MAX_ID_CHARS {
            return Err(Reason::InvalidServiceRegistration);
        }
    }
    let url = match object.remove("url") {
        Some(Value::String(value)) => value,
        _ => return Err(Reason::InvalidServiceRegistration),
    };
    let (host, port) = parse_rune_url(&url)?;
    Ok(Registration {
        password,
        pid,
        version,
        host,
        port,
    })
}

fn parse_rune_url(url: &str) -> Result<(Host, u16), Reason> {
    let rest = url
        .strip_prefix("http://")
        .ok_or(Reason::InvalidServiceRegistration)?;
    let (host, port_text) = if let Some(rest) = rest.strip_prefix("127.0.0.1:") {
        (Host::V4(Ipv4Addr::LOCALHOST), rest)
    } else if let Some(rest) = rest.strip_prefix("[::1]:") {
        (Host::V6(Ipv6Addr::LOCALHOST), rest)
    } else {
        return Err(Reason::InvalidServiceRegistration);
    };
    let port_text = port_text.strip_suffix('/').unwrap_or(port_text);
    let bytes = port_text.as_bytes();
    if bytes.is_empty()
        || bytes.len() > 5
        || bytes[0] == b'0'
        || !bytes.iter().all(u8::is_ascii_digit)
    {
        return Err(Reason::InvalidServiceRegistration);
    }
    let port = std::str::from_utf8(bytes)
        .map_err(|_| Reason::InvalidServiceRegistration)?
        .parse::<u32>()
        .map_err(|_| Reason::InvalidServiceRegistration)?;
    if port == 0 || port > 65535 {
        return Err(Reason::InvalidServiceRegistration);
    }
    Ok((host, port as u16))
}

#[cfg(not(windows))]
fn process_home() -> Option<PathBuf> {
    for key in ["HOME", "USERPROFILE"] {
        if let Some(value) = env::var_os(key) {
            if !value.is_empty() {
                return Some(lexical_absolute(Path::new(&value)));
            }
        }
    }
    None
}

#[cfg(windows)]
fn process_home() -> Option<PathBuf> {
    super::windows::current_profile_dir().map(|path| lexical_absolute(&path))
}

fn resolve_home(home: &Path) -> PathBuf {
    let text = home.to_string_lossy();
    let expanded = if text == "~" {
        process_home().unwrap_or_else(|| home.to_path_buf())
    } else if let Some(rest) = text.strip_prefix("~/") {
        process_home()
            .map(|base| base.join(rest))
            .unwrap_or_else(|| home.to_path_buf())
    } else {
        home.to_path_buf()
    };
    lexical_absolute(&expanded)
}

#[cfg(not(windows))]
fn lexical_absolute(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        match env::current_dir() {
            Ok(directory) => directory.join(path),
            Err(_) => path.to_path_buf(),
        }
    };
    let mut output = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::RootDir => output.push(Path::new("/")),
            Component::CurDir => {}
            Component::ParentDir => {
                output.pop();
            }
            Component::Normal(part) => output.push(part),
            Component::Prefix(prefix) => output.push(prefix.as_os_str()),
        }
    }
    if output.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        output
    }
}

#[cfg(windows)]
fn lexical_absolute(path: &Path) -> PathBuf {
    if let Some(text) = path.to_str() {
        if let Some(normalized) = super::windows::normalize_local_absolute_text(text, false) {
            return PathBuf::from(normalized);
        }
    }
    path.to_path_buf()
}

fn rune_state_dir(home: &Path, use_process_env: bool) -> Result<PathBuf, Reason> {
    if use_process_env {
        if let Some(value) = env::var_os("XDG_STATE_HOME") {
            if !value.is_empty() {
                let path = PathBuf::from(value);
                #[cfg(windows)]
                {
                    super::windows::validate_local_path_for_override(&path)
                        .map_err(|_| Reason::UnsupportedOverride)?;
                    return Ok(lexical_absolute(&path).join("opencode"));
                }
                #[cfg(not(windows))]
                if path.is_absolute() {
                    return Ok(lexical_absolute(&path).join("opencode"));
                }
            }
        }
    }
    Ok(home.join(".local").join("state").join("opencode"))
}

fn rune_override_active() -> bool {
    for (key, value) in env::vars_os() {
        let Some(key) = key.to_str() else {
            continue;
        };
        if key == "OPENCODE_SERVER_URL" {
            match value.to_str() {
                Some(text) if text.trim().is_empty() => {}
                _ => return true,
            }
        }
    }
    for (key, value) in env::vars_os() {
        let Some(key) = key.to_str() else {
            continue;
        };
        if key.starts_with("OPENCODE_") && key.contains("CHANNEL") && !key.contains("DISABLE") {
            let Some(text) = value.to_str() else {
                if !value.is_empty() {
                    return true;
                }
                continue;
            };
            let text = text.trim();
            if !text.is_empty() {
                let folded = text.to_lowercase();
                if !matches!(
                    folded.as_str(),
                    "default" | "stable" | "latest" | "local" | "release" | "prod" | "production"
                ) {
                    return true;
                }
            }
        }
    }
    false
}

fn load_registration(home: &Path, use_process_env: bool) -> Result<Option<Registration>, Reason> {
    let service_dir = rune_state_dir(home, use_process_env)?;
    let exists = if service_dir.strip_prefix(home).is_ok() {
        ensure_safe_profile_dir(&service_dir, home)?
    } else {
        ensure_safe_absolute_dir(&service_dir)?
    };
    if !exists {
        return Ok(None);
    }
    let path = service_dir.join("service.json");
    let Some(raw) = read_private_registration(&path)? else {
        return Ok(None);
    };
    let object = parse_json_object(&raw, Reason::CorruptJson)?;
    validate_registration(object).map(Some)
}

#[cfg(not(windows))]
fn ensure_safe_absolute_dir(path: &Path) -> Result<bool, Reason> {
    if !path.is_absolute() {
        return Ok(false);
    }
    let mut current = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(part) => {
                current.push(part);
                let Some(info) = lstat_or_none(&current)? else {
                    return Ok(false);
                };
                let file_type = info.file_type();
                if file_type.is_symlink() {
                    return Err(Reason::SymlinkRefused);
                }
                if !file_type.is_dir() {
                    return Err(Reason::NotADirectory);
                }
            }
            _ => return Err(Reason::NotADirectory),
        }
    }
    Ok(true)
}

#[cfg(windows)]
fn ensure_safe_absolute_dir(path: &Path) -> Result<bool, Reason> {
    super::windows::safe_absolute_dir_exists(path)
}

#[cfg(not(windows))]
fn read_private_registration(path: &Path) -> Result<Option<Vec<u8>>, Reason> {
    let Some(info) = lstat_or_none(path)? else {
        return Ok(None);
    };
    let file_type = info.file_type();
    if file_type.is_symlink() {
        return Err(Reason::SymlinkRefused);
    }
    if !file_type.is_file() {
        return Err(Reason::NotRegularFile);
    }
    if info.len() > MAX_FILE_BYTES as u64 {
        return Err(Reason::FileTooLarge);
    }
    let mut options = OpenOptions::new();
    options.read(true);
    options.custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC);
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) if error.raw_os_error() == Some(libc::ELOOP) => {
            return Err(Reason::SymlinkRefused);
        }
        Err(_) => return Err(Reason::ReadFailed),
    };
    let metadata = file.metadata().map_err(|_| Reason::ReadFailed)?;
    let file_type = metadata.file_type();
    if file_type.is_symlink() {
        return Err(Reason::SymlinkRefused);
    }
    if !file_type.is_file() {
        return Err(Reason::NotRegularFile);
    }
    if metadata.uid() != unsafe { libc::geteuid() } || (metadata.mode() & 0o077) != 0 {
        return Err(Reason::UnsafeServiceRegistration);
    }
    let mut data = Vec::new();
    let handle = file;
    handle
        .take((MAX_FILE_BYTES as u64) + 1)
        .read_to_end(&mut data)
        .map_err(|_| Reason::ReadFailed)?;
    if data.len() > MAX_FILE_BYTES {
        return Err(Reason::FileTooLarge);
    }
    Ok(Some(data))
}

#[cfg(windows)]
fn read_private_registration(path: &Path) -> Result<Option<Vec<u8>>, Reason> {
    let Some(info) = lstat_or_none(path)? else {
        return Ok(None);
    };
    if super::is_link_like(&info) {
        return Err(Reason::SymlinkRefused);
    }
    if !info.file_type().is_file() {
        return Err(Reason::NotRegularFile);
    }
    if info.len() > MAX_FILE_BYTES as u64 {
        return Err(Reason::FileTooLarge);
    }
    let Some(file) = super::windows::open_read_no_follow(path)? else {
        return Ok(None);
    };
    let metadata = file.metadata().map_err(|_| Reason::ReadFailed)?;
    if super::windows::is_reparse_metadata(&metadata) {
        return Err(Reason::SymlinkRefused);
    }
    if !metadata.file_type().is_file() {
        return Err(Reason::NotRegularFile);
    }
    if metadata.len() > MAX_FILE_BYTES as u64 {
        return Err(Reason::FileTooLarge);
    }
    if !super::windows::handle_is_private(&file) {
        return Err(Reason::UnsafeServiceRegistration);
    }
    let mut data = Vec::new();
    file.take((MAX_FILE_BYTES as u64) + 1)
        .read_to_end(&mut data)
        .map_err(|_| Reason::ReadFailed)?;
    if data.len() > MAX_FILE_BYTES {
        return Err(Reason::FileTooLarge);
    }
    Ok(Some(data))
}

fn json_data<'a>(
    object: &'a Map<String, Value>,
    reason: Reason,
    allow_direct: bool,
) -> Result<&'a Map<String, Value>, Reason> {
    if let Some(value) = object.get("data") {
        return value.as_object().ok_or(reason);
    }
    if allow_direct {
        Ok(object)
    } else {
        Err(reason)
    }
}

fn rune_credential_id(token: &str) -> Zeroizing<String> {
    let mut hasher = Sha256::new();
    hasher.update(RUNE_CREDENTIAL_DOMAIN);
    hasher.update(token.as_bytes());
    let digest = hasher.finalize();
    let mut output = Zeroizing::new(String::with_capacity(
        RUNE_CREDENTIAL_PREFIX.len() + digest.len() * 2,
    ));
    output.push_str(RUNE_CREDENTIAL_PREFIX);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in digest.iter() {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn base64_encode(input: &[u8]) -> Zeroizing<String> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut output = Zeroizing::new(String::with_capacity(input.len().div_ceil(3) * 4));
    for chunk in input.chunks(3) {
        let first = chunk[0] as u32;
        let second = *chunk.get(1).unwrap_or(&0) as u32;
        let third = *chunk.get(2).unwrap_or(&0) as u32;
        let bits = (first << 16) | (second << 8) | third;
        output.push(TABLE[((bits >> 18) & 63) as usize] as char);
        output.push(TABLE[((bits >> 12) & 63) as usize] as char);
        if chunk.len() > 1 {
            output.push(TABLE[((bits >> 6) & 63) as usize] as char);
        } else {
            output.push('=');
        }
        if chunk.len() > 2 {
            output.push(TABLE[(bits & 63) as usize] as char);
        } else {
            output.push('=');
        }
    }
    output
}

fn build_authorization(password: &str) -> Zeroizing<String> {
    let mut raw = Zeroizing::new(Vec::with_capacity(9 + password.len()));
    raw.extend_from_slice(b"opencode:");
    raw.extend_from_slice(password.as_bytes());
    let encoded = base64_encode(&raw);
    let mut header = Zeroizing::new(String::with_capacity(6 + encoded.len()));
    header.push_str("Basic ");
    header.push_str(&encoded);
    header
}

enum ConnectionRow {
    Credential { id: String, method: String },
    Other,
}

fn parse_connections(raw: &[u8]) -> Result<Vec<ConnectionRow>, Reason> {
    let object = parse_json_object(raw, Reason::ServiceProtocolError)?;
    let data = json_data(&object, Reason::ServiceProtocolError, false)?;
    if !matches!(
        data.get("id"),
        Some(Value::String(value)) if value == PROVIDER_ID
    ) {
        return Err(Reason::ServiceProtocolError);
    }
    let Some(Value::Array(rows)) = data.get("connections") else {
        return Err(Reason::ServiceProtocolError);
    };
    if rows.len() > RUNE_MAX_CONNECTIONS {
        return Err(Reason::ServiceProtocolError);
    }
    let mut parsed = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(object) = row.as_object() else {
            return Err(Reason::ServiceProtocolError);
        };
        let Some(Value::String(kind)) = object.get("type") else {
            return Err(Reason::ServiceProtocolError);
        };
        if kind.is_empty() {
            return Err(Reason::ServiceProtocolError);
        }
        if kind == "credential" {
            let Some(Value::String(id)) = object.get("id") else {
                return Err(Reason::ServiceProtocolError);
            };
            if id.is_empty() || id.chars().count() > RUNE_MAX_ID_CHARS {
                return Err(Reason::ServiceProtocolError);
            }
            let Some(Value::String(method)) = object.get("method") else {
                return Err(Reason::ServiceProtocolError);
            };
            if method.is_empty() || method.chars().count() > 128 {
                return Err(Reason::ServiceProtocolError);
            }
            let Some(Value::String(label)) = object.get("label") else {
                return Err(Reason::ServiceProtocolError);
            };
            if label.chars().count() > 1024 {
                return Err(Reason::ServiceProtocolError);
            }
            parsed.push(ConnectionRow::Credential {
                id: id.clone(),
                method: method.clone(),
            });
        } else {
            parsed.push(ConnectionRow::Other);
        }
    }
    Ok(parsed)
}

fn managed_indices(rows: &[ConnectionRow], credential_id: &str) -> Result<Vec<usize>, Reason> {
    let mut managed = Vec::new();
    for (index, row) in rows.iter().enumerate() {
        if let ConnectionRow::Credential { id, method } = row {
            if id == credential_id {
                if method != "key" {
                    return Err(Reason::ServiceProtocolError);
                }
                managed.push(index);
            }
        }
    }
    if managed.len() > 1 {
        return Err(Reason::ServiceProtocolError);
    }
    Ok(managed)
}

fn integration_missing(object: &Map<String, Value>) -> bool {
    let legacy = object.contains_key("name") || object.contains_key("data");
    let tagged = object.contains_key("_tag") || object.contains_key("integrationID");
    if legacy && tagged {
        return false;
    }
    if tagged {
        let tag_ok = matches!(
            object.get("_tag"),
            Some(Value::String(value)) if value == "IntegrationNotFoundError"
        );
        let integration_ok = matches!(
            object.get("integrationID"),
            Some(Value::String(value)) if value == PROVIDER_ID
        );
        let message_ok = matches!(
            object.get("message"),
            Some(Value::String(value)) if !value.is_empty()
        );
        return tag_ok && integration_ok && message_ok;
    }
    if !legacy {
        return false;
    }
    let name_ok = matches!(
        object.get("name"),
        Some(Value::String(value)) if value == "IntegrationNotFoundError"
    );
    let data_ok = matches!(
        object.get("data"),
        Some(Value::Object(data))
            if matches!(
                data.get("integrationID"),
                Some(Value::String(value)) if value == PROVIDER_ID
            )
    );
    name_ok && data_ok
}

fn verify_create_response(raw: &[u8], credential_id: &str, token: &str) -> Result<(), Reason> {
    let object = parse_json_object(raw, Reason::CredentialRejected)?;
    let data = json_data(&object, Reason::CredentialRejected, false)?;
    let id_ok = matches!(
        data.get("id"),
        Some(Value::String(value)) if value == credential_id
    );
    let integration_ok = matches!(
        data.get("integrationID"),
        Some(Value::String(value)) if value == PROVIDER_ID
    );
    let active_ok = matches!(data.get("active"), Some(Value::Bool(true)));
    let Some(value) = data.get("value").and_then(Value::as_object) else {
        return Err(Reason::CredentialRejected);
    };
    let type_ok = matches!(
        value.get("type"),
        Some(Value::String(kind)) if kind == "key"
    );
    let key_ok = matches!(
        value.get("key"),
        Some(Value::String(key)) if key == token
    );
    if id_ok && integration_ok && active_ok && type_ok && key_ok {
        Ok(())
    } else {
        Err(Reason::CredentialRejected)
    }
}

#[derive(Serialize)]
struct CreateValue<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    key: &'a str,
}

#[derive(Serialize)]
struct CreatePayload<'a> {
    id: &'a str,
    #[serde(rename = "integrationID")]
    integration_id: &'static str,
    label: &'static str,
    value: CreateValue<'a>,
    activate: bool,
}

fn create_payload(credential_id: &str, token: &str) -> Result<Zeroizing<String>, Reason> {
    let payload = CreatePayload {
        id: credential_id,
        integration_id: PROVIDER_ID,
        label: RUNE_LABEL,
        value: CreateValue {
            kind: "key",
            key: token,
        },
        activate: true,
    };
    let text = serde_json::to_string(&payload).map_err(|_| Reason::InternalError)?;
    Ok(Zeroizing::new(text))
}

fn get_connections(service: &mut ServiceClient) -> Result<Option<Vec<ConnectionRow>>, Reason> {
    let response = service.request("GET", "/api/integration/opencode-go", None)?;
    if response.status == 200 {
        return parse_connections(&response.body).map(Some);
    }
    if response.status == 404 {
        let object = parse_json_object(&response.body, Reason::ServiceProtocolError)?;
        if integration_missing(&object) {
            return Ok(None);
        }
        return Err(Reason::ServiceProtocolError);
    }
    Err(Reason::ServiceUnavailable)
}

fn apply_service(
    service: &mut ServiceClient,
    registration: &Registration,
    token: &str,
) -> Result<(), Reason> {
    let info_response = service.request("GET", "/api/info", None)?;
    if info_response.status != 200 {
        return Err(Reason::ServiceUnavailable);
    }
    let info_object = parse_json_object(&info_response.body, Reason::ServiceProtocolError)?;
    let info = json_data(&info_object, Reason::ServiceProtocolError, true)?;
    let pid_ok = matches!(
        info.get("pid"),
        Some(Value::Number(number)) if number.as_u64() == Some(registration.pid)
    );
    let version_ok = matches!(
        info.get("version"),
        Some(Value::String(value)) if value == &registration.version
    );
    if !pid_ok || !version_ok {
        return Err(Reason::ServiceMismatch);
    }
    let credential_id = rune_credential_id(token);
    let rows = get_connections(service)?;
    let managed = match &rows {
        Some(rows) => managed_indices(rows, &credential_id)?,
        None => Vec::new(),
    };
    if managed.len() == 1 && managed[0] == 0 {
        return Ok(());
    }
    if !managed.is_empty() {
        let path = Zeroizing::new(format!(
            "/api/credential/{}/activate",
            credential_id.as_str()
        ));
        let response = service.request("POST", &path, None)?;
        if response.status != 204 {
            return Err(Reason::ActivationFailed);
        }
    } else {
        let payload = create_payload(&credential_id, token)?;
        let response = service.request("POST", "/api/credential", Some(payload.as_bytes()))?;
        if response.status == 409 {
            return Err(Reason::CredentialConflict);
        }
        if response.status != 200 {
            return Err(Reason::CredentialRejected);
        }
        verify_create_response(&response.body, &credential_id, token)?;
    }
    let rows_after = get_connections(service)?;
    let Some(rows_after) = rows_after else {
        return Err(Reason::CredentialUnverified);
    };
    let after = match managed_indices(&rows_after, &credential_id) {
        Ok(indices) => indices,
        Err(_) => return Err(Reason::CredentialUnverified),
    };
    if after.len() != 1 || after[0] != 0 {
        return Err(Reason::CredentialUnverified);
    }
    Ok(())
}

struct Response {
    status: u16,
    body: Zeroizing<Vec<u8>>,
}

struct ServiceClient {
    stream: TcpStream,
    buffer: Vec<u8>,
    closed: bool,
    total_deadline: Instant,
    authorization: Zeroizing<String>,
    host_header: String,
}

impl ServiceClient {
    fn connect(registration: &Registration) -> Result<Self, Reason> {
        let total_deadline = Instant::now() + RUNE_TOTAL_TIMEOUT;
        let remaining = total_deadline.saturating_duration_since(Instant::now());
        let timeout = RUNE_IO_TIMEOUT.min(remaining);
        if timeout.is_zero() {
            return Err(Reason::ServiceUnavailable);
        }
        let stream = TcpStream::connect_timeout(&registration.socket_addr(), timeout)
            .map_err(|_| Reason::ServiceUnavailable)?;
        verify_peer(
            &stream,
            registration.pid,
            Instant::now() + RUNE_PEER_TIMEOUT,
        )?;
        let authorization = build_authorization(&registration.password);
        let host_header = registration.host_header();
        Ok(Self {
            stream,
            buffer: Vec::new(),
            closed: false,
            total_deadline,
            authorization,
            host_header,
        })
    }

    fn request(
        &mut self,
        method: &str,
        path: &str,
        body: Option<&[u8]>,
    ) -> Result<Response, Reason> {
        if self.closed {
            return Err(Reason::ServiceUnavailable);
        }
        let now = Instant::now();
        let request_deadline = self.total_deadline.min(now + RUNE_IO_TIMEOUT);
        if request_deadline <= now {
            return Err(Reason::ServiceUnavailable);
        }
        let mut head = Zeroizing::new(String::with_capacity(256 + self.authorization.len()));
        head.push_str(method);
        head.push(' ');
        head.push_str(path);
        head.push_str(" HTTP/1.1\r\nHost: ");
        head.push_str(&self.host_header);
        head.push_str("\r\nAuthorization: ");
        head.push_str(&self.authorization);
        head.push_str("\r\nAccept: application/json\r\n");
        if body.is_some() {
            head.push_str("Content-Type: application/json\r\n");
        }
        if let Some(body) = body {
            head.push_str(&format!("Content-Length: {}\r\n", body.len()));
        } else if method == "POST" {
            head.push_str("Content-Length: 0\r\n");
        }
        head.push_str("\r\n");
        self.write_all_deadline(head.as_bytes(), request_deadline)?;
        if let Some(body) = body {
            self.write_all_deadline(body, request_deadline)?;
        }
        let (status, content_length, close) = self.read_head(request_deadline)?;
        let body = if status == 204 {
            if content_length.is_some_and(|length| length != 0) {
                return Err(Reason::ServiceProtocolError);
            }
            Zeroizing::new(Vec::new())
        } else {
            let Some(length) = content_length else {
                return Err(Reason::ServiceProtocolError);
            };
            if length > RUNE_MAX_RESPONSE_BYTES as u64 {
                return Err(Reason::ServiceProtocolError);
            }
            self.read_body(length, request_deadline)?
        };
        if !self.buffer.is_empty() {
            return Err(Reason::ServiceProtocolError);
        }
        if close {
            self.closed = true;
        }
        Ok(Response { status, body })
    }

    fn write_all_deadline(&mut self, mut data: &[u8], deadline: Instant) -> Result<(), Reason> {
        while !data.is_empty() {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|duration| !duration.is_zero())
                .ok_or(Reason::ServiceUnavailable)?;
            self.stream
                .set_write_timeout(Some(remaining))
                .map_err(|_| Reason::ServiceUnavailable)?;
            match self.stream.write(data) {
                Ok(0) => return Err(Reason::ServiceUnavailable),
                Ok(written) => data = &data[written..],
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(_) => return Err(Reason::ServiceUnavailable),
            }
        }
        Ok(())
    }

    fn fill(&mut self, deadline: Instant) -> Result<bool, Reason> {
        loop {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|duration| !duration.is_zero())
                .ok_or(Reason::ServiceUnavailable)?;
            self.stream
                .set_read_timeout(Some(remaining))
                .map_err(|_| Reason::ServiceUnavailable)?;
            let mut chunk = [0u8; 4096];
            match self.stream.read(&mut chunk) {
                Ok(0) => return Ok(false),
                Ok(read) => {
                    self.buffer.extend_from_slice(&chunk[..read]);
                    return Ok(true);
                }
                Err(error) if error.kind() == ErrorKind::Interrupted => {}
                Err(_) => return Err(Reason::ServiceUnavailable),
            }
        }
    }

    fn read_head(&mut self, deadline: Instant) -> Result<(u16, Option<u64>, bool), Reason> {
        loop {
            if let Some(position) = find_header_end(&self.buffer) {
                if position + 4 > RUNE_MAX_HEADER_BYTES {
                    return Err(Reason::ServiceProtocolError);
                }
                let head: Vec<u8> = self.buffer.drain(..position + 4).collect();
                return parse_response_head(&head[..position]);
            }
            if self.buffer.len() >= RUNE_MAX_HEADER_BYTES {
                return Err(Reason::ServiceProtocolError);
            }
            match self.fill(deadline)? {
                true => {}
                false => {
                    return Err(if self.buffer.is_empty() {
                        Reason::ServiceUnavailable
                    } else {
                        Reason::ServiceProtocolError
                    });
                }
            }
        }
    }

    fn read_body(&mut self, length: u64, deadline: Instant) -> Result<Zeroizing<Vec<u8>>, Reason> {
        let length = usize::try_from(length).map_err(|_| Reason::ServiceProtocolError)?;
        if length > RUNE_MAX_RESPONSE_BYTES {
            return Err(Reason::ServiceProtocolError);
        }
        while self.buffer.len() < length {
            if !self.fill(deadline)? {
                return Err(Reason::ServiceProtocolError);
            }
        }
        let remaining = self.buffer.split_off(length);
        let body = std::mem::replace(&mut self.buffer, remaining);
        Ok(Zeroizing::new(body))
    }
}

fn find_header_end(buffer: &[u8]) -> Option<usize> {
    buffer.windows(4).position(|window| window == b"\r\n\r\n")
}

fn parse_response_head(head: &[u8]) -> Result<(u16, Option<u64>, bool), Reason> {
    let mut lines: Vec<&[u8]> = Vec::new();
    let mut start = 0usize;
    let mut index = 0usize;
    while index < head.len() {
        match head[index] {
            b'\r' => {
                if index + 1 >= head.len() || head[index + 1] != b'\n' {
                    return Err(Reason::ServiceProtocolError);
                }
                lines.push(&head[start..index]);
                index += 2;
                start = index;
            }
            b'\n' => return Err(Reason::ServiceProtocolError),
            _ => index += 1,
        }
    }
    if start < head.len() {
        lines.push(&head[start..]);
    }
    let Some(status_line) = lines.first().copied() else {
        return Err(Reason::ServiceProtocolError);
    };
    let Some(rest) = status_line.strip_prefix(b"HTTP/1.1 ") else {
        return Err(Reason::ServiceProtocolError);
    };
    if rest.len() < 3 || !rest[..3].iter().all(u8::is_ascii_digit) {
        return Err(Reason::ServiceProtocolError);
    }
    let status = u16::from(rest[0] - b'0') * 100
        + u16::from(rest[1] - b'0') * 10
        + u16::from(rest[2] - b'0');
    if rest.len() > 3 {
        if rest[3] != b' ' {
            return Err(Reason::ServiceProtocolError);
        }
        if rest[4..]
            .iter()
            .any(|&byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f)
        {
            return Err(Reason::ServiceProtocolError);
        }
    }
    if !(200..=599).contains(&status) {
        return Err(Reason::ServiceProtocolError);
    }
    let headers = &lines[1..];
    if headers.len() > RUNE_MAX_HEADERS {
        return Err(Reason::ServiceProtocolError);
    }
    let mut content_length = None;
    let mut content_length_seen = false;
    let mut close = false;
    for line in headers {
        if line.is_empty() {
            return Err(Reason::ServiceProtocolError);
        }
        let Some(colon) = line.iter().position(|&byte| byte == b':') else {
            return Err(Reason::ServiceProtocolError);
        };
        let name = &line[..colon];
        if name.is_empty() || !name.iter().all(|&byte| is_token_byte(byte)) {
            return Err(Reason::ServiceProtocolError);
        }
        let value = trim_ows(&line[colon + 1..]);
        if value
            .iter()
            .any(|&byte| (byte < 0x20 && byte != b'\t') || byte == 0x7f)
        {
            return Err(Reason::ServiceProtocolError);
        }
        if name.eq_ignore_ascii_case(b"transfer-encoding") {
            return Err(Reason::ServiceProtocolError);
        } else if name.eq_ignore_ascii_case(b"content-length") {
            if content_length_seen {
                return Err(Reason::ServiceProtocolError);
            }
            content_length_seen = true;
            content_length = Some(parse_content_length(value)?);
        } else if name.eq_ignore_ascii_case(b"connection") {
            for token in value.split(|&byte| byte == b',') {
                let token = trim_ows(token);
                if token.eq_ignore_ascii_case(b"close") {
                    close = true;
                }
            }
        }
    }
    Ok((status, content_length, close))
}

fn trim_ows(value: &[u8]) -> &[u8] {
    let mut start = 0usize;
    let mut end = value.len();
    while start < end && (value[start] == b' ' || value[start] == b'\t') {
        start += 1;
    }
    while end > start && (value[end - 1] == b' ' || value[end - 1] == b'\t') {
        end -= 1;
    }
    &value[start..end]
}

fn is_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn parse_content_length(value: &[u8]) -> Result<u64, Reason> {
    if value.is_empty() || !value.iter().all(u8::is_ascii_digit) {
        return Err(Reason::ServiceProtocolError);
    }
    let mut parsed: u64 = 0;
    for &byte in value {
        parsed = parsed
            .checked_mul(10)
            .and_then(|current| current.checked_add(u64::from(byte - b'0')))
            .ok_or(Reason::ServiceProtocolError)?;
    }
    Ok(parsed)
}

fn verify_peer(stream: &TcpStream, pid: u64, deadline: Instant) -> Result<(), Reason> {
    #[cfg(target_os = "linux")]
    {
        verify_peer_linux(stream, pid, deadline)
    }
    #[cfg(windows)]
    {
        windows::verify_peer(stream, pid, deadline)
    }
    #[cfg(not(any(target_os = "linux", windows)))]
    {
        let _ = (stream, pid, deadline);
        Err(Reason::ServiceUnavailable)
    }
}

#[cfg(target_os = "linux")]
fn verify_peer_linux(stream: &TcpStream, pid: u64, deadline: Instant) -> Result<(), Reason> {
    let peer = stream.peer_addr().map_err(|_| Reason::ServiceUnavailable)?;
    let local = stream
        .local_addr()
        .map_err(|_| Reason::ServiceUnavailable)?;
    let is_v6 = peer.is_ipv6();
    if is_v6 != local.is_ipv6() {
        return Err(Reason::ServiceUnavailable);
    }
    let peer_ip = ip_octets(peer.ip());
    let local_ip = ip_octets(local.ip());
    let proc_path = if is_v6 {
        "/proc/net/tcp6"
    } else {
        "/proc/net/tcp"
    };
    let fd_dir = format!("/proc/{pid}/fd");
    loop {
        let content = fs::read_to_string(proc_path).map_err(|_| Reason::ServiceUnavailable)?;
        let mut inodes = BTreeSet::new();
        for line in content.lines().skip(1) {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() < 10 || fields[3] != "01" {
                continue;
            }
            let (local_hex, local_port_hex) = fields[1]
                .split_once(':')
                .ok_or(Reason::ServiceUnavailable)?;
            let (remote_hex, remote_port_hex) = fields[2]
                .split_once(':')
                .ok_or(Reason::ServiceUnavailable)?;
            let local_port =
                u16::from_str_radix(local_port_hex, 16).map_err(|_| Reason::ServiceUnavailable)?;
            let remote_port =
                u16::from_str_radix(remote_port_hex, 16).map_err(|_| Reason::ServiceUnavailable)?;
            if decode_proc_address(local_hex, is_v6).map_err(|_| Reason::ServiceUnavailable)?
                == peer_ip
                && local_port == peer.port()
                && decode_proc_address(remote_hex, is_v6).map_err(|_| Reason::ServiceUnavailable)?
                    == local_ip
                && remote_port == local.port()
            {
                inodes.insert(fields[9].to_string());
            }
        }
        let entries: Vec<_> = fs::read_dir(&fd_dir)
            .map_err(|_| Reason::ServiceUnavailable)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| Reason::ServiceUnavailable)?;
        if inodes.len() == 1 {
            let inode = inodes.iter().next().ok_or(Reason::ServiceUnavailable)?;
            for entry in entries {
                let Ok(metadata) = fs::metadata(entry.path()) else {
                    continue;
                };
                if metadata.file_type().is_socket() && metadata.ino().to_string() == *inode {
                    return Ok(());
                }
            }
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(Reason::ServiceUnavailable);
        }
        let remaining = deadline.saturating_duration_since(now);
        std::thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}

#[cfg(target_os = "linux")]
fn ip_octets(address: IpAddr) -> Vec<u8> {
    match address {
        IpAddr::V4(address) => address.octets().to_vec(),
        IpAddr::V6(address) => address.octets().to_vec(),
    }
}

#[cfg(target_os = "linux")]
fn decode_proc_address(hex: &str, is_v6: bool) -> Result<Vec<u8>, ()> {
    let expected = if is_v6 { 16 } else { 4 };
    let bytes = hex.as_bytes();
    if bytes.len() != expected * 2 {
        return Err(());
    }
    let mut raw = Vec::with_capacity(expected);
    for pair in bytes.chunks_exact(2) {
        let high = hex_nibble(pair[0])?;
        let low = hex_nibble(pair[1])?;
        raw.push((high << 4) | low);
    }
    if is_v6 {
        for chunk in raw.chunks_mut(4) {
            chunk.reverse();
        }
    } else {
        raw.reverse();
    }
    Ok(raw)
}

#[cfg(target_os = "linux")]
fn hex_nibble(byte: u8) -> Result<u8, ()> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(()),
    }
}
