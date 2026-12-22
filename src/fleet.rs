//! Fixed fleet inventory and strict SSH dispatch core.
//!
//! The fleet is a closed set of six logical devices. Callers select a subset
//! (or all) by logical id or fixed address; arbitrary hosts are refused before
//! any side effect. Remote updates reuse the embedded `receiver.py` v3 payload
//! over strict OpenSSH stdin, while Legion is updated in-process with the Rust
//! [`crate::receiver`] implementation only when `.149` is local. Reports contain
//! only fixed typed statuses and reason codes; the token never appears in
//! arguments, environment variables, logs, temporary files, or reports.

use crate::receiver::{self, ClientReport, Clients, Reason, Report, ReportResult, Schema, Status};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::env;
use std::fmt;
use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use wait_timeout::ChildExt;
use zeroize::Zeroizing;

pub const SCHEMA: &str = "opencode-go-switcher.fleet.v3";
pub const MAX_REMOTE_REPORT_BYTES: usize = 65_536;
pub const SSH_TIMEOUT_SECONDS: u64 = 45;

const RECEIVER_SOURCE: &[u8] = include_bytes!("../receiver.py");
const LEGION_ADDRESS: &str = "192.168.1.149";
const LEGION_IP: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 149);
const SSH_BINARY: &str = "ssh";
const SSH_OPTIONS: [&str; 19] = [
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
];
const REMOTE_COMMAND_POSIX: &str = r#"python3 -B -I -c 'import sys,io;d=sys.stdin.buffer.read();t,_,s=d.partition(b"\n");sys.stdin=type("_S",(),{"buffer":io.BytesIO(t+b"\n")});exec(compile(s,"receiver.py","exec"),{"__name__":"__main__","__file__":"receiver.py"})'"#;
const REMOTE_COMMAND_WINDOWS: &str = r#"py -3 -B -I -c "import sys,io;d=sys.stdin.buffer.read();t,_,s=d.partition(b'\n');sys.stdin=type('_S',(),{'buffer':io.BytesIO(t+b'\n')});exec(compile(s,'receiver.py','exec'),{'__name__':'__main__','__file__':'receiver.py'})""#;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Platform {
    Posix,
    Windows,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DeviceId {
    #[serde(rename = "hexatron")]
    Hexatron,
    #[serde(rename = "windows")]
    Windows,
    #[serde(rename = "mac-mini")]
    MacMini,
    #[serde(rename = "legion")]
    Legion,
    #[serde(rename = "unnamed")]
    Unnamed,
    #[serde(rename = "macbook-neo")]
    MacBookNeo,
}

impl DeviceId {
    pub const ALL: [DeviceId; 6] = [
        DeviceId::Hexatron,
        DeviceId::Windows,
        DeviceId::MacMini,
        DeviceId::Legion,
        DeviceId::Unnamed,
        DeviceId::MacBookNeo,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            DeviceId::Hexatron => "hexatron",
            DeviceId::Windows => "windows",
            DeviceId::MacMini => "mac-mini",
            DeviceId::Legion => "legion",
            DeviceId::Unnamed => "unnamed",
            DeviceId::MacBookNeo => "macbook-neo",
        }
    }

    /// Resolve one logical id or fixed address to its device.
    pub fn parse(value: &str) -> Option<DeviceId> {
        match value {
            "hexatron" | "192.168.1.31" => Some(DeviceId::Hexatron),
            "windows" | "192.168.1.42" => Some(DeviceId::Windows),
            "mac-mini" | "192.168.1.17" => Some(DeviceId::MacMini),
            "legion" | "192.168.1.149" => Some(DeviceId::Legion),
            "unnamed" | "192.168.1.77" => Some(DeviceId::Unnamed),
            "macbook-neo" | "192.168.1.97" => Some(DeviceId::MacBookNeo),
            _ => None,
        }
    }

    pub fn device(self) -> &'static Device {
        DEVICES
            .iter()
            .find(|device| device.id == self)
            .expect("fixed device id")
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Device {
    pub id: DeviceId,
    pub label: &'static str,
    pub address: &'static str,
    pub platform: Platform,
    pub local_controller: bool,
    pub identity_source: &'static str,
}

const DEVICES: [Device; 6] = [
    Device {
        id: DeviceId::Hexatron,
        label: "Hexatron",
        address: "192.168.1.31",
        platform: Platform::Posix,
        local_controller: false,
        identity_source: "assumption",
    },
    Device {
        id: DeviceId::Windows,
        label: "Windows",
        address: "192.168.1.42",
        platform: Platform::Windows,
        local_controller: false,
        identity_source: "assumption",
    },
    Device {
        id: DeviceId::MacMini,
        label: "Mac mini",
        address: "192.168.1.17",
        platform: Platform::Posix,
        local_controller: false,
        identity_source: "assumption",
    },
    Device {
        id: DeviceId::Legion,
        label: "Legion",
        address: "192.168.1.149",
        platform: Platform::Posix,
        local_controller: true,
        identity_source: "assumption",
    },
    Device {
        id: DeviceId::Unnamed,
        label: "Windows (.77)",
        address: "192.168.1.77",
        platform: Platform::Windows,
        local_controller: false,
        identity_source: "assumption",
    },
    Device {
        id: DeviceId::MacBookNeo,
        label: "MacBook Neo",
        address: "192.168.1.97",
        platform: Platform::Posix,
        local_controller: false,
        identity_source: "assumption",
    },
];

/// Return the six fixed logical devices in fixed fleet order.
pub fn list_devices() -> &'static [Device] {
    &DEVICES
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidInput {
    Token,
    Selection,
    Username,
}

impl InvalidInput {
    pub fn reason(self) -> &'static str {
        match self {
            InvalidInput::Token => "invalid_token",
            InvalidInput::Selection => "invalid_selection",
            InvalidInput::Username => "invalid_username",
        }
    }
}

impl fmt::Display for InvalidInput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.reason())
    }
}

impl std::error::Error for InvalidInput {}

pub type Usernames = BTreeMap<String, String>;

/// Validate one logical id/fixed address, a list, or `"all"`, preserving fixed
/// fleet order and removing duplicates.
pub fn normalize_selection<S: AsRef<str>>(selection: &[S]) -> Result<Vec<DeviceId>, InvalidInput> {
    if selection.is_empty() {
        return Err(InvalidInput::Selection);
    }
    if selection.len() == 1 && selection[0].as_ref() == "all" {
        return Ok(DeviceId::ALL.to_vec());
    }
    let mut chosen = Vec::new();
    for item in selection {
        let id = DeviceId::parse(item.as_ref()).ok_or(InvalidInput::Selection)?;
        if !chosen.contains(&id) {
            chosen.push(id);
        }
    }
    Ok(DeviceId::ALL
        .into_iter()
        .filter(|id| chosen.contains(id))
        .collect())
}

/// Validate per-host SSH username overrides keyed by logical id or address.
pub fn normalize_usernames(
    usernames: Option<&Usernames>,
) -> Result<BTreeMap<DeviceId, String>, InvalidInput> {
    let mut result = BTreeMap::new();
    let Some(usernames) = usernames else {
        return Ok(result);
    };
    for (key, username) in usernames {
        let id = DeviceId::parse(key).ok_or(InvalidInput::Username)?;
        if !valid_username(username) {
            return Err(InvalidInput::Username);
        }
        if let Some(existing) = result.get(&id) {
            if existing != username {
                return Err(InvalidInput::Username);
            }
        }
        result.insert(id, username.clone());
    }
    Ok(result)
}

fn valid_username(username: &str) -> bool {
    let bytes = username.as_bytes();
    if bytes.is_empty() || bytes.len() > 64 {
        return false;
    }
    let first = bytes[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    bytes[1..]
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedDevice {
    pub id: DeviceId,
    pub label: &'static str,
    pub address: &'static str,
    pub platform: Platform,
    pub local_controller: bool,
    pub username: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchPlan {
    pub devices: Vec<PlannedDevice>,
}

/// Validate selection and usernames without side effects, resolving one plan
/// with labels, addresses, platforms, and per-host SSH usernames for the UI.
pub fn plan_dispatch<S: AsRef<str>>(
    selection: &[S],
    usernames: Option<&Usernames>,
) -> Result<DispatchPlan, InvalidInput> {
    let selected = normalize_selection(selection)?;
    let overrides = normalize_usernames(usernames)?;
    let devices = selected
        .into_iter()
        .map(|id| {
            let device = id.device();
            PlannedDevice {
                id,
                label: device.label,
                address: device.address,
                platform: device.platform,
                local_controller: device.local_controller,
                username: overrides.get(&id).cloned(),
            }
        })
        .collect();
    Ok(DispatchPlan { devices })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FleetResult {
    Updated,
    Partial,
    Failed,
    NoProfiles,
    InvalidInput,
}

impl FleetResult {
    pub fn exit_code(self) -> u8 {
        match self {
            FleetResult::Updated => 0,
            FleetResult::Failed => 1,
            FleetResult::InvalidInput => 2,
            FleetResult::NoProfiles => 3,
            FleetResult::Partial => 4,
        }
    }

    pub fn ok(self) -> bool {
        self == FleetResult::Updated
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    Local,
    Ssh,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceReason {
    Updated,
    ClientSkipped,
    ClientFailed,
    NoProfiles,
    SshFailed,
    Timeout,
    InvalidResponse,
    LocalFailed,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DeviceResult {
    pub id: DeviceId,
    pub label: &'static str,
    pub address: &'static str,
    pub transport: Transport,
    pub ok: bool,
    pub result: FleetResult,
    pub reason: DeviceReason,
    pub clients: Clients,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FleetReport {
    pub schema: &'static str,
    pub ok: bool,
    pub result: FleetResult,
    pub exit_code: u8,
    pub devices: Vec<DeviceResult>,
}

#[derive(Clone, PartialEq, Eq)]
pub struct SshOutput {
    pub exit_code: i32,
    pub stdout: Vec<u8>,
}

impl fmt::Debug for SshOutput {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SshOutput")
            .field("exit_code", &self.exit_code)
            .field("stdout_bytes", &self.stdout.len())
            .finish()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportFailure {
    SshFailed,
    Timeout,
}

pub struct SshCall<'a> {
    address: &'static str,
    username: Option<&'a str>,
    platform: Platform,
    remote_command: &'static str,
    payload: &'a [u8],
}

impl<'a> SshCall<'a> {
    pub fn address(&self) -> &'static str {
        self.address
    }

    pub fn username(&self) -> Option<&'a str> {
        self.username
    }

    pub fn platform(&self) -> Platform {
        self.platform
    }

    pub fn remote_command(&self) -> &'static str {
        self.remote_command
    }

    pub fn payload(&self) -> &'a [u8] {
        self.payload
    }
}

impl fmt::Debug for SshCall<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SshCall")
            .field("address", &self.address)
            .field("username", &self.username)
            .field("platform", &self.platform)
            .field("remote_command", &self.remote_command)
            .field("payload_bytes", &self.payload.len())
            .finish()
    }
}

/// Injectable transport seam for dispatch; production uses [`SystemSsh`].
pub trait SshTransport {
    fn run(&mut self, call: &SshCall<'_>) -> Result<SshOutput, TransportFailure>;
}

#[derive(Debug, Clone)]
pub struct SystemSsh {
    timeout: Duration,
}

impl SystemSsh {
    pub fn new(timeout: Duration) -> Self {
        Self { timeout }
    }
}

impl Default for SystemSsh {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(SSH_TIMEOUT_SECONDS),
        }
    }
}

fn remote_command(platform: Platform) -> &'static str {
    match platform {
        Platform::Posix => REMOTE_COMMAND_POSIX,
        Platform::Windows => REMOTE_COMMAND_WINDOWS,
    }
}

impl SshTransport for SystemSsh {
    fn run(&mut self, call: &SshCall<'_>) -> Result<SshOutput, TransportFailure> {
        let mut command = Command::new(SSH_BINARY);
        command.args(SSH_OPTIONS);
        if let Some(username) = call.username() {
            command.arg("-l").arg(username);
        }
        command
            .arg(call.address())
            .arg(remote_command(call.platform()));
        command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        let started = Instant::now();
        let timeout = self.timeout;
        let mut child = command.spawn().map_err(|_| TransportFailure::SshFailed)?;
        let Some(mut stdin) = child.stdin.take() else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(TransportFailure::SshFailed);
        };
        let Some(mut stdout) = child.stdout.take() else {
            drop(stdin);
            let _ = child.kill();
            let _ = child.wait();
            return Err(TransportFailure::SshFailed);
        };
        let payload = call.payload();
        std::thread::scope(|scope| {
            let writer = scope.spawn(move || -> std::io::Result<()> {
                stdin.write_all(payload)?;
                stdin.flush()
            });
            let reader = scope.spawn(move || -> Vec<u8> {
                let limit = MAX_REMOTE_REPORT_BYTES + 1;
                let mut data = Vec::new();
                let mut chunk = [0u8; 8192];
                loop {
                    match stdout.read(&mut chunk) {
                        Ok(0) => break,
                        Ok(count) => {
                            if data.len() < limit {
                                let take = count.min(limit - data.len());
                                data.extend_from_slice(&chunk[..take]);
                            }
                        }
                        Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                        Err(_) => break,
                    }
                }
                data
            });
            let remaining = timeout.saturating_sub(started.elapsed());
            let outcome = match child.wait_timeout(remaining) {
                Ok(Some(status)) => Ok(Some(status)),
                Ok(None) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    Err(TransportFailure::Timeout)
                }
                Err(_) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    Err(TransportFailure::SshFailed)
                }
            };
            let written = writer.join();
            let output = reader.join();
            match outcome {
                Err(failure) => Err(failure),
                Ok(status) => {
                    if !matches!(written, Ok(Ok(()))) {
                        return Err(TransportFailure::SshFailed);
                    }
                    let stdout = output.map_err(|_| TransportFailure::SshFailed)?;
                    let exit_code = status
                        .map(|status| status.code().unwrap_or(-1))
                        .unwrap_or(-1);
                    Ok(SshOutput { exit_code, stdout })
                }
            }
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DispatchOptions<'a> {
    pub local_home: Option<&'a Path>,
    pub local_addresses: Option<&'a [String]>,
}

/// Validate and dispatch one token using the production system transport.
pub fn dispatch<S: AsRef<str>>(
    token: &str,
    selection: &[S],
    usernames: Option<&Usernames>,
) -> FleetReport {
    let mut ssh = SystemSsh::default();
    dispatch_with(
        token,
        selection,
        usernames,
        &DispatchOptions::default(),
        &mut ssh,
    )
}

/// Validate the entire request before any effects, then dispatch to each
/// selected device in fixed fleet order through the supplied transport.
pub fn dispatch_with<S: AsRef<str>>(
    token: &str,
    selection: &[S],
    usernames: Option<&Usernames>,
    options: &DispatchOptions<'_>,
    ssh: &mut dyn SshTransport,
) -> FleetReport {
    if !receiver::valid_token(token) {
        return invalid_report();
    }
    let Ok(plan) = plan_dispatch(selection, usernames) else {
        return invalid_report();
    };
    let needs_local = plan.devices.iter().any(|target| target.local_controller);
    let legion_local = needs_local && is_legion_local(options.local_addresses);
    let mut results = Vec::with_capacity(plan.devices.len());
    for target in &plan.devices {
        let result = if target.local_controller && legion_local {
            dispatch_local(target, token, options.local_home)
        } else {
            dispatch_remote(target, token, ssh)
        };
        results.push(result);
    }
    build_report(results)
}

fn is_legion_local(local_addresses: Option<&[String]>) -> bool {
    match local_addresses {
        Some(addresses) => addresses.iter().any(|address| address == LEGION_ADDRESS),
        None => UdpSocket::bind(SocketAddrV4::new(LEGION_IP, 0)).is_ok(),
    }
}

fn resolve_local_home(local_home: Option<&Path>) -> Option<PathBuf> {
    if let Some(home) = local_home {
        return Some(home.to_path_buf());
    }
    ["HOME", "USERPROFILE"].iter().find_map(|key| {
        env::var_os(key)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    })
}

fn sanitize_typed_report(report: Report) -> Result<Clients, ()> {
    if report.schema != Schema::V3
        || report.result == ReportResult::InvalidInput
        || !report.is_consistent()
    {
        return Err(());
    }
    Ok(report.clients)
}

fn parse_remote_report(output: &SshOutput) -> Result<Clients, DeviceReason> {
    if output.exit_code == 255 {
        return Err(DeviceReason::SshFailed);
    }
    if output.stdout.len() > MAX_REMOTE_REPORT_BYTES {
        return Err(DeviceReason::InvalidResponse);
    }
    let mut text =
        std::str::from_utf8(&output.stdout).map_err(|_| DeviceReason::InvalidResponse)?;
    if let Some(stripped) = text.strip_suffix("\r\n") {
        text = stripped;
    } else if let Some(stripped) = text.strip_suffix('\n') {
        text = stripped;
    }
    if text.is_empty() || text.contains('\n') || text.contains('\r') {
        return Err(DeviceReason::InvalidResponse);
    }
    let report: Report = serde_json::from_str(text).map_err(|_| DeviceReason::InvalidResponse)?;
    if report.result == ReportResult::InvalidInput || !report.is_consistent() {
        return Err(DeviceReason::InvalidResponse);
    }
    if i32::from(report.exit_code) != output.exit_code {
        return Err(DeviceReason::InvalidResponse);
    }
    Ok(report.clients)
}

fn not_attempted_clients() -> Clients {
    let skipped = ClientReport {
        status: Status::Skipped,
        reason: Reason::NotAttempted,
    };
    Clients {
        pi: skipped.clone(),
        gentle_shell: skipped.clone(),
        hermes: skipped.clone(),
        token_bar: skipped.clone(),
        opencode: skipped.clone(),
        rune: skipped,
    }
}

fn device_failure(
    target: &PlannedDevice,
    transport: Transport,
    reason: DeviceReason,
) -> DeviceResult {
    DeviceResult {
        id: target.id,
        label: target.label,
        address: target.address,
        transport,
        ok: false,
        result: FleetResult::Failed,
        reason,
        clients: not_attempted_clients(),
    }
}

fn device_from_clients(
    target: &PlannedDevice,
    transport: Transport,
    clients: Clients,
) -> DeviceResult {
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
    let (result, reason) = if statuses.iter().all(|status| *status == Status::Updated) {
        (FleetResult::Updated, DeviceReason::Updated)
    } else if has_updated {
        (
            FleetResult::Partial,
            if has_failed {
                DeviceReason::ClientFailed
            } else {
                DeviceReason::ClientSkipped
            },
        )
    } else if has_failed {
        (FleetResult::Failed, DeviceReason::ClientFailed)
    } else {
        (FleetResult::NoProfiles, DeviceReason::NoProfiles)
    };
    DeviceResult {
        id: target.id,
        label: target.label,
        address: target.address,
        transport,
        ok: result == FleetResult::Updated,
        result,
        reason,
        clients,
    }
}

fn dispatch_local(target: &PlannedDevice, token: &str, local_home: Option<&Path>) -> DeviceResult {
    let Some(home) = resolve_local_home(local_home) else {
        return device_failure(target, Transport::Local, DeviceReason::LocalFailed);
    };
    let report = receiver::apply_local(&home, token, local_home.is_none());
    match sanitize_typed_report(report) {
        Ok(clients) => device_from_clients(target, Transport::Local, clients),
        Err(()) => device_failure(target, Transport::Local, DeviceReason::LocalFailed),
    }
}

fn dispatch_remote(
    target: &PlannedDevice,
    token: &str,
    ssh: &mut dyn SshTransport,
) -> DeviceResult {
    let mut payload = Zeroizing::new(Vec::with_capacity(token.len() + 1 + RECEIVER_SOURCE.len()));
    payload.extend_from_slice(token.as_bytes());
    payload.push(b'\n');
    payload.extend_from_slice(RECEIVER_SOURCE);
    let call = SshCall {
        address: target.address,
        username: target.username.as_deref(),
        platform: target.platform,
        remote_command: remote_command(target.platform),
        payload: payload.as_slice(),
    };
    let output = match ssh.run(&call) {
        Ok(output) => output,
        Err(TransportFailure::Timeout) => {
            return device_failure(target, Transport::Ssh, DeviceReason::Timeout)
        }
        Err(TransportFailure::SshFailed) => {
            return device_failure(target, Transport::Ssh, DeviceReason::SshFailed)
        }
    };
    match parse_remote_report(&output) {
        Ok(clients) => device_from_clients(target, Transport::Ssh, clients),
        Err(reason) => device_failure(target, Transport::Ssh, reason),
    }
}

fn build_report(devices: Vec<DeviceResult>) -> FleetReport {
    let result = if !devices.is_empty()
        && devices
            .iter()
            .all(|device| device.result == FleetResult::Updated)
    {
        FleetResult::Updated
    } else if devices
        .iter()
        .any(|device| matches!(device.result, FleetResult::Updated | FleetResult::Partial))
    {
        FleetResult::Partial
    } else if !devices.is_empty()
        && devices
            .iter()
            .all(|device| device.result == FleetResult::NoProfiles)
    {
        FleetResult::NoProfiles
    } else {
        FleetResult::Failed
    };
    FleetReport {
        schema: SCHEMA,
        ok: result.ok(),
        result,
        exit_code: result.exit_code(),
        devices,
    }
}

fn invalid_report() -> FleetReport {
    FleetReport {
        schema: SCHEMA,
        ok: false,
        result: FleetResult::InvalidInput,
        exit_code: FleetResult::InvalidInput.exit_code(),
        devices: Vec::new(),
    }
}
