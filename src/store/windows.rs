//! Windows Credential Manager store for named OpenCode Go token accounts.
//!
//! This local-only store uses generic Windows Credentials with local-machine
//! persistence. Every own credential is stored under the exact application
//! target prefix `opencode-go-switcher:account:<opaque-slot>`, with the editable
//! display name in `UserName`, fixed metadata in `Comment`, and the full token
//! only as UTF-8 bytes in `CredentialBlob`. The target slot is opaque and never
//! encodes a token or name.
//!
//! Enumeration is always filtered by [`WINDOWS_ENUMERATION_FILTER`]. Malformed,
//! foreign, duplicate, or invalid entries fail closed without writes or
//! deletion. Operations read and validate the complete own set before one
//! write; concurrent external changes between that read and write are not
//! prevented (documented read-check-write TOCTOU semantics).
//!
//! Win32 limits are respected explicitly: account names are at most 200
//! characters (at most 400 UTF-16 units plus NUL, below
//! `CRED_MAX_USERNAME_LENGTH` 513), the fixed comment is below
//! `CRED_MAX_STRING_LENGTH` 256, target names stay below
//! `CRED_MAX_GENERIC_TARGET_NAME_LENGTH` 32767, and valid tokens are at most
//! 512 UTF-8 bytes, below `CRED_MAX_CREDENTIAL_BLOB_SIZE` 2560.

use super::{
    ensure_unique_names, explicit_account_name, name_key, valid_token, KeyringError, StoredAccount,
    TokenStore,
};
use std::collections::BTreeSet;
use std::ffi::c_void;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use windows_sys::Win32::Foundation::{
    GetLastError, ERROR_ACCESS_DENIED, ERROR_NOT_FOUND, ERROR_NOT_SUPPORTED,
    ERROR_NO_SUCH_LOGON_SESSION, WIN32_ERROR,
};
use windows_sys::Win32::Security::Credentials::{
    CredEnumerateW, CredFree, CredWriteW, CREDENTIALW, CRED_MAX_CREDENTIAL_BLOB_SIZE,
    CRED_MAX_GENERIC_TARGET_NAME_LENGTH, CRED_MAX_STRING_LENGTH, CRED_MAX_USERNAME_LENGTH,
    CRED_PERSIST_LOCAL_MACHINE, CRED_TYPE_GENERIC,
};
use zeroize::Zeroizing;

pub const WINDOWS_TARGET_PREFIX: &str = "opencode-go-switcher:account:";
pub const WINDOWS_ENUMERATION_FILTER: &str = "opencode-go-switcher:account:*";
pub const WINDOWS_ACCOUNT_COMMENT: &str = "OpenCode Go Switcher account";
pub const WINDOWS_CREDENTIAL_TYPE_GENERIC: u32 = CRED_TYPE_GENERIC;
pub const WINDOWS_CREDENTIAL_PERSIST_LOCAL_MACHINE: u32 = CRED_PERSIST_LOCAL_MACHINE;

const SLOT_MAX_BYTES: usize = 128;

#[derive(Clone, PartialEq, Eq)]
pub struct WindowsCredentialRecord {
    pub target_name: String,
    pub user_name: String,
    pub comment: String,
    pub credential_type: u32,
    pub persist: u32,
    pub blob: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for WindowsCredentialRecord {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("WindowsCredentialRecord")
            .field("target_name", &self.target_name)
            .field("user_name", &self.user_name)
            .field("comment", &self.comment)
            .field("credential_type", &self.credential_type)
            .field("persist", &self.persist)
            .field("blob", &"<redacted>")
            .finish()
    }
}

/// Low-level Credential Manager seam used by the store.
///
/// Production callers use [`WindowsCredentialStore::new`] with
/// [`SystemCredentialBackend`]; tests inject a deterministic fake backend.
pub trait WindowsCredentialBackend {
    fn enumerate_credentials(
        &mut self,
        filter: &str,
    ) -> Result<Vec<WindowsCredentialRecord>, KeyringError>;

    fn write_credential(
        &mut self,
        record: &WindowsCredentialRecord,
        replace: bool,
    ) -> Result<(), KeyringError>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemCredentialBackend;

struct CredentialArrayGuard(*mut *mut CREDENTIALW);

impl Drop for CredentialArrayGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CredFree(self.0 as *const c_void);
            }
        }
    }
}

fn wide_nul(text: &str, max_units: u32) -> Result<Zeroizing<Vec<u16>>, KeyringError> {
    if text.contains('\0') {
        return Err(KeyringError::Failed);
    }
    let mut wide = Zeroizing::new(Vec::new());
    for unit in text.encode_utf16() {
        if wide.len() as u32 + 1 >= max_units {
            return Err(KeyringError::Failed);
        }
        wide.push(unit);
    }
    wide.push(0);
    Ok(wide)
}

unsafe fn read_wide(ptr: *const u16, max_units: u32) -> Result<String, KeyringError> {
    if ptr.is_null() {
        return Err(KeyringError::Failed);
    }
    let limit = max_units as usize;
    let mut units = Vec::new();
    loop {
        if units.len() >= limit {
            return Err(KeyringError::Failed);
        }
        // Read unaligned UTF-16 units: the OS/provider buffer contract does not
        // guarantee pointer alignment for every string inside the record.
        let unit = std::ptr::read_unaligned(ptr.add(units.len()));
        if unit == 0 {
            break;
        }
        units.push(unit);
    }
    String::from_utf16(&units).map_err(|_| KeyringError::Failed)
}

unsafe fn parse_credential(
    ptr: *const CREDENTIALW,
) -> Result<WindowsCredentialRecord, KeyringError> {
    if ptr.is_null() {
        return Err(KeyringError::Failed);
    }
    // Copy the OS-owned record so validation still works if a provider
    // returns a struct with less than pointer alignment (observed with Wine).
    let credential = std::ptr::read_unaligned(ptr);
    if credential.AttributeCount != 0 || !credential.Attributes.is_null() {
        return Err(KeyringError::Failed);
    }
    if credential.TargetName.is_null() || credential.UserName.is_null() {
        return Err(KeyringError::Failed);
    }
    let target_name = read_wide(credential.TargetName, CRED_MAX_GENERIC_TARGET_NAME_LENGTH)?;
    let user_name = read_wide(credential.UserName, CRED_MAX_USERNAME_LENGTH)?;
    let comment = if credential.Comment.is_null() {
        String::new()
    } else {
        read_wide(credential.Comment, CRED_MAX_STRING_LENGTH)?
    };
    let blob_size = credential.CredentialBlobSize as usize;
    if blob_size > CRED_MAX_CREDENTIAL_BLOB_SIZE as usize {
        return Err(KeyringError::Failed);
    }
    let blob = if blob_size == 0 {
        Zeroizing::new(Vec::new())
    } else {
        if credential.CredentialBlob.is_null() {
            return Err(KeyringError::Failed);
        }
        let bytes = std::slice::from_raw_parts(credential.CredentialBlob, blob_size);
        Zeroizing::new(bytes.to_vec())
    };
    Ok(WindowsCredentialRecord {
        target_name,
        user_name,
        comment,
        credential_type: credential.Type,
        persist: credential.Persist,
        blob,
    })
}

fn classify_error(error: WIN32_ERROR) -> KeyringError {
    match error {
        ERROR_NO_SUCH_LOGON_SESSION | ERROR_NOT_SUPPORTED => KeyringError::Unavailable,
        ERROR_ACCESS_DENIED => KeyringError::Locked,
        _ => KeyringError::Failed,
    }
}

impl WindowsCredentialBackend for SystemCredentialBackend {
    fn enumerate_credentials(
        &mut self,
        filter: &str,
    ) -> Result<Vec<WindowsCredentialRecord>, KeyringError> {
        if filter != WINDOWS_ENUMERATION_FILTER {
            return Err(KeyringError::Failed);
        }
        let wide_filter = wide_nul(filter, CRED_MAX_GENERIC_TARGET_NAME_LENGTH)?;
        let mut count = 0u32;
        let mut credentials: *mut *mut CREDENTIALW = std::ptr::null_mut();
        let ok = unsafe { CredEnumerateW(wide_filter.as_ptr(), 0, &mut count, &mut credentials) };
        if ok == 0 {
            let error = unsafe { GetLastError() };
            if error == ERROR_NOT_FOUND {
                return Ok(Vec::new());
            }
            return Err(classify_error(error));
        }
        let guard = CredentialArrayGuard(credentials);
        if count == 0 {
            return Ok(Vec::new());
        }
        if credentials.is_null() {
            return Err(KeyringError::Failed);
        }
        let mut records = Vec::new();
        for index in 0..count as usize {
            let entry = unsafe { std::ptr::read_unaligned(credentials.add(index)) };
            if entry.is_null() {
                return Err(KeyringError::Failed);
            }
            records.push(unsafe { parse_credential(entry) }?);
        }
        drop(guard);
        Ok(records)
    }

    fn write_credential(
        &mut self,
        record: &WindowsCredentialRecord,
        _replace: bool,
    ) -> Result<(), KeyringError> {
        // CredWriteW has no create-if-absent flag; the store validates the
        // current own set first. Concurrent external changes between that
        // read and this write are not prevented.
        if record.credential_type != WINDOWS_CREDENTIAL_TYPE_GENERIC
            || record.persist != WINDOWS_CREDENTIAL_PERSIST_LOCAL_MACHINE
        {
            return Err(KeyringError::Failed);
        }
        if record.blob.len() > CRED_MAX_CREDENTIAL_BLOB_SIZE as usize {
            return Err(KeyringError::Failed);
        }
        let target_name = wide_nul(&record.target_name, CRED_MAX_GENERIC_TARGET_NAME_LENGTH)?;
        let user_name = wide_nul(&record.user_name, CRED_MAX_USERNAME_LENGTH)?;
        let comment = wide_nul(&record.comment, CRED_MAX_STRING_LENGTH)?;
        let blob_size = u32::try_from(record.blob.len()).map_err(|_| KeyringError::Failed)?;
        let blob_pointer = if record.blob.is_empty() {
            std::ptr::null_mut()
        } else {
            record.blob.as_ptr() as *mut u8
        };
        let mut credential = CREDENTIALW::default();
        credential.Type = WINDOWS_CREDENTIAL_TYPE_GENERIC;
        credential.TargetName = target_name.as_ptr() as *mut u16;
        credential.Comment = comment.as_ptr() as *mut u16;
        credential.CredentialBlobSize = blob_size;
        credential.CredentialBlob = blob_pointer;
        credential.Persist = WINDOWS_CREDENTIAL_PERSIST_LOCAL_MACHINE;
        credential.AttributeCount = 0;
        credential.Attributes = std::ptr::null_mut();
        credential.TargetAlias = std::ptr::null_mut();
        credential.UserName = user_name.as_ptr() as *mut u16;
        let ok = unsafe { CredWriteW(&credential, 0) };
        if ok == 0 {
            let error = unsafe { GetLastError() };
            return Err(classify_error(error));
        }
        Ok(())
    }
}

struct RawWindowsAccount {
    slot: String,
    name: String,
    raw_label: String,
    token: Zeroizing<String>,
}

fn valid_slot(slot: &str) -> bool {
    !slot.is_empty()
        && slot.len() <= SLOT_MAX_BYTES
        && slot
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

fn target_name(slot: &str) -> String {
    format!("{WINDOWS_TARGET_PREFIX}{slot}")
}

pub struct WindowsCredentialStore<B: WindowsCredentialBackend = SystemCredentialBackend> {
    backend: B,
}

impl WindowsCredentialStore<SystemCredentialBackend> {
    pub fn new() -> Self {
        Self {
            backend: SystemCredentialBackend,
        }
    }
}

impl Default for WindowsCredentialStore<SystemCredentialBackend> {
    fn default() -> Self {
        Self::new()
    }
}

impl<B: WindowsCredentialBackend> WindowsCredentialStore<B> {
    pub fn with_backend(backend: B) -> Self {
        Self { backend }
    }

    fn taken_names(raw: &[RawWindowsAccount], exclude_slot: Option<&str>) -> Vec<String> {
        raw.iter()
            .filter(|account| exclude_slot != Some(account.slot.as_str()))
            .map(|account| name_key(&account.name))
            .collect()
    }

    fn next_slot(existing: &[RawWindowsAccount]) -> String {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id();
        loop {
            let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = format!("w-{nanos:x}-{pid:x}-{counter:x}");
            if !existing.iter().any(|account| account.slot == candidate) {
                return candidate;
            }
        }
    }

    fn raw_accounts(&mut self) -> Result<Vec<RawWindowsAccount>, KeyringError> {
        let records = self
            .backend
            .enumerate_credentials(WINDOWS_ENUMERATION_FILTER)?;
        let mut raw = Vec::with_capacity(records.len());
        let mut seen_slots = BTreeSet::new();
        for record in records {
            if record.credential_type != WINDOWS_CREDENTIAL_TYPE_GENERIC
                || record.persist != WINDOWS_CREDENTIAL_PERSIST_LOCAL_MACHINE
                || record.comment != WINDOWS_ACCOUNT_COMMENT
            {
                return Err(KeyringError::Failed);
            }
            let Some(slot) = record.target_name.strip_prefix(WINDOWS_TARGET_PREFIX) else {
                return Err(KeyringError::Failed);
            };
            if !valid_slot(slot) || !seen_slots.insert(slot.to_string()) {
                return Err(KeyringError::Failed);
            }
            let name = explicit_account_name(&record.user_name)?;
            if name != record.user_name {
                return Err(KeyringError::Failed);
            }
            let token_text = std::str::from_utf8(&record.blob).map_err(|_| KeyringError::Failed)?;
            if !valid_token(token_text) {
                return Err(KeyringError::Failed);
            }
            raw.push(RawWindowsAccount {
                slot: slot.to_string(),
                name,
                raw_label: record.user_name.clone(),
                token: Zeroizing::new(token_text.to_owned()),
            });
        }
        raw.sort_by(|left, right| left.slot.cmp(&right.slot));
        ensure_unique_names(raw.iter().map(|account| account.name.as_str()))?;
        Ok(raw)
    }

    fn write_account(
        &mut self,
        slot: &str,
        name: &str,
        token: &str,
        replace: bool,
    ) -> Result<(), KeyringError> {
        let record = WindowsCredentialRecord {
            target_name: target_name(slot),
            user_name: name.to_string(),
            comment: WINDOWS_ACCOUNT_COMMENT.to_string(),
            credential_type: WINDOWS_CREDENTIAL_TYPE_GENERIC,
            persist: WINDOWS_CREDENTIAL_PERSIST_LOCAL_MACHINE,
            blob: Zeroizing::new(token.as_bytes().to_vec()),
        };
        self.backend.write_credential(&record, replace)
    }

    /// Rename an account only if it still matches the loaded snapshot.
    ///
    /// Verifies the current slot name and optional current credential before
    /// validating the new unique name. Preserves the credential and opaque
    /// slot without token re-entry and never rewrites other entries.
    pub fn rename_account_checked(
        &mut self,
        slot: &str,
        expected_name: &str,
        expected_token: Option<&str>,
        new_name: &str,
    ) -> Result<(), KeyringError> {
        let normalized = explicit_account_name(new_name)?;
        let raw = self.raw_accounts()?;
        let Some(target) = raw.iter().find(|account| account.slot == slot) else {
            return Err(KeyringError::Failed);
        };
        if target.name != expected_name
            || expected_token.is_some_and(|expected| target.token.as_str() != expected)
        {
            return Err(KeyringError::Failed);
        }
        if Self::taken_names(&raw, Some(slot)).contains(&name_key(&normalized)) {
            return Err(KeyringError::Failed);
        }
        self.write_account(slot, &normalized, target.token.as_str(), true)
    }
}

impl<B: WindowsCredentialBackend> TokenStore for WindowsCredentialStore<B> {
    fn load_accounts(&mut self) -> Result<Vec<StoredAccount>, KeyringError> {
        let raw = self.raw_accounts()?;
        Ok(raw
            .into_iter()
            .map(|account| StoredAccount {
                slot: account.slot,
                name: account.name,
                raw_label: account.raw_label,
                token: account.token,
            })
            .collect())
    }

    fn create_account(&mut self, name: &str, token: &str) -> Result<String, KeyringError> {
        let normalized = explicit_account_name(name)?;
        if !valid_token(token) {
            return Err(KeyringError::Failed);
        }
        let raw = self.raw_accounts()?;
        if Self::taken_names(&raw, None).contains(&name_key(&normalized)) {
            return Err(KeyringError::Failed);
        }
        let slot = Self::next_slot(&raw);
        self.write_account(&slot, &normalized, token, false)?;
        Ok(slot)
    }

    fn update_account_token(
        &mut self,
        slot: &str,
        expected_name: &str,
        expected_token: Option<&str>,
        token: &str,
    ) -> Result<(), KeyringError> {
        if !valid_token(token) {
            return Err(KeyringError::Failed);
        }
        let raw = self.raw_accounts()?;
        let Some(target) = raw.iter().find(|account| account.slot == slot) else {
            return Err(KeyringError::Failed);
        };
        if target.name != expected_name
            || expected_token.is_some_and(|expected| target.token.as_str() != expected)
        {
            return Err(KeyringError::Failed);
        }
        if Self::taken_names(&raw, Some(slot)).contains(&name_key(&target.name)) {
            return Err(KeyringError::Failed);
        }
        self.write_account(slot, &target.name, token, true)
    }

    /// Trait-compatible unconditional rename; T3 must use
    /// [`WindowsCredentialStore::rename_account_checked`] for stale checks.
    fn rename_account(&mut self, slot: &str, name: &str) -> Result<(), KeyringError> {
        let normalized = explicit_account_name(name)?;
        let raw = self.raw_accounts()?;
        let Some(target) = raw.iter().find(|account| account.slot == slot) else {
            return Err(KeyringError::Failed);
        };
        if Self::taken_names(&raw, Some(slot)).contains(&name_key(&normalized)) {
            return Err(KeyringError::Failed);
        }
        self.write_account(slot, &normalized, target.token.as_str(), true)
    }
}
