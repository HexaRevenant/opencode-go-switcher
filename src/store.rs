//! Named account stores for OpenCode Go token accounts.
//!
//! On Linux with `desktop`, every stored item is a real saved account
//! identified by its opaque `slot` attribute and displayed under its editable
//! item label. Legacy auto-generated labels, blank labels, and invalid labels
//! map to stable neutral display names without rewriting existing items.
//! On Windows, this module re-exports the local-only
//! [`WindowsCredentialStore`] backed by the Windows Credential Manager.

use crate::receiver::valid_token;
#[cfg(not(windows))]
use secret_service::blocking::SecretService;
#[cfg(not(windows))]
use secret_service::EncryptionType;
use std::collections::BTreeSet;
#[cfg(not(windows))]
use std::collections::HashMap;
#[cfg(not(windows))]
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(not(windows))]
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

#[cfg(not(windows))]
pub const SECRET_SCHEMA_NAME: &str = "org.opencode-go-switcher.tokens";
#[cfg(not(windows))]
pub const SCHEMA_ATTRIBUTE: &str = "xdg:schema";
#[cfg(not(windows))]
pub const SLOT_ATTRIBUTE: &str = "slot";
#[cfg(not(windows))]
pub const SECRET_CONTENT_TYPE: &str = "text/plain";
pub const ACCOUNT_NAME_MAX_CHARS: usize = 200;

#[cfg(not(windows))]
const LEGACY_LABEL_PREFIX: &str = "OpenCode Go token slot ";
#[cfg(not(windows))]
const FALLBACK_NAME_PREFIX: &str = "Saved account ";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NameProblem {
    Blank,
    TooLong,
    Confusing,
}

impl std::fmt::Display for NameProblem {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            NameProblem::Blank => "Account name cannot be blank",
            NameProblem::TooLong => "Account name is too long",
            NameProblem::Confusing => "Account name contains confusing display characters",
        })
    }
}

impl std::error::Error for NameProblem {}

fn is_confusing_display_char(character: char) -> bool {
    character.is_control()
        || matches!(
            character as u32,
            0x00AD
                | 0x034F
                | 0x061C
                | 0x115F..=0x1160
                | 0x17B4..=0x17B5
                | 0x180E
                | 0x200B..=0x200F
                | 0x2028..=0x202E
                | 0x2060..=0x2064
                | 0x2066..=0x206F
                | 0x3164
                | 0xFE00..=0xFE0F
                | 0xFEFF
                | 0xFFA0
                | 0xFFF9..=0xFFFB
                | 0x1BCA0..=0x1BCA3
                | 0x1D173..=0x1D17A
                | 0xE0001
                | 0xE0020..=0xE007F
        )
}

pub fn normalize_account_name(name: &str) -> Result<String, NameProblem> {
    if name.chars().any(is_confusing_display_char) {
        return Err(NameProblem::Confusing);
    }
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return Err(NameProblem::Blank);
    }
    if trimmed.chars().count() > ACCOUNT_NAME_MAX_CHARS {
        return Err(NameProblem::TooLong);
    }
    Ok(trimmed.to_string())
}

#[cfg(not(windows))]
fn is_legacy_auto_label(slot: &str, label: &str) -> bool {
    label.trim().strip_prefix(LEGACY_LABEL_PREFIX) == Some(slot)
}

fn explicit_account_name(name: &str) -> Result<String, KeyringError> {
    normalize_account_name(name).map_err(|_| KeyringError::Failed)
}

#[cfg(not(windows))]
fn classify_label(slot: &str, label: &str) -> Option<String> {
    let trimmed = label.trim();
    if trimmed.is_empty() || is_legacy_auto_label(slot, trimmed) {
        return None;
    }
    normalize_account_name(trimmed).ok()
}

fn name_key(name: &str) -> String {
    name.trim().to_lowercase()
}

fn ensure_unique_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<(), KeyringError> {
    let mut seen = BTreeSet::new();
    names
        .into_iter()
        .find(|name| !seen.insert(name_key(name)))
        .map_or(Ok(()), |_| Err(KeyringError::Failed))
}

#[cfg(not(windows))]
pub fn account_attributes(slot: &str) -> Vec<(&'static str, &str)> {
    vec![
        (SCHEMA_ATTRIBUTE, SECRET_SCHEMA_NAME),
        (SLOT_ATTRIBUTE, slot),
    ]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyringError {
    Locked,
    Unavailable,
    Failed,
}

impl std::fmt::Display for KeyringError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        #[cfg(windows)]
        let message = match self {
            KeyringError::Locked => "Windows Credential Manager is locked",
            KeyringError::Unavailable => "Windows Credential Manager is unavailable",
            KeyringError::Failed => "The credential store operation failed",
        };
        #[cfg(not(windows))]
        let message = match self {
            KeyringError::Locked => "Secret Service keyring is locked",
            KeyringError::Unavailable => "Secret Service keyring is unavailable",
            KeyringError::Failed => "The keyring operation failed",
        };
        formatter.write_str(message)
    }
}

impl std::error::Error for KeyringError {}

pub struct StoredAccount {
    pub slot: String,
    pub name: String,
    pub raw_label: String,
    pub token: Zeroizing<String>,
}

#[cfg(not(windows))]
pub struct KeyringItem {
    pub label: String,
    pub attributes: Vec<(String, String)>,
    pub secret: Zeroizing<Vec<u8>>,
}

pub trait TokenStore {
    fn load_accounts(&mut self) -> Result<Vec<StoredAccount>, KeyringError>;

    fn create_account(&mut self, name: &str, token: &str) -> Result<String, KeyringError>;

    fn update_account_token(
        &mut self,
        slot: &str,
        expected_name: &str,
        expected_token: Option<&str>,
        token: &str,
    ) -> Result<(), KeyringError>;

    /// Rename an account without a stale-state check.
    ///
    /// Windows callers that hold a loaded snapshot must use
    /// `WindowsCredentialStore::rename_account_checked` instead.
    fn rename_account(&mut self, slot: &str, name: &str) -> Result<(), KeyringError>;
}

#[cfg(not(windows))]
pub trait KeyringBackend {
    fn store_secret(
        &mut self,
        label: &str,
        attributes: &[(&'static str, &str)],
        secret: &[u8],
        replace: bool,
    ) -> Result<(), KeyringError>;

    fn list_items(
        &mut self,
        attributes: &[(&'static str, &str)],
    ) -> Result<Vec<KeyringItem>, KeyringError>;

    fn set_label(
        &mut self,
        attributes: &[(&'static str, &str)],
        label: &str,
    ) -> Result<(), KeyringError>;
}

#[cfg(not(windows))]
pub struct SecretServiceStore<B: KeyringBackend = SystemKeyring> {
    backend: B,
}

#[cfg(not(windows))]
pub struct SystemKeyring;

#[cfg(not(windows))]
impl SecretServiceStore<SystemKeyring> {
    pub fn new() -> Self {
        Self {
            backend: SystemKeyring,
        }
    }
}

#[cfg(not(windows))]
impl Default for SecretServiceStore<SystemKeyring> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(not(windows))]
struct RawAccount {
    slot: String,
    name: String,
    explicit_name: Option<String>,
    raw_label: String,
    token: Zeroizing<String>,
}

#[cfg(not(windows))]
impl<B: KeyringBackend> SecretServiceStore<B> {
    pub fn with_backend(backend: B) -> Self {
        Self { backend }
    }

    fn assign_display_names(raw: &mut [RawAccount]) -> Result<(), KeyringError> {
        // `raw` is sorted by stable slot identity, so fallback numbering is
        // independent of keyring enumeration order and stays stable when
        // other records are renamed.
        let explicit_names: Vec<&str> = raw
            .iter()
            .filter_map(|account| account.explicit_name.as_deref())
            .collect();
        ensure_unique_names(explicit_names.iter().copied())?;
        let mut used: BTreeSet<String> = explicit_names.iter().map(|name| name_key(name)).collect();
        let mut names = Vec::with_capacity(raw.len());
        for (index, account) in raw.iter().enumerate() {
            if let Some(name) = &account.explicit_name {
                names.push(name.clone());
                continue;
            }
            let mut number = index + 1;
            loop {
                let candidate = format!("{FALLBACK_NAME_PREFIX}{number}");
                number += 1;
                if used.insert(name_key(&candidate)) {
                    names.push(candidate);
                    break;
                }
            }
        }
        ensure_unique_names(names.iter().map(String::as_str))?;
        for (account, name) in raw.iter_mut().zip(names) {
            account.name = name;
        }
        Ok(())
    }

    fn raw_accounts(&mut self) -> Result<Vec<RawAccount>, KeyringError> {
        let items = self
            .backend
            .list_items(&[(SCHEMA_ATTRIBUTE, SECRET_SCHEMA_NAME)])?;
        let mut raw = Vec::with_capacity(items.len());
        let mut seen_slots = BTreeSet::new();
        for item in items {
            let mut schema_seen = false;
            let mut slot_value: Option<String> = None;
            for (key, value) in &item.attributes {
                match key.as_str() {
                    SCHEMA_ATTRIBUTE => {
                        if schema_seen || value != SECRET_SCHEMA_NAME {
                            return Err(KeyringError::Failed);
                        }
                        schema_seen = true;
                    }
                    SLOT_ATTRIBUTE => {
                        if slot_value.is_some() {
                            return Err(KeyringError::Failed);
                        }
                        slot_value = Some(value.clone());
                    }
                    _ => {}
                }
            }
            if !schema_seen {
                return Err(KeyringError::Failed);
            }
            let slot = slot_value.ok_or(KeyringError::Failed)?;
            if slot.is_empty()
                || slot
                    .chars()
                    .any(|character| character.is_control() || character.is_whitespace())
            {
                return Err(KeyringError::Failed);
            }
            if !seen_slots.insert(slot.clone()) {
                return Err(KeyringError::Failed);
            }
            let text = std::str::from_utf8(&item.secret).map_err(|_| KeyringError::Failed)?;
            raw.push(RawAccount {
                slot: slot.clone(),
                name: String::new(),
                explicit_name: classify_label(&slot, &item.label),
                raw_label: item.label,
                token: Zeroizing::new(text.to_owned()),
            });
        }
        raw.sort_by(|left, right| left.slot.cmp(&right.slot));
        Self::assign_display_names(&mut raw)?;
        Ok(raw)
    }

    fn taken_names(raw: &[RawAccount], exclude_slot: Option<&str>) -> Vec<String> {
        raw.iter()
            .filter(|account| exclude_slot != Some(account.slot.as_str()))
            .map(|account| name_key(&account.name))
            .collect()
    }

    fn next_slot(existing: &[RawAccount]) -> String {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0);
        let pid = std::process::id();
        loop {
            let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = format!("u-{nanos:x}-{pid:x}-{counter:x}");
            if !existing.iter().any(|account| account.slot == candidate) {
                return candidate;
            }
        }
    }
}

#[cfg(not(windows))]
impl<B: KeyringBackend> TokenStore for SecretServiceStore<B> {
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
        let attributes = account_attributes(&slot);
        self.backend
            .store_secret(&normalized, &attributes, token.as_bytes(), false)?;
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
        let label = target.raw_label.clone();
        let attributes = account_attributes(slot);
        self.backend
            .store_secret(&label, &attributes, token.as_bytes(), true)
    }

    fn rename_account(&mut self, slot: &str, name: &str) -> Result<(), KeyringError> {
        let normalized = explicit_account_name(name)?;
        if is_legacy_auto_label(slot, &normalized) {
            return Err(KeyringError::Failed);
        }
        let raw = self.raw_accounts()?;
        if !raw.iter().any(|account| account.slot == slot) {
            return Err(KeyringError::Failed);
        }
        if Self::taken_names(&raw, Some(slot)).contains(&name_key(&normalized)) {
            return Err(KeyringError::Failed);
        }
        let attributes = account_attributes(slot);
        self.backend.set_label(&attributes, &normalized)
    }
}

#[cfg(not(windows))]
fn attribute_map<'a>(attributes: &[(&'static str, &'a str)]) -> HashMap<&'static str, &'a str> {
    attributes
        .iter()
        .map(|(key, value)| (*key, *value))
        .collect()
}

#[cfg(not(windows))]
fn classify(error: secret_service::Error) -> KeyringError {
    use secret_service::Error;
    match error {
        Error::Locked => KeyringError::Locked,
        Error::Unavailable | Error::NoResult => KeyringError::Unavailable,
        Error::Prompt | Error::PromptDisconnected | Error::Crypto(_) => KeyringError::Failed,
        Error::Zbus(_) | Error::ZbusFdo(_) => KeyringError::Unavailable,
        _ => KeyringError::Unavailable,
    }
}

#[cfg(not(windows))]
impl KeyringBackend for SystemKeyring {
    fn store_secret(
        &mut self,
        label: &str,
        attributes: &[(&'static str, &str)],
        secret: &[u8],
        replace: bool,
    ) -> Result<(), KeyringError> {
        let service = SecretService::connect(EncryptionType::Dh).map_err(classify)?;
        let collection = service.get_default_collection().map_err(classify)?;
        if collection.is_locked().map_err(classify)? {
            return Err(KeyringError::Locked);
        }
        let _item = collection
            .create_item(
                label,
                attribute_map(attributes),
                secret,
                replace,
                SECRET_CONTENT_TYPE,
            )
            .map_err(classify)?;
        Ok(())
    }

    fn list_items(
        &mut self,
        attributes: &[(&'static str, &str)],
    ) -> Result<Vec<KeyringItem>, KeyringError> {
        let service = SecretService::connect(EncryptionType::Dh).map_err(classify)?;
        let collection = service.get_default_collection().map_err(classify)?;
        if collection.is_locked().map_err(classify)? {
            return Err(KeyringError::Locked);
        }
        let items = collection
            .search_items(attribute_map(attributes))
            .map_err(classify)?;
        let mut found = Vec::with_capacity(items.len());
        for item in items {
            if item.is_locked().map_err(classify)? {
                return Err(KeyringError::Locked);
            }
            let label = item.get_label().map_err(classify)?;
            let attributes = item
                .get_attributes()
                .map_err(classify)?
                .into_iter()
                .collect::<Vec<_>>();
            let secret = Zeroizing::new(item.get_secret().map_err(classify)?);
            found.push(KeyringItem {
                label,
                attributes,
                secret,
            });
        }
        Ok(found)
    }

    fn set_label(
        &mut self,
        attributes: &[(&'static str, &str)],
        label: &str,
    ) -> Result<(), KeyringError> {
        let service = SecretService::connect(EncryptionType::Dh).map_err(classify)?;
        let collection = service.get_default_collection().map_err(classify)?;
        if collection.is_locked().map_err(classify)? {
            return Err(KeyringError::Locked);
        }
        let items = collection
            .search_items(attribute_map(attributes))
            .map_err(classify)?;
        if items.len() != 1 {
            return Err(KeyringError::Failed);
        }
        let item = &items[0];
        if item.is_locked().map_err(classify)? {
            return Err(KeyringError::Locked);
        }
        item.set_label(label).map_err(classify)
    }
}

#[cfg(windows)]
pub mod windows;
#[cfg(windows)]
pub use windows::{
    SystemCredentialBackend, WindowsCredentialBackend, WindowsCredentialRecord,
    WindowsCredentialStore, WINDOWS_ACCOUNT_COMMENT, WINDOWS_CREDENTIAL_PERSIST_LOCAL_MACHINE,
    WINDOWS_CREDENTIAL_TYPE_GENERIC, WINDOWS_ENUMERATION_FILTER, WINDOWS_TARGET_PREFIX,
};
