//! Secret Service keyring store for named OpenCode Go token accounts.
//!
//! Legacy slots `A` and `B` remain discoverable with their original
//! attributes and labels. New accounts use a stable opaque `slot` attribute
//! and store the user-visible name in the item label only.

use crate::receiver::valid_token;
use secret_service::blocking::SecretService;
use secret_service::EncryptionType;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const SECRET_SCHEMA_NAME: &str = "org.opencode-go-switcher.tokens";
pub const SCHEMA_ATTRIBUTE: &str = "xdg:schema";
pub const SLOT_ATTRIBUTE: &str = "slot";
pub const SECRET_CONTENT_TYPE: &str = "text/plain";
pub const ACCOUNT_NAME_MAX_CHARS: usize = 200;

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

pub fn default_account_name(slot: &str) -> String {
    match slot {
        "A" => "Slot A".to_string(),
        "B" => "Slot B".to_string(),
        other => format!("Account {other}"),
    }
}

fn legacy_label(slot: &str) -> Option<&'static str> {
    match slot {
        "A" => Some("OpenCode Go token slot A"),
        "B" => Some("OpenCode Go token slot B"),
        _ => None,
    }
}

fn display_name_for(slot: &str, stored_label: &str) -> String {
    let trimmed = stored_label.trim();
    if trimmed.is_empty() || legacy_label(slot) == Some(trimmed) {
        return default_account_name(slot);
    }
    match normalize_account_name(trimmed) {
        Ok(name) => name,
        Err(_) => default_account_name(slot),
    }
}

fn name_key(name: &str) -> String {
    name.trim().to_lowercase()
}

fn ensure_unique_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Result<(), KeyringError> {
    let mut seen = BTreeMap::new();
    names
        .into_iter()
        .find(|name| seen.insert(name_key(name), ()).is_some())
        .map_or(Ok(()), |_| Err(KeyringError::Failed))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Slot {
    A,
    B,
}

impl Slot {
    pub const ALL: [Slot; 2] = [Slot::A, Slot::B];

    pub fn as_str(self) -> &'static str {
        match self {
            Slot::A => "A",
            Slot::B => "B",
        }
    }

    pub fn parse(value: &str) -> Option<Slot> {
        match value {
            "A" => Some(Slot::A),
            "B" => Some(Slot::B),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Slot::A => "OpenCode Go token slot A",
            Slot::B => "OpenCode Go token slot B",
        }
    }
}

pub type KeyringAttributes = Vec<(&'static str, &'static str)>;

pub fn slot_attributes(slot: Slot) -> KeyringAttributes {
    vec![
        (SCHEMA_ATTRIBUTE, SECRET_SCHEMA_NAME),
        (SLOT_ATTRIBUTE, slot.as_str()),
    ]
}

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
        formatter.write_str(match self {
            KeyringError::Locked => "Secret Service keyring is locked",
            KeyringError::Unavailable => "Secret Service keyring is unavailable",
            KeyringError::Failed => "The keyring operation failed",
        })
    }
}

impl std::error::Error for KeyringError {}

pub struct StoredAccount {
    pub slot: String,
    pub name: String,
    pub token: Option<Zeroizing<String>>,
}

pub struct KeyringItem {
    pub label: String,
    pub attributes: Vec<(String, String)>,
    pub secret: Zeroizing<Vec<u8>>,
}

pub trait TokenStore {
    fn load(&mut self, slot: Slot) -> Result<Option<Zeroizing<String>>, KeyringError>;
    fn save(&mut self, slot: Slot, token: &str) -> Result<(), KeyringError>;

    fn load_accounts(&mut self) -> Result<Vec<StoredAccount>, KeyringError> {
        let mut accounts = Vec::new();
        for slot in Slot::ALL {
            let token = self.load(slot)?;
            accounts.push(StoredAccount {
                slot: slot.as_str().to_string(),
                name: default_account_name(slot.as_str()),
                token,
            });
        }
        Ok(accounts)
    }

    fn create_account(&mut self, name: &str, token: &str) -> Result<String, KeyringError> {
        let _ = (name, token);
        Err(KeyringError::Failed)
    }

    fn update_account_token(
        &mut self,
        slot: &str,
        expected_name: &str,
        expected_token: Option<&str>,
        token: &str,
    ) -> Result<(), KeyringError> {
        let _ = (slot, expected_name, expected_token, token);
        Err(KeyringError::Failed)
    }

    fn rename_account(&mut self, slot: &str, name: &str) -> Result<(), KeyringError> {
        let _ = (slot, name);
        Err(KeyringError::Failed)
    }
}

pub trait KeyringBackend {
    fn find_secrets(
        &mut self,
        attributes: &[(&'static str, &str)],
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, KeyringError>;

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
    ) -> Result<Vec<KeyringItem>, KeyringError> {
        let _ = attributes;
        Ok(Vec::new())
    }

    fn set_label(
        &mut self,
        attributes: &[(&'static str, &str)],
        label: &str,
    ) -> Result<(), KeyringError> {
        let _ = (attributes, label);
        Err(KeyringError::Failed)
    }
}

pub struct SecretServiceStore<B: KeyringBackend = SystemKeyring> {
    backend: B,
}

pub struct SystemKeyring;

impl SecretServiceStore<SystemKeyring> {
    pub fn new() -> Self {
        Self {
            backend: SystemKeyring,
        }
    }
}

impl Default for SecretServiceStore<SystemKeyring> {
    fn default() -> Self {
        Self::new()
    }
}

impl<B: KeyringBackend> SecretServiceStore<B> {
    pub fn with_backend(backend: B) -> Self {
        Self { backend }
    }

    fn sorted_slot(slot: &str) -> (u8, &str) {
        match slot {
            "A" => (0, slot),
            "B" => (1, slot),
            _ => (2, slot),
        }
    }

    fn raw_accounts(&mut self) -> Result<Vec<RawAccount>, KeyringError> {
        let items = self
            .backend
            .list_items(&[(SCHEMA_ATTRIBUTE, SECRET_SCHEMA_NAME)])?;
        let mut raw = Vec::with_capacity(items.len());
        let mut seen_slots = BTreeMap::new();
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
            if seen_slots.insert(slot.clone(), ()).is_some() {
                return Err(KeyringError::Failed);
            }
            let text = std::str::from_utf8(&item.secret).map_err(|_| KeyringError::Failed)?;
            let name = display_name_for(&slot, &item.label);
            raw.push(RawAccount {
                slot,
                name,
                raw_label: item.label,
                token: Zeroizing::new(text.to_owned()),
            });
        }
        ensure_unique_names(raw.iter().map(|account| account.name.as_str()))?;
        raw.sort_by(|left, right| {
            Self::sorted_slot(&left.slot).cmp(&Self::sorted_slot(&right.slot))
        });
        Ok(raw)
    }

    fn taken_names(raw: &[RawAccount], exclude_slot: Option<&str>) -> Vec<String> {
        let mut names = Vec::new();
        for account in raw {
            if exclude_slot == Some(account.slot.as_str()) {
                continue;
            }
            names.push(name_key(&account.name));
        }
        for missing in ["A", "B"] {
            if exclude_slot == Some(missing) {
                continue;
            }
            if !raw.iter().any(|account| account.slot == missing) {
                names.push(name_key(&default_account_name(missing)));
            }
        }
        names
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

struct RawAccount {
    slot: String,
    name: String,
    raw_label: String,
    token: Zeroizing<String>,
}

impl<B: KeyringBackend> TokenStore for SecretServiceStore<B> {
    fn load(&mut self, slot: Slot) -> Result<Option<Zeroizing<String>>, KeyringError> {
        let attributes = slot_attributes(slot);
        let mut matches = self.backend.find_secrets(&attributes)?;
        if matches.len() > 1 {
            return Err(KeyringError::Failed);
        }
        let Some(bytes) = matches.pop() else {
            return Ok(None);
        };
        let text = std::str::from_utf8(&bytes).map_err(|_| KeyringError::Failed)?;
        Ok(Some(Zeroizing::new(text.to_owned())))
    }

    fn save(&mut self, slot: Slot, token: &str) -> Result<(), KeyringError> {
        if !valid_token(token) {
            return Err(KeyringError::Failed);
        }
        let attributes = slot_attributes(slot);
        let matches = self.backend.find_secrets(&attributes)?;
        if matches.len() > 1 {
            return Err(KeyringError::Failed);
        }
        drop(matches);
        self.backend
            .store_secret(slot.label(), &attributes, token.as_bytes(), true)
    }

    fn load_accounts(&mut self) -> Result<Vec<StoredAccount>, KeyringError> {
        let raw = self.raw_accounts()?;
        let mut accounts: Vec<StoredAccount> = raw
            .into_iter()
            .map(|account| StoredAccount {
                slot: account.slot,
                name: account.name,
                token: Some(account.token),
            })
            .collect();
        for slot in Slot::ALL {
            let id = slot.as_str();
            if !accounts.iter().any(|account| account.slot == id) {
                accounts.push(StoredAccount {
                    slot: id.to_string(),
                    name: default_account_name(id),
                    token: None,
                });
            }
        }
        ensure_unique_names(accounts.iter().map(|account| account.name.as_str()))?;
        accounts.sort_by(|left, right| {
            Self::sorted_slot(&left.slot).cmp(&Self::sorted_slot(&right.slot))
        });
        Ok(accounts)
    }

    fn create_account(&mut self, name: &str, token: &str) -> Result<String, KeyringError> {
        let normalized = normalize_account_name(name).map_err(|_| KeyringError::Failed)?;
        if !valid_token(token) {
            return Err(KeyringError::Failed);
        }
        let raw = self.raw_accounts()?;
        let candidate_key = name_key(&normalized);
        if Self::taken_names(&raw, None).contains(&candidate_key) {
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
        let normalized = normalize_account_name(name).map_err(|_| KeyringError::Failed)?;
        let effective_name = display_name_for(slot, &normalized);
        if effective_name != normalized {
            return Err(KeyringError::Failed);
        }
        let raw = self.raw_accounts()?;
        if !raw.iter().any(|account| account.slot == slot) {
            return Err(KeyringError::Failed);
        }
        if Self::taken_names(&raw, Some(slot)).contains(&name_key(&effective_name)) {
            return Err(KeyringError::Failed);
        }
        let attributes = account_attributes(slot);
        self.backend.set_label(&attributes, &normalized)
    }
}

fn attribute_map<'a>(attributes: &[(&'static str, &'a str)]) -> HashMap<&'static str, &'a str> {
    attributes
        .iter()
        .map(|(key, value)| (*key, *value))
        .collect()
}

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

impl KeyringBackend for SystemKeyring {
    fn find_secrets(
        &mut self,
        attributes: &[(&'static str, &str)],
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, KeyringError> {
        let service = SecretService::connect(EncryptionType::Dh).map_err(classify)?;
        let collection = service.get_default_collection().map_err(classify)?;
        if collection.is_locked().map_err(classify)? {
            return Err(KeyringError::Locked);
        }
        let items = collection
            .search_items(attribute_map(attributes))
            .map_err(classify)?;
        let mut secrets = Vec::with_capacity(items.len());
        for item in items {
            if item.is_locked().map_err(classify)? {
                return Err(KeyringError::Locked);
            }
            secrets.push(Zeroizing::new(item.get_secret().map_err(classify)?));
        }
        Ok(secrets)
    }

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
