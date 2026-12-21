//! Secret Service keyring store for the two OpenCode Go token slots.

use crate::receiver::valid_token;
use secret_service::blocking::SecretService;
use secret_service::EncryptionType;
use std::collections::HashMap;
use zeroize::Zeroizing;

pub const SECRET_SCHEMA_NAME: &str = "org.opencode-go-switcher.tokens";
pub const SCHEMA_ATTRIBUTE: &str = "xdg:schema";
pub const SLOT_ATTRIBUTE: &str = "slot";
pub const SECRET_CONTENT_TYPE: &str = "text/plain";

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

pub trait TokenStore {
    fn load(&mut self, slot: Slot) -> Result<Option<Zeroizing<String>>, KeyringError>;
    fn save(&mut self, slot: Slot, token: &str) -> Result<(), KeyringError>;
}

pub trait KeyringBackend {
    fn find_secrets(
        &mut self,
        attributes: &[(&'static str, &'static str)],
    ) -> Result<Vec<Zeroizing<Vec<u8>>>, KeyringError>;

    fn store_secret(
        &mut self,
        label: &str,
        attributes: &[(&'static str, &'static str)],
        secret: &[u8],
        replace: bool,
    ) -> Result<(), KeyringError>;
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
}

fn attribute_map(
    attributes: &[(&'static str, &'static str)],
) -> HashMap<&'static str, &'static str> {
    attributes.iter().copied().collect()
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
        attributes: &[(&'static str, &'static str)],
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
        attributes: &[(&'static str, &'static str)],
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
}
