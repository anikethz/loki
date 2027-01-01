//! Data types stored in the vault.

use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// A string that is wiped on drop and never printed by `Debug`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
#[serde(transparent)]
pub struct Secret(String);

impl Secret {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// Whether AI clients may read an entry's password without a prompt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessPolicy {
    #[default]
    Ask,
    Allow,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    pub id: Uuid,
    pub title: String,
    pub username: String,
    pub password: Secret,
    pub urls: Vec<String>,
    pub notes: String,
    pub tags: Vec<String>,
    pub access: AccessPolicy,
    /// Seconds since the Unix epoch.
    pub created_at: u64,
    pub updated_at: u64,
}

impl Entry {
    /// The parts of an entry that are safe to show without approval.
    pub fn summary(&self) -> EntrySummary {
        EntrySummary {
            id: self.id,
            title: self.title.clone(),
            username: self.username.clone(),
            urls: self.urls.clone(),
            tags: self.tags.clone(),
            access: self.access,
        }
    }
}

/// The editable fields of an entry.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct EntryDraft {
    pub title: String,
    pub username: String,
    pub password: Secret,
    pub urls: Vec<String>,
    pub notes: String,
    pub tags: Vec<String>,
    pub access: AccessPolicy,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntrySummary {
    pub id: Uuid,
    pub title: String,
    pub username: String,
    pub urls: Vec<String>,
    pub tags: Vec<String>,
    pub access: AccessPolicy,
}

/// A browser extension the user has approved for autofill.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PairedBrowser {
    pub id: Uuid,
    pub name: String,
    /// SHA-256 of the pairing token. The token itself is held only by the extension.
    pub token_sha256: [u8; 32],
    pub created_at: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub auto_lock_minutes: u32,
    pub paired_browsers: Vec<PairedBrowser>,
    /// Hosts for which the browser is never offered "Save this password?".
    pub never_save_hosts: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: 10,
            paired_browsers: Vec::new(),
            never_save_hosts: Vec::new(),
        }
    }
}
