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

/// Whether AI clients may use one tool on an entry without a prompt.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AccessPolicy {
    #[default]
    Ask,
    Allow,
}

/// A tool that acts on one entry, and so has its own setting there.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tool {
    GetPassword,
    CopyPassword,
    RunWithSecret,
    UpdateEntry,
    DeleteEntry,
}

impl Tool {
    pub const ALL: [Self; 5] = [
        Self::GetPassword,
        Self::CopyPassword,
        Self::RunWithSecret,
        Self::UpdateEntry,
        Self::DeleteEntry,
    ];

    /// The name clients know the tool by.
    pub fn name(self) -> &'static str {
        match self {
            Self::GetPassword => "get_password",
            Self::CopyPassword => "copy_password",
            Self::RunWithSecret => "run_with_secret",
            Self::UpdateEntry => "update_entry",
            Self::DeleteEntry => "delete_entry",
        }
    }
}

/// An entry's setting for each [`Tool`]. The default asks for everything.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "StoredPermissions")]
pub struct Permissions {
    pub get_password: AccessPolicy,
    pub copy_password: AccessPolicy,
    pub run_with_secret: AccessPolicy,
    pub update_entry: AccessPolicy,
    pub delete_entry: AccessPolicy,
}

impl Permissions {
    pub fn get(&self, tool: Tool) -> AccessPolicy {
        match tool {
            Tool::GetPassword => self.get_password,
            Tool::CopyPassword => self.copy_password,
            Tool::RunWithSecret => self.run_with_secret,
            Tool::UpdateEntry => self.update_entry,
            Tool::DeleteEntry => self.delete_entry,
        }
    }

    pub fn set(&mut self, tool: Tool, policy: AccessPolicy) {
        *match tool {
            Tool::GetPassword => &mut self.get_password,
            Tool::CopyPassword => &mut self.copy_password,
            Tool::RunWithSecret => &mut self.run_with_secret,
            Tool::UpdateEntry => &mut self.update_entry,
            Tool::DeleteEntry => &mut self.delete_entry,
        } = policy;
    }

    /// The tools that need no prompt.
    pub fn allowed(self) -> impl Iterator<Item = Tool> {
        Tool::ALL
            .into_iter()
            .filter(move |tool| self.get(*tool) == AccessPolicy::Allow)
    }
}

/// What the single setting of earlier vaults meant: it covered reading and
/// copying only, so nothing else is allowed by it.
impl From<AccessPolicy> for Permissions {
    fn from(policy: AccessPolicy) -> Self {
        Self {
            get_password: policy,
            copy_password: policy,
            ..Self::default()
        }
    }
}

#[derive(Deserialize)]
#[serde(untagged)]
enum StoredPermissions {
    Single(AccessPolicy),
    PerTool {
        #[serde(default)]
        get_password: AccessPolicy,
        #[serde(default)]
        copy_password: AccessPolicy,
        #[serde(default)]
        run_with_secret: AccessPolicy,
        #[serde(default)]
        update_entry: AccessPolicy,
        #[serde(default)]
        delete_entry: AccessPolicy,
    },
}

impl From<StoredPermissions> for Permissions {
    fn from(stored: StoredPermissions) -> Self {
        match stored {
            StoredPermissions::Single(policy) => policy.into(),
            StoredPermissions::PerTool {
                get_password,
                copy_password,
                run_with_secret,
                update_entry,
                delete_entry,
            } => Self {
                get_password,
                copy_password,
                run_with_secret,
                update_entry,
                delete_entry,
            },
        }
    }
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
    pub access: Permissions,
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
    pub access: Permissions,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntrySummary {
    pub id: Uuid,
    pub title: String,
    pub username: String,
    pub urls: Vec<String>,
    pub tags: Vec<String>,
    pub access: Permissions,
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
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            auto_lock_minutes: 10,
            paired_browsers: Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(json: &str) -> Permissions {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn the_old_setting_covers_reading_and_copying_only() {
        let allow = read(r#""allow""#);
        assert_eq!(
            allow.allowed().collect::<Vec<_>>(),
            [Tool::GetPassword, Tool::CopyPassword]
        );
        assert_eq!(read(r#""ask""#), Permissions::default());
    }

    #[test]
    fn each_tool_is_stored_by_name() {
        for tool in Tool::ALL {
            let mut permissions = Permissions::default();
            permissions.set(tool, AccessPolicy::Allow);
            let json = serde_json::to_string(&permissions).unwrap();
            assert!(json.contains(&format!(r#""{}":"allow""#, tool.name())));
            assert_eq!(read(&json), permissions);
            assert_eq!(permissions.allowed().collect::<Vec<_>>(), [tool]);
        }
        assert_eq!(read("{}"), Permissions::default());
        assert!(serde_json::from_str::<Permissions>(r#""always""#).is_err());
    }
}
