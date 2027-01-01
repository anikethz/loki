//! Messages between the bridge and the app, and their framing.
//!
//! Each message is a little-endian `u32` length followed by JSON, which is also
//! the browser native messaging format. A connection starts with
//! [`Request::Hello`]; each later request gets exactly one [`Response`].
//!
//! Nothing here can approve a prompt, unlock the vault or change a setting.

use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::{
    generator::GeneratorOptions,
    model::{EntrySummary, Secret},
};

pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientKind {
    Mcp,
    Browser,
    /// A second copy of the app asking the first to show its window.
    App,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    Hello {
        client: ClientKind,
        /// Self-reported and unverifiable; shown in prompts.
        name: String,
    },
    Status,
    ShowWindow,
    Search {
        query: String,
    },
    GetEntry {
        id: Uuid,
    },
    GetPassword {
        id: Uuid,
    },
    CopyPassword {
        id: Uuid,
    },
    RunWithSecret {
        id: Uuid,
        program: String,
        args: Vec<String>,
        cwd: String,
    },
    CreateEntry(CreateFields),
    UpdateEntry(UpdateFields),
    DeleteEntry {
        id: Uuid,
    },
    /// Asks the user to approve this browser; answered with a token.
    BrowserPair {
        name: String,
        /// The one-time code shown in the app's Settings.
        #[serde(default)]
        code: String,
    },
    BrowserLogins {
        token: Secret,
        url: String,
    },
    BrowserFill {
        token: Secret,
        id: Uuid,
        url: String,
    },
    /// Whether a login typed on `url` is worth asking the user to save.
    BrowserCheck {
        token: Secret,
        url: String,
        #[serde(default)]
        username: String,
        password: Secret,
    },
    /// A login the user chose to save in the extension. The app does not ask.
    BrowserSave {
        token: Secret,
        url: String,
        #[serde(default)]
        username: String,
        password: Secret,
        /// The entry whose password to replace; `None` adds a new entry.
        #[serde(default)]
        update: Option<Uuid>,
    },
}

/// A new entry. It has no access setting: it is always created as `Ask`.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateFields {
    pub title: String,
    #[serde(default)]
    pub username: String,
    /// Exactly one of `password` and `generate` must be set.
    #[serde(default)]
    pub password: Option<Secret>,
    #[serde(default)]
    pub generate: Option<GeneratorOptions>,
    #[serde(default)]
    pub urls: Vec<String>,
    #[serde(default)]
    pub notes: String,
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Changes to an entry; `None` keeps the current value.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdateFields {
    pub id: Uuid,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub username: Option<String>,
    /// At most one of `password` and `generate` may be set.
    #[serde(default)]
    pub password: Option<Secret>,
    #[serde(default)]
    pub generate: Option<GeneratorOptions>,
    #[serde(default)]
    pub urls: Option<Vec<String>>,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Ok,
    Status {
        locked: bool,
        vault_exists: bool,
        /// `None` while locked.
        entry_count: Option<usize>,
    },
    Entries {
        entries: Vec<EntrySummary>,
    },
    Entry {
        entry: EntrySummary,
    },
    Password {
        password: Secret,
    },
    Created {
        id: Uuid,
    },
    RunResult(RunOutput),
    SaveState {
        /// False if this login is already saved.
        save: bool,
        /// The entries it could replace.
        existing: Vec<EntrySummary>,
    },
    Paired {
        token: Secret,
    },
    Fill {
        username: String,
        password: Secret,
    },
    Error {
        code: ErrorCode,
        message: String,
    },
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RunOutput {
    /// `None` if the program was killed.
    pub exit_code: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    pub truncated: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Locked,
    Denied,
    TimedOut,
    NotFound,
    NotPaired,
    Invalid,
    ChangedOnDisk,
    Internal,
}

pub fn write_message<T: Serialize>(writer: &mut impl Write, message: &T) -> io::Result<()> {
    let body = Zeroizing::new(serde_json::to_vec(message)?);
    if body.len() > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "message too large",
        ));
    }
    writer.write_all(&(body.len() as u32).to_le_bytes())?;
    writer.write_all(&body)?;
    writer.flush()
}

/// Returns `Ok(None)` when the other side closed the connection between messages.
pub fn read_message<T: DeserializeOwned>(reader: &mut impl Read) -> io::Result<Option<T>> {
    let mut length = [0u8; 4];
    let mut read = 0;
    while read < length.len() {
        match reader.read(&mut length[read..]) {
            Ok(0) if read == 0 => return Ok(None),
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => read += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    let length = u32::from_le_bytes(length) as usize;
    if length > MAX_MESSAGE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "message too large",
        ));
    }
    let mut body = Zeroizing::new(vec![0u8; length]);
    reader.read_exact(&mut body)?;
    Ok(Some(serde_json::from_slice(&body)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn framing_round_trips() {
        let mut buffer = Vec::new();
        write_message(&mut buffer, &Request::Status).unwrap();
        let mut reader = buffer.as_slice();
        assert!(matches!(
            read_message::<Request>(&mut reader).unwrap(),
            Some(Request::Status)
        ));
        assert!(read_message::<Request>(&mut reader).unwrap().is_none());
    }

    #[test]
    fn update_and_create_reject_the_access_setting() {
        let update = r#"{"type":"update_entry","id":"00000000-0000-0000-0000-000000000000","access":"allow"}"#;
        assert!(serde_json::from_str::<Request>(update).is_err());
        let create = r#"{"type":"create_entry","title":"t","access":"allow"}"#;
        assert!(serde_json::from_str::<Request>(create).is_err());
    }
}
