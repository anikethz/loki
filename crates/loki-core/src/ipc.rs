//! Address of the local socket (a named pipe on Windows).

use std::io;

use interprocess::local_socket::{Name, Stream, prelude::*};

use crate::paths;

/// The socket address for the current data directory.
#[cfg(windows)]
pub fn socket_name() -> io::Result<Name<'static>> {
    use interprocess::local_socket::{GenericNamespaced, ToNsName};

    use sha2::{Digest, Sha256};

    let user = std::env::var("USERNAME").unwrap_or_default();
    let dir = paths::data_dir();
    let mut hash = Sha256::new();
    hash.update(user.as_bytes());
    hash.update([0]);
    hash.update(dir.to_string_lossy().to_lowercase().as_bytes());
    let id: String = hash.finalize()[..16]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    format!("loki-{id}").to_ns_name::<GenericNamespaced>()
}

/// The socket address for the current data directory.
///
/// The listener must create the directory with mode 0700.
#[cfg(unix)]
pub fn socket_name() -> io::Result<Name<'static>> {
    use interprocess::local_socket::{GenericFilePath, ToFsName};

    paths::data_dir()
        .join("loki.sock")
        .to_fs_name::<GenericFilePath>()
}

/// Connects to a running Loki app.
pub fn connect() -> io::Result<Stream> {
    Stream::connect(socket_name()?)
}
