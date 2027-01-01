//! When the user must approve before a password is used.

use crate::model::AccessPolicy;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretUse {
    /// Return the password to the client.
    Reveal,
    /// Put the password on the clipboard.
    Copy,
    /// Pass the password to a program.
    Run,
}

pub fn needs_approval(usage: SecretUse, access: AccessPolicy) -> bool {
    match usage {
        SecretUse::Run => true,
        SecretUse::Reveal | SecretUse::Copy => access == AccessPolicy::Ask,
    }
}
