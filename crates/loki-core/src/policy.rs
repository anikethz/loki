//! When the user must approve before a tool acts on an entry.

use crate::model::{AccessPolicy, Permissions, Tool};

pub fn needs_approval(tool: Tool, permissions: Permissions) -> bool {
    permissions.get(tool) == AccessPolicy::Ask
}
