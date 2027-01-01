//! Roles: grants shared by name (`docs/roles.md` §2), read from one
//! file, `[roles] file`.
//!
//! ```toml
//! [role.everyone]
//! access = { read_news = true }
//!
//! [role.moderators]
//! title = "Moderators"
//! color = 0x2e8b57
//! position = 20
//! mentionable = true
//! access = { disconnect_users = true, get_user_info = true }
//! extra = { moderate = true }
//! ```

pub use hxd_core::account::resolve::{valid_name, Role, Roles, EXTRA_KEYS};

pub use crate::codec::{load_roles as load, parse_roles as parse};

/// The role every account holds, the guest included. It always exists,
/// granting nothing until the file says otherwise.
pub use hxd_core::admin::EVERYONE;
