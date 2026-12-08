//! `hxd role`: the operator's roles (`docs/roles.md` §13), against the
//! roles file directly, so it works with the server down, or, once a
//! start has imported them, against the core file (`crate::admin`). A running
//! server reads the file again on SIGHUP, with the accounts, and every
//! session is told what its account now resolves to.

use hxd_auth_file::roles::{self, role_table, roles_table, valid_name};
use hxd_auth_file::{edit_listed, named_bit, Roles, EVERYONE};
use hxd_core::access::{self, AccessBits};
use hxd_core::AccountAdmin;

use crate::accounts::{backend, parse_change};
use crate::admin::Op;
use crate::Config;

fn load(config: &Config) -> Result<Roles, String> {
    hxd_auth_file::roles::load(&config.roles.file)
}

/// Turn each `key=on|off` of `changes` in role `name`'s `table` (`access`
/// or `extra`) on or off. Off removes the key: a role only grants.
fn set_keys(
    config: &Config,
    name: &str,
    table: &str,
    changes: &[String],
    check: impl Fn(&str) -> Result<(), String>,
) -> Result<String, String> {
    let changes = changes
        .iter()
        .map(|c| parse_change(c).and_then(|(key, on)| check(key).map(|()| (key, on))))
        .collect::<Result<Vec<_>, String>>()?;
    roles::edit(&config.roles.file, |doc| {
        let role = role_table(doc, name)?;
        let keys = role
            .entry(table)
            .or_insert(toml_edit::value(toml_edit::InlineTable::new()))
            .as_table_like_mut()
            .ok_or_else(|| format!("{table} is not a table"))?;
        for (key, on) in &changes {
            if *on {
                keys.insert(key, toml_edit::value(true));
            } else {
                keys.remove(key);
            }
        }
        if keys.is_empty() {
            role.remove(table);
        }
        Ok(())
    })?;
    describe(config, name)
}

/// Role `name` and who holds it, as [`crate::accounts::readers`] reads
/// them.
fn describe(config: &Config, name: &str) -> Result<String, String> {
    describe_in(&*crate::accounts::readers(config)?.1, name)
}

/// Role `name` and who holds it, as `admin` has them.
fn describe_in(admin: &dyn AccountAdmin, name: &str) -> Result<String, String> {
    let role = (admin.roles().into_iter())
        .find(|r| r.name == name)
        .ok_or_else(|| format!("there is no role {name:?}"))?;
    // A read, unlike a write's answer, fails whole when its holders do.
    let holders = match role.name == EVERYONE {
        true => Vec::new(),
        false => admin.list_accounts().map_err(|e| e.to_string())?,
    };
    Ok(describe_with(&role, Ok(holders)))
}

/// `role` as written, and who holds it as `admin` reads now; holders that
/// cannot be read are said to be so rather than failing a write made.
pub(crate) fn describe_view(admin: &dyn AccountAdmin, role: &hxd_core::RoleView) -> String {
    let holders = match role.name == EVERYONE {
        true => Ok(Vec::new()),
        false => admin.list_accounts(),
    };
    describe_with(role, holders)
}

/// `role`, and who holds it among `accounts`, read once.
fn describe_with(
    role: &hxd_core::RoleView,
    accounts: Result<Vec<hxd_core::Account>, hxd_core::AdminError>,
) -> String {
    let (names, raw) = access::names_of(role.access);
    let mut out = format!("{}\n  title: {}\n", role.name, role.title);
    if let Some(color) = role.color {
        out += &format!("  color: 0x{color:06x}\n");
    }
    out += &format!(
        "  position: {}\n  mentionable: {}\n  access: {}\n",
        role.position,
        role.mentionable,
        names.join(" ")
    );
    if !raw.is_empty() {
        out += &format!("  raw_bits: {raw:?}\n");
    }
    out += &format!("  extra: {}\n", role.extra.join(" "));
    if role.name == EVERYONE {
        out += "  held by: every account";
    } else {
        match accounts {
            Ok(all) => {
                let holders: Vec<String> = (all.into_iter())
                    .filter(|a| a.roles.contains(&role.name))
                    .map(|a| a.login)
                    .collect();
                out += &format!("  held by: {}", holders.join(" "));
            }
            Err(e) => out += &format!("  held by: not read ({e})"),
        }
    }
    out
}

/// `hxd role list`: highest position first, as clients order them.
pub fn list(config: &Config) -> Result<String, String> {
    let (_, admin, _) = crate::accounts::readers(config)?;
    let mut all = admin.roles();
    all.sort_by(|a, b| b.position.cmp(&a.position).then(a.name.cmp(&b.name)));
    Ok(all
        .iter()
        .map(|r| format!("{:<30} {:<31} {}", r.name, r.title, r.position))
        .collect::<Vec<_>>()
        .join("\n"))
}

/// `hxd role show <name>`.
pub fn show(config: &Config, name: &str) -> Result<String, String> {
    describe(config, name)
}

/// A color as `0xRRGGBB` or `#RRGGBB`.
fn parse_color(text: &str) -> Result<u32, String> {
    let hex = text
        .strip_prefix("0x")
        .or_else(|| text.strip_prefix('#'))
        .unwrap_or(text);
    (hex.len() == 6)
        .then(|| u32::from_str_radix(hex, 16).ok())
        .flatten()
        .ok_or_else(|| format!("{text:?} is not a color: 0xRRGGBB"))
}

/// What a new role `name` is given, checked: its color, and the bits
/// its `access` list names.
pub(crate) fn checked_new(
    name: &str,
    color: Option<&str>,
    access: Option<&str>,
) -> Result<(Option<u32>, AccessBits), String> {
    if name == EVERYONE {
        return Err(format!(
            "{EVERYONE} always exists; give it access with `hxd role access {EVERYONE} KEY=on`"
        ));
    }
    if !valid_name(name) {
        return Err(format!(
            "{name:?} is not a role name: 1 to 30 lowercase letters, digits, - and _, \
             starting with a letter or digit"
        ));
    }
    let color = color.map(parse_color).transpose()?;
    let keys = (access.unwrap_or("").split(',').map(str::trim))
        .filter(|k| !k.is_empty())
        .try_fold(AccessBits::empty(), |a, key| {
            named_bit(key)
                .map(|b| a.with(b))
                .ok_or_else(|| format!("no access key {key:?}"))
        })?;
    Ok((color, keys))
}

/// `hxd role add <name> [--title T] [--color 0xRRGGBB] [--position N]
/// [--access KEY,…]`.
pub fn add(
    config: &Config,
    name: &str,
    title: Option<&str>,
    color: Option<&str>,
    position: Option<i64>,
    access: Option<&str>,
) -> Result<String, String> {
    if crate::accounts::in_store(config)? {
        return crate::admin::request(
            config,
            Op::RoleAdd {
                name: name.into(),
                title: title.map(Into::into),
                color: color.map(Into::into),
                position,
                access: access.map(Into::into),
            },
        );
    }
    let (color, _) = checked_new(name, color, access)?;
    let keys: Vec<&str> = (access.unwrap_or("").split(',').map(str::trim))
        .filter(|k| !k.is_empty())
        .collect();
    roles::edit(&config.roles.file, |doc| {
        let table = roles_table(doc)?;
        if table.contains_key(name) {
            return Err(format!("there is a role {name:?} already"));
        }
        let mut role = toml_edit::Table::new();
        if let Some(title) = title {
            role["title"] = toml_edit::value(title);
        }
        if let Some(color) = color {
            let hex: toml_edit::Value = format!("0x{color:06x}")
                .parse()
                .map_err(|e| format!("{e}"))?;
            role["color"] = toml_edit::value(hex);
        }
        if let Some(position) = position {
            role["position"] = toml_edit::value(position);
        }
        if !keys.is_empty() {
            let mut grants = toml_edit::InlineTable::new();
            for key in &keys {
                grants.insert(*key, true.into());
            }
            role["access"] = toml_edit::value(grants);
        }
        table.insert(name, toml_edit::Item::Table(role));
        Ok(())
    })?;
    describe(config, name)
}

/// `hxd role access <name> KEY=on|off…`.
pub fn set_access(config: &Config, name: &str, changes: &[String]) -> Result<String, String> {
    if crate::accounts::in_store(config)? {
        let (name, changes) = (name.into(), changes.to_vec());
        return crate::admin::request(config, Op::RoleAccess { name, changes });
    }
    set_keys(config, name, "access", changes, |key| {
        named_bit(key)
            .map(|_| ())
            .ok_or_else(|| format!("no access key {key:?}"))
    })
}

/// `hxd role extra <name> KEY=on|off…`: only the keys a role may grant.
pub fn set_extra(config: &Config, name: &str, changes: &[String]) -> Result<String, String> {
    if crate::accounts::in_store(config)? {
        let (name, changes) = (name.into(), changes.to_vec());
        return crate::admin::request(config, Op::RoleExtra { name, changes });
    }
    set_keys(config, name, "extra", changes, extra_key)
}

/// Refuse an `[extra]` key no role may grant.
pub(crate) fn extra_key(key: &str) -> Result<(), String> {
    match roles::EXTRA_KEYS.contains(&key) {
        true => Ok(()),
        false => Err(format!(
            "a role grants only the [extra] keys {}",
            roles::EXTRA_KEYS.join(", ")
        )),
    }
}

/// Refuse a role that may not be removed: `everyone`, and one a room's
/// gate names, since removing a gate's last entry would open what it
/// gated, so the gate is changed on purpose first (docs/roles.md §5).
pub(crate) fn removable(config: &Config, name: &str) -> Result<(), String> {
    if name == EVERYONE {
        return Err(format!("{EVERYONE} cannot be removed; it is every account"));
    }
    let gate = format!("@{name}");
    let rooms = crate::rooms::FileRooms::new(&config.rooms.file);
    let rooms = hxd_core::RoomStore::load(&rooms).map_err(|e| e.to_string())?;
    match (rooms.rooms.iter())
        .find(|r| !r.deleted && r.read.iter().chain(&r.post).any(|g| *g == gate))
    {
        Some(room) => Err(format!(
            "#{} names {gate}; change its gate with `hxd room edit` first",
            room.name
        )),
        None => Ok(()),
    }
}

/// `hxd role rm <name>`: taken out of every account file listing it
/// first, so that a removal cut short can be run again.
pub fn remove(config: &Config, name: &str) -> Result<String, String> {
    if crate::accounts::in_store(config)? {
        return crate::admin::request(config, Op::RoleRm { name: name.into() });
    }
    if load(config)?.get(name).is_none() {
        return Err(format!("there is no role {name:?}"));
    }
    removable(config, name)?;
    let auth = backend(config)?;
    let mut held = 0;
    for login in auth.logins() {
        let account = match auth.read_account(&login) {
            Ok(account) => account,
            Err(hxd_core::AdminError::NoSuchAccount) => continue,
            // Said, so a file that cannot be read is not left holding the
            // name unnoticed.
            Err(e) => {
                tracing::warn!("{login}.toml: {e}; not read, so not checked for {name}");
                continue;
            }
        };
        if account.roles.iter().any(|n| n == name) {
            auth.edit_account(&account.login, |doc| {
                edit_listed(doc, |listed| listed.retain(|n| n != name));
                Ok(())
            })
            .map_err(|e| format!("{}: {e}", account.login))?;
            held += 1;
        }
    }
    roles::edit(&config.roles.file, |doc| {
        roles_table(doc)?.remove(name);
        Ok(())
    })?;
    Ok(format!(
        "deleted role {name}; {held} accounts listed it and no longer do"
    ))
}

/// A `roles_changed` held back so as not to follow another too closely
/// goes once it may (`hxd_core::admin::ROLES_CHANGED_EVERY`).
pub async fn roles_flusher(core: std::sync::Arc<hxd_core::Core>) {
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tick.tick().await;
        core.flush_roles_changed();
    }
}
