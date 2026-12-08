//! What an account's record resolves to (`docs/roles.md` §3), and the
//! arithmetic of an administrator's save (`docs/roles.md` §6.1): pure
//! functions over an account's row and the roles, the one place either
//! happens, whichever backend holds the row
//! (`docs/proposals/account-store.md` §5.2).

use std::collections::BTreeMap;

use super::{
    Account, AccountConfig, AdminError, Extras, IdentityLink, RoleChange, RoleEdit, FIELD_MAX_CHARS,
};
use crate::access::{self, bit, AccessBits};
use crate::admin::EVERYONE;

/// An account as its record says it, but its password and its link,
/// which are written apart (§5.4): what resolution starts from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AccountRow {
    pub login: String,
    /// `None`: the login.
    pub name: Option<String>,
    pub bot: bool,
    /// `None`: true.
    pub identity_login: Option<bool>,
    /// `None`: true.
    pub allow_self_link: Option<bool>,
    /// `None`: false.
    pub reserve_name: Option<bool>,
    pub pronouns: Option<String>,
    /// Each bit the account's own record names, granted or withheld,
    /// whatever its roles do.
    pub access: BTreeMap<u8, bool>,
    /// Each `[extra]` key the record names ([`ACCOUNT_EXTRA_KEYS`]).
    pub extra: BTreeMap<String, bool>,
    /// The roles it lists, in its order.
    pub roles: Vec<String>,
}

/// The `[extra]` keys an account's record may name: one per
/// [`Extras`] field, and `personal`.
pub const ACCOUNT_EXTRA_KEYS: &[&str] = &[
    "can_detach",
    "set_subject",
    "inbox",
    "file_list",
    "file_getinfo",
    "attach_news",
    "set_avatar",
    "pronouns",
    "moderate",
    "can_spam",
    "manage_roles",
    "manage_rooms",
    "personal",
];

/// One role, as its record defines it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub name: String,
    /// What clients show; the name unless the record gives one.
    pub title: String,
    /// `0xRRGGBB`.
    pub color: Option<u32>,
    /// Display order, and nothing else: not authority.
    pub position: i64,
    pub mentionable: bool,
    /// The bits it grants.
    pub access: AccessBits,
    /// The `[extra]` keys it grants.
    pub extra: Extras<bool>,
}

impl Role {
    /// A role granting nothing, titled with its name.
    pub fn empty(name: &str) -> Role {
        Role {
            name: name.to_owned(),
            title: name.to_owned(),
            color: None,
            position: 0,
            mentionable: false,
            access: AccessBits::empty(),
            extra: Extras::default(),
        }
    }

    /// The `[extra]` keys it grants, by name.
    pub fn extra_names(&self) -> Vec<&'static str> {
        let mut x = self.extra;
        EXTRA_KEYS
            .iter()
            .filter(|key| extra_slot(&mut x, key).is_some_and(|on| *on))
            .copied()
            .collect()
    }

    /// As an administrator lists it.
    pub fn view(&self) -> super::RoleView {
        super::RoleView {
            name: self.name.clone(),
            title: self.title.clone(),
            color: self.color,
            position: self.position,
            mentionable: self.mentionable,
            access: self.access,
            extra: self.extra_names(),
        }
    }
}

/// Every role, and `everyone` whether it was defined or not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roles(BTreeMap<String, Role>);

impl Default for Roles {
    /// No roles: `everyone`, granting nothing.
    fn default() -> Self {
        Roles(BTreeMap::from([(
            EVERYONE.to_owned(),
            Role::empty(EVERYONE),
        )]))
    }
}

impl FromIterator<Role> for Roles {
    fn from_iter<I: IntoIterator<Item = Role>>(iter: I) -> Self {
        let mut roles = Roles::default();
        for role in iter {
            roles.0.insert(role.name.clone(), role);
        }
        roles
    }
}

impl Roles {
    pub fn get(&self, name: &str) -> Option<&Role> {
        self.0.get(name)
    }

    /// Every role, by name.
    pub fn iter(&self) -> impl Iterator<Item = &Role> {
        self.0.values()
    }

    /// The bits `everyone` and the roles of `listed` grant together.
    pub fn granted(&self, listed: &[String]) -> AccessBits {
        self.held(listed).fold(AccessBits::empty(), |a, role| {
            AccessBits::from_raw(a.raw() | role.access.raw())
        })
    }

    /// `everyone`, and each role of `listed` that exists.
    pub fn held<'a>(&'a self, listed: &'a [String]) -> impl Iterator<Item = &'a Role> {
        std::iter::once(EVERYONE)
            .chain(listed.iter().map(String::as_str))
            .filter_map(|name| self.get(name))
    }
}

/// Is `name` a role's name: 1 to 30 lowercase ASCII letters, digits, `-`
/// and `_`, starting with a letter or digit? Thirty, so that `@name` fits
/// a classic login's 31; never a leading `-`, which a command line would
/// read as taking a role away.
pub fn valid_name(name: &str) -> bool {
    (1..=30).contains(&name.len())
        && name
            .bytes()
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

/// The `[extra]` keys a role may grant (`docs/roles.md` §5): those
/// `hxd_core::admin` compares when it decides who may change whom, so an
/// administrator cannot hand out through a role what it may not itself
/// do. Never the keys that say an account is one person.
pub const EXTRA_KEYS: &[&str] = &[
    "set_subject",
    "file_list",
    "file_getinfo",
    "attach_news",
    "moderate",
    "can_spam",
    "manage_roles",
    "manage_rooms",
];

/// The slot of `x` a role's `[extra]` key names.
pub fn extra_slot<'a>(x: &'a mut Extras<bool>, key: &str) -> Option<&'a mut bool> {
    Some(match key {
        "set_subject" => &mut x.set_subject,
        "file_list" => &mut x.file_list,
        "file_getinfo" => &mut x.file_getinfo,
        "attach_news" => &mut x.attach_news,
        "moderate" => &mut x.moderate,
        "can_spam" => &mut x.can_spam,
        "manage_roles" => &mut x.manage_roles,
        "manage_rooms" => &mut x.manage_rooms,
        _ => return None,
    })
}

/// Logins the server gives its own meaning to, whose password, if any,
/// is shared.
pub fn is_reserved_login(login: &str) -> bool {
    login == "guest"
}

/// The account `row` resolves to under `roles`, with a password or not
/// and linked to `fingerprint` or nothing.
pub fn resolve(
    row: &AccountRow,
    has_password: bool,
    fingerprint: Option<[u8; 32]>,
    roles: &Roles,
) -> Account {
    // A bot's password is never checked, so it is none.
    let has_password = has_password && !row.bot;
    let mut config = configure(row, roles);
    // A shared password must never merge strangers into one row.
    config.personal &= !is_reserved_login(&row.login);
    let identity = IdentityLink {
        fingerprint,
        // Derived true on an account with no password, whatever the
        // record says, as the identity spec has it: there the flag would
        // refuse the only way in, and an account nobody can reach is a
        // state worth making unrepresentable rather than warning about.
        // A bot is reached by neither.
        identity_login: !row.bot && (!has_password || row.identity_login.unwrap_or(true)),
        allow_self_link: row.allow_self_link.unwrap_or(true),
        reserve_name: row.reserve_name.unwrap_or(false),
    };
    // A name that shows as nothing is no name: every nick that falls back
    // to it must have one to show.
    let name = (row.name.clone())
        .filter(|n| !super::nameless(n))
        .unwrap_or_else(|| row.login.clone());
    let mut account = Account::new(row.login.clone(), name, has_password, identity, config);
    account.roles = row.roles.clone();
    // A value the server would not have written is not shown.
    account.pronouns = (row.pronouns.clone()).filter(|p| crate::pronouns::valid(p));
    account
}

/// The configuration half of `docs/roles.md` §3: what `everyone` and the
/// listed roles grant, then the row's own bits over it either way. A role
/// names bit 56 only by granting it; the row names it either way.
fn configure(row: &AccountRow, roles: &Roles) -> AccountConfig {
    let (mut access, granted) = roles.held(&row.roles).fold(
        (AccessBits::empty(), Extras::<bool>::default()),
        |(access, extra), role| {
            (
                AccessBits::from_raw(access.raw() | role.access.raw()),
                extra.zip_with(role.extra, |a, b| a || b),
            )
        },
    );
    let history_named =
        access.has(bit::CHAT_HISTORY) || row.access.contains_key(&bit::CHAT_HISTORY);
    let (mut grant, mut deny) = (AccessBits::empty(), AccessBits::empty());
    for (&b, &on) in &row.access {
        (access, grant, deny) = if on {
            (access.with(b), grant.with(b), deny.without(b))
        } else {
            (access.without(b), grant.without(b), deny.with(b))
        };
    }
    let x = |key: &str| row.extra.get(key).copied();
    let own = Extras {
        can_detach: x("can_detach"),
        set_subject: x("set_subject"),
        inbox: x("inbox"),
        file_list: x("file_list"),
        file_getinfo: x("file_getinfo"),
        attach_news: x("attach_news"),
        set_avatar: x("set_avatar"),
        pronouns: x("pronouns"),
        moderate: x("moderate"),
        can_spam: x("can_spam"),
        manage_roles: x("manage_roles"),
        manage_rooms: x("manage_rooms"),
    };
    AccountConfig {
        access,
        history_named,
        extra: own.zip_with(granted, |own, role| own.or(role.then_some(true))),
        grant,
        deny,
        roles: (roles.held(&row.roles))
            .filter(|r| r.name != EVERYONE)
            .map(|r| r.name.clone())
            .collect(),
        personal: x("personal") == Some(true),
        bot: row.bot,
    }
}

/// The bits an editor sends, where it sent a bit as it was shown keeping
/// what the account has now, which may have moved under the editor.
pub fn merge_shown(
    sent: AccessBits,
    shown: Option<AccessBits>,
    now: Option<&Account>,
) -> AccessBits {
    match (shown, now) {
        (Some(shown), Some(now)) => {
            let changed = sent.raw() ^ shown.raw();
            AccessBits::from_raw(now.access.raw() & !changed | sent.raw() & changed)
        }
        _ => sent,
    }
}

/// A bot's sessions are derived without the messaging bit, so what was
/// shown says nothing of the bit its record keeps for when it is not one.
pub fn keep_bot_messaging(access: AccessBits, now: Option<&Account>) -> AccessBits {
    match now {
        Some(now) if now.is_bot() && now.config.access.has(bit::MESSAGING) => {
            access.with(bit::MESSAGING)
        }
        Some(now) if now.is_bot() => access.without(bit::MESSAGING),
        _ => access,
    }
}

/// The roles `listed` becomes with `changes`. A role given must exist; a
/// name no role has any more may stay listed, or be taken away, but only
/// where it is listed already.
pub fn edit_roles(
    mut listed: Vec<String>,
    changes: &[RoleChange],
    roles: &Roles,
) -> Result<Vec<String>, AdminError> {
    for change in changes {
        match change {
            RoleChange::Add(name) if name == EVERYONE || roles.get(name).is_none() => {
                return Err(AdminError::NoSuchRole)
            }
            RoleChange::Add(name) if !listed.contains(name) => listed.push(name.clone()),
            RoleChange::Add(_) => {}
            RoleChange::Remove(name) if !listed.contains(name) => {
                return Err(AdminError::NoSuchRole)
            }
            RoleChange::Remove(name) => listed.retain(|n| n != name),
            RoleChange::Set(names) => {
                if names.iter().any(|name| {
                    name == EVERYONE || roles.get(name).is_none() && !listed.contains(name)
                }) {
                    return Err(AdminError::NoSuchRole);
                }
                listed.clear();
                for name in names {
                    if !listed.contains(name) {
                        listed.push(name.clone());
                    }
                }
            }
        }
    }
    Ok(listed)
}

/// The bits a record names so that it resolves to `access` over what its
/// roles give (`baseline`), naming no more than that takes
/// (`docs/roles.md` §6.1). A bit no role gives keeps a naming that reads
/// right and is named where it is set; read-chat-history is named only
/// where it parts from read-chat. A bit a role gives is not named while
/// it is set, so it goes on following the role, and withheld while it is
/// not. A bit above `tier` is not this edit's: it stays as `old` names it.
pub fn own_access(
    old: &BTreeMap<u8, bool>,
    access: AccessBits,
    baseline: AccessBits,
    tier: Option<u8>,
) -> BTreeMap<u8, bool> {
    let said = AccessBits::from_raw(tier.map_or(u64::MAX, |t| u64::MAX << (63 - t.min(63))));
    let mut own = BTreeMap::new();
    for b in 0..64u8 {
        let named = access::NAMES.iter().any(|(_, n)| *n == b);
        let on = access.has(b);
        let entry = if !said.has(b) {
            old.get(&b).copied()
        } else if baseline.has(b) {
            (!on).then_some(false)
        } else if named {
            let history = b == bit::CHAT_HISTORY;
            let needed = (on && !history) || (history && on != access.has(bit::READ_CHAT));
            (old.contains_key(&b) || needed).then_some(on)
        } else if on {
            Some(true)
        } else {
            (old.get(&b) == Some(&false)).then_some(false)
        };
        if let Some(v) = entry {
            own.insert(b, v);
        }
    }
    own
}

/// A record that grants exactly `grant` and withholds exactly `deny`
/// over its roles (`docs/roles.md` §7.2).
pub fn overrides(grant: AccessBits, deny: AccessBits) -> BTreeMap<u8, bool> {
    (0..64u8)
        .filter_map(|b| match (grant.has(b), deny.has(b)) {
            (true, _) => Some((b, true)),
            (false, true) => Some((b, false)),
            _ => None,
        })
        .collect()
}

/// Why a role write is refused before anything is read: a name a role
/// cannot have, an `[extra]` key no role may grant, a title past what a
/// classic client shows, a color past 0xRRGGBB.
pub fn role_edit_refusal(edit: &RoleEdit) -> Option<AdminError> {
    if !valid_name(&edit.name) {
        return Some(AdminError::BadRole(
            "A role's name is 1 to 30 lowercase letters, digits, - and _, \
             starting with a letter or digit.",
        ));
    }
    if (edit.extra.iter().flatten()).any(|k| !EXTRA_KEYS.contains(&k.as_str())) {
        return Some(AdminError::BadRole(
            "A role grants only the [extra] keys that say what an account may do.",
        ));
    }
    if (edit.title.as_ref()).is_some_and(|t| t.is_empty() || t.chars().count() > FIELD_MAX_CHARS) {
        return Some(AdminError::BadRole("A title is 1 to 31 characters."));
    }
    if edit.color.flatten().is_some_and(|c| c > 0xff_ffff) {
        return Some(AdminError::BadRole("A color is 0xRRGGBB."));
    }
    None
}

/// `role` with what `edit` names replaced.
pub fn edit_role(mut role: Role, edit: &RoleEdit) -> Role {
    if let Some(title) = &edit.title {
        role.title = title.clone();
    }
    if let Some(color) = edit.color {
        role.color = color;
    }
    if let Some(position) = edit.position {
        role.position = position;
    }
    if let Some(mentionable) = edit.mentionable {
        role.mentionable = mentionable;
    }
    if let Some(access) = edit.access {
        role.access = access;
    }
    if let Some(extra) = &edit.extra {
        role.extra = Extras::default();
        for key in extra {
            if let Some(slot) = extra_slot(&mut role.extra, key) {
                *slot = true;
            }
        }
    }
    role
}

/// Why a row may not be a bot's, with a password or not and linked to a
/// key or not: a bot has neither, and the guest is never one.
pub fn bot_refusal(row: &AccountRow, has_password: bool, linked: bool) -> Option<&'static str> {
    match () {
        _ if !row.bot => None,
        _ if has_password => Some("A bot account has no password."),
        _ if linked => Some("A bot account has no linked identity."),
        _ => (row.login == "guest").then_some("The guest account cannot be a bot."),
    }
}
