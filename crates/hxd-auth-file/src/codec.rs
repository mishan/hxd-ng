//! The account and roles files' text (`docs/proposals/account-store.md`
//! §11): what a file says, read in one place, and the rows of the store
//! it says them as, which resolution reads.

use std::collections::BTreeMap;
use std::path::Path;

use hxd_core::access::{self, bit, AccessBits};
use hxd_core::account::resolve::{
    extra_slot, is_reserved_login, resolve, valid_name, AccountRow, Role, Roles,
};
use hxd_core::account::FIELD_MAX_CHARS;
use hxd_core::{Account, Extras};
use serde::Deserialize;

/// The bit an account file's access key names, if any. Exposed so the
/// binary can validate `[identity.default_access]` against the same
/// table an account file is read with, rather than a second copy of it.
pub fn named_bit(key: &str) -> Option<u8> {
    // Accepted for account files written while the capability bit existed
    // but the server side did not. New files use the spec's access name.
    if key == "chat_history" {
        return Some(bit::CHAT_HISTORY);
    }
    access::named(key)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AccountFile {
    /// Display name; defaults to the login.
    pub name: Option<String>,
    /// Plaintext-equivalent secret; omit/empty = password-less.
    pub password: Option<String>,
    /// A bot's account, which no password logs in to.
    #[serde(default)]
    pub bot: bool,
    /// The roles whose grants come before this file's own keys.
    #[serde(default)]
    pub roles: Vec<String>,
    #[serde(default)]
    pub access: AccessTable,
    /// Server-local policy that never crosses the wire (mhxd's
    /// `access_extra` concept). Absent keys fall back to derived defaults
    /// — see `AccountConfig::derive`.
    #[serde(default)]
    pub extra: ExtraTable,
    #[serde(default)]
    pub identity: IdentityTable,
    #[serde(default)]
    pub profile: ProfileTable,
}

/// What the user says about themselves: set by the user alone.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileTable {
    /// Any value, so one of the wrong type is dropped like any other
    /// the server would not have written.
    pub pronouns: Option<toml::Value>,
}

impl ProfileTable {
    /// The pronouns as written, and whether they may be shown.
    pub fn pronouns(&self) -> Option<(String, bool)> {
        let v = self.pronouns.as_ref()?;
        Some(match v.as_str() {
            Some(p) => (p.to_owned(), hxd_core::pronouns::valid(p)),
            None => (v.to_string(), false),
        })
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityTable {
    pub fingerprint: Option<String>,
    pub login: Option<bool>,
    pub allow_self_link: Option<bool>,
    pub reserve_name: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtraTable {
    /// May sessions survive their connection (Hotline-ng detach)?
    /// Default: true iff the account has a password — a drive-by guest
    /// shouldn't get to park a nick on the roster.
    pub can_detach: Option<bool>,
    /// May this account set the public chat subject? Default: tracks the
    /// disconnect_users (admin) bit, preserving the reference server's
    /// spirit (a config-granted privilege, not a wire access bit).
    pub set_subject: Option<bool>,
    /// May private messages be stored for this account and delivered
    /// later? Default: a password *or* a linked identity — either is
    /// proof of one person, where a bare `guest` login is shared by
    /// everyone who walks through it and queuing mail there hands it to
    /// whoever logs in next.
    pub inbox: Option<bool>,
    /// May this account list folders? Default: true, as mhxd's
    /// `file_list` extra is for every account that does not turn it off.
    pub file_list: Option<bool>,
    /// May this account ask for file and folder info? Default: true, as
    /// mhxd's `file_getinfo` extra.
    pub file_getinfo: Option<bool>,
    /// May this account stage durable news attachments? Default: the
    /// shared send-media access bit.
    pub attach_news: Option<bool>,
    /// May this account set an avatar? Default: a password or a linked
    /// identity, as `can_detach` — the bootstrap guest cannot, since
    /// every change is decoded here and announced to everyone.
    pub set_avatar: Option<bool>,
    /// May this account's pronouns be shown, and may it set them?
    /// Default: a password or a linked identity, as `set_avatar`.
    pub pronouns: Option<bool>,
    /// May this account redact, revoke, purge and read reports? Default:
    /// the disconnect_users (kick) bit (`docs/moderation.md` §2).
    pub moderate: Option<bool>,
    /// Is this account held to no flood limit? mhxd's `can_spam`.
    /// Default: the disconnect_users (kick) bit.
    pub can_spam: Option<bool>,
    /// May this account create and edit roles? Default: false.
    pub manage_roles: Option<bool>,
    /// May this account manage rooms (`docs/chat-rooms.md` §5)? Default:
    /// false, even for an administrator.
    pub manage_rooms: Option<bool>,
    /// Are this account's sessions one person's, grouped as one row
    /// without a linked identity to say so? Default: false.
    pub personal: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
pub struct AccessTable {
    /// Escape hatch for bits without a name (reserved / future).
    #[serde(default)]
    pub raw_bits: Vec<u8>,
    /// Bits withheld by number, whatever a role grants: a list of numbers
    /// has no way to say `false`.
    #[serde(default)]
    pub raw_deny: Vec<u8>,
    /// Named bits — collected loosely so a typo is a startup-log warning,
    /// not a silently ignored key.
    #[serde(flatten)]
    pub named: BTreeMap<String, bool>,
}

impl AccountFile {
    /// The password as written, `None` for none.
    pub fn password(&self) -> Option<&str> {
        self.password.as_deref().filter(|p| !p.is_empty())
    }

    /// The linked identity, `None` for none or for text that is no
    /// fingerprint.
    pub fn fingerprint(&self) -> Option<[u8; 32]> {
        (self.identity.fingerprint.as_deref())
            .and_then(hl_identity::Fingerprint::parse)
            .map(|fp| fp.0)
    }

    /// The row this file says, but the password and the link: each bit
    /// named, either way, as the file's keys leave it (named keys, then
    /// `raw_bits`, then `raw_deny`), what it names that is no bit
    /// dropped, and pronouns the rule rejects left out.
    pub fn row(&self, login: &str) -> AccountRow {
        let mut access = BTreeMap::new();
        for (key, on) in &self.access.named {
            if let Some(b) = named_bit(key) {
                access.insert(b, *on);
            }
        }
        for (list, on) in [
            (&self.access.raw_bits, true),
            (&self.access.raw_deny, false),
        ] {
            for b in list.iter().filter(|b| **b < 64) {
                access.insert(*b, on);
            }
        }
        let x = &self.extra;
        let extra = [
            ("can_detach", x.can_detach),
            ("set_subject", x.set_subject),
            ("inbox", x.inbox),
            ("file_list", x.file_list),
            ("file_getinfo", x.file_getinfo),
            ("attach_news", x.attach_news),
            ("set_avatar", x.set_avatar),
            ("pronouns", x.pronouns),
            ("moderate", x.moderate),
            ("can_spam", x.can_spam),
            ("manage_roles", x.manage_roles),
            ("manage_rooms", x.manage_rooms),
            ("personal", x.personal),
        ]
        .into_iter()
        .filter_map(|(k, v)| Some((k.to_owned(), v?)))
        .collect();
        AccountRow {
            login: login.to_owned(),
            name: self.name.clone(),
            bot: self.bot,
            identity_login: self.identity.login,
            allow_self_link: self.identity.allow_self_link,
            reserve_name: self.identity.reserve_name,
            pronouns: self.profile.pronouns().and_then(|(p, ok)| ok.then_some(p)),
            access,
            extra,
            roles: self.roles.clone(),
        }
    }

    /// The account this file resolves to under `roles`.
    pub fn into_account(self, login: String, roles: &Roles) -> Account {
        resolve(
            &self.row(&login),
            self.password().is_some(),
            self.fingerprint(),
            roles,
        )
    }

    /// What a bot's file holds that no bot may, if anything: a way in
    /// other than its tokens, or the login everyone shares.
    pub fn bot_refusal(&self, login: &str) -> Option<&'static str> {
        if !self.bot {
            return None;
        }
        if !self.password.as_deref().unwrap_or("").is_empty() {
            return Some("A bot account has no password.");
        }
        if self.identity.fingerprint.is_some() {
            return Some("A bot account has no linked identity.");
        }
        (login == "guest").then_some("The guest account cannot be a bot.")
    }

    /// Does this file say `personal` where it cannot apply: on the guest,
    /// whose password, if it has one, is shared, or on an account that is
    /// not one person at all?
    pub fn personal_ignored(&self, login: &str) -> bool {
        self.extra.personal == Some(true)
            && (is_reserved_login(login)
                || (self.password.as_deref().unwrap_or("").is_empty()
                    && self.identity.fingerprint.is_none()))
    }

    /// Is this a combination an operator should be told about at
    /// startup? An invalid fingerprint on a password-less
    /// file locks everyone out; `identity.login = false` on one would
    /// too, so it is read as true, and the operator who wrote it is told
    /// their setting is not the one in force.
    pub fn unreachable_reason(&self) -> Option<&'static str> {
        let has_password = !self.password.as_deref().unwrap_or("").is_empty();
        if has_password {
            return None;
        }
        match self.identity.fingerprint.as_deref() {
            Some(fp) if hl_identity::Fingerprint::parse(fp).is_none() => Some(
                "no password and identity.fingerprint is invalid, so neither password nor \
                 identity login can reach this account; fix the fingerprint or set a password",
            ),
            Some(_) if !self.identity.login.unwrap_or(true) => Some(
                "identity.login = false is ignored on an account with no password, because it \
                 would leave nothing able to log in; set a password for it to take effect",
            ),
            _ => None,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RolesFile {
    #[serde(default)]
    role: BTreeMap<String, RoleEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RoleEntry {
    title: Option<String>,
    color: Option<u32>,
    #[serde(default)]
    position: i64,
    #[serde(default)]
    mentionable: bool,
    #[serde(default)]
    access: AccessTable,
    #[serde(default)]
    extra: BTreeMap<String, bool>,
    // A restriction's keys, read only to refuse them by name.
    kind: Option<toml::Value>,
    deny: Option<toml::Value>,
}

impl RoleEntry {
    fn into_role(self, name: &str) -> Result<Role, String> {
        if !valid_name(name) {
            return Err(
                "a role's name is 1 to 30 lowercase letters, digits, - and _, \
                 starting with a letter or digit"
                    .into(),
            );
        }
        // A file written for a server that enforces restrictions must not
        // be read by one that would silently enforce nothing.
        if self.kind.is_some() || self.deny.is_some() {
            return Err(
                "restrictions (kind, deny) are not supported by this server yet; \
                 remove the entry until they are"
                    .into(),
            );
        }
        let title = self.title.unwrap_or_else(|| name.to_owned());
        if title.chars().count() > FIELD_MAX_CHARS {
            return Err("a title is at most 31 characters".into());
        }
        if self.color.is_some_and(|c| c > 0xff_ffff) {
            return Err("a color is 0xRRGGBB".into());
        }
        if !self.access.raw_deny.is_empty() {
            return Err("raw_deny belongs in an account file: a role only grants".into());
        }
        // An unknown key is an error here, where an account's is a
        // warning: a typo in a role silently fails every holder.
        let mut access = AccessBits::empty();
        for (key, on) in &self.access.named {
            let b = named_bit(key).ok_or_else(|| format!("no access key {key:?}"))?;
            if *on {
                access = access.with(b);
            }
        }
        for b in &self.access.raw_bits {
            access = access.with(*b);
        }
        let mut extra = Extras::<bool>::default();
        for (key, on) in &self.extra {
            if matches!(
                key.as_str(),
                "can_detach" | "inbox" | "set_avatar" | "pronouns" | "vouch" | "personal"
            ) {
                return Err(format!(
                    "extra.{key} says an account is one person, so a role, which \
                     accounts share, cannot grant it"
                ));
            }
            *extra_slot(&mut extra, key)
                .ok_or_else(|| format!("no [extra] key {key:?} that a role may grant"))? = *on;
        }
        Ok(Role {
            name: name.to_owned(),
            title,
            color: self.color,
            position: self.position,
            mentionable: self.mentionable,
            access,
            extra,
        })
    }
}

/// The roles a roles file's text defines, and `everyone` whether it does
/// or not.
pub fn parse_roles(text: &str) -> Result<Roles, String> {
    let file: RolesFile = toml::from_str(text).map_err(|e| e.to_string())?;
    let mut roles = Vec::new();
    for (name, entry) in file.role {
        let role = entry
            .into_role(&name)
            .map_err(|e| format!("role {name:?}: {e}"))?;
        roles.push(role);
    }
    Ok(roles.into_iter().collect())
}

/// The roles file at `path`; none there is no roles.
pub fn load_roles(path: &Path) -> Result<Roles, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => parse_roles(&text).map_err(|e| format!("{}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Roles::default()),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}
