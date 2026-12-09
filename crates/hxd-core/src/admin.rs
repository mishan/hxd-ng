//! Account administration on a session's behalf, whichever wire it
//! came in on (`docs/account-admin.md`).
//!
//! **Who may** is the access bit each act has always needed: read-users,
//! create-users, modify-users, delete-users. **Whom** is narrower than
//! the reference server's answer, which was anyone: an administrator may
//! write or delete only an account that may do nothing their own account
//! may not — its access bits and the server-local policy its file grants
//! alike — and may not make one that could. Otherwise modify-users is
//! every privilege there is, one edit of one's own account away.
//!
//! A change reaches the account's sessions at once: what they may do,
//! their administrator color, and the name of one that may not choose
//! its own. A deleted account's sessions are disconnected — mhxd's
//! `kick_transients`, on by default there — all but the deleter's own.
//! An edit made beside the server reaches them on SIGHUP.

use crate::access::bit;
use crate::account::{
    Account, AccountAdmin, AccountEdit, AdminError, DenyMask, RoleEdit, RoleView, FIELD_MAX_CHARS,
};
use crate::account_store::TxPart;
use crate::roster::{Core, Event, RosterInner, Uid};

/// The role every account holds (`docs/roles.md` §2.2).
pub const EVERYONE: &str = "everyone";

/// What [`Core::account_write`] may do about whether the account exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteMode {
    /// Make a new account; one that exists is refused.
    Create,
    /// Change an existing account; one that does not exist is refused.
    Modify,
    /// Change the account, or make it for a session that may also
    /// create: the reference server's modify is its create too, and
    /// GtkHx makes new accounts with it.
    CreateOrModify,
}

/// May `target` do anything `actor` may not: hold an access bit, a
/// policy its account file grants, or a role a gate names (`gated`)?
/// Not detaching, mail or an avatar: those follow from a password, and
/// say an account is one person rather than what it may do to anyone
/// else. A gated role is a way in, so whoever could give it could let
/// themselves into what it gates (`docs/roles.md` §5); `manage_roles`
/// may, as it may make the role.
fn beyond(actor: &Account, target: &Account, gated: &[String]) -> bool {
    let let_in = |r: &String| gated.contains(r) && !actor.config.roles.contains(r);
    (!actor.manage_roles && target.config.roles.iter().any(let_in))
        || target.access.raw() & !actor.access.raw() != 0
        || [
            (target.set_subject, actor.set_subject),
            (target.file_list, actor.file_list),
            (target.file_getinfo, actor.file_getinfo),
            (target.attach_news, actor.attach_news),
            (target.moderate, actor.moderate),
            (target.can_spam, actor.can_spam),
            (target.manage_roles, actor.manage_roles),
            (target.manage_rooms, actor.manage_rooms),
        ]
        .iter()
        .any(|(t, a)| *t && !*a)
}

/// Does `role` grant anything `actor` may not do (`docs/roles.md` §5)?
fn grants_beyond(actor: &Account, role: &RoleView) -> bool {
    role.access.raw() & !actor.access.raw() != 0
        || role.extra.iter().any(|key| !match *key {
            "set_subject" => actor.set_subject,
            "file_list" => actor.file_list,
            "file_getinfo" => actor.file_getinfo,
            "attach_news" => actor.attach_news,
            "moderate" => actor.moderate,
            "can_spam" => actor.can_spam,
            "manage_roles" => actor.manage_roles,
            "manage_rooms" => actor.manage_rooms,
            _ => false,
        })
}

/// How long `roles_changed` waits after one before another may go: an
/// administrator editing a role field by field is one redraw a client
/// makes, not one a field (`docs/roles.md` §4).
pub const ROLES_CHANGED_EVERY: std::time::Duration = std::time::Duration::from_secs(2);

/// How many roster rows one change sends a `user_changed` for, by
/// default, before `roster_stale` goes instead (`docs/roles.md` §4).
pub const BULK_ROWS: usize = 64;

/// The account `login` names, as its file reads now — inside the
/// backend's writes, so it is not demoted between this and the write —
/// holding `need` there as well as on the roster. What an account it
/// touches is measured against.
fn actor(admin: &dyn AccountAdmin, login: &str, need: u8) -> Result<Account, AdminError> {
    let account = admin.read_account(login).map_err(|e| match e {
        AdminError::NoSuchAccount => AdminError::NotAllowed,
        e => e,
    })?;
    if !account.access.has(need) {
        return Err(AdminError::NotAllowed);
    }
    Ok(account)
}

/// Who changes an account or a role: a session, held to what its account
/// may do, or the operator at the admin socket or the command line, held
/// to nothing (`docs/proposals/account-store.md` §12).
#[derive(Debug, Clone, Copy)]
enum Editor {
    Session(Uid),
    Operator,
}

impl Editor {
    fn session(self) -> Option<Uid> {
        match self {
            Editor::Session(uid) => Some(uid),
            Editor::Operator => None,
        }
    }
}

impl Core {
    /// Does this server administer accounts at all?
    pub fn accounts_enabled(&self) -> bool {
        self.admin.is_some()
    }

    /// The account `login` names, for a session holding read-users.
    pub fn account_read(&self, uid: Uid, login: &str) -> Result<Account, AdminError> {
        self.admin_backend(uid, bit::READ_USERS)?
            .read_account(login)
    }

    /// Every role, highest first, with how many accounts hold it, for a
    /// session holding read-users.
    pub fn role_list(&self, uid: Uid) -> Result<Vec<(RoleView, usize)>, AdminError> {
        let admin = self.admin_backend(uid, bit::READ_USERS)?;
        let accounts = admin.list_accounts()?;
        Ok(admin
            .roles()
            .into_iter()
            .map(|role| {
                let held = accounts
                    .iter()
                    .filter(|a| role.name == EVERYONE || a.roles.contains(&role.name))
                    .count();
                (role, held)
            })
            .collect())
    }

    /// One role and the logins holding it, for a session holding
    /// read-users.
    pub fn role_get(&self, uid: Uid, name: &str) -> Result<(RoleView, Vec<String>), AdminError> {
        let admin = self.admin_backend(uid, bit::READ_USERS)?;
        let role = admin
            .roles()
            .into_iter()
            .find(|r| r.name == name)
            .ok_or(AdminError::NoSuchRole)?;
        let holders = admin
            .list_accounts()?
            .into_iter()
            .filter(|a| name == EVERYONE || a.roles.iter().any(|r| r == name))
            .map(|a| a.login)
            .collect();
        Ok((role, holders))
    }

    /// Every role, highest first, as every session may see them: their
    /// names, titles and colors are what a user list is drawn with.
    pub fn roles_shown(&self) -> Vec<RoleView> {
        self.admin.as_deref().map_or_else(Vec::new, |a| a.roles())
    }

    /// May session `uid` create, edit and delete roles?
    pub fn manages_roles(&self, uid: Uid) -> bool {
        let r = self.roster.lock().unwrap();
        r.users
            .get(&uid)
            .and_then(|s| s.account.as_ref().map(|a| a.masked(&s.mask)))
            .is_some_and(|a| a.manage_roles)
    }

    /// Make or change a role for session `uid`, which must manage roles
    /// and may give out through it nothing it may not do, nor touch a
    /// role anyone it could not edit holds (`docs/roles.md` §5).
    pub fn role_write(
        &self,
        uid: Uid,
        edit: &RoleEdit,
        create: bool,
    ) -> Result<RoleView, AdminError> {
        self.role_write_by(Editor::Session(uid), || Ok(edit.clone()), create)
    }

    /// [`Core::role_write`] for the operator, who may give anything.
    pub fn operator_role_write(
        &self,
        edit: &RoleEdit,
        create: bool,
    ) -> Result<RoleView, AdminError> {
        self.role_write_by(Editor::Operator, || Ok(edit.clone()), create)
    }

    /// Change role `name` for the operator by `change`, made from the
    /// role as it stands under the account-write hold, so no write lands
    /// between the read and the write.
    pub fn operator_role_update(
        &self,
        name: &str,
        change: impl FnOnce(&RoleView) -> RoleEdit,
    ) -> Result<RoleView, AdminError> {
        let admin = self.account_admin()?;
        let edit = || {
            let role = (admin.roles().into_iter()).find(|r| r.name == name);
            role.map(|r| change(&r)).ok_or(AdminError::NoSuchRole)
        };
        self.role_write_by(Editor::Operator, edit, false)
    }

    fn role_write_by(
        &self,
        by: Editor,
        edit: impl FnOnce() -> Result<RoleEdit, AdminError>,
        create: bool,
    ) -> Result<RoleView, AdminError> {
        let admin = self.admin.as_deref().ok_or(AdminError::Unsupported)?;
        let login = self.role_editor(by)?;
        let _writing = self.begin_account_write();
        let edit = edit()?;
        let shown_before = admin.roles().into_iter().find(|r| r.name == edit.name);
        let role = admin.write_role(&edit, create, &|before, after, now, then| match &login {
            Some(login) => role_may(admin, login, before, after, now, then),
            None => Ok(()),
        })?;
        // Before any holder is told: a color never travels as their rows.
        self.refresh_role_colors();
        // A change to what it looks like alone is told as `roles_changed`,
        // not to each holder as though what they may do had changed. A
        // new one may already be listed by accounts waiting for it.
        let grants = |r: &RoleView| (r.access, r.extra.clone());
        if shown_before.as_ref().map(grants) != Some(grants(&role)) {
            let name = role.name.clone();
            self.reapply(|a| name == EVERYONE || a.roles.contains(&name));
        }
        let shown = |r: &RoleView| (r.title.clone(), r.color, r.position, r.mentionable);
        if shown_before.as_ref().map(shown) != Some(shown(&role)) {
            self.roles_changed();
        }
        Ok(role)
    }

    /// Delete a role for session `uid`, under [`Core::role_write`]'s rule.
    pub fn role_delete(&self, uid: Uid, name: &str) -> Result<(), AdminError> {
        self.role_delete_by(Editor::Session(uid), name)
    }

    /// [`Core::role_delete`] for the operator.
    pub fn operator_role_delete(&self, name: &str) -> Result<(), AdminError> {
        self.role_delete_by(Editor::Operator, name)
    }

    fn role_delete_by(&self, by: Editor, name: &str) -> Result<(), AdminError> {
        let admin = self.admin.as_deref().ok_or(AdminError::Unsupported)?;
        let login = self.role_editor(by)?;
        let _writing = self.begin_account_write();
        // Held through the delete, so no gate comes to name it meanwhile.
        let _rooms = self.room_state.writes.lock().unwrap();
        let gated = self.gated_roles();
        if gated.iter().any(|g| g == name) {
            return Err(AdminError::RoleInUse);
        }
        let deleted = admin.delete_role(name, &|before, after, now, then| match &login {
            Some(login) => role_may(admin, login, before, after, now, then),
            None => Ok(()),
        });
        // Even one cut short may have taken it from some of its holders.
        self.refresh_role_colors();
        self.reapply(|a| a.roles.iter().any(|r| r == name));
        deleted?;
        self.roles_changed();
        Ok(())
    }

    /// Read again the accounts of the sessions `holds` picks, and give
    /// each whose account changed what it now says. Under the
    /// account-write lock.
    fn reapply(&self, holds: impl Fn(&Account) -> bool) {
        let Some(admin) = self.admin.as_deref() else {
            return;
        };
        let mut logins: Vec<String> = {
            let r = self.roster.lock().unwrap();
            r.users
                .values()
                .filter(|s| !s.system && s.account.as_ref().is_some_and(|a| holds(a)))
                .map(|s| s.login.clone())
                .collect()
        };
        logins.sort();
        logins.dedup();
        let mut accounts: std::collections::HashMap<String, Account> = logins
            .into_iter()
            .filter_map(|login| Some((login.clone(), admin.read_account(&login).ok()?)))
            .collect();
        let changed: std::collections::HashSet<String> = (self.roster.lock().unwrap().users)
            .values()
            .filter(|s| {
                accounts
                    .get(&s.login)
                    .is_some_and(|a| s.account.as_deref() != Some(a))
            })
            .map(|s| s.login.clone())
            .collect();
        accounts.retain(|login, _| changed.contains(login));
        self.apply_accounts(|l| accounts.get(l));
    }

    /// Give every session the color its roles now give it, telling nobody:
    /// a role's color reaches a classic client with its holders' next
    /// change or login, never as a burst of its own (`docs/roles.md` §4).
    fn refresh_role_colors(&self) {
        let roles = self.roles_shown();
        let mut r = self.roster.lock().unwrap();
        for s in r.users.values_mut() {
            if let Some(account) = &s.account {
                let color = role_color(&roles, &account.roles);
                s.recolored |= s.info.role_color != color;
                s.info.role_color = color;
            }
        }
    }

    /// Tell every session that shows roles what they now are, or, if one
    /// was told too recently, leave it for [`Core::flush_roles_changed`].
    fn roles_changed(&self) {
        let mut note = self.roles_note.lock().unwrap();
        let now = self.clock.now();
        if note
            .0
            .is_some_and(|at| now.duration_since(at) < ROLES_CHANGED_EVERY)
        {
            note.1 = true;
            return;
        }
        *note = (Some(now), false);
        drop(note);
        self.send_roles_changed();
    }

    /// Send a `roles_changed` held back by [`ROLES_CHANGED_EVERY`] once
    /// it has passed. Called every second by the binary.
    pub fn flush_roles_changed(&self) {
        let mut note = self.roles_note.lock().unwrap();
        let now = self.clock.now();
        match *note {
            (Some(at), true) if now.duration_since(at) >= ROLES_CHANGED_EVERY => {
                *note = (Some(now), false);
            }
            _ => return,
        }
        drop(note);
        self.send_roles_changed();
    }

    fn send_roles_changed(&self) {
        let list: std::sync::Arc<[RoleView]> = self.roles_shown().into();
        let mut r = self.roster.lock().unwrap();
        r.broadcast_where(&Event::RolesChanged(list), None, |s| s.info.transport.roles);
    }

    /// The titles of the roles `listed` names that exist, highest first,
    /// for display. `everyone` is left out: it says nothing about anyone.
    pub fn role_titles(&self, listed: &[String]) -> Vec<String> {
        let Some(admin) = self.admin.as_deref() else {
            return Vec::new();
        };
        admin
            .roles()
            .into_iter()
            .filter(|role| role.name != EVERYONE && listed.contains(&role.name))
            .map(|role| role.title)
            .collect()
    }

    /// The keys the account `login` names sets over its roles, for a
    /// session holding read-users.
    pub fn account_own_keys(&self, uid: Uid, login: &str) -> Result<Vec<String>, AdminError> {
        self.admin_backend(uid, bit::READ_USERS)?.own_keys(login)
    }

    /// Every account, for a session holding read-users.
    pub fn account_list(&self, uid: Uid) -> Result<Vec<Account>, AdminError> {
        self.admin_backend(uid, bit::READ_USERS)?.list_accounts()
    }

    /// Apply `edit` for session `uid`, as `mode` says.
    pub fn account_write(
        &self,
        uid: Uid,
        edit: &AccountEdit,
        mode: WriteMode,
    ) -> Result<Account, AdminError> {
        self.account_write_by(Editor::Session(uid), || Ok(edit.clone()), mode)
    }

    /// [`Core::account_write`] for the operator, who may give any account
    /// anything.
    pub fn operator_account_write(
        &self,
        edit: &AccountEdit,
        mode: WriteMode,
    ) -> Result<Account, AdminError> {
        self.account_write_by(Editor::Operator, || Ok(edit.clone()), mode)
    }

    /// Change account `login` for the operator by `change`, made from the
    /// account as it stands under the account-write hold, so no write
    /// lands between the read and the write.
    pub fn operator_account_update(
        &self,
        login: &str,
        change: impl FnOnce(&Account) -> Result<AccountEdit, AdminError>,
    ) -> Result<Account, AdminError> {
        let admin = self.account_admin()?;
        let edit = || change(&admin.read_account(login)?);
        self.account_write_by(Editor::Operator, edit, WriteMode::Modify)
    }

    fn account_write_by(
        &self,
        by: Editor,
        edit: impl FnOnce() -> Result<AccountEdit, AdminError>,
        mode: WriteMode,
    ) -> Result<Account, AdminError> {
        let need = match mode {
            WriteMode::Create => bit::CREATE_USERS,
            WriteMode::Modify | WriteMode::CreateOrModify => bit::MODIFY_USERS,
        };
        let (admin, login) = self.account_editor(by, need)?;
        let _writing = self.begin_account_write();
        // So no gate comes to name a role this edit gives meanwhile.
        let _rooms = self.room_state.writes.lock().unwrap();
        let gated = self.gated_roles();
        let edit = edit()?;
        let account = admin.write_account(&edit, &|existing, after| {
            let actor = login.as_ref().map(|l| actor(admin, l, need)).transpose()?;
            match (mode, existing) {
                (WriteMode::Create, Some(_)) => return Err(AdminError::Exists),
                (WriteMode::Modify, None) => return Err(AdminError::NoSuchAccount),
                (_, None)
                    if actor
                        .as_ref()
                        .is_some_and(|a| !a.access.has(bit::CREATE_USERS)) =>
                {
                    return Err(AdminError::NotAllowed)
                }
                _ => {}
            }
            let Some(actor) = actor else {
                return Ok(());
            };
            if existing.is_some_and(|a| beyond(&actor, a, &gated)) || beyond(&actor, after, &gated)
            {
                return Err(AdminError::Outranked);
            }
            Ok(())
        })?;
        self.apply_account(&account);
        Ok(account)
    }

    /// Delete the account `login` names for session `uid`, and
    /// disconnect every other session logged in as it.
    pub fn account_delete(&self, uid: Uid, login: &str) -> Result<(), AdminError> {
        self.account_delete_by(Editor::Session(uid), login)
    }

    /// Make an imported account for the operator, `None` where the login
    /// has one and `if_absent` leaves it be. One that links a key is made
    /// under the friendships' hold, as a link is; a new account has no
    /// session to tell.
    pub fn operator_account_import(
        &self,
        prepared: crate::account::PreparedImport,
        if_absent: bool,
    ) -> Result<Option<Account>, AdminError> {
        let admin = self.admin.as_deref().ok_or(AdminError::Unsupported)?;
        match prepared.fingerprint {
            Some(fp) => self.friendships_linking(&fp, || admin.import_account(prepared, if_absent)),
            None => {
                let _writing = self.begin_account_write();
                admin.import_account(prepared, if_absent)
            }
        }
    }

    /// Account `login`'s pronouns written for the operator, or cleared
    /// with `None`, and the account given to its sessions.
    pub fn operator_pronouns(
        &self,
        login: &str,
        pronouns: Option<&str>,
    ) -> Result<Account, AdminError> {
        let admin = self.account_admin()?;
        let _writing = self.begin_account_write();
        let account = admin.write_pronouns(login, pronouns)?;
        self.apply_account(&account);
        Ok(account)
    }

    /// [`Core::account_delete`] for the operator.
    pub fn operator_account_delete(&self, login: &str) -> Result<(), AdminError> {
        self.account_delete_by(Editor::Operator, login)
    }

    fn account_delete_by(&self, by: Editor, login: &str) -> Result<(), AdminError> {
        let (admin, actor_login) = self.account_editor(by, bit::DELETE_USERS)?;
        let uid = by.session();
        let _writing = self.begin_account_write();
        let gated = self.gated_roles();
        // One hold from before the account goes until what goes with it
        // has gone: an act, or a rotation, that found it before either
        // lands first, and is purged, or finds it gone.
        let friends = self.friend_writes();
        let may = |account: &Account| match &actor_login {
            Some(l) if beyond(&actor(admin, l, bit::DELETE_USERS)?, account, &gated) => {
                Err(AdminError::Outranked)
            }
            _ => Ok(()),
        };
        // On the store, what goes with the account goes in its commit, so
        // no send or reaction of a doomed session lands between the two.
        let sends = self.flushing.lock().unwrap_or_else(|e| e.into_inner());
        let reacting = self.pm_reacting.lock().unwrap_or_else(|e| e.into_inner());
        let told = std::cell::RefCell::new(Vec::new());
        let with = |account: &Account| {
            may(account)?;
            let of = crate::inbox::Mailbox {
                login: account.login.clone(),
                fingerprint: account.identity.fingerprint,
            };
            let (purged, audience) =
                (self.purge_plan(&friends, &of)).map_err(|e| AdminError::Backend(e.to_string()))?;
            *told.borrow_mut() = audience;
            let purged = purged.into_iter().map(crate::relationships::Part::Purge);
            let report = crate::relationships::Report::none();
            Ok(vec![TxPart::Relationships(purged.collect(), report)])
        };
        // Before its jobs can run, as the files' delete ends them before
        // it purges: a write still in flight from one lands before the
        // purge that takes it, until those writes queue behind it.
        let installed = |account: &Account| {
            self.tell_purged(&told.take());
            self.end_account(|l| l == account.login, uid);
        };
        if let Some(deleted) = admin.delete_committing(login, &with, &installed) {
            drop((reacting, sends, friends));
            let deleted = deleted?;
            self.forget_waiting_reactions_later(crate::inbox::Mailbox {
                login: deleted.login,
                fingerprint: deleted.identity.fingerprint,
            });
            return Ok(());
        }
        drop((reacting, sends));
        let deleted = std::cell::Cell::new(None);
        admin.delete_account(login, &|account| {
            may(account)?;
            deleted.set(Some(crate::inbox::Mailbox {
                login: account.login.clone(),
                fingerprint: account.identity.fingerprint,
            }));
            Ok(())
        })?;
        // Made: the rest goes now, or, where a store fails, from the
        // owed-work tick, the login and its identity held meanwhile, so
        // whoever is given them next inherits none of it
        // (`docs/private-messages.md` §4).
        if let Some(mailbox) = deleted.take() {
            self.finish_delete_of(admin, friends, &mailbox, uid);
        }
        Ok(())
    }

    /// Finish the deletes a stop or a failing store left unfinished
    /// ([`AccountAdmin::unfinished_deletes`]), each as
    /// [`Self::account_delete`] finishes its own; one that fails again
    /// stays listed for the next owed-work tick. Store I/O, so off the
    /// reactor.
    pub fn finish_deletes(&self) {
        let Some(admin) = self.admin.as_deref() else {
            return;
        };
        // Listed under the hold a delete takes, so one under way is
        // finished by the delete itself.
        let held = self
            .account_writes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let unfinished = admin.unfinished_deletes();
        let _writing = (!unfinished.is_empty()).then(|| AccountWrite::begun(self, held));
        for account in unfinished {
            let mailbox = crate::inbox::Mailbox {
                login: account.login.clone(),
                fingerprint: account.identity.fingerprint,
            };
            self.finish_delete_of(admin, self.friend_writes(), &mailbox, None);
        }
    }

    /// What goes with the deleted account `of` taken, in order: its
    /// relationships, its sessions but `keep`, its mail, and last its
    /// listing as unfinished, which stays while any of it fails.
    fn finish_delete_of(
        &self,
        admin: &dyn AccountAdmin,
        friends: crate::messaging::FriendWrites<'_>,
        of: &crate::inbox::Mailbox,
        keep: Option<Uid>,
    ) {
        let purged = self.purge_relationships(&friends, of);
        self.end_account(|l| l == of.login, keep);
        drop(friends);
        if let Err(e) = purged {
            tracing::warn!(login = %of.login, "a delete finishes later: {e}");
            return;
        }
        if self.purge_mail(of).is_none() {
            return;
        }
        if let Err(e) = admin.finish_delete(&of.login) {
            tracing::warn!(login = %of.login, "a delete finishes later: {e}");
        }
    }

    /// The backend for `by`, and the login of the session it is, holding
    /// `need`; the operator holds everything.
    fn account_editor(
        &self,
        by: Editor,
        need: u8,
    ) -> Result<(&dyn AccountAdmin, Option<String>), AdminError> {
        match by {
            Editor::Session(uid) => Ok((self.admin_backend(uid, need)?, Some(self.login_of(uid)?))),
            Editor::Operator => Ok((self.account_admin()?, None)),
        }
    }

    /// The login of the session `by` is, which must manage roles; `None`
    /// for the operator.
    fn role_editor(&self, by: Editor) -> Result<Option<String>, AdminError> {
        match by {
            Editor::Session(uid) if !self.manages_roles(uid) => Err(AdminError::NotAllowed),
            Editor::Session(uid) => self.login_of(uid).map(Some),
            Editor::Operator => Ok(None),
        }
    }

    /// The backend, for the operator's reads.
    pub fn account_admin(&self) -> Result<&dyn AccountAdmin, AdminError> {
        self.admin.as_deref().ok_or(AdminError::Unsupported)
    }

    /// The backend, for a session holding `need`. A server without one
    /// says so to everybody, whatever they hold.
    fn admin_backend(&self, uid: Uid, need: u8) -> Result<&dyn AccountAdmin, AdminError> {
        let admin = self.admin.as_deref().ok_or(AdminError::Unsupported)?;
        if !self.access_of(uid).is_some_and(|a| a.has(need)) {
            return Err(AdminError::NotAllowed);
        }
        Ok(admin)
    }

    /// Hold account writes, and say one has begun.
    pub(crate) fn begin_account_write(&self) -> AccountWrite<'_> {
        let held = self
            .account_writes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        AccountWrite::begun(self, held)
    }

    /// Bumped as each account write begins and again as it ends, so odd
    /// while one is under way: read by a login before it authenticates,
    /// for [`Core::account_settled`].
    pub fn account_epoch(&self) -> u64 {
        self.account_epoch.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// A login's last word on its account, once its session `uid` is on
    /// the roster: an account write that began since `epoch`, or was under
    /// way then, may have told the account's sessions before this one was
    /// among them, so the account is read again and applied. `false` when
    /// it is gone, or links a key other than the one the session's login
    /// read, and the caller ends the session. Store I/O, so off the
    /// reactor.
    pub fn account_settled(&self, uid: Uid, epoch: u64) -> bool {
        let Some(admin) = self.admin.as_deref() else {
            return true;
        };
        if epoch % 2 == 0 && self.account_epoch() == epoch {
            self.settle(uid);
            return true;
        }
        let Some((login, identity)) =
            (self.roster.lock().unwrap().users.get(&uid)).map(|s| (s.login.clone(), s.identity))
        else {
            return true;
        };
        let _writing = self
            .account_writes
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        match admin.read_account(&login) {
            // Rotated away since: what it wrote under the old key would be
            // stranded there.
            Ok(account)
                if identity.is_some()
                    && account
                        .identity
                        .fingerprint
                        .is_some_and(|fp| Some(fp) != identity) =>
            {
                false
            }
            Ok(account) => {
                self.apply_account(&account);
                self.settle(uid);
                true
            }
            Err(AdminError::NoSuchAccount) => false,
            // Left unsettled, so each act reads the account for itself.
            Err(e) => {
                tracing::warn!(login, "account recheck skipped: {e}");
                true
            }
        }
    }

    /// `uid`'s login has had its last word: what changes its account from
    /// now on marks it ([`give_account`], an unlink, a link).
    fn settle(&self, uid: Uid) {
        if let Some(s) = self.roster.lock().unwrap().users.get_mut(&uid) {
            s.settled = true;
        }
    }

    fn login_of(&self, uid: Uid) -> Result<String, AdminError> {
        let r = self.roster.lock().unwrap();
        r.users
            .get(&uid)
            .map(|s| s.login.clone())
            .ok_or(AdminError::NotAllowed)
    }

    /// Bring every session up to date with its account file, for an
    /// operator who edited accounts or roles outside the server (`hxd
    /// account`, `hxd role`, or by hand) and sent SIGHUP: each account is
    /// applied as an administrator's edit is, and the sessions of one
    /// that is gone are disconnected. Answers how many sessions were told
    /// and ended.
    pub fn reload_accounts(&self) -> (usize, usize) {
        let Some(admin) = self.admin.as_deref() else {
            return (0, 0);
        };
        let _writing = self.begin_account_write();
        if let Err(e) = admin.reload() {
            tracing::error!("account reload: {e}");
        }
        // A role recolored by hand: its holders' classic rows take it
        // silently, and ng clients redraw from `roles_changed`.
        self.refresh_role_colors();
        self.roles_changed();
        let mut logins: Vec<String> = {
            let r = self.roster.lock().unwrap();
            r.users
                .values()
                .filter(|s| !s.system)
                .map(|s| s.login.clone())
                .collect()
        };
        logins.sort();
        logins.dedup();
        let mut accounts = std::collections::HashMap::new();
        let mut gone = std::collections::HashSet::new();
        // Read with the roster unlocked: the store is file I/O.
        for login in logins {
            match admin.read_account(&login) {
                Ok(account) => {
                    accounts.insert(login, account);
                }
                Err(AdminError::NoSuchAccount) => {
                    gone.insert(login);
                }
                Err(e) => tracing::warn!(login, "account reload skipped: {e}"),
            }
        }
        // Each step once for every session together, not once an
        // account: each walks the roster or the rooms.
        let ended = self.end_account(|l| gone.contains(l), None);
        (self.apply_accounts(|l| accounts.get(l)), ended)
    }

    /// Disconnect every session logged in as a login `gone` names but
    /// `keep`, which stays connected for its reply, its relationships ended
    /// with its account.
    fn end_account(&self, gone: impl Fn(&str) -> bool, keep: Option<Uid>) -> usize {
        let mut r = self.roster.lock().unwrap();
        if let Some(keep) = keep.filter(|u| r.users.get(u).is_some_and(|s| gone(&s.login))) {
            r.account_gone(keep);
        }
        let ended: Vec<Uid> = r
            .users
            .iter()
            .filter(|(u, s)| Some(**u) != keep && !s.system && gone(&s.login))
            .map(|(u, _)| *u)
            .collect();
        for target in &ended {
            let _ = crate::chat::kick_in(&mut r, *target);
        }
        ended.len()
    }

    /// Give every session logged in as `account` what it now says.
    /// Answers how many were told.
    pub(crate) fn apply_account(&self, account: &Account) -> usize {
        self.apply_accounts(|l| (l == account.login).then_some(account))
    }

    /// Give every session whose login `account_of` answers that account.
    fn apply_accounts<'a>(&self, account_of: impl Fn(&str) -> Option<&'a Account>) -> usize {
        let roles = self.roles_shown();
        let mut r = self.roster.lock().unwrap();
        let told: Vec<(Uid, &Account)> = r
            .users
            .iter()
            .filter(|(_, s)| !s.system)
            .filter_map(|(u, s)| Some((*u, account_of(&s.login)?)))
            .collect();
        let uids: Vec<Uid> = told.iter().map(|(u, _)| *u).collect();
        let listed_before = r.room_shown(None, Some(&uids));
        let rows: Vec<Row> = told
            .iter()
            .filter_map(|&(uid, account)| give_account(&mut r, uid, account, Some(&roles)))
            .collect();
        announce(&mut r, rows, self.bulk_rows.unwrap_or(BULK_ROWS));
        // What it may read may have narrowed (docs/chat-rooms.md §5).
        r.room_reconcile();
        r.room_announce(listed_before, None, Some(&uids));
        uids.len()
    }

    /// Deny session `uid` what `mask` names, whatever its account says,
    /// and tell it as an account edit is told; an empty mask lifts it.
    /// With `[server] coalesce`, a mask is its person's: it is set on
    /// every device of the person `uid` is, or whose row it is, and
    /// replaces whatever mask a device of it had before it joined.
    /// `false` when there is no such session, or no account behind it to
    /// derive what is left from.
    pub fn set_session_mask(&self, uid: Uid, mask: DenyMask) -> bool {
        // Before the roster, which is then held throughout: a device
        // joining the person meanwhile is either masked here or takes the
        // mask as it joins.
        let roles = self.roles_shown();
        let mut r = self.roster.lock().unwrap();
        // A person's mask is every device's, as its account is; a row is
        // its person's even once the device that held it has gone.
        let uids: Vec<Uid> = r
            .person_members(uid)
            .or_else(|| r.person_members(r.row_uid(uid)))
            .map_or_else(|| vec![uid], <[Uid]>::to_vec);
        let Some(account) = uids
            .first()
            .and_then(|m| r.users.get(m))
            .and_then(|s| s.account.clone())
        else {
            return false;
        };
        let listed_before = r.room_shown(None, Some(&uids));
        let mut rows = Vec::new();
        for &m in &uids {
            let Some(s) = r.users.get_mut(&m) else {
                continue;
            };
            s.mask = mask;
            rows.extend(give_account(&mut r, m, &account, Some(&roles)));
        }
        announce(&mut r, rows, self.bulk_rows.unwrap_or(BULK_ROWS));
        r.room_reconcile();
        r.room_announce(listed_before, None, Some(&uids));
        true
    }

    /// Session `uid`'s account as it has it now, its mask applied: what
    /// [`Event::AccountChanged`] would carry.
    pub fn session_account(&self, uid: Uid) -> Option<Account> {
        let r = self.roster.lock().unwrap();
        let s = r.users.get(&uid)?;
        s.account.as_ref().map(|a| a.masked(&s.mask))
    }

    /// Session `uid`'s mask, for a frontend that reads its account again.
    pub fn mask_of(&self, uid: Uid) -> DenyMask {
        let r = self.roster.lock().unwrap();
        r.users.get(&uid).map(|s| s.mask).unwrap_or_default()
    }
}

/// May the account `login` names make a role `before` into `after`,
/// with its holders reading as `now` and then as `then`: it manages
/// roles, the role grants nothing it lacks either side of the edit, and
/// every holder is one it could edit and could have made so, as
/// account-admin.md §1 has it for an account. Read inside the backend's
/// writes, as [`actor`] is.
fn role_may(
    admin: &dyn AccountAdmin,
    login: &str,
    before: Option<&RoleView>,
    after: Option<&RoleView>,
    now: &[Account],
    then: &[Account],
) -> Result<(), AdminError> {
    let actor = admin.read_account(login).map_err(|e| match e {
        AdminError::NoSuchAccount => AdminError::NotAllowed,
        e => e,
    })?;
    if !actor.manage_roles {
        return Err(AdminError::NotAllowed);
    }
    if before
        .into_iter()
        .chain(after)
        .any(|r| grants_beyond(&actor, r))
        // No gate is beyond one who may manage roles.
        || now.iter().chain(then).any(|h| beyond(&actor, h, &[]))
    {
        return Err(AdminError::Outranked);
    }
    Ok(())
}

/// A roster row an account change altered, for [`announce`]: the row,
/// and whether only what a classic row cannot show changed: its roles,
/// its pronouns.
type Row = (crate::UserInfo, bool);

/// Tell everyone of `rows`, or, past `bulk` of them, tell a wire that can
/// sync that its roster is stale rather than send it each one: one change
/// may not push a session near its queue's cap.
pub(crate) fn announce(r: &mut RosterInner, rows: Vec<Row>, bulk: usize) {
    // A person's sessions are one row, told once, as it stands once every
    // session's account is changed, and only to the roles wires if no
    // session of it changed more than its roles.
    let mut once: Vec<Row> = Vec::new();
    for (info, only_roles) in rows {
        match once.iter_mut().find(|(seen, _)| seen.uid == info.uid) {
            Some((_, only)) => *only &= only_roles,
            None => once.push((info, only_roles)),
        }
    }
    let stale = once.len() > bulk;
    if stale {
        r.broadcast_where(&Event::RosterStale, None, |s| s.info.transport.roles);
    }
    for (info, only_roles) in once {
        let info = r.row_now(info);
        r.tell_row_where(Event::Changed(info), |s| {
            let syncs = s.info.transport.roles;
            !(stale && syncs) && (!only_roles || syncs)
        });
    }
}

/// The color of the highest colored role of `listed` that exists, from
/// `roles`, highest first (`docs/roles.md` §8).
pub(crate) fn role_color(roles: &[RoleView], listed: &[String]) -> Option<u32> {
    roles
        .iter()
        .filter(|r| listed.contains(&r.name))
        .find_map(|r| r.color)
}

/// Give session `uid` `account` as its mask leaves it, and tell it.
/// Answers its roster row if that changed, for the caller to announce.
/// Give session `uid` `account` under its mask, and tell it. `roles`
/// draw its role color; without them it keeps the one it has, for a
/// change, a mask's, that cannot alter it.
pub(crate) fn give_account(
    r: &mut RosterInner,
    uid: Uid,
    account: &Account,
    roles: Option<&[RoleView]>,
) -> Option<Row> {
    // A session that is not a bot's came in by what never reaches one,
    // so whatever way its account has become one, it goes.
    if account.is_bot() && !r.users.get(&uid)?.info.bot {
        let _ = crate::chat::kick_in(r, uid);
        return None;
    }
    let lobby = r.last_ids.get(&0).copied().unwrap_or(0);
    let row = r.row_uid(uid);
    let pronouns_off = r.pronouns_off;
    let s = r.users.get_mut(&uid)?;
    // A guest's key is its own, never its account's.
    if let Some(key) = s.identity.filter(|_| s.login != "guest") {
        s.key_given_up = account.identity.fingerprint != Some(key);
    }
    let effective = account.masked(&s.mask);
    // A change to its pronouns alone is the row's, told as one, and no
    // change to what the session may do.
    let only_pronouns = s.account.as_deref().is_some_and(|was| {
        was != account && {
            let mut was = was.clone();
            was.pronouns.clone_from(&account.pronouns);
            was == *account
        }
    });
    s.account = Some(Box::new(account.clone()));
    let admin = effective.access.has(bit::DISCONNECT_USERS);
    let name = (!effective.access.has(bit::USE_ANY_NAME)).then(|| {
        effective
            .name
            .chars()
            .take(FIELD_MAX_CHARS)
            .collect::<String>()
    });
    // What it hears of the lobby starts again with the right to read it
    // (`crate::reaction`).
    match (
        s.access.has(bit::READ_CHAT),
        effective.access.has(bit::READ_CHAT),
    ) {
        (true, false) => {
            s.heard_from.remove(&0);
        }
        (false, true) => {
            s.heard_from.insert(0, lobby);
        }
        _ => {}
    }
    // The kick bit is what lets a session see the devices under other
    // people's rows (`crate::coalesce`): gained or lost, its user list is
    // fetched again, once it has one: a session not yet sent its list
    // (pending, or a device joining its person) reads it as it now is.
    let kicks = s.access.has(bit::DISCONNECT_USERS);
    let devices_seen = s.told_roster
        && s.info.transport.persons
        && kicks != effective.access.has(bit::DISCONNECT_USERS);
    // What it holds for a resume of other people's devices is no longer
    // its to see (what a live channel already carried, it saw).
    if devices_seen && kicks {
        s.outbox.lose_devices(row);
    }
    s.access = effective.access;
    s.can_detach = effective.can_detach;
    s.has_inbox = effective.has_inbox;
    s.attach_news = effective.attach_news;
    s.set_avatar = effective.set_avatar;
    s.moderate = effective.moderate;
    s.can_spam = effective.can_spam;
    s.manage_rooms = effective.manage_rooms;
    s.set_subject = effective.set_subject;
    s.is_person = effective.is_person();
    let role_color = roles.map_or(s.info.role_color, |roles| role_color(roles, &account.roles));
    // A color a classic client draws, so not a change of roles alone.
    let recolored = std::mem::take(&mut s.recolored) || s.info.role_color != role_color;
    let mut shown =
        s.info.admin != admin || s.info.role_color != role_color || s.info.bot != account.is_bot();
    s.info.bot = account.is_bot();
    let pronouns = crate::pronouns::shown(account, &s.mask).filter(|_| !pronouns_off);
    // What only the ng wire shows on a row.
    let ng_changed = s.info.roles != account.roles || s.info.pronouns != pronouns;
    s.info.pronouns = pronouns;
    s.info.admin = admin;
    s.info.role_color = role_color;
    s.info.roles.clone_from(&account.roles);
    let renamed = name.as_ref().is_some_and(|n| s.info.nick != *n);
    if let Some(name) = name {
        s.info.nick = name;
    }
    shown |= renamed;
    // A change to its roles or pronouns alone, to the wires that can
    // show one.
    let only_roles = !shown && ng_changed;
    let shown = ((shown || ng_changed) && s.live()).then(|| r.row_view(&r.users[&uid]));
    // Self-info carries the role color too.
    if !only_pronouns || recolored {
        r.send_to(uid, Event::AccountChanged(Box::new(effective)));
    }
    if devices_seen {
        r.send_to(uid, Event::RosterStale);
    }
    // The admin bit never crosses a link; only the name does.
    if shown.is_some() && renamed {
        r.export_changed(uid);
    }
    shown.map(|info| (info, only_roles))
}

/// An account write under way, from [`Core::begin_account_write`]:
/// `account_writes` held, and the epoch odd from its start until it ends,
/// so a login that read the epoch meanwhile reads its account again.
pub(crate) struct AccountWrite<'a> {
    epoch: &'a std::sync::atomic::AtomicU64,
    _held: crate::instrument::TimedGuard<'a, crate::roster::AccountWrites>,
}

impl<'a> AccountWrite<'a> {
    fn begun(
        core: &'a Core,
        held: crate::instrument::TimedGuard<'a, crate::roster::AccountWrites>,
    ) -> Self {
        let epoch = &core.account_epoch;
        epoch.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        AccountWrite { epoch, _held: held }
    }
}

impl Drop for AccountWrite<'_> {
    // Before the hold goes, so the next write's start is never seen first.
    fn drop(&mut self) {
        self.epoch.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};

    use super::*;
    use crate::account::{AccountConfig, IdentityLink, WriteCheck};
    use crate::roster::{test_attach, test_attach_on};
    use crate::AccessBits;

    /// Accounts in a map, for what this module decides apart from files.
    #[derive(Default)]
    struct Accounts(Mutex<HashMap<String, Account>>);

    fn account(login: &str, access: AccessBits) -> Account {
        let config = AccountConfig {
            access,
            ..Default::default()
        };
        Account::new(
            login.into(),
            login.into(),
            true,
            IdentityLink::default(),
            config,
        )
    }

    impl AccountAdmin for Accounts {
        fn read_account(&self, login: &str) -> Result<Account, AdminError> {
            self.0
                .lock()
                .unwrap()
                .get(login)
                .cloned()
                .ok_or(AdminError::NoSuchAccount)
        }
        fn list_accounts(&self) -> Result<Vec<Account>, AdminError> {
            Ok(self.0.lock().unwrap().values().cloned().collect())
        }
        fn write_account(
            &self,
            edit: &AccountEdit,
            check: WriteCheck<'_>,
        ) -> Result<Account, AdminError> {
            // Unlocked for the check, which reads accounts too.
            let existing = self.read_account(&edit.login).ok();
            let mut after = existing
                .clone()
                .unwrap_or_else(|| account(&edit.login, AccessBits::empty()));
            if let Some(access) = edit.access {
                after = account(&edit.login, access);
            }
            check(existing.as_ref(), &after)?;
            self.0
                .lock()
                .unwrap()
                .insert(edit.login.clone(), after.clone());
            Ok(after)
        }
        fn delete_account(
            &self,
            login: &str,
            check: &dyn Fn(&Account) -> Result<(), AdminError>,
        ) -> Result<(), AdminError> {
            check(&self.read_account(login)?)?;
            self.0.lock().unwrap().remove(login);
            Ok(())
        }
    }

    const USERS: [u8; 4] = [
        bit::READ_USERS,
        bit::CREATE_USERS,
        bit::MODIFY_USERS,
        bit::DELETE_USERS,
    ];

    /// A core with `root`, who may do anything to accounts, logged in, and
    /// `bob`, who may chat, not yet.
    fn server() -> (Core, Arc<Accounts>, Uid) {
        let accounts = Arc::new(Accounts::default());
        let chat = AccessBits::empty().with(bit::SEND_CHAT);
        let root = USERS.iter().fold(chat, |a, b| a.with(*b));
        for a in [account("root", root), account("bob", chat)] {
            accounts.0.lock().unwrap().insert(a.login.clone(), a);
        }
        let core = Core::new().with_admin(accounts.clone());
        let (uid, _) = test_attach(&core, "root", root);
        (core, accounts, uid)
    }

    #[test]
    fn a_bot_shows_on_its_row_from_login_and_through_a_reload() {
        let (core, accounts, _) = server();
        let watching = account("watcher", AccessBits::empty());
        accounts
            .0
            .lock()
            .unwrap()
            .insert("watcher".into(), watching);
        let (_, mut watcher) = test_attach(&core, "watcher", AccessBits::empty());
        let mut relay = account("relay", AccessBits::empty());
        relay.config.bot = true;
        accounts
            .0
            .lock()
            .unwrap()
            .insert("relay".into(), relay.clone());
        let (uid, _) = core
            .attach(crate::roster::AttachInfo {
                account: Some(Box::new(relay)),
                ..crate::roster::test_attach_info("relay", AccessBits::empty())
            })
            .unwrap();
        core.announce(uid);
        let bot = |core: &Core| core.roster.lock().unwrap().users[&uid].info.bot;
        assert!(bot(&core));
        let told = |rx: &mut crate::Events| {
            crate::roster::drain(rx).into_iter().find_map(|e| match e {
                Event::Changed(u) if u.uid == uid => Some(u.bot),
                _ => None,
            })
        };
        crate::roster::drain(&mut watcher);
        accounts
            .0
            .lock()
            .unwrap()
            .insert("relay".into(), account("relay", AccessBits::empty()));
        core.reload_accounts();
        assert!(!bot(&core));
        assert_eq!(told(&mut watcher), Some(false));

        // A session up before its account became a bot's came in by
        // what no longer reaches it.
        let mut relay = account("relay", AccessBits::empty());
        relay.config.bot = true;
        accounts.0.lock().unwrap().insert("relay".into(), relay);
        core.reload_accounts();
        assert!(core.roster.lock().unwrap().users[&uid].kicked);
    }

    #[test]
    fn a_login_attached_after_its_account_changed_is_brought_up_to_date() {
        let (core, _, root) = server();
        // Bob's login reads the account, then root curbs it before bob's
        // session is on the roster to be told.
        let epoch = core.account_epoch();
        let edit = AccountEdit {
            login: "bob".into(),
            access: Some(AccessBits::empty()),
            ..Default::default()
        };
        core.account_write(root, &edit, WriteMode::Modify).unwrap();
        let (bob, _) = test_attach(&core, "bob", AccessBits::empty().with(bit::SEND_CHAT));
        assert!(core.account_settled(bob, epoch));
        assert_eq!(core.access_of(bob), Some(AccessBits::empty()));
    }

    #[test]
    fn a_login_attached_after_its_account_was_deleted_is_refused() {
        let (core, _, root) = server();
        let epoch = core.account_epoch();
        core.account_delete(root, "bob").unwrap();
        let (bob, _) = test_attach(&core, "bob", AccessBits::empty().with(bit::SEND_CHAT));
        assert!(!core.account_settled(bob, epoch));
    }

    /// [`Accounts`], a delete waiting where its park holds it once it
    /// has begun.
    struct Parked(Arc<Accounts>, Arc<crate::relationships::failing::Park>);

    impl AccountAdmin for Parked {
        fn read_account(&self, login: &str) -> Result<Account, AdminError> {
            self.1.at("read");
            self.0.read_account(login)
        }
        fn list_accounts(&self) -> Result<Vec<Account>, AdminError> {
            self.0.list_accounts()
        }
        fn write_account(
            &self,
            edit: &AccountEdit,
            check: WriteCheck<'_>,
        ) -> Result<Account, AdminError> {
            self.0.write_account(edit, check)
        }
        fn delete_account(
            &self,
            login: &str,
            check: &dyn Fn(&Account) -> Result<(), AdminError>,
        ) -> Result<(), AdminError> {
            self.1.at("delete");
            self.0.delete_account(login, check)
        }
    }

    #[test]
    fn a_login_that_read_its_account_while_its_delete_was_under_way_is_refused() {
        let (_, accounts, _) = server();
        let park = Arc::new(crate::relationships::failing::Park::default());
        let core = Core::new().with_admin(Arc::new(Parked(accounts.clone(), park.clone())));
        let root = accounts.read_account("root").unwrap().access;
        let (root, _) = test_attach(&core, "root", root);
        let parked = park.arm("delete");
        std::thread::scope(|t| {
            let deleting = t.spawn(|| core.account_delete(root, "bob"));
            parked.arrived();
            // Bob's login reads the epoch and his account while the delete
            // is under way, and is on the roster only once it has ended
            // every session of his it found.
            let epoch = core.account_epoch();
            assert!(accounts.read_account("bob").is_ok());
            parked.release();
            deleting.join().unwrap().unwrap();
            let (bob, _) = test_attach(&core, "bob", AccessBits::empty().with(bit::SEND_CHAT));
            assert!(!core.account_settled(bob, epoch));
        });
    }

    /// The operator's update reads the account it changes under the
    /// account-write hold, so no write lands between its read and its
    /// write: the hold is under way at the read.
    #[test]
    fn an_operator_update_reads_its_account_under_the_hold() {
        let (_, accounts, _) = server();
        let park = Arc::new(crate::relationships::failing::Park::default());
        let core = Core::new().with_admin(Arc::new(Parked(accounts, park.clone())));
        let parked = park.arm("read");
        std::thread::scope(|t| {
            let updating = t.spawn(|| {
                core.operator_account_update("bob", |a| {
                    Ok(AccountEdit {
                        login: a.login.clone(),
                        ..Default::default()
                    })
                })
            });
            parked.arrived();
            assert_eq!(core.account_epoch() % 2, 1, "read before the hold");
            parked.release();
            updating.join().unwrap().unwrap();
        });
    }

    #[test]
    fn a_login_nothing_changed_under_is_not_read_again() {
        let (core, accounts, _) = server();
        let epoch = core.account_epoch();
        let (bob, _) = test_attach(&core, "bob", AccessBits::empty().with(bit::SEND_CHAT));
        // Gone from the store, unbeknownst to anyone who would bump the
        // epoch: a settled login does not look.
        accounts.0.lock().unwrap().remove("bob");
        assert!(core.account_settled(bob, epoch));
    }

    fn bits(bits: &[u8]) -> AccessBits {
        bits.iter().fold(AccessBits::empty(), |a, b| a.with(*b))
    }

    /// What session `uid` may do as the roster has it, and as it was
    /// last told.
    fn seen(core: &Core, uid: Uid, rx: &mut crate::Events) -> (AccessBits, bool, Option<Account>) {
        let told = crate::roster::drain(rx)
            .into_iter()
            .rev()
            .find_map(|e| match e {
                Event::AccountChanged(a) => Some(*a),
                _ => None,
            });
        let r = core.roster.lock().unwrap();
        let s = &r.users[&uid];
        (s.access, s.attach_news, told)
    }

    #[test]
    fn past_bulk_rows_a_wire_that_syncs_is_told_its_roster_is_stale() {
        let ng = crate::Transport {
            roles: true,
            ..Default::default()
        };
        // How many accounts change, whether only their roles do, and what
        // each wire hears: user_changed and roster_stale on ng, then
        // user_changed on classic.
        for (n, only_roles, heard) in [
            (2, false, (2, 0, 2)),
            (3, false, (0, 1, 3)),
            (2, true, (2, 0, 0)),
            (3, true, (0, 1, 0)),
        ] {
            let accounts = Arc::new(Accounts::default());
            let core = Core::new().with_admin(accounts.clone()).with_bulk_rows(2);
            let logins: Vec<String> = (0..n).map(|i| format!("u{i}")).collect();
            for login in logins.iter().map(String::as_str).chain(["ng", "classic"]) {
                let a = account(login, AccessBits::empty());
                accounts.0.lock().unwrap().insert(a.login.clone(), a);
            }
            let (_, mut on_ng) = test_attach_on(&core, "ng", AccessBits::empty(), ng.clone());
            let (_, mut on_classic) = test_attach(&core, "classic", AccessBits::empty());
            for login in &logins {
                test_attach(&core, login, AccessBits::empty());
                let mut a = account(login, AccessBits::empty());
                if only_roles {
                    a.roles = vec!["r".into()];
                } else {
                    a = account(login, bits(&[bit::DISCONNECT_USERS]));
                }
                accounts.0.lock().unwrap().insert(a.login.clone(), a);
            }
            crate::roster::drain(&mut on_ng);
            crate::roster::drain(&mut on_classic);
            core.reload_accounts();
            let count = |events: &[Event]| {
                let changed = events
                    .iter()
                    .filter(|e| matches!(e, Event::Changed(_)))
                    .count();
                let stale = events
                    .iter()
                    .filter(|e| matches!(e, Event::RosterStale))
                    .count();
                (changed, stale)
            };
            let (ng_changed, ng_stale) = count(&crate::roster::drain(&mut on_ng));
            let (classic_changed, classic_stale) = count(&crate::roster::drain(&mut on_classic));
            assert_eq!(classic_stale, 0);
            assert_eq!(
                (ng_changed, ng_stale, classic_changed),
                heard,
                "{n} {only_roles}"
            );
        }
    }

    #[test]
    fn a_sessions_mask_outlasts_edits_and_reloads_of_its_account() {
        let (core, accounts, root) = server();
        let chat = bits(&[bit::READ_CHAT, bit::SEND_CHAT, bit::SEND_MEDIA]);
        let root_bits = USERS
            .iter()
            .fold(chat.with(bit::SEND_MSGS), |a, b| a.with(*b));
        for a in [account("root", root_bits), account("bob", chat)] {
            accounts.0.lock().unwrap().insert(a.login.clone(), a);
        }
        let (bob, mut rx) = test_attach(&core, "bob", AccessBits::empty());
        let mask = DenyMask {
            access: bits(&[bit::READ_CHAT, bit::SEND_MEDIA]),
            ..Default::default()
        };
        assert!(
            !core.set_session_mask(bob, mask),
            "no account to derive from"
        );
        core.reload_accounts();
        assert_eq!(seen(&core, bob, &mut rx).0, chat.with(bit::CHAT_HISTORY));

        // Bit 56 and attach_news derive from what the mask denies, so
        // they go with it.
        assert!(core.set_session_mask(bob, mask));
        let (access, attach_news, told) = seen(&core, bob, &mut rx);
        assert_eq!(access, bits(&[bit::SEND_CHAT]));
        assert!(!attach_news);
        let told = told.unwrap();
        assert_eq!((told.access, told.attach_news), (access, false));

        let edit = AccountEdit {
            login: "bob".into(),
            access: Some(chat.with(bit::SEND_MSGS)),
            ..Default::default()
        };
        core.account_write(root, &edit, WriteMode::Modify).unwrap();
        let (access, attach_news, told) = seen(&core, bob, &mut rx);
        assert_eq!(access, bits(&[bit::SEND_CHAT, bit::SEND_MSGS]));
        assert!(!attach_news);
        assert_eq!(told.unwrap().access, access);

        accounts
            .0
            .lock()
            .unwrap()
            .insert("bob".into(), account("bob", chat.with(bit::VOICE_CHAT)));
        core.reload_accounts();
        let (access, attach_news, _) = seen(&core, bob, &mut rx);
        assert_eq!(access, bits(&[bit::SEND_CHAT, bit::VOICE_CHAT]));
        assert!(!attach_news);

        assert!(core.set_session_mask(bob, DenyMask::default()));
        let (access, attach_news, told) = seen(&core, bob, &mut rx);
        assert_eq!(access, chat.with(bit::VOICE_CHAT).with(bit::CHAT_HISTORY));
        assert!(attach_news);
        assert_eq!(told.unwrap().access, access);
    }

    #[test]
    fn whom_an_administrator_may_change_is_judged_by_their_account_unmasked() {
        let (core, accounts, root) = server();
        let media = bits(&[bit::SEND_CHAT, bit::SEND_MEDIA]);
        let root_bits = USERS.iter().fold(media, |a, b| a.with(*b));
        accounts
            .0
            .lock()
            .unwrap()
            .insert("root".into(), account("root", root_bits));
        core.reload_accounts();
        let mask = DenyMask {
            access: bits(&[bit::SEND_MEDIA]),
            ..Default::default()
        };
        assert!(core.set_session_mask(root, mask));
        let edit = AccountEdit {
            login: "bob".into(),
            access: Some(media),
            ..Default::default()
        };
        core.account_write(root, &edit, WriteMode::Modify).unwrap();
    }
}
