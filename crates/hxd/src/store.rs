//! `[store]`: which file is the core file, and where each separate store
//! lives (`docs/proposals/account-store.md` §4.1). Every path to a store's
//! file, the server's and the operator commands' alike, is answered here,
//! so a command cannot look in one file while the server writes another.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use hxd_core::outbox::StoreName;
use hxd_store_sqlite::{Peek, SqliteStore, Synchronous};
use serde::Deserialize;

use crate::{database_path, Config, InboxSync};

/// `[store]`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreSection {
    /// The core file, which a server requires named (D16). Absent, the
    /// file the sections resolve to, which the commands read and a start
    /// names in its refusal: `[inbox] db`, else `[history] db`, else
    /// `[news] db`, else `hxd-ng.db` in the directory that holds `[paths]
    /// accounts`.
    pub path: Option<PathBuf>,
    /// The core file's `synchronous`. Absent, `[inbox] sync`.
    pub sync: Option<InboxSync>,
    /// The admin socket's path; `""` turns it off. Absent, `sock` in the
    /// directory `<core file>.admin`.
    pub admin_socket: Option<PathBuf>,
    /// `false`: a new install is made with no guest account. Absent, it
    /// has one.
    pub guest: Option<bool>,
}

/// A store that may live in a file other than the core's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Store {
    History,
    News,
    Avatars,
    Push,
}

impl Store {
    pub const ALL: [Store; 4] = [Store::History, Store::News, Store::Avatars, Store::Push];

    pub fn parse(s: &str) -> Option<Store> {
        Self::ALL.into_iter().find(|t| t.name() == s)
    }

    fn outbox(self) -> StoreName {
        match self {
            Store::History => StoreName::History,
            Store::News => StoreName::News,
            Store::Avatars => StoreName::Avatars,
            Store::Push => StoreName::Push,
        }
    }

    /// The table whose ids the core names, by the reports, the
    /// moderation trail and the replies that point into this store.
    fn named_table(self) -> Option<&'static str> {
        match self {
            Store::History => Some("chat_line"),
            Store::News => Some("news_article"),
            Store::Avatars | Store::Push => None,
        }
    }

    pub fn configured(self, config: &Config) -> bool {
        self.section(config).is_some()
    }

    pub fn name(self) -> &'static str {
        match self {
            Store::History => "history",
            Store::News => "news",
            Store::Avatars => "avatars",
            Store::Push => "push",
        }
    }

    /// `Some` when the section is configured, holding its own `db` key.
    fn section(self, config: &Config) -> Option<Option<&PathBuf>> {
        match self {
            Store::History => config.history.as_ref().map(|s| s.db.as_ref()),
            Store::News => config.news.as_ref().map(|s| s.db.as_ref()),
            Store::Avatars => config.avatars.as_ref().map(|s| s.db.as_ref()),
            Store::Push => config.push.as_ref().map(|s| s.db.as_ref()),
        }
    }

    /// The file a section with no `db` of its own shared before the core
    /// file was placed: the first section before it in this order that
    /// names one.
    fn shared(self, config: &Config) -> Option<PathBuf> {
        let inbox = config.inbox.as_ref().map(|i| i.db.clone());
        let history = || config.history.as_ref().and_then(|h| h.db.clone());
        let news = || config.news.as_ref().and_then(|n| n.db.clone());
        match self {
            Store::History => inbox,
            Store::News => inbox.or_else(history),
            Store::Avatars | Store::Push => inbox.or_else(history).or_else(news),
        }
    }

    fn key(self) -> String {
        format!("placed:{}", self.name())
    }
}

pub(crate) const ORIGIN: &str = "core_origin";
/// The core file's random id, which each separate store's file carries,
/// so no store is brought forward from another server's core.
pub(crate) const CORE_ID: &str = "core_id";
/// The core was made by a build that places stores: a section added later
/// with no file of its own gets one beside the core.
pub(crate) const CREATED: &str = "created";
/// The core was there before: such a section goes where it went before,
/// where an earlier run of it may have left its rows.
const ADOPTED: &str = "adopted";

/// The file the sections resolve the core to, before `[store] path`.
fn sections_core(config: &Config) -> Option<PathBuf> {
    config
        .inbox
        .as_ref()
        .map(|i| i.db.clone())
        .or_else(|| config.history.as_ref().and_then(|h| h.db.clone()))
        .or_else(|| config.news.as_ref().and_then(|n| n.db.clone()))
}

fn peek(path: &Path) -> Result<hxd_store_sqlite::Peek, String> {
    hxd_store_sqlite::peek(path).map_err(|e| format!("{}: {e}", path.display()))
}

/// `hxd-ng.db` beside the accounts directory, where an operator's data is.
fn default_core(config: &Config) -> PathBuf {
    config
        .paths
        .accounts
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .join("hxd-ng.db")
}

/// The core file this config names.
pub fn core_path(config: &Config) -> PathBuf {
    config
        .store
        .path
        .clone()
        .or_else(|| sections_core(config))
        .unwrap_or_else(|| default_core(config))
}

/// Where every store lives, and what is still to be recorded of it.
#[derive(Debug)]
pub struct Layout {
    pub core: PathBuf,
    pub sync: Synchronous,
    paths: [Option<PathBuf>; 4],
    /// `store_meta` rows the core does not hold yet: its origin, and the
    /// placements of configured stores first seen at this start.
    due: Vec<(String, String)>,
}

impl Layout {
    /// Whether this is a new install's: none of the files it names was
    /// there before.
    pub fn created(&self) -> bool {
        (self.due.iter()).any(|(k, v)| k == ORIGIN && v == CREATED)
    }

    /// Resolve the layout, refusing a config that would put core data in
    /// a second file. Reads the files it names and writes none.
    pub fn resolve(config: &Config) -> Result<Layout, String> {
        let core = core_path(config);
        let core_key = database_path(&core)?;
        if let Some(inbox) = &config.inbox {
            if database_path(&inbox.db)? != core_key {
                return Err(format!(
                    "[inbox] db names {}, but the core file is {}: the inbox is kept in the \
                     core file, so [inbox] db must name it",
                    inbox.db.display(),
                    core.display()
                ));
            }
        }
        // Any file the sections could have made the core: core data found
        // there, outside the core, was left by an earlier layout.
        let candidates = [
            config.history.as_ref().and_then(|h| h.db.clone()),
            config.news.as_ref().and_then(|n| n.db.clone()),
            Some(default_core(config)),
        ];
        for candidate in candidates.into_iter().flatten() {
            if !candidate.exists() || database_path(&candidate)? == core_key {
                continue;
            }
            if peek(&candidate)?.core_rows {
                return Err(format!(
                    "{} holds core data (bans, the moderation trail, relationships, mail, or \
                     its record of being the core), but this config makes {} the core file, \
                     and core data is never moved between files. Set [store] path = {:?}, \
                     with [inbox] db naming the same file if there is an [inbox]; if {} holds \
                     core data too, the two must be made one by hand",
                    candidate.display(),
                    core.display(),
                    candidate,
                    core.display(),
                ));
            }
        }

        let meta = match core.exists() {
            true => peek(&core)?.meta,
            false => Default::default(),
        };
        let mut due = Vec::new();
        let created = match meta.get(ORIGIN).map(String::as_str) {
            Some(CREATED) => true,
            Some(ADOPTED) => false,
            Some(other) => {
                return Err(format!(
                    "{}: unknown {ORIGIN} {other:?}, written by a newer hxd?",
                    core.display()
                ))
            }
            None => {
                // A new install: none of the files the sections name, for
                // the core or for a configured store, exists yet.
                // A file with no schema is one whose creation never got as
                // far as its first transaction.
                let named = std::iter::once(Some(core.clone()))
                    .chain(std::iter::once(sections_core(config)))
                    .chain(Store::ALL.iter().filter_map(|s| {
                        s.section(config)
                            .map(|own| own.cloned().or_else(|| s.shared(config)))
                    }));
                let mut created = true;
                for p in named.flatten() {
                    if p.exists() && peek(&p)?.schema {
                        created = false;
                    }
                }
                let origin = if created { CREATED } else { ADOPTED };
                due.push((ORIGIN.to_string(), origin.to_string()));
                created
            }
        };

        if !meta.contains_key(CORE_ID) {
            due.push((CORE_ID.to_string(), random_hex()));
        }

        let base = core.parent().unwrap_or(Path::new(""));
        // Placements are kept relative to the core's directory as it
        // resolves, whatever directory the next start runs from.
        let home = core_key.parent().unwrap_or(Path::new("/"));
        let mut paths: [Option<PathBuf>; 4] = Default::default();
        for (i, store) in Store::ALL.into_iter().enumerate() {
            let placed = meta.get(&store.key()).map(|p| home.join(p));
            let fallback = || match created {
                true => {
                    let stem = core.file_stem().unwrap_or_default().to_string_lossy();
                    base.join(format!("{stem}-{}.db", store.name()))
                }
                false => store.shared(config).unwrap_or_else(|| core.clone()),
            };
            paths[i] = match (store.section(config), placed) {
                (Some(Some(own)), Some(placed)) => {
                    if database_path(own)? != database_path(&placed)? {
                        return Err(format!(
                            "[{}] db names {}, but the {} store was placed in {}, and a store \
                             is never moved between files",
                            store.name(),
                            own.display(),
                            store.name(),
                            placed.display()
                        ));
                    }
                    Some(placed)
                }
                (Some(_), Some(placed)) => Some(placed),
                (Some(own), None) => {
                    let path = own.cloned().unwrap_or_else(fallback);
                    let resolved = database_path(&path)?;
                    let recorded = resolved.strip_prefix(home).unwrap_or(&resolved);
                    due.push((store.key(), recorded.to_string_lossy().into_owned()));
                    Some(path)
                }
                // Not configured: where its rows are, for a command that
                // cleans up after an account, if it ever had any.
                (None, placed) => placed.or_else(|| (!created).then(|| store.shared(config))?),
            };
        }

        let sync = match config
            .store
            .sync
            .or(config.inbox.as_ref().map(|i| i.sync))
            .unwrap_or_default()
        {
            InboxSync::Normal => Synchronous::Normal,
            InboxSync::Full => Synchronous::Full,
        };
        let layout = Layout {
            core,
            sync,
            paths,
            due,
        };
        layout.key_clear_of(&config.hope.secret_key)?;
        Ok(layout)
    }

    /// Refuse a HOPE key, or the next one staged beside it, naming a
    /// database file: a clear writes over both. Where a path's directory
    /// is gone (a dropped section's placement, say) it is compared as
    /// written, made absolute; `hxd hope clear` asks again once confirmed,
    /// as a directory that came back meanwhile resolves through its links.
    pub fn key_clear_of(&self, key: &Path) -> Result<(), String> {
        let named = |p: &Path| {
            database_path(p)
                .or_else(|_| std::path::absolute(p))
                .unwrap_or_else(|_| p.to_path_buf())
                .into_os_string()
        };
        let keys = [key.to_path_buf(), crate::hope::next_of(key)].map(|k| named(&k));
        for db in std::iter::once(&self.core).chain(self.paths.iter().flatten()) {
            let db = named(db);
            for suffix in ["", "-wal", "-shm"] {
                let mut file = db.clone();
                file.push(suffix);
                if keys.contains(&file) {
                    return Err(format!(
                        "[hope] secret_key {} would write over {}: name a file of its own",
                        key.display(),
                        PathBuf::from(file).display()
                    ));
                }
            }
        }
        Ok(())
    }

    /// Whether this start is the one placing `store`, so its file may be
    /// made rather than found.
    pub fn placing(&self, store: Store) -> bool {
        self.due.iter().any(|(k, _)| *k == store.key())
    }

    /// The file `store` lives in; `None` for a store that was never
    /// configured on this core.
    pub fn path(&self, store: Store) -> Option<&Path> {
        self.paths[Store::ALL.iter().position(|s| *s == store).unwrap()].as_deref()
    }

    /// Open the core file, creating it if need be, and record its origin
    /// if it was not recorded yet. `place` records its id too, as the
    /// server's start does before [`Layout::place`]; an operator command
    /// places nothing (the design's D10), so a store is placed by the
    /// server that will write it.
    pub fn open_core(&self, place: bool) -> Result<Arc<SqliteStore>, String> {
        let due: Vec<_> = self
            .due
            .iter()
            .filter(|(k, _)| k == ORIGIN || (place && k == CORE_ID))
            .cloned()
            .collect();
        // A new file is made with its rows in the schema's transaction.
        let store = crate::open_sqlite_with(&self.core, |p| {
            SqliteStore::open_new(p, self.sync, &due, &[])
        })?;
        self.record(&store, &due)?;
        Ok(store)
    }

    /// Record where each store this start places is: after its file is
    /// made, so a start that fails first places nothing.
    pub fn place(&self, core: &SqliteStore) -> Result<(), String> {
        let due: Vec<_> = (self.due.iter())
            .filter(|(k, _)| k.starts_with("placed:"))
            .cloned()
            .collect();
        self.record(core, &due)
    }

    fn record(&self, core: &SqliteStore, due: &[(String, String)]) -> Result<(), String> {
        if due.is_empty() {
            return Ok(());
        }
        let meta = core
            .store_meta_init(due)
            .map_err(|e| format!("{}: {e}", self.core.display()))?;
        // Another start recorded first, from what it read: this one's
        // layout is not the one later starts will read.
        for (k, v) in due {
            if meta.get(k) != Some(v) {
                return Err(format!(
                    "{}: {k} was recorded as {:?} while this start chose {v:?}; \
                     start again",
                    self.core.display(),
                    meta.get(k).map_or("", String::as_str)
                ));
            }
        }
        Ok(())
    }
}

fn random_hex() -> String {
    use rand_core::{OsRng, RngCore};
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn store_err(path: &Path) -> impl Fn(hxd_core::StoreError) -> String + '_ {
    move |e| format!("{}: {e}", path.display())
}

/// What a valid restore is, said with every refusal of a store that is
/// not what it was.
const RESTORE: &str = "A valid restore is the core file and its separate stores copied at one \
                       moment, or the core file alone with `hxd store recreate <store>` for \
                       each other store";

fn applied_key(store: Store) -> String {
    store.outbox().marker()
}
fn run_key(store: Store) -> String {
    format!("run_id:{}", store.name())
}
fn stamped_key(store: Store) -> String {
    format!("stamped:{}", store.name())
}

fn number(meta: &std::collections::BTreeMap<String, String>, key: &str) -> Result<i64, String> {
    meta.get(key).map_or(Ok(0), |v| {
        v.parse()
            .map_err(|_| format!("store_meta {key} reads {v:?}"))
    })
}

/// What the core says that a separate store is checked against.
struct CoreSays {
    path: PathBuf,
    meta: std::collections::BTreeMap<String, String>,
    last_job: i64,
    named: [(&'static str, i64); 2],
}

impl CoreSays {
    fn read(layout: &Layout, core: &SqliteStore) -> Result<Self, String> {
        let err = store_err(&layout.core);
        Ok(CoreSays {
            path: layout.core.clone(),
            meta: core.store_meta().map_err(&err)?,
            last_job: core.last_job().map_err(&err)?,
            named: core.named_ids().map_err(&err)?,
        })
    }

    /// The ids `store`'s file must not issue again, by table.
    fn named(&self, store: Store) -> Vec<(&'static str, i64)> {
        let table = store.named_table();
        self.named
            .iter()
            .filter(|(t, _)| Some(*t) == table)
            .copied()
            .collect()
    }

    /// Whether the core's jobs can bring `store`'s file forward: none it
    /// has applied is one the core has yet to issue, and none it lacks is
    /// compacted away.
    fn jobs(&self, store: Store, path: &Path, file: &Peek) -> Result<(), String> {
        let (at, name) = (path.display(), store.name());
        let applied = number(&file.meta, &applied_key(store))?;
        if applied > self.last_job {
            return Err(format!(
                "{at}: the {name} store has applied jobs up to {applied}, but the core file has \
                 issued jobs only up to {}: the core is from a copy older than the store, and \
                 would issue those job ids again. {RESTORE}",
                self.last_job
            ));
        }
        let compacted = number(&self.meta, &format!("compacted_through:{name}"))?;
        if compacted > applied {
            return Err(format!(
                "{at}: the {name} store has applied jobs up to {applied}, but jobs up to \
                 {compacted} were compacted away: it needs jobs that are gone. Restore a newer \
                 copy of it, or run `hxd store recreate {name}`"
            ));
        }
        Ok(())
    }

    /// Whether `store`'s file, as read, is the one this core's history
    /// left: each check of "A store that is not what it was" but the
    /// file's presence, the first failing refusing.
    fn judge(
        &self,
        core: &SqliteStore,
        store: Store,
        path: &Path,
        file: &Peek,
    ) -> Result<(), String> {
        let (at, name) = (path.display(), store.name());
        if let (Some(theirs), Some(ours)) = (file.meta.get(CORE_ID), self.meta.get(CORE_ID)) {
            if theirs != ours {
                return Err(format!(
                    "{at}: this {name} store belongs to another server's core file, not {}. {RESTORE}",
                    self.path.display()
                ));
            }
        }
        for (table, named) in self.named(store) {
            let seq = file.sequences.get(table).copied().unwrap_or(0);
            if seq < named {
                return Err(format!(
                    "{at}: the {name} store would issue {table} ids from {}, but the core file \
                     names ids up to {named}: the store is from a copy older than the core, and \
                     would give those ids to new rows. {RESTORE}; or `hxd store recreate {name} \
                     --keep` keeps this file and raises its ids above the core's",
                    seq + 1
                ));
            }
        }
        self.jobs(store, path, file)?;
        let logged = core.run_log(name).map_err(store_err(&self.path))?;
        let ok = match file.meta.get(&run_key(store)) {
            Some(id) => logged.contains(id),
            None => !self.meta.contains_key(&stamped_key(store)),
        };
        if !ok {
            return Err(format!(
                "{at}: the {name} store's run id is {}, which the core file never logged for it \
                 (its newest is {}): the two are copies from different histories. {RESTORE}",
                file.meta
                    .get(&run_key(store))
                    .map_or("none", String::as_str),
                logged.last().map_or("none", String::as_str),
            ));
        }
        Ok(())
    }
}

fn peek_at(path: &Path) -> Result<Peek, String> {
    hxd_store_sqlite::peek(path).map_err(store_err(path))
}

/// Each configured store's file as found: `None` where there is none to
/// read, which a start that places the store makes. A missing file is
/// as likely a volume that did not mount as a store lost, and a new one
/// would issue again the ids the core names, so anywhere else it is
/// refused. A command (`start` false) skips a store no start placed.
fn survey(
    layout: &Layout,
    config: &Config,
    start: bool,
) -> Result<Vec<(Store, PathBuf, Option<Peek>)>, String> {
    let mut found = Vec::new();
    for store in Store::ALL.into_iter().filter(|s| s.configured(config)) {
        let Some(path) = layout.path(store) else {
            continue;
        };
        let placing = layout.placing(store);
        if !start && placing {
            continue;
        }
        let peek = match path.exists() {
            true => Some(peek_at(path)?).filter(|p| p.schema),
            false => None,
        };
        if let Some(v) = peek.as_ref().map(|p| p.version) {
            if v > hxd_store_sqlite::SCHEMA_VERSION {
                return Err(format!(
                    "{}: the {} store is at schema {v}, written by a newer hxd than this one, \
                     which reads {}",
                    path.display(),
                    store.name(),
                    hxd_store_sqlite::SCHEMA_VERSION
                ));
            }
        }
        if peek.is_none() && !(start && placing) {
            return Err(format!(
                "the {} store's file {} is missing. A volume that did not mount looks the same, \
                 so none is made in its place: mount or restore it, or run `hxd store recreate \
                 {}` to start it empty. {RESTORE}",
                store.name(),
                path.display(),
                store.name()
            ));
        }
        found.push((store, path.to_path_buf(), peek));
    }
    Ok(found)
}

/// Each configured store checked against the core, every file read
/// first, before the core, so a store's marker is never newer than the
/// job ids it is compared with, and nothing written: a start or a
/// command that refuses leaves every separate store's file as it found
/// it, the core file at most migrated and its origin and core_id
/// recorded. Answers the
/// stores whose file a start is to make.
fn check_all(
    layout: &Layout,
    config: &Config,
    core: &SqliteStore,
    start: bool,
) -> Result<Vec<Store>, String> {
    let found = survey(layout, config, start)?;
    let says = CoreSays::read(layout, core)?;
    let mut made = Vec::new();
    for (store, path, peek) in &found {
        match peek {
            // A command beside a running server may have read the file
            // before a write the core then shows (a start's stamps, a
            // line then reported), so it reads the file again, after the
            // core, before it refuses; that read may be newer than the
            // core's, so a refusal is the first read's.
            Some(peek) => match says.judge(core, *store, path, peek) {
                Err(first) if !start => {
                    if says.judge(core, *store, path, &peek_at(path)?).is_err() {
                        return Err(first);
                    }
                }
                judged => judged?,
            },
            None => made.push(*store),
        }
    }
    Ok(made)
}

/// A start's check of its stores, before it writes anything of them:
/// the stores whose file it is to make.
pub fn check(layout: &Layout, config: &Config, core: &SqliteStore) -> Result<Vec<Store>, String> {
    check_all(layout, config, core, true)
}

/// Make each file `made` names, whole in the transaction that creates
/// it: this core's id, owing nothing, and issuing no id the core names,
/// for every store placed in it.
pub fn make(layout: &Layout, core: &SqliteStore, made: &[Store]) -> Result<(), String> {
    let says = CoreSays::read(layout, core)?;
    let mut files: Vec<(PathBuf, PathBuf, Vec<Store>)> = Vec::new();
    for store in made {
        let path = layout.path(*store).expect("a store to make is placed");
        let key = database_path(path)?;
        match files.iter_mut().find(|(k, _, _)| *k == key) {
            Some((_, _, stores)) => stores.push(*store),
            None => files.push((key, path.to_path_buf(), vec![*store])),
        }
    }
    for (_, path, stores) in files {
        new_file(&path, &says, &stores, |_| Ok(None))?;
    }
    Ok(())
}

/// An empty store file at `path` for `stores`, its rows written in its
/// schema's transaction, each store's run id `run_id`'s answer.
fn new_file(
    path: &Path,
    says: &CoreSays,
    stores: &[Store],
    run_id: impl Fn(Store) -> Result<Option<String>, String>,
) -> Result<(), String> {
    let mut meta: Vec<(String, String)> = says
        .meta
        .get(CORE_ID)
        .map(|id| (CORE_ID.to_string(), id.clone()))
        .into_iter()
        .collect();
    let mut sequences = Vec::new();
    for s in stores {
        meta.push((applied_key(*s), says.last_job.to_string()));
        if let Some(id) = run_id(*s)? {
            meta.push((run_key(*s), id));
        }
        sequences.extend(says.named(*s));
    }
    crate::open_sqlite_with(path, |p| {
        SqliteStore::open_new(p, Synchronous::Normal, &meta, &sequences)
    })
    .map(drop)
}

/// How much of a start's stamping is done: all of it at a real start; a
/// test stops short to stand in for a crash.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Stamp {
    None,
    Logged,
    /// The first configured store stamped, the rest not.
    FirstStore,
    Stores,
    All,
}

/// The budget of rows a replayed op of a cut job takes.
const REPLAY_BUDGET: usize = 1000;

/// A start's work on the separate stores once [`check`] passed them and
/// they are open, before anything is served
/// (`docs/proposals/account-store.md` §4.4): a file from before core ids
/// is given this core's; every store's jobs are replayed, an absent
/// one's marked done; and the run id is logged, then stamped on each
/// configured store, then recorded as stamped. `files` holds a store on
/// each configured store's file.
pub fn prepare(
    layout: &Layout,
    core: &SqliteStore,
    files: &[(Store, Arc<SqliteStore>)],
    stamp: Stamp,
) -> Result<(), String> {
    let says = CoreSays::read(layout, core)?;
    if let Some(id) = says.meta.get(CORE_ID) {
        for (store, file) in files {
            let path = layout.path(*store).expect("a configured store is placed");
            file.store_meta_init(&[(CORE_ID.to_string(), id.clone())])
                .map_err(store_err(path))?;
        }
    }
    for store in Store::ALL {
        let target = files.iter().find(|(s, _)| *s == store).map(|(_, f)| &**f);
        hxd_core::outbox::replay(core, target, store.outbox(), REPLAY_BUDGET)
            .map_err(|e| format!("replaying the {} store's jobs: {e}", store.name()))?;
    }

    // No id reaches a store before the core has logged it, so a store
    // whose id the core never logged comes from a history it does not know.
    let run = random_hex();
    let names: Vec<_> = files.iter().map(|(s, _)| s.name()).collect();
    if stamp == Stamp::None {
        return Ok(());
    }
    core.run_log_add(&names, &run)
        .map_err(store_err(&layout.core))?;
    if stamp == Stamp::Logged {
        return Ok(());
    }
    for (store, file) in files {
        let path = layout.path(*store).expect("placed");
        file.store_meta_set(&[(run_key(*store), Some(run.clone()))])
            .map_err(store_err(path))?;
        if stamp == Stamp::FirstStore {
            return Ok(());
        }
    }
    if stamp == Stamp::Stores {
        return Ok(());
    }
    let unstamped: Vec<_> = files
        .iter()
        .map(|(s, _)| stamped_key(*s))
        .filter(|k| !says.meta.contains_key(k))
        .map(|k| (k, Some("1".to_string())))
        .collect();
    core.store_meta_set(&unstamped)
        .map_err(store_err(&layout.core))
}

/// An operator command's check of the configured stores, as the start's
/// but writing nothing: no run id is drawn and none written (the
/// design's D10).
pub fn check_offline(layout: &Layout, config: &Config, core: &SqliteStore) -> Result<(), String> {
    check_all(layout, config, core, false).map(drop)
}

/// [`check_offline`] for a command that opens no core of its own: a
/// core no start has placed a store in has nothing to check against.
pub fn check_command(config: &Config) -> Result<(), String> {
    let layout = Layout::resolve(config)?;
    let placed = layout.core.exists()
        && peek_at(&layout.core)?
            .meta
            .keys()
            .any(|k| k.starts_with("placed:"));
    if !placed {
        return Ok(());
    }
    let core = SqliteStore::open_read_only(&layout.core).map_err(store_err(&layout.core))?;
    check_offline(&layout, config, &core)
}

/// The lock a running server holds on its core file, and an offline
/// command takes to know none is running: `None` while another holds
/// it. Held until the file is dropped.
#[cfg(unix)]
pub fn lock(core: &Path) -> Result<Option<std::fs::File>, String> {
    use rustix::fs::{flock, FlockOperation};
    // The resolved path, so every name for one core takes one lock.
    let mut path = database_path(core)?.into_os_string();
    path.push(".lock");
    let path = PathBuf::from(path);
    let mut open = std::fs::OpenOptions::new();
    open.create(true).truncate(false).write(true);
    std::os::unix::fs::OpenOptionsExt::mode(&mut open, 0o600);
    let f = open
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    match flock(&f, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(Some(f)),
        Err(e) if e == rustix::io::Errno::WOULDBLOCK => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

/// Without `flock` nothing would keep two servers, or a server and an
/// offline command, off one core file, so nothing runs.
#[cfg(not(unix))]
pub fn lock(core: &Path) -> Result<Option<std::fs::File>, String> {
    Err(format!(
        "{}: no flock on this platform to hold the core file with",
        core.display()
    ))
}

/// The server's hold on its core file for as long as it runs, waited
/// for while an offline command has it.
pub fn hold(core: &Path) -> Result<std::fs::File, String> {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let mut said = false;
    loop {
        if let Some(f) = lock(core)? {
            return Ok(f);
        }
        if std::time::Instant::now() > deadline {
            return Err(format!(
                "{}: another hxd holds it (a server, or an offline command)",
                core.display()
            ));
        }
        if !said {
            tracing::info!("waiting for another hxd to let go of {}", core.display());
            said = true;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// `hxd store …`.
pub fn command(config: &Config, args: &[String]) -> Result<String, String> {
    let (mut keep, mut yes, mut words) = (false, false, Vec::new());
    for arg in args {
        match arg.as_str() {
            "--keep" => keep = true,
            "--yes" => yes = true,
            "--config" | "-c" => return Err("--config goes before `store`".into()),
            other if other.starts_with('-') => return Err(format!("unknown argument {other:?}")),
            other => words.push(other),
        }
    }
    match words[..] {
        ["recreate", name] => recreate(config, name, keep, |lost| {
            if yes {
                return true;
            }
            eprintln!("{lost}\nType yes to go on:");
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer).is_ok() && answer.trim() == "yes"
        }),
        _ => Err("usage: hxd store recreate <history|news|avatars|push> [--keep] [--yes]".into()),
    }
}

/// `hxd store recreate <store> [--keep]`: an empty file for a store
/// whose file is lost, or with `keep` the file there kept and made this
/// core's again on the operator's word. `confirm` is asked, with what is
/// lost, before a file is replaced.
///
/// It touches only the store's file, that file's `-wal` and `-shm`, and
/// what it made itself, in a directory of its own beside the file; and
/// however far it gets, the store's path holds the old store or the new
/// one, whole, which the next start takes as it finds it, or which a run
/// again replaces.
pub fn recreate(
    config: &Config,
    name: &str,
    keep: bool,
    confirm: impl FnOnce(&str) -> bool,
) -> Result<String, String> {
    recreate_until(config, name, keep, confirm, None)
}

/// Where a test stops [`recreate`] short, as a crash there would: after
/// each step that changes a file.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Halt {
    Staged,
    Built,
    Folded,
    Moved,
    Swept,
}

#[doc(hidden)]
pub fn recreate_until(
    config: &Config,
    name: &str,
    keep: bool,
    confirm: impl FnOnce(&str) -> bool,
    halt: Option<Halt>,
) -> Result<String, String> {
    // A halt stands in for a crash, which cleans nothing up: the stage is
    // left as one would leave it.
    let halted = std::cell::Cell::new(false);
    let stop = |at: Halt| match halt == Some(at) {
        true => {
            halted.set(true);
            Err(format!("halted after {at:?}"))
        }
        false => Ok(()),
    };
    let store = Store::parse(name)
        .ok_or_else(|| format!("no store {name:?}: history, news, avatars or push"))?;
    // Locked before the layout is read, so it is the one a server left.
    let held = core_path(config);
    if !held.exists() {
        return Err(format!("{}: no core file yet", held.display()));
    }
    let _lock = lock(&held)?
        .ok_or_else(|| format!("a server is running on {}: stop it first", held.display()))?;
    let layout = Layout::resolve(config)?;
    if !layout.core.exists() || !peek_at(&layout.core)?.schema {
        return Err(format!("{}: no core file yet", layout.core.display()));
    }
    let core = layout.open_core(false)?;
    let says = CoreSays::read(&layout, &core)?;
    let placed = |s: Store| says.meta.contains_key(&s.key());
    let path = match layout.path(store) {
        Some(p) if placed(store) => p.to_path_buf(),
        _ => {
            return Err(format!(
                "the {name} store was never placed: a start with [{name}] configured places it"
            ))
        }
    };
    // A store reached through a link is the file it links to: renaming
    // over the link would leave that file, rows and all.
    let path = match std::fs::symlink_metadata(&path) {
        Ok(m) if m.file_type().is_symlink() => path
            .canonicalize()
            .map_err(|e| format!("{}: a link to no store file ({e})", path.display()))?,
        _ => path,
    };
    let key = crate::database_path(&path)?;
    if key == crate::database_path(&layout.core)? {
        return Err(format!(
            "the {name} store is kept in the core file {}: there is nothing to recreate",
            path.display()
        ));
    }
    let core_id = says.meta.get(CORE_ID).cloned();
    let newest = |s: Store| -> Result<Option<String>, String> {
        Ok(core
            .run_log(s.name())
            .map_err(store_err(&layout.core))?
            .pop())
    };
    if keep {
        if !path.exists() {
            return Err(format!("{}: no file to keep", path.display()));
        }
        let file = peek_at(&path)?;
        says.jobs(store, &path, &file)?;
        let theirs = file.meta.get(CORE_ID).cloned();
        if theirs.is_some() && core_id.is_some() && theirs != core_id {
            return Err(format!(
                "{}: this {name} store belongs to another server's core file; only a store of \
                 this one can be kept",
                path.display()
            ));
        }
        let file = crate::open_sqlite(&path, Synchronous::Normal)?;
        (file.raise_sequences(&says.named(store))).map_err(store_err(&path))?;
        let id = newest(store)?;
        let mut meta = vec![(run_key(store), id.clone())];
        if let Some(core_id) = core_id {
            meta.push((CORE_ID.to_string(), Some(core_id)));
        }
        file.store_meta_set(&meta).map_err(store_err(&path))?;
        return Ok(format!(
            "kept {} as the {name} store: its ids raised above the core's and its run id set to \
             {}",
            path.display(),
            id.as_deref().unwrap_or("none")
        ));
    }

    // Every store kept in the file goes with it, one placed there or one
    // an earlier run of the server left its rows in.
    let mut sharing = Vec::new();
    for s in Store::ALL {
        if let Some(p) = layout.path(s) {
            if crate::database_path(p)? == key {
                sharing.push(s);
            }
        }
    }
    let beside = |suffix: &str| {
        let mut p = path.as_os_str().to_owned();
        p.push(suffix);
        PathBuf::from(p)
    };
    // A log whose file is gone would be played into the new one.
    if !path.exists() && beside("-wal").exists() {
        return Err(format!(
            "{}: a log left without its store file; move it aside and run this again",
            beside("-wal").display()
        ));
    }
    let old = std::fs::metadata(&path).ok();
    // By its header, not by opening it as a database: one whose log
    // cannot be read now is still folded, and only a file read and found
    // to be none has its log swept. One that cannot be read is refused,
    // before anyone is asked to give it up.
    let database = match old {
        None => false,
        Some(_) => {
            let mut head = [0u8; 16];
            match std::fs::File::open(&path)
                .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut head))
            {
                Ok(()) => &head == b"SQLite format 3\0",
                Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => false,
                Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
            }
        }
    };
    if path.exists() {
        let names = |placing: bool| -> Vec<_> {
            (sharing.iter())
                .filter(|s| placed(**s) == placing)
                .map(|s| s.name())
                .collect()
        };
        let mut lost = format!(
            "{} is replaced by an empty file, and everything it holds is lost: the {} store",
            path.display(),
            names(true).join(" and ")
        );
        let unplaced = names(false);
        if !unplaced.is_empty() {
            lost += &format!(
                ", and the rows an earlier run of the {} store left there",
                unplaced.join(" and ")
            );
        }
        if sharing.contains(&Store::History) {
            lost += &room_marks(config, Some(&path));
        }
        if !confirm(&lost) {
            return Err("nothing changed".into());
        }
    }
    // Made whole in a directory only this run uses, beside the file so
    // one rename publishes it. The old file's log is folded into the old
    // file first, so what is left beside the new one is an empty log; a
    // file that is no database has its log, which nothing could read,
    // removed before the rename instead.
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let file_name = path.file_name().unwrap_or_default().to_string_lossy();
    let sweep = || -> Result<(), String> {
        for suffix in ["-wal", "-shm"] {
            match std::fs::remove_file(beside(suffix)) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                    return Err(format!("{}: {e}", beside(suffix).display()))
                }
                _ => {}
            }
        }
        Ok(())
    };
    let stage = Stage::new(
        dir.join(format!(".{file_name}.recreate-{}", random_hex())),
        &halted,
    )?;
    stop(Halt::Staged)?;
    let new = stage.path.join(&*file_name);
    {
        new_file(&new, &says, &sharing, newest)?;
        stop(Halt::Built)?;
        match database {
            true => checkpoint(&path)?,
            false => sweep()?,
        }
        stop(Halt::Folded)?;
        #[cfg(unix)]
        if let Some(old) = &old {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let mode = std::fs::Permissions::from_mode(old.mode() & 0o7777);
            std::fs::set_permissions(&new, mode).map_err(|e| format!("{}: {e}", new.display()))?;
            // Only root may give a file away; anyone else already owns it.
            if (old.uid(), old.gid())
                != std::fs::metadata(&new)
                    .map(|m| (m.uid(), m.gid()))
                    .unwrap_or_default()
            {
                std::os::unix::fs::chown(&new, Some(old.uid()), Some(old.gid())).map_err(|e| {
                    format!(
                        "{}: giving it {}'s owner: {e}",
                        new.display(),
                        path.display()
                    )
                })?;
            }
        }
        std::fs::rename(&new, &path).map_err(|e| format!("{}: {e}", path.display()))?;
        stop(Halt::Moved)?;
        sweep()?;
        stop(Halt::Swept)?;
    }
    drop(stage);
    std::fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut said = format!("made {} empty for the {name} store", path.display());
    if sharing.contains(&Store::History) {
        said += &room_marks(config, None);
    }
    Ok(said)
}

/// The directory a [`recreate`] builds its file in, made owner-only so
/// nobody else can swap what it holds before it is published, and
/// removed when the run ends, however it ends, but at a halt, which
/// stands for a crash.
struct Stage<'a> {
    path: PathBuf,
    halted: &'a std::cell::Cell<bool>,
}

impl<'a> Stage<'a> {
    fn new(path: PathBuf, halted: &'a std::cell::Cell<bool>) -> Result<Self, String> {
        let mut make = std::fs::DirBuilder::new();
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut make, 0o700);
        make.create(&path)
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(Stage { path, halted })
    }
}

impl Drop for Stage<'_> {
    fn drop(&mut self) {
        if self.halted.get() {
            return;
        }
        if let Err(e) = std::fs::remove_dir_all(&self.path) {
            tracing::warn!(
                "{}: {e}; it holds nothing still needed",
                self.path.display()
            );
        }
    }
}

/// Fold `path`'s log into it before it is replaced.
fn checkpoint(path: &Path) -> Result<(), String> {
    hxd_store_sqlite::fold_log(path).map_err(|e| {
        format!(
            "{}: its log could not be folded in before it is replaced ({e}); move it and its \
             -wal aside by hand and run this again",
            path.display()
        )
    })
}

/// What a history store's loss takes of the rooms: the signing mark each
/// keeps beside its log (`docs/e2e-messages.md` §4.8), which is taken
/// from the rooms file again at the next start, a signed room's refused
/// if lines in its log are unsigned.
fn room_marks(config: &Config, old: Option<&Path>) -> String {
    use hxd_core::rooms::RoomStore;
    let kept = old
        .and_then(|p| SqliteStore::open_read_only(p).ok())
        .and_then(|s| hxd_core::ChatLog::room_marks(&s).ok())
        .unwrap_or_default();
    let file = crate::rooms::FileRooms::new(&config.rooms.file).load();
    let mut out = String::from(
        "\nThe rooms' signing marks kept with the log go too; each is taken from the rooms file \
         again at the next start:",
    );
    match file {
        Ok(file) => {
            let said = |signed: bool| if signed { "signed" } else { "unsigned" };
            for room in file.rooms.iter().filter(|r| !r.deleted && r.id != 0) {
                out += &format!("\n  {} (#{}): {}", room.name, room.id, said(room.signed));
                match kept.get(&room.id) {
                    Some(&mark) if mark != room.signed => {
                        out += &format!(", kept as {} until now", said(mark));
                    }
                    _ => {}
                }
            }
        }
        Err(e) => out += &format!("\n  (the rooms file cannot be read: {e})"),
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A config read from `text`, every `@` standing for the test's
    /// directory, its accounts there too.
    fn config(dir: &Path, text: &str) -> Config {
        let d = dir.display().to_string();
        let text = format!("[paths]\naccounts = \"@/accounts\"\n{text}").replace('@', &d);
        toml::from_str(&text).unwrap()
    }

    /// A database at `dir/name`, with a row of core data or of chat.
    fn file(dir: &Path, name: &str, row: &str) {
        let path = dir.join(name);
        SqliteStore::open(&path, Synchronous::Normal).unwrap();
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute_batch(row)
            .unwrap();
    }
    const BLOCK: &str = "INSERT INTO media_block VALUES (x'00', 0, 'op');";
    const LINE: &str = "INSERT INTO chat_line (nick, body, at) VALUES ('a', 'hi', 0);";

    /// What the server's start records and opens.
    fn start(config: &Config) -> Result<Layout, String> {
        let layout = Layout::resolve(config)?;
        layout.place(&*layout.open_core(true)?)?;
        Ok(layout)
    }

    /// `[hope] secret_key`, and the file beside it a clear stages the
    /// next key in, are written over, so neither may be a database file.
    #[test]
    fn a_hope_key_naming_a_database_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        for (what, core, key) in [
            ("the core file", "core.db", "core.db"),
            ("the core's log", "core.db", "core.db-wal"),
            ("the core, by its staging name", "core.next", "core"),
            ("a store's file", "core.db", "hist.db"),
        ] {
            let text = format!(
                "[store]\npath = \"@/{core}\"\n[history]\ndb = \"@/hist.db\"\n\
                 [hope]\nsecret_key = \"@/{key}\"\n"
            );
            let e = Layout::resolve(&config(dir.path(), &text)).err();
            assert!(e.is_some_and(|e| e.contains("[hope] secret_key")), "{what}");
        }
        let fine = "[store]\npath = \"@/core.db\"\n[hope]\nsecret_key = \"@/hope.key\"\n";
        Layout::resolve(&config(dir.path(), fine)).unwrap();
    }

    fn name(p: Option<&Path>) -> Option<String> {
        p.map(|p| p.file_name().unwrap().to_string_lossy().into_owned())
    }

    #[test]
    fn the_core_file_is_the_store_path_else_the_sections_else_beside_the_accounts() {
        let cases = [
            ("", "hxd-ng.db"),
            ("[news]\ndb = \"@/n.db\"\n", "n.db"),
            (
                "[news]\ndb = \"@/n.db\"\n[history]\ndb = \"@/h.db\"\n",
                "h.db",
            ),
            (
                "[history]\ndb = \"@/h.db\"\n[inbox]\ndb = \"@/i.db\"\n",
                "i.db",
            ),
            (
                "[store]\npath = \"@/s.db\"\n[history]\ndb = \"@/h.db\"\n",
                "s.db",
            ),
        ];
        for (text, core) in cases {
            let dir = tempfile::tempdir().unwrap();
            let layout = Layout::resolve(&config(dir.path(), text)).unwrap();
            assert_eq!(layout.core, dir.path().join(core), "{text}");
        }
    }

    #[test]
    fn sync_is_the_stores_else_the_inboxs_else_normal() {
        let cases = [
            ("", Synchronous::Normal),
            (
                "[inbox]\ndb = \"@/hxd-ng.db\"\nsync = \"full\"\n",
                Synchronous::Full,
            ),
            ("[store]\nsync = \"full\"\n", Synchronous::Full),
            (
                "[store]\nsync = \"normal\"\n[inbox]\ndb = \"@/hxd-ng.db\"\nsync = \"full\"\n",
                Synchronous::Normal,
            ),
        ];
        for (text, sync) in cases {
            let dir = tempfile::tempdir().unwrap();
            let layout = Layout::resolve(&config(dir.path(), text)).unwrap();
            assert_eq!(layout.sync, sync, "{text}");
        }
    }

    /// Core data in a file that is not the core refuses the start, named
    /// with the core, and an `[inbox] db` elsewhere whatever it holds;
    /// the same files holding chat alone, or nothing, start.
    #[test]
    fn core_data_outside_the_core_file_refuses_and_nothing_else_does() {
        type Case<'a> = (&'a str, &'a [(&'a str, &'a str)], Option<&'a str>);
        let cases: [Case; 7] = [
            // `[inbox]` added to a server whose core was the default.
            (
                "[inbox]\ndb = \"@/i.db\"\n",
                &[("hxd-ng.db", BLOCK)],
                Some("hxd-ng.db"),
            ),
            ("[inbox]\ndb = \"@/i.db\"\n", &[("hxd-ng.db", LINE)], None),
            // `[store] path` elsewhere than the file the sections name.
            (
                "[store]\npath = \"@/s.db\"\n[history]\ndb = \"@/h.db\"\n",
                &[("h.db", BLOCK)],
                Some("h.db"),
            ),
            (
                "[store]\npath = \"@/s.db\"\n[history]\ndb = \"@/h.db\"\n",
                &[("h.db", LINE)],
                None,
            ),
            // `[inbox]` added beside a `[news]` whose file was the core.
            (
                "[news]\ndb = \"@/n.db\"\n[inbox]\ndb = \"@/i.db\"\n",
                &[("n.db", BLOCK)],
                Some("n.db"),
            ),
            (
                "[store]\npath = \"@/s.db\"\n[inbox]\ndb = \"@/i.db\"\n",
                &[],
                Some("[inbox] db"),
            ),
            (
                "[store]\npath = \"@/s.db\"\n[inbox]\ndb = \"@/s.db\"\n",
                &[],
                None,
            ),
        ];
        for (text, files, refused) in cases {
            let dir = tempfile::tempdir().unwrap();
            for (name, row) in files {
                file(dir.path(), name, row);
            }
            let cfg = config(dir.path(), text);
            match (Layout::resolve(&cfg), refused) {
                (Err(e), Some(why)) => {
                    assert!(e.contains(why), "{text}: {e}");
                    let core = core_path(&cfg);
                    assert!(e.contains(&*core.to_string_lossy()), "{text}: {e}");
                    assert!(!core.exists(), "{text}: refused before making the core");
                }
                (Ok(_), None) => {}
                (got, _) => panic!("{text} with {files:?}: {got:?}"),
            }
        }
    }

    #[test]
    fn a_new_install_places_each_store_beside_the_core_and_keeps_it_there() {
        let dir = tempfile::tempdir().unwrap();
        let text = "[inbox]\ndb = \"@/hx.db\"\n[history]\n[news]\n[avatars]\n";
        let layout = start(&config(dir.path(), text)).unwrap();
        for (store, file) in [
            (Store::History, "hx-history.db"),
            (Store::News, "hx-news.db"),
            (Store::Avatars, "hx-avatars.db"),
        ] {
            assert_eq!(name(layout.path(store)).as_deref(), Some(file));
        }
        assert_eq!(layout.path(Store::Push), None, "not configured");
        // Without `[inbox]`, the sections would now name no file at all;
        // the placements stand.
        let text = "[store]\npath = \"@/hx.db\"\n[history]\n[news]\n";
        let again = start(&config(dir.path(), text)).unwrap();
        assert_eq!(
            name(again.path(Store::History)).as_deref(),
            Some("hx-history.db")
        );
        // And a file of its own named now is not where the store is.
        let text = "[store]\npath = \"@/hx.db\"\n[history]\ndb = \"@/h.db\"\n";
        let moved = Layout::resolve(&config(dir.path(), text)).unwrap_err();
        assert!(
            moved.contains("h.db") && moved.contains("hx-history.db"),
            "{moved}"
        );
    }

    #[test]
    fn an_existing_server_keeps_its_stores_where_they_are() {
        let dir = tempfile::tempdir().unwrap();
        file(dir.path(), "hx.db", LINE);
        let text = "[inbox]\ndb = \"@/hx.db\"\n[history]\n[news]\n[avatars]\n";
        let layout = start(&config(dir.path(), text)).unwrap();
        for store in [Store::History, Store::News, Store::Avatars] {
            assert_eq!(
                name(layout.path(store)).as_deref(),
                Some("hx.db"),
                "{store:?}"
            );
        }
        // A file today's resolution names for a store makes it existing
        // too, though the core is new.
        let dir = tempfile::tempdir().unwrap();
        file(dir.path(), "h.db", LINE);
        let text = "[store]\npath = \"@/hx.db\"\n[history]\ndb = \"@/h.db\"\n[news]\n";
        let layout = start(&config(dir.path(), text)).unwrap();
        assert_eq!(name(layout.path(Store::News)).as_deref(), Some("h.db"));
    }

    /// A section first configured after the core was made goes beside a
    /// core this build made, and where it went before on one it found.
    #[test]
    fn a_section_added_later_is_placed_by_the_cores_origin() {
        for (existing, news) in [(false, "hx-news.db"), (true, "hx.db")] {
            let dir = tempfile::tempdir().unwrap();
            if existing {
                file(dir.path(), "hx.db", LINE);
            }
            start(&config(dir.path(), "[inbox]\ndb = \"@/hx.db\"\n")).unwrap();
            let later = config(dir.path(), "[inbox]\ndb = \"@/hx.db\"\n[news]\n");
            let layout = start(&later).unwrap();
            assert_eq!(name(layout.path(Store::News)).as_deref(), Some(news));
        }
    }

    /// Placements recorded from paths spelled relative to the working
    /// directory, outside the core's own, are found again.
    #[test]
    fn a_relative_path_is_placed_where_it_resolves() {
        let dir = tempfile::tempdir().unwrap();
        // Deeper than the working directory, so a path spelled from there
        // and read from here climbs to somewhere else.
        let deep = dir.path().join("a/b/c/d/e/f/g/h/i/j/k/l");
        std::fs::create_dir_all(&deep).unwrap();
        file(dir.path(), "h.db", LINE);
        let up = std::env::current_dir().unwrap().components().count() - 1;
        let rel = Path::new(&"../".repeat(up)).join(dir.path().strip_prefix("/").unwrap());
        let text = format!(
            "[store]\npath = {:?}\n[history]\ndb = {:?}\n[news]\n",
            deep.join("hx.db"),
            rel.join("h.db")
        );
        let cfg: Config = toml::from_str(&text).unwrap();
        for _ in 0..2 {
            let layout = start(&cfg).unwrap();
            let news = layout.path(Store::News).unwrap();
            assert_eq!(
                database_path(news).unwrap(),
                dir.path().canonicalize().unwrap().join("h.db")
            );
        }
    }

    /// A core file whose making stopped before its schema was written is
    /// not an existing server's.
    #[test]
    fn a_core_without_a_schema_is_a_new_install() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("hx.db"), b"").unwrap();
        let cfg = config(dir.path(), "[inbox]\ndb = \"@/hx.db\"\n[news]\n");
        let layout = start(&cfg).unwrap();
        assert_eq!(
            name(layout.path(Store::News)).as_deref(),
            Some("hx-news.db")
        );
    }

    /// A start whose choice another start recorded differently first
    /// refuses rather than serve from a file no later start will read.
    #[test]
    fn a_placement_recorded_differently_meanwhile_refuses() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path(), "[inbox]\ndb = \"@/hx.db\"\n[news]\n");
        let layout = Layout::resolve(&cfg).unwrap();
        let other = SqliteStore::open(dir.path().join("hx.db"), Synchronous::Normal).unwrap();
        other
            .store_meta_init(&[("placed:news".into(), "elsewhere.db".into())])
            .unwrap();
        let refused = layout.place(&layout.open_core(true).unwrap()).unwrap_err();
        assert!(refused.contains("placed:news"), "{refused}");
        let meta = hxd_store_sqlite::peek(&dir.path().join("hx.db"))
            .unwrap()
            .meta;
        assert_eq!(meta["placed:news"], "elsewhere.db");
    }

    /// An operator command decides as the server would and records no
    /// placement: before the core exists it makes nothing, and a core it
    /// opens holds its origin alone.
    #[test]
    fn an_operator_command_places_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = config(dir.path(), "[inbox]\ndb = \"@/hx.db\"\n[news]\n");
        let layout = Layout::resolve(&cfg).unwrap();
        assert_eq!(
            name(layout.path(Store::News)).as_deref(),
            Some("hx-news.db")
        );
        assert!(!dir.path().join("hx.db").exists());
        layout.open_core(false).unwrap();
        let meta = hxd_store_sqlite::peek(&dir.path().join("hx.db"))
            .unwrap()
            .meta;
        assert_eq!(meta.keys().collect::<Vec<_>>(), [ORIGIN]);
        let later = Layout::resolve(&cfg).unwrap();
        assert_eq!(name(later.path(Store::News)).as_deref(), Some("hx-news.db"));
    }
}
