//! `[store]`: which file is the core file, and where each separate store
//! lives (`docs/proposals/account-store.md` §4.1). Every path to a store's
//! file, the server's and the operator commands' alike, is answered here,
//! so a command cannot look in one file while the server writes another.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use hxd_store_sqlite::{SqliteStore, Synchronous};
use serde::Deserialize;

use crate::{database_path, Config, InboxSync};

/// `[store]`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreSection {
    /// The core file. Absent, the file the sections resolve to: `[inbox]
    /// db`, else `[history] db`, else `[news] db`, else `hxd-ng.db` in
    /// the directory that holds `[paths] accounts`.
    pub path: Option<PathBuf>,
    /// The core file's `synchronous`. Absent, `[inbox] sync`.
    pub sync: Option<InboxSync>,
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
    const ALL: [Store; 4] = [Store::History, Store::News, Store::Avatars, Store::Push];

    fn name(self) -> &'static str {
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

const ORIGIN: &str = "core_origin";
/// The core was made by a build that places stores: a section added later
/// with no file of its own gets one beside the core.
const CREATED: &str = "created";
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
                    "{} holds core data (bans, the moderation trail, relationships or mail), \
                     but this config makes {} the core file, and core data is never moved \
                     between files. Set [store] path = {:?}, with [inbox] db naming the same \
                     file if there is an [inbox]; if {} holds core data too, the two must be \
                     made one by hand",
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
        Ok(Layout {
            core,
            sync,
            paths,
            due,
        })
    }

    /// The file `store` lives in; `None` for a store that was never
    /// configured on this core.
    pub fn path(&self, store: Store) -> Option<&Path> {
        self.paths[Store::ALL.iter().position(|s| *s == store).unwrap()].as_deref()
    }

    /// Open the core file, creating it if need be, and record its origin
    /// if it was not recorded yet. `place` records the placements too: the
    /// server's start does, an operator command never does (the design's
    /// D10), so a store is placed by the server that will write it.
    pub fn open_core(&self, place: bool) -> Result<Arc<SqliteStore>, String> {
        let due: Vec<_> = self
            .due
            .iter()
            .filter(|(k, _)| place || k == ORIGIN)
            .cloned()
            .collect();
        // A new file is made with its rows in the schema's transaction.
        let store =
            crate::open_sqlite_with(&self.core, |p| SqliteStore::open_new(p, self.sync, &due))?;
        if !due.is_empty() {
            let meta = store
                .store_meta_init(&due)
                .map_err(|e| format!("{}: {e}", self.core.display()))?;
            // Another start recorded first, from what it read: this one's
            // layout is not the one later starts will read.
            for (k, v) in &due {
                if meta.get(k) != Some(v) {
                    return Err(format!(
                        "{}: {k} was recorded as {:?} while this start chose {v:?}; \
                         start again",
                        self.core.display(),
                        meta.get(k).map_or("", String::as_str)
                    ));
                }
            }
        }
        Ok(store)
    }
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
        layout.open_core(true)?;
        Ok(layout)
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
        let refused = layout.open_core(true).unwrap_err();
        assert!(refused.contains("placed:news"), "{refused}");
        let meta = hxd_store_sqlite::peek(&dir.path().join("hx.db"))
            .unwrap()
            .meta;
        assert_eq!(
            meta.keys().collect::<Vec<_>>(),
            ["placed:news"],
            "nothing of its own written"
        );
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
