//! The identity successors file's text (`docs/hotline-ng-identity.md`
//! §3.4, `docs/identity-records.md` §4): what its lines say once
//! reconciled, read in one place, by the server's anchors at start and by
//! the import (`docs/proposals/account-store.md` §11).

use std::collections::hash_map::Entry;
use std::collections::{HashMap, HashSet};

use hl_identity::Fingerprint;

/// What a rotation on file has moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Moves {
    Pending,
    Done,
    /// Nothing, ever: the predecessor is refused, and its successor
    /// takes nothing of it, not even an anchor.
    Held,
}

/// What a successors file says.
#[derive(Debug, Default)]
pub struct Successors {
    /// Each identity's committed successor.
    pub anchors: HashMap<Fingerprint, [u8; 32]>,
    /// The successor of each rotation not held: anchored, if at all, by
    /// that rotation's `next`.
    pub successors: HashSet<Fingerprint>,
    /// Each rotation accepted or held, by its predecessor.
    pub rotated: HashMap<Fingerprint, (Fingerprint, Moves)>,
    /// The predecessors of `rotated`, in the order their first lines came.
    pub order: Vec<Fingerprint>,
    /// The record of each rotation not held that came with one, or was
    /// shown one later, until the store holds it.
    pub records: HashMap<Fingerprint, Vec<u8>>,
    /// Lines a compaction would drop or rewrite.
    pub compact: bool,
    /// Bytes that are not UTF-8, which spoil their own lines.
    pub lossy: bool,
    /// What an operator is told, by line where it is one line's: never
    /// the line's text.
    pub warnings: Vec<(Option<usize>, String)>,
}

/// The successors file `bytes` hold. A malformed line is skipped with a
/// warning: losing one anchor is bad, but a server that won't boot is
/// worse, and the operator sees it.
pub fn read(bytes: &[u8]) -> Successors {
    let mut out = Successors::default();
    let mut nexts: HashMap<Fingerprint, [u8; 32]> = HashMap::new();
    // Keyed by both ends: a record whose rotation line never landed must
    // not stand in for the record of the rotation that did.
    let mut records: HashMap<(Fingerprint, Fingerprint), Vec<u8>> = HashMap::new();
    let mut kept: HashSet<(Fingerprint, Fingerprint)> = HashSet::new();
    // Bytes a write cut short left mid-character spoil their own line,
    // which is skipped as malformed, and not the whole file.
    let text = match std::str::from_utf8(bytes) {
        Ok(text) => std::borrow::Cow::Borrowed(text),
        Err(_) => {
            out.lossy = true;
            String::from_utf8_lossy(bytes)
        }
    };
    let warn = |out: &mut Successors, n: usize, what: String| {
        out.compact = true;
        out.warnings.push((Some(n + 1), what));
    };
    for (n, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some((from, to)) = line.split_once("=>") {
            let to = to.trim();
            // Never `<from> => <to> ...`, whose cut-short prefix would read
            // as the rotation without its record.
            let record = to.strip_prefix("record ").and_then(|r| r.split_once(' '));
            if let Some((to, "kept")) = record {
                match (Fingerprint::parse(from.trim()), Fingerprint::parse(to)) {
                    (Some(from), Some(to)) => drop(kept.insert((from, to))),
                    _ => out.compact = true,
                }
                continue;
            }
            if let Some((to, record)) = record {
                // A line cut short can still decode: one that is not the
                // rotation it names is no record of it.
                let rotation = |r: &[u8]| {
                    hl_identity::Rotation::parse(r)
                        .ok()
                        .map(|r| (Fingerprint::of(&r.identity), Fingerprint::of(&r.successor)))
                };
                match (
                    Fingerprint::parse(from.trim()),
                    Fingerprint::parse(to.trim()),
                    unb64(record.trim()),
                ) {
                    (Some(from), Some(to), Some(record))
                        if rotation(&record) == Some((from, to)) =>
                    {
                        records.entry((from, to)).or_insert(record);
                    }
                    _ => warn(&mut out, n, "malformed rotation record, skipped".into()),
                }
                continue;
            }
            let (to, moves) = match (to.strip_suffix("moved"), to.strip_suffix("held")) {
                (Some(to), _) => (to, Moves::Done),
                (_, Some(to)) => (to, Moves::Held),
                _ => (to, Moves::Pending),
            };
            match (
                Fingerprint::parse(from.trim()),
                Fingerprint::parse(to.trim()),
            ) {
                // The first rotation on file stands, as `rotate` keeps it;
                // a later line can only say it has moved.
                (Some(from), Some(to)) => match out.rotated.entry(from) {
                    Entry::Occupied(mut e) => {
                        out.compact = true;
                        if *e.get() == (to, Moves::Pending) && moves == Moves::Done {
                            e.get_mut().1 = Moves::Done;
                        }
                    }
                    Entry::Vacant(v) => {
                        v.insert((to, moves));
                        out.order.push(from);
                    }
                },
                _ => warn(&mut out, n, "malformed rotation, skipped".into()),
            }
            continue;
        }
        let parsed = line.split_once('=').and_then(|(fp, s)| {
            let fp = Fingerprint::parse(fp.trim())?;
            let (s, next) = match s.trim().strip_prefix("next ") {
                Some(s) => (s, true),
                None => (s, false),
            };
            let s: [u8; 32] = unb64(s.trim())?.try_into().ok()?;
            Some((fp, s, next))
        });
        match parsed {
            Some((fp, s, true)) => match nexts.entry(fp) {
                Entry::Occupied(_) => out.compact = true,
                Entry::Vacant(v) => drop(v.insert(s)),
            },
            // The first line for an identity wins: the commitment is
            // immutable, so a later line is not a change to honor.
            Some((fp, s, false)) => match out.anchors.entry(fp) {
                Entry::Occupied(e) => {
                    out.compact = true;
                    if *e.get() != s {
                        let what =
                            format!("second successor for {}, keeping the first", fp.short());
                        out.warnings.push((Some(n + 1), what));
                    }
                }
                Entry::Vacant(v) => drop(v.insert(s)),
            },
            None => warn(&mut out, n, "malformed successor anchor, skipped".into()),
        }
    }
    // A rotation's successor is anchored by its rotation's `next` alone.
    // An older build anchored the first card the successor key showed,
    // which whoever holds that key alone could have shown. A held rotation
    // gave its successor no anchor, so it takes none away either.
    let mut into: HashMap<Fingerprint, usize> = HashMap::new();
    for (to, _) in out.rotated.values().filter(|(_, m)| *m != Moves::Held) {
        *into.entry(*to).or_default() += 1;
    }
    out.successors = into.keys().copied().collect();
    let mut successors: Vec<_> = out.successors.iter().copied().collect();
    successors.sort_by_key(|fp| fp.0);
    for to in successors {
        // Two rotations into one key, from an older build, leave no telling
        // which brought the `next`; `rotate` takes no second.
        let next = nexts.get(&to).copied().filter(|_| into[&to] == 1);
        if out.anchors.get(&to).is_some_and(|a| Some(*a) != next)
            || (next.is_none() && nexts.contains_key(&to))
        {
            out.compact = true;
            out.warnings.push((
                None,
                format!(
                    "{} is a rotation's successor; its anchor is not that rotation's next, \
                     and is dropped",
                    to.short()
                ),
            ));
        }
        match next {
            Some(n) => out.anchors.insert(to, n),
            None => out.anchors.remove(&to),
        };
    }
    // Whatever became of its rotation, until the store holds it; a held
    // rotation takes none.
    out.records = records
        .into_iter()
        .filter(|((from, to), _)| {
            !kept.contains(&(*from, *to))
                && (out.rotated.get(from)).is_some_and(|(t, m)| t == to && *m != Moves::Held)
        })
        .map(|((from, _), record)| (from, record))
        .collect();
    out
}

fn unb64(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .ok()
}

pub(crate) fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}
