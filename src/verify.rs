// SPDX-License-Identifier: GPL-3.0-or-later

//! `vault verify`: reads every record file and fully authenticates every
//! object of every record this key opens, then explains what it found.
//!
//! Records that do not open with this key are filler or another key's
//! (decoy or real): they are counted, never treated as errors. Objects no
//! record of this key names are counted too, and never deleted, since
//! nothing here shows whose they are. The one repair is finishing an
//! interrupted replace (several records for one name), and only on request.

use crate::error::{Error, Kind, Result};
use crate::store::{Catalogue, Id, OBJECTS, RECORDS, RecordFault, Store};
use crate::util::human_size;
use serde::Serialize;
use std::collections::{HashMap, HashSet};

#[derive(Default)]
pub struct Options {
    /// Include file names in the report.
    pub names: bool,
    /// Where the newest record of a name is damaged but an older one is
    /// intact, repair by keeping the older one.
    pub keep_older: bool,
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Class {
    /// Opened with this key but failed authentication.
    Corrupt,
    /// An object a record names is not there.
    Missing,
    /// Authenticated, but not a valid record.
    Invalid,
    /// Damaged before any key could open it: whose it is is unknown.
    Unreadable,
    /// Not a format this version reads.
    Unsupported,
    /// Reading failed (permissions, I/O).
    Error,
}

impl Class {
    fn label(self) -> &'static str {
        match self {
            Class::Corrupt => "corrupt",
            Class::Missing => "missing",
            Class::Invalid => "invalid",
            Class::Unreadable => "unreadable",
            Class::Unsupported => "unsupported",
            Class::Error => "error",
        }
    }
}

#[derive(Serialize, Debug)]
pub struct Problem {
    pub class: Class,
    /// The record file's ID.
    pub record: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object: Option<u64>,
    pub detail: String,
}

#[derive(Serialize, Default, Debug)]
pub struct Records {
    pub total: u64,
    pub readable: u64,
    /// Filler or another key's: expected, not an error.
    pub not_readable_with_this_key: u64,
    pub files: u64,
}

#[derive(Serialize, Default, Debug)]
pub struct Objects {
    pub checked: u64,
    pub missing: u64,
    pub corrupt: u64,
    pub errors: u64,
    /// Named by no record of this key; never deleted.
    pub unreferenced: u64,
    pub unreferenced_bytes: u64,
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "snake_case")]
pub enum Fix {
    /// The newest record is intact: remove the older ones.
    RemoveSuperseded,
    /// The newest is damaged and --keep-older chose an intact older one.
    KeepOlder,
    /// The newest is damaged but an older one is intact; needs --keep-older.
    NeedsKeepOlder,
    /// No record of the name is intact: nothing safe to do.
    None,
}

#[derive(Serialize, Debug)]
pub struct Version {
    pub record: String,
    pub added: String,
    pub intact: bool,
}

/// A name with several records: an interrupted replace.
#[derive(Serialize, Debug)]
pub struct Interrupted {
    #[serde(skip)]
    full_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Newest first.
    pub records: Vec<Version>,
    pub fix: Fix,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keep: Option<String>,
    pub remove: Vec<String>,
}

impl Interrupted {
    pub fn planned(&self) -> bool {
        matches!(self.fix, Fix::RemoveSuperseded | Fix::KeepOlder)
    }

    fn label(&self) -> String {
        match &self.name {
            Some(n) => n.clone(),
            None => format!("record {}", self.records[0].record),
        }
    }
}

#[derive(Serialize, Default, Debug)]
pub struct Report {
    pub records: Records,
    pub objects: Objects,
    pub problems: Vec<Problem>,
    pub interrupted_replaces: Vec<Interrupted>,
    /// `.pending-` files left by interrupted writes; never deleted.
    pub temporary_files: u64,
    pub unrecognised_entries: u64,
    /// Whether a repair deletes the objects only removed records used. Not
    /// when some record of uncertain content might use them too.
    pub repair_reclaims_objects: bool,
    pub repaired: bool,
}

impl Report {
    /// Corruption, missing data, invalid records or failed reads.
    pub fn failed(&self) -> bool {
        self.problems
            .iter()
            .any(|p| matches!(p.class, Class::Corrupt | Class::Missing | Class::Invalid | Class::Error))
    }

    pub fn planned(&self) -> impl Iterator<Item = &Interrupted> {
        self.interrupted_replaces.iter().filter(|i| i.planned())
    }

    /// One line per planned repair, for the confirmation question.
    pub fn plan_lines(&self) -> Vec<String> {
        self.planned()
            .map(|i| {
                format!(
                    "{}: keep record {}, remove {}",
                    i.label(),
                    i.keep.as_deref().unwrap_or(""),
                    i.remove.join(", ")
                )
            })
            .collect()
    }

    /// The report as lines of text.
    pub fn text(&self) -> Vec<String> {
        let (r, o) = (&self.records, &self.objects);
        let mut v = vec![
            format!(
                "records: {} in all, {} readable with this key, {} not readable with this key (filler or another key's; expected)",
                r.total, r.readable, r.not_readable_with_this_key
            ),
            format!("files: {}", r.files),
            format!(
                "objects: {} checked, {} missing, {} corrupt, {} unreadable",
                o.checked, o.missing, o.corrupt, o.errors
            ),
        ];
        if o.unreferenced > 0 {
            v.push(format!(
                "unreferenced objects: {} ({}), kept: they may be filler, another key's files or left by an interrupted write, and nothing shows whose they are",
                o.unreferenced,
                human_size(o.unreferenced_bytes)
            ));
        }
        if self.temporary_files > 0 {
            v.push(format!(
                "temporary files: {} left by interrupted writes, kept",
                self.temporary_files
            ));
        }
        if self.unrecognised_entries > 0 {
            v.push(format!("unrecognised entries: {}", self.unrecognised_entries));
        }
        for p in &self.problems {
            let mut l = format!("{}: record {}", p.class.label(), p.record);
            if let Some(n) = &p.name {
                l += &format!(" ({n})");
            }
            if let Some(i) = p.object {
                l += &format!(" object {i}");
            }
            v.push(format!("{l}: {}", p.detail));
        }
        for i in &self.interrupted_replaces {
            let ids: Vec<&str> = i.records.iter().map(|r| r.record.as_str()).collect();
            v.push(format!(
                "interrupted replace: {}: {} records, newest first: {}",
                i.label(),
                ids.len(),
                ids.join(", ")
            ));
            v.push(match i.fix {
                Fix::RemoveSuperseded => format!("    newest intact; repair removes {}", i.remove.join(", ")),
                Fix::KeepOlder => format!("    newest damaged; repair keeps older record {}", i.keep.as_deref().unwrap_or("")),
                Fix::NeedsKeepOlder => format!(
                    "    newest damaged, older record {} intact; repair with --keep-older to keep it",
                    i.keep.as_deref().unwrap_or("")
                ),
                Fix::None => "    no record of it is intact; nothing to repair".into(),
            });
        }
        if self.planned().next().is_some() && !self.repair_reclaims_objects {
            v.push("repair keeps the removed records' objects: some records could not be read, and might use them".into());
        }
        if self.repaired {
            v.push(format!("repaired {} interrupted replace(s)", self.planned().count()));
        }
        v.push(if self.failed() {
            "result: problems found".into()
        } else {
            "result: ok".into()
        });
        v
    }
}

/// Checks the vault, returning the report and the catalogue it read.
pub fn verify(s: &Store, opt: &Options) -> Result<(Report, Catalogue)> {
    let mut rep = Report::default();
    let mut cat = Catalogue::default();
    let mut uncertain = false;
    s.scan_records(&mut |id, r| {
        rep.records.total += 1;
        let (class, detail) = match r {
            Ok(rec) => {
                rep.records.readable += 1;
                cat.insert(rec);
                return;
            }
            Err(RecordFault::Foreign) => {
                rep.records.not_readable_with_this_key += 1;
                return;
            }
            Err(RecordFault::Unreadable(m)) => (Class::Unreadable, format!("{m}; it may not be this key's")),
            Err(RecordFault::Unsupported(m)) => (Class::Unsupported, m),
            Err(RecordFault::Corrupt(m)) => (Class::Corrupt, m),
            // Parse errors can quote the record's contents, names included.
            Err(RecordFault::Invalid(m)) if opt.names => (Class::Invalid, m),
            Err(RecordFault::Invalid(_)) => (Class::Invalid, "not a valid catalogue record".into()),
            Err(RecordFault::Io(m)) => (Class::Error, m),
        };
        uncertain = true;
        rep.problems.push(Problem {
            class,
            record: id.hex(),
            name: None,
            object: None,
            detail,
        });
    })?;
    rep.records.files = cat.len() as u64;

    // Every object of every record, each shared version once.
    let mut intact: HashMap<Id, bool> = HashMap::new();
    let mut referenced: HashSet<Id> = HashSet::new();
    for (name, rec) in cat.iter_all() {
        let first = rec.seed.object_id(0);
        if intact.contains_key(&first) {
            continue;
        }
        let mut ok = true;
        s.check_objects(rec, &mut |i, r| {
            rep.objects.checked += 1;
            referenced.insert(rec.seed.object_id(i));
            let Err(e) = r else { return };
            ok = false;
            let (class, detail) = match e.kind {
                Kind::NotFound => {
                    rep.objects.missing += 1;
                    (Class::Missing, "object not found".to_string())
                }
                Kind::Corrupt => {
                    rep.objects.corrupt += 1;
                    (Class::Corrupt, e.msg)
                }
                _ => {
                    rep.objects.errors += 1;
                    (Class::Error, e.msg)
                }
            };
            rep.problems.push(Problem {
                class,
                record: rec.id.hex(),
                name: opt.names.then(|| name.to_string()),
                object: Some(i),
                detail,
            });
        });
        intact.insert(first, ok);
    }

    scan_dir(s, OBJECTS, &mut rep, &mut |id, len, rep| {
        if !referenced.contains(id) {
            rep.objects.unreferenced += 1;
            rep.objects.unreferenced_bytes += len;
        }
    })?;
    scan_dir(s, RECORDS, &mut rep, &mut |_, _, _| {})?;

    for name in cat.names() {
        let recs = cat.records(name);
        if recs.len() < 2 {
            continue;
        }
        let good = |r: &crate::store::Record| intact.get(&r.seed.object_id(0)).copied().unwrap_or(false);
        let older = recs[1..].iter().find(|r| good(r));
        let (fix, keep) = if good(&recs[0]) {
            (Fix::RemoveSuperseded, Some(&recs[0]))
        } else if let Some(o) = older {
            (if opt.keep_older { Fix::KeepOlder } else { Fix::NeedsKeepOlder }, Some(o))
        } else {
            (Fix::None, None)
        };
        let planned = matches!(fix, Fix::RemoveSuperseded | Fix::KeepOlder);
        rep.interrupted_replaces.push(Interrupted {
            full_name: name.to_string(),
            name: opt.names.then(|| name.to_string()),
            records: recs
                .iter()
                .map(|r| Version {
                    record: r.id.hex(),
                    added: r.added.to_rfc3339().unwrap_or_default(),
                    intact: good(r),
                })
                .collect(),
            fix,
            keep: keep.map(|k| k.id.hex()),
            remove: match keep {
                Some(k) if planned => recs.iter().filter(|r| r.id != k.id).map(|r| r.id.hex()).collect(),
                _ => Vec::new(),
            },
        });
    }
    rep.repair_reclaims_objects = !uncertain;
    Ok((rep, cat))
}

/// Applies the planned repairs: for each interrupted replace, removes the
/// records other than the one kept, then (unless some record could not be
/// read) the objects no remaining record of this key uses. Objects of other
/// keys are never touched: only this key's records name objects here.
pub fn repair(s: &Store, cat: &mut Catalogue, rep: &mut Report) -> Result<()> {
    if rep.problems.iter().any(|p| p.class == Class::Error) {
        crate::bail!("not repairing: parts of the vault could not be read");
    }
    for i in rep.interrupted_replaces.iter().filter(|i| i.planned()) {
        let keep = i.keep.as_deref().and_then(Id::parse).ok_or("no record to keep")?;
        let old = s.prune(cat, &i.full_name, &keep)?;
        if rep.repair_reclaims_objects {
            s.reclaim(cat, &old)?;
        }
    }
    rep.repaired = true;
    Ok(())
}

/// Walks `dir`'s shards: counts temporary and unrecognised entries, and
/// calls `f` with each well-formed ID and its size.
fn scan_dir(s: &Store, dir: &str, rep: &mut Report, f: &mut dyn FnMut(&Id, u64, &mut Report)) -> Result<()> {
    let top = s.root().join(dir);
    let rd = |p: &std::path::Path| std::fs::read_dir(p).map_err(|e| Error::io("open", p, &e));
    for shard in rd(&top)? {
        let shard = shard.map_err(|e| Error::io("readdir", &top, &e))?;
        let sname = shard.file_name().to_string_lossy().into_owned();
        if !shard.file_type().is_ok_and(|t| t.is_dir()) || sname.len() != 2 || u8::from_str_radix(&sname, 16).is_err() {
            rep.unrecognised_entries += 1;
            continue;
        }
        let sp = shard.path();
        for e in rd(&sp)? {
            let e = e.map_err(|e| Error::io("readdir", &sp, &e))?;
            let n = e.file_name().to_string_lossy().into_owned();
            if n.starts_with(".pending-") {
                rep.temporary_files += 1;
                continue;
            }
            match Id::parse(&n) {
                Some(id) if id.shard() == sname => {
                    let len = e.metadata().map_err(|err| Error::io("stat", &e.path(), &err))?.len();
                    f(&id, len, rep);
                }
                _ => rep.unrecognised_entries += 1,
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::kem::{Identity, SUITE_ID};
    use crate::pipeline::Pool;
    use crate::rng::Entropy;
    use crate::store::{Record, VaultName};
    use crate::testutil::{TempDir, walk};
    use crate::util::Instant;
    use std::sync::Arc;

    fn store(root: &std::path::Path, n: u8) -> Store {
        let id = Identity::from_suite_seed(SUITE_ID, &[n; 32]).unwrap();
        Store::open_with(root, id, Arc::new(Pool::new(2)), Entropy::Os)
    }

    /// A vault with its usual filler.
    fn vault(tag: &str) -> (TempDir, Store) {
        let d = TempDir::new(tag);
        Store::init(&d.0, 0, Arc::new(Pool::new(2))).unwrap();
        let s = store(&d.0, 1);
        (d, s)
    }

    fn add(s: &Store, n: &str, body: &[u8]) {
        let mut cat = s.catalogue().unwrap();
        s.add_reader(
            &mut cat,
            &mut &body[..],
            body.len() as u64,
            0o600,
            Instant::now(),
            &VaultName::new(n).unwrap(),
        )
        .unwrap();
    }

    fn objects(s: &Store) -> usize {
        walk(&s.root().join(OBJECTS)).iter().filter(|p| p.is_file()).count()
    }

    fn run(s: &Store) -> Report {
        verify(s, &Options::default()).unwrap().0
    }

    /// Writes a second record for `n`, newer than the current one, as an
    /// interrupted replace leaves; with `fresh`, naming objects never written.
    fn duplicate(s: &Store, n: &str, fresh: bool) -> Id {
        let cat = s.catalogue().unwrap();
        let cur = cat.current(n).unwrap();
        let mut r: Record = cur.copy_as(cur.name.clone(), s.new_record_id(b"dup"));
        r.added = Instant {
            secs: cur.added.secs + 10,
            nanos: 0,
        };
        if fresh {
            r.seed = s.new_seed();
        }
        s.put_record(&r).unwrap();
        r.id
    }

    #[test]
    fn clean_vault_with_filler_and_another_key() {
        let (d, s) = vault("verify-clean");
        add(&s, "a", b"alpha");
        add(&s, "big", &vec![7u8; 5 << 20]);
        add(&store(&d.0, 2), "decoy", b"decoy file");
        let r = run(&s);
        assert!(!r.failed(), "{r:?}");
        assert!(r.problems.is_empty());
        assert_eq!((r.records.readable, r.records.files), (2, 2));
        assert!(r.records.not_readable_with_this_key >= 9, "filler and decoy counted");
        assert_eq!(r.objects.checked, 3);
        // Filler and the decoy's objects: counted, not errors.
        assert!(r.objects.unreferenced >= 9);
        assert!(r.text().iter().all(|l| !l.contains("alpha") && !l.contains("big")));
        let json = serde_json::to_value(&r).unwrap();
        assert_eq!(json["records"]["files"], 2);
    }

    #[test]
    fn damaged_and_missing_objects() {
        let (_d, s) = vault("verify-damage");
        add(&s, "f", &[1u8; 100]);
        add(&s, "g", &[2u8; 100]);
        let cat = s.catalogue().unwrap();
        let f = s.path(OBJECTS, &cat.current("f").unwrap().seed.object_id(0));
        let mut b = std::fs::read(&f).unwrap();
        let n = b.len() - 100;
        b[n] ^= 1;
        std::fs::write(&f, b).unwrap();
        std::fs::remove_file(s.path(OBJECTS, &cat.current("g").unwrap().seed.object_id(0))).unwrap();
        let r = run(&s);
        assert!(r.failed());
        assert_eq!((r.objects.corrupt, r.objects.missing), (1, 1));
        let classes: Vec<Class> = r.problems.iter().map(|p| p.class).collect();
        assert!(classes.contains(&Class::Corrupt) && classes.contains(&Class::Missing));
        assert!(r.problems.iter().all(|p| p.name.is_none()), "names only with --names");
        let named = verify(
            &s,
            &Options {
                names: true,
                ..Default::default()
            },
        )
        .unwrap()
        .0;
        assert!(named.problems.iter().any(|p| p.name.as_deref() == Some("g")));
    }

    #[test]
    fn interrupted_replace_repaired_keeping_shared_objects() {
        let (_d, s) = vault("verify-dups");
        add(&s, "f", b"shared body");
        let mut cat = s.catalogue().unwrap();
        s.copy_all(&mut cat, &[("f".into(), VaultName::new("copy").unwrap())], false, &mut |_, _| {})
            .unwrap();
        let older = cat.current("f").unwrap().id.hex();
        // The newer record has its own objects; the older shares the copy's.
        add(&s, "tmp", b"newer body");
        let tmp = s.catalogue().unwrap();
        let mut r = tmp
            .current("tmp")
            .unwrap()
            .copy_as(VaultName::new("f").unwrap(), s.new_record_id(b"n"));
        r.added = Instant {
            secs: r.added.secs + 10,
            nanos: 0,
        };
        s.put_record(&r).unwrap();
        let before = objects(&s);
        let (mut rep, mut cat) = verify(&s, &Options::default()).unwrap();
        assert!(!rep.failed());
        assert_eq!(rep.interrupted_replaces.len(), 1);
        assert_eq!(rep.interrupted_replaces[0].fix, Fix::RemoveSuperseded);
        assert_eq!(rep.interrupted_replaces[0].remove, [older]);
        assert_eq!(objects(&s), before, "verify alone changes nothing");
        repair(&s, &mut cat, &mut rep).unwrap();
        let cat = s.catalogue().unwrap();
        assert_eq!(cat.records("f").len(), 1);
        assert_eq!(cat.current("f").unwrap().id, r.id);
        assert_eq!(objects(&s), before, "the copy still uses the older record's objects");
        let after = run(&s);
        assert!(!after.failed() && after.interrupted_replaces.is_empty());
    }

    #[test]
    fn damaged_newest_needs_explicit_choice() {
        let (_d, s) = vault("verify-older");
        add(&s, "f", b"good old body");
        let old = s.catalogue().unwrap().current("f").unwrap().id;
        duplicate(&s, "f", true);
        let (mut rep, mut cat) = verify(&s, &Options::default()).unwrap();
        assert!(rep.failed(), "the newest record's object is missing");
        assert_eq!(rep.interrupted_replaces[0].fix, Fix::NeedsKeepOlder);
        repair(&s, &mut cat, &mut rep).unwrap();
        assert_eq!(s.catalogue().unwrap().records("f").len(), 2, "nothing without --keep-older");
        let opt = Options {
            keep_older: true,
            ..Default::default()
        };
        let (mut rep, mut cat) = verify(&s, &opt).unwrap();
        assert_eq!(rep.interrupted_replaces[0].fix, Fix::KeepOlder);
        repair(&s, &mut cat, &mut rep).unwrap();
        let cat = s.catalogue().unwrap();
        assert_eq!(cat.records("f").len(), 1);
        assert_eq!(cat.current("f").unwrap().id, old);
        assert!(!run(&s).failed());
    }

    #[test]
    fn duplicate_of_same_objects_is_intact() {
        let (_d, s) = vault("verify-samedup");
        add(&s, "f", b"body");
        let newest = duplicate(&s, "f", false);
        let (mut rep, mut cat) = verify(&s, &Options::default()).unwrap();
        assert_eq!(rep.interrupted_replaces[0].fix, Fix::RemoveSuperseded);
        let before = objects(&s);
        repair(&s, &mut cat, &mut rep).unwrap();
        assert_eq!(s.catalogue().unwrap().current("f").unwrap().id, newest);
        assert_eq!(objects(&s), before, "objects the kept record uses stay");
    }

    #[test]
    fn unreferenced_objects_and_damaged_records_are_never_deleted() {
        let (d, s) = vault("verify-unref");
        add(&s, "f", b"one");
        add(&s, "g", b"two");
        // A stray object of this key (an interrupted add) and a decoy file.
        let stray = s.new_seed();
        s.put_object(&stray, 0, b"orphan").unwrap();
        add(&store(&d.0, 2), "decoy", b"hidden");
        // A damaged record header: whose it is cannot be told.
        let cat = s.catalogue().unwrap();
        let g = s.path(RECORDS, &cat.current("g").unwrap().id);
        std::fs::write(&g, b"not a fury file\n").unwrap();
        duplicate(&s, "f", false);
        let before = objects(&s);
        let (mut rep, mut cat) = verify(&s, &Options::default()).unwrap();
        assert!(rep.objects.unreferenced >= 2);
        assert!(rep.problems.iter().any(|p| p.class == Class::Unsupported));
        assert!(!rep.repair_reclaims_objects);
        repair(&s, &mut cat, &mut rep).unwrap();
        assert_eq!(objects(&s), before, "no object deleted");
        assert!(g.exists(), "damaged record kept");
        assert_eq!(s.catalogue().unwrap().records("f").len(), 1);
    }
}
