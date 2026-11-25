//! The journal (SPEC section 6): every PATH change, written "pending" before it is made and
//! "done" or "failed" after, in `journal.json` beside the app's local state. Per PC by its
//! MachineGuid and per user by SID (a portable stick's journal holds several). It follows the
//! state-file rules through `prefs::Store`: an unreadable file is never written over (the
//! changes wait in memory), a garbled one is kept aside and told: each as
//! `journal.json.broken-<yyyyMMdd-HHmmss>`, never over an older one (`open`, RL2-4).
//!
//! Undo writes an entry's old value back only while the value is still what the entry wrote.
//!
//! The window and VibePath-cli.exe may both write the file (F17): the store takes the journal's
//! lock across processes around every write (`open`: a `locked` store), a new entry's id is chosen
//! under it from the file as it is then (`add`, `add_new`), and a pending entry names the program
//! making its change (`owner`), so nobody else settles it while that program runs.

use crate::env::{self, Hive, Kind};
use crate::wide::{self, W};
pub use crate::store_lock::Owner;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

/// The most entries kept per PC and user (the oldest go; the original .reg files stay).
pub const KEEP: usize = 200;

/// A value as the journal keeps it: its registry type and its text. Text that is not valid
/// UTF-16 (a lone surrogate) is kept as its exact units in `units`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Value {
    pub kind: u32,
    pub raw: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub units: Option<Vec<u16>>,
}

impl Value {
    pub fn of(v: &env::Value) -> Value {
        match String::from_utf16(&v.raw) {
            Ok(s) => Value { kind: v.kind.code(), raw: s, units: None },
            Err(_) => Value { kind: v.kind.code(), raw: wide::lossy(&v.raw), units: Some(v.raw.clone()) },
        }
    }

    pub fn exact(&self) -> W {
        self.units.clone().unwrap_or_else(|| wide::w(&self.raw))
    }

    pub fn to_env(&self) -> env::Value {
        env::Value { kind: Kind::from_code(self.kind), raw: self.exact() }
    }

    /// The same type and the very same text.
    pub fn equals(&self, v: &env::Value) -> bool {
        Kind::from_code(self.kind) == v.kind && self.exact() == v.raw
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Entry {
    /// Unique within its key (unix milliseconds, bumped on a clash).
    pub id: u64,
    /// Unix seconds.
    pub at: i64,
    /// "machine" or "user".
    pub hive: String,
    /// The value before (None: there was none).
    pub before: Option<Value>,
    /// The value after (None: the change removed it: Undo of a change that made User PATH).
    pub after: Option<Value>,
    /// "pending", "done", "failed", "declined", "refused", "unknown".
    pub state: String,
    /// The outcome in words.
    pub note: String,
    /// For an undo or a restore: the entry it went back to.
    pub undoes: Option<u64>,
    /// Machine PATH: the helper's own record of the change (32 hex digits), set when it was
    /// done. An Undo names it; the helper trusts its record, not this file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record: Option<String>,
    /// While pending: the program making the change (pid and start, F26), so nobody else settles
    /// it while that program runs. None once it has an outcome, and in entries from before it was
    /// kept; never written when None, so other entries keep their old shape.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<Owner>,
}

impl Entry {
    pub fn hive(&self) -> Option<Hive> {
        match self.hive.as_str() {
            "machine" => Some(Hive::Machine),
            "user" => Some(Hive::User),
            _ => None,
        }
    }
}

pub fn hive_key(h: Hive) -> &'static str {
    match h {
        Hive::Machine => "machine",
        Hive::User => "user",
    }
}

/// The file: each PC's and user's entries under "<MachineGuid>|<SID>".
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Journal {
    pub pcs: BTreeMap<String, Vec<Entry>>,
}

impl Journal {
    pub fn of(&self, key: &str) -> Vec<Entry> {
        self.pcs.get(key).cloned().unwrap_or_default()
    }

    /// Add or replace (by id) one entry; at most `KEEP` stay.
    pub fn put(&mut self, key: &str, e: Entry) {
        let v = self.pcs.entry(key.to_string()).or_default();
        match v.iter_mut().find(|x| x.id == e.id) {
            Some(x) => *x = e,
            None => v.push(e),
        }
        if v.len() > KEEP {
            let n = v.len() - KEEP;
            v.drain(..n);
        }
    }

    /// A new entry under `key`, its id chosen from the entries there now (`next_id`: past every
    /// id the key has, at least `now_ms`): the id. Called on the file as read under the journal's
    /// lock (F17), so another program's entry of the same millisecond keeps its own id.
    pub fn add(&mut self, key: &str, e: Entry, now_ms: u64) -> u64 {
        let id = next_id(&self.of(key), now_ms);
        self.put(key, Entry { id, ..e });
        id
    }

    /// A pending entry replaced by its settled form (`settled`, same id), only while THIS journal
    /// (the file as read just now, under the journal's lock) still holds it pending and its writer
    /// is gone (`gone` on its owner; an entry without one was written before owners were kept):
    /// an entry another program is still working on, or one it finished meanwhile, is never
    /// written over, and one no longer there is not put back (F17). True when replaced. (The
    /// window settles nothing today; a companion's undo or recover of a pending entry will.)
    pub fn settle_orphan(&mut self, key: &str, settled: Entry, gone: &dyn Fn(&Owner) -> bool) -> bool {
        match self.pcs.get_mut(key).and_then(|v| v.iter_mut().find(|x| x.id == settled.id)) {
            Some(x) if x.state == "pending" && x.owner.as_ref().is_none_or(gone) => {
                *x = Entry { owner: None, ..settled };
                true
            }
            _ => false,
        }
    }
}

/// The window's change that adds `e` under `key` (`Journal::add`) when it is written: the id is
/// chosen then, under the journal's lock, from the file as it is at that moment, and is in the
/// returned cell once the change is in the file (a `save` that failed took the change back).
pub fn add_new(key: &str, e: Entry, now_ms: u64) -> (crate::prefs::Change<Journal>, Arc<AtomicU64>) {
    let chosen = Arc::new(AtomicU64::new(0));
    let (k, c) = (key.to_string(), chosen.clone());
    let change: crate::prefs::Change<Journal> = Arc::new(move |j: &mut Journal| c.store(j.add(&k, e.clone(), now_ms), Ordering::SeqCst));
    (change, chosen)
}

pub type Store = crate::prefs::Store<Journal>;

/// The journal's store at `path`: a garbled file is kept as `journal.json.broken-<yyyyMMdd-HHmmss>`
/// (local time; `-2`, `-3`… in the same second), never over an older copy (RL2-4): each holds
/// the before-values of the changes it kept. Every write under the journal's lock (`locked`):
/// VibePath-cli.exe may write the file too (F17).
pub fn open(path: std::path::PathBuf) -> Store {
    Store::new(path).stamped(crate::host::file_stamp_now).locked()
}

pub fn key(machine_guid: &str, sid: &str) -> String {
    format!("{machine_guid}|{sid}")
}

/// A new entry's id: unix milliseconds, past every id the key has.
pub fn next_id(existing: &[Entry], now_ms: u64) -> u64 {
    existing.iter().map(|e| e.id + 1).max().unwrap_or(0).max(now_ms)
}

/// Whether an entry can be undone now, and to what; why not, in words.
pub fn undo(e: &Entry, now: &env::Read) -> Result<Option<env::Value>, String> {
    if e.state != "done" {
        return Err("Only a change that was done can be undone.".into());
    }
    let now_v = match now {
        env::Read::Value(v) => Some(v),
        env::Read::Missing => None,
        env::Read::Error(why) => return Err(format!("PATH could not be read now ({why}).")),
    };
    let still = match (&e.after, now_v) {
        (Some(a), Some(v)) => a.equals(v),
        // It removed the value, and the value is still not there.
        (None, None) => true,
        _ => false,
    };
    if !still {
        return Err("PATH changed since: Undo would throw that away.".into());
    }
    if e.before.is_none() && e.hive() == Some(Hive::Machine) {
        return Err("Machine PATH was not there before: Undo would remove it.".into());
    }
    if e.hive() == Some(Hive::Machine) && record_id(e).is_none() {
        return Err(NO_RECORD.into());
    }
    Ok(e.before.as_ref().map(Value::to_env))
}

/// Why a Machine PATH change without the helper's record cannot be undone.
pub const NO_RECORD: &str = "The helper kept no record of this Machine PATH change (it was made before VibePath kept one, or it did not finish): Undo is off.";

/// The helper's record of a Machine PATH change, as the entry names it.
pub fn record_id(e: &Entry) -> Option<crate::records::Id> {
    e.record.as_deref().and_then(crate::records::parse_hex)
}

/// The one-line summary of an entry ("removed 2, moved 1").
pub fn summary(e: &Entry) -> String {
    let old = e.before.as_ref().map(|b| wide::split_semi(&b.exact())).unwrap_or_default();
    let mut s = match &e.after {
        None => "the value removed".to_string(),
        Some(after) => {
            let new = wide::split_semi(&after.exact());
            let mut s = crate::editor::summary(&crate::editor::diff(&old, &new));
            if e.before.as_ref().is_some_and(|b| b.kind != after.kind) {
                s = if s == "no change" { String::new() } else { format!("{s}, ") };
                s.push_str(&format!("{} to {}", Kind::from_code(e.before.as_ref().map(|b| b.kind).unwrap_or(0)).word(), Kind::from_code(after.kind).word()));
            }
            s
        }
    };
    if e.undoes.is_some() {
        s = format!("Undo: {s}");
    }
    s
}

/// The name of the first .reg copy of a hive's PATH on this PC for this user:
/// `original-<hive>-path-<8 hex of MachineGuid and SID>.reg` (several PCs share a portable
/// stick's folder; the file is made create-new, never overwritten).
pub fn original_name(h: Hive, machine_guid: &str, sid: &str) -> String {
    let mut x: u64 = 0xcbf2_9ce4_8422_2325;
    for b in key(machine_guid, sid).bytes() {
        x ^= u64::from(b);
        x = x.wrapping_mul(0x0000_0100_0000_01B3);
    }
    format!("original-{}-path-{:08x}.reg", hive_key(h), x >> 32)
}
