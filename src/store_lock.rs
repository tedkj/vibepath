//! The journal lock (family rule F17). Where a window and its command-line companion both write
//! one file (a journal), every read-change-write of that file runs while the writer holds this
//! lock, and a companion writes such a file only through `update_locked`.
//!
//! The lock is a FILE, `<name>.lock` beside the journal in the store's own folder, made and held
//! through the guard (`cli_guard::own_folder` and `OwnFolder::lock`: the folder walked from the
//! drive down and held, the lock file opened by the folder's handle as itself, never through a
//! link, held with no sharing and delete-on-close on the file itself). Why a file and not a named
//! mutex:
//! - The window may run elevated while the companion does not (or the reverse): same user, same
//!   session. A named mutex made by an elevated process gets that token's default DACL
//!   (Administrators and SYSTEM, not the user) and a High label, so a process that is not
//!   elevated cannot open it and the two would not exclude each other. A file made in the user's
//!   own data folder takes that folder's inherited ACL (the user: full control), so either process
//!   opens the other's lock file and meets a sharing violation while it is held.
//! - The lock belongs to the FILE, not to the app: a portable copy's journal on a stick and the
//!   installed copy's journal are two files with two locks, and no name has to be derived.
//! - A killed holder leaves nothing to clear: Windows closes its handles and delete-on-close
//!   removes the file (a power cut leaves a plain file, which the next `take` simply takes).
//!
//! Waiting is bounded (`take`'s `wait`: `WINDOW_WAIT` for the window, `COMPANION_WAIT` for a
//! companion), then `Busy` (or `Stuck`: a lock file in the way that nobody holds as a lock,
//! answered as busy too): the caller writes nothing and says so; nobody waits for good, and
//! nobody writes without the lock over a passing state. Readers
//! take no lock: every writer replaces the file whole (a rename), so a reader meets the old file
//! or the new one, never a torn one.
//!
//! In one process the lock is not re-entrant: a second `take` (another thread, or another store
//! on the same file) is `Busy` until the first lets go, exactly as for another process. So a store
//! never calls itself while it holds the lock (its changes are plain functions of the value).
//!
//! A pending journal record names its writer (`Owner`: pid and start time, F26), so a record a
//! live program is still working on is never settled by anyone else (`Owner::gone`).
//!
//! The same bytes in every app whose window and companion share a journal (VibeBoot and VibePath
//! first; VibeScamCheck, VibePrint and VibePerf when their stores take it): copied whole, never
//! edited in one copy only. Uses `crate::cli_guard` (the family's shared guard), serde and
//! windows-sys (Win32_Foundation, Win32_System_Threading).

use crate::cli_guard as guard;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::path::Path;
use std::time::{Duration, Instant};

/// How long the window waits for the lock before that one write is answered busy (a companion
/// holds it for a read, a change and a write: milliseconds).
pub const WINDOW_WAIT: Duration = Duration::from_secs(2);

/// How long a companion waits (no one's window waits on it; its caller can ask again).
pub const COMPANION_WAIT: Duration = Duration::from_secs(5);

/// The lock stayed taken for the whole wait: nothing was written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Busy;

/// Why `take` holds nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NotTaken {
    /// Another writer (another process, or another thread here) held it for the whole wait.
    Busy,
    /// The lock file was in the way for the whole wait without anyone holding it as a lock: a
    /// lock file being deleted that another program still has open (antivirus, the indexer,
    /// Explorer looking at its attributes), or a hard link planted at its name. Never a reason to
    /// write without the lock: the window answers it as `Busy`, so does a companion.
    Stuck,
    /// No lock can be made there, and that lasts, with the guard's word: the folder refused by
    /// the guard (`link`, `network`, ...), a folder at the lock's name (`not_a_file`), a folder
    /// this account cannot make a file in or a write-protected medium (`io`).
    Unavailable(&'static str),
}

/// The lock, held until this drops; with the store's own folder, held too (`folder`).
pub struct Held {
    _lock: guard::Lock,
    folder: guard::OwnFolder,
}

impl Held {
    /// The store's folder, held: a companion reads and writes the journal through it, by handle.
    pub fn folder(&self) -> &guard::OwnFolder {
        &self.folder
    }
}

/// Create refusals in a row (denied, and no file of the lock's name there) after which the
/// folder is one this account cannot make a file in: a lasting answer. Each is tried again at
/// once, so a lock file that vanished between the denial and the look is simply made next time.
const NOT_MADE: u32 = 3;

/// The lock of the file `name` in the store's own folder `dir` (the app's data folder itself;
/// made when missing, as a first write would), waited for at most `wait`.
///
/// A lock file whose holder just let go is being deleted while another program still has it
/// open (another waiter's look, antivirus, the indexer): an opener is then denied (5, 32, 303) or
/// sees the file with no name left (a link count of 0, which the guard answers `Link`). Such
/// odd answers are waited out like a holder; when the wait ends on one it is `Stuck`, never
/// `Unavailable`, so nobody writes without the lock over a passing state. A denial while no file
/// of that name is there is the folder refusing the create: `Unavailable` at once.
pub fn take(dir: &Path, name: &str, wait: Duration) -> Result<Held, NotTaken> {
    let end = Instant::now() + wait;
    let folder = guard::own_folder(dir, &[], true).map_err(|r| NotTaken::Unavailable(r.word()))?;
    let lock = format!("{name}.lock");
    let mut pause = Duration::from_millis(1);
    // `odd`: the last answer was a lock file in the way (set by every answer that waits).
    let mut odd: bool;
    let mut not_made = 0;
    loop {
        match folder.lock(&lock) {
            Ok(l) => return Ok(Held { _lock: l, folder }),
            Err(guard::AtError::Busy) => (odd, not_made) = (false, 0),
            Err(guard::AtError::Io(e)) if matches!(e.raw_os_error(), Some(5 | 32 | 303)) => {
                // Looked at through the held folder, as itself: only "nothing of that name" is a
                // create refusal; a name there (being deleted, held) is a passing state.
                if matches!(guard::stat_at(folder.held(), std::ffi::OsStr::new(&lock)), Err(guard::AtError::Missing)) {
                    not_made += 1;
                    if not_made >= NOT_MADE {
                        return Err(NotTaken::Unavailable("io"));
                    }
                    continue;
                }
                (odd, not_made) = (true, 0);
            }
            Err(guard::AtError::Link) => (odd, not_made) = (true, 0),
            Err(e) => return Err(NotTaken::Unavailable(e.word())),
        }
        let now = Instant::now();
        if now >= end {
            return Err(if odd { NotTaken::Stuck } else { NotTaken::Busy });
        }
        std::thread::sleep(pause.min(end - now));
        pause = (pause * 2).min(Duration::from_millis(20));
    }
}

/// How long the window waits for the lock at exit, inside its two-second exit budget (the other
/// state files must still be written in it).
pub const EXIT_WAIT: Duration = Duration::from_millis(300);

/// The window's lock for a write of the journal at `path` (a store marked `locked`), waited for
/// at most `WINDOW_WAIT` (`for_window_within`).
pub fn for_window(path: &Path) -> Result<Option<Held>, Busy> {
    for_window_within(path, WINDOW_WAIT)
}

/// The window's lock, waited for at most `wait`. Ok(Some): held. Ok(None): no lock can be made
/// there and that lasts (a share, a folder the guard refuses, a folder this account cannot write,
/// a read-only medium): the window writes as it always did (the write itself fails where the
/// folder cannot be written), and a companion refuses to write there (`update_locked`).
/// Err(Busy): held by another writer, or stuck, for the whole wait: the window writes nothing.
pub fn for_window_within(path: &Path, wait: Duration) -> Result<Option<Held>, Busy> {
    let (Some(dir), Some(name)) = (path.parent().filter(|d| !d.as_os_str().is_empty()), path.file_name().and_then(|n| n.to_str())) else {
        return Ok(None);
    };
    match take(dir, name, wait) {
        Ok(h) => Ok(Some(h)),
        Err(NotTaken::Busy | NotTaken::Stuck) => Err(Busy),
        Err(NotTaken::Unavailable(_)) => Ok(None),
    }
}

/// Who is working on a pending journal record (F26): the writing process's id and its start in
/// ms since 1970 (the creation time `cli_core::process_started` reads). Optional in every record:
/// a journal written with owners reads in an older build (unknown fields are ignored there), and
/// one written without them reads here (no owner: written before owners were kept).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Owner {
    pub pid: u32,
    pub started: i64,
}

impl Owner {
    /// This process (None only when Windows cannot tell when it started).
    pub fn me() -> Option<Owner> {
        static ME: std::sync::OnceLock<Option<Owner>> = std::sync::OnceLock::new();
        *ME.get_or_init(|| {
            use windows_sys::Win32::System::Threading::GetCurrentProcess;
            // SAFETY: this process's pseudo handle (nothing to close).
            started_of(unsafe { GetCurrentProcess() }).map(|started| Owner { pid: std::process::id(), started })
        })
    }

    /// Whether this owner is not running any more: no process has its id, the process with its id
    /// is one this account may not query, the process with its id started at another time (the
    /// id was given out again), or it has exited (a process someone still holds a handle to). An
    /// owner is always this user's own window or companion, which this user can query (elevated
    /// or not: a query of start time and exit code is allowed into an elevated process of the
    /// same logon), so a process that refuses the query is someone else's that took the id.
    pub fn gone(&self) -> bool {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};
        if Some(*self) == Owner::me() {
            return false;
        }
        // SAFETY: a query handle, closed below.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, self.pid) };
        if h.is_null() {
            // No such process (an invalid parameter), or one that is not ours (access denied).
            return true;
        }
        let mut code = 0u32;
        // SAFETY: the open handle and a value the call fills. 259: STILL_ACTIVE.
        let exited = unsafe { GetExitCodeProcess(h, &mut code) } != 0 && code != 259;
        let other = started_of(h).is_some_and(|s| s != self.started);
        // SAFETY: the handle opened above, closed once.
        unsafe { CloseHandle(h) };
        exited || other
    }
}

/// A process's start (its creation time) in ms since 1970, through a handle with query rights.
fn started_of(h: windows_sys::Win32::Foundation::HANDLE) -> Option<i64> {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::GetProcessTimes;
    let z = || FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut c, mut e, mut k, mut u) = (z(), z(), z(), z());
    // SAFETY: a process handle with query rights and plain values the call fills.
    let ok = unsafe { GetProcessTimes(h, &mut c, &mut e, &mut k, &mut u) } != 0;
    let ticks = (i64::from(c.dwHighDateTime) << 32) | i64::from(c.dwLowDateTime);
    (ok && ticks > 0).then(|| ticks / 10_000 - 11_644_473_600_000)
}

/// Why a companion's write of a journal did not happen. In every case nothing was written: the
/// file is exactly as it was.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused<E> {
    /// The lock stayed taken (or stuck: `NotTaken::Stuck`) for the whole wait.
    Busy,
    /// No lock can be made there (`NotTaken::Unavailable`, the guard's word), or the path is not a
    /// file in a folder (`odd_name`).
    Unavailable(&'static str),
    /// The journal is there but does not parse, or is larger than the cap: the window repairs it
    /// (keeps it aside), a companion never writes it.
    Damaged,
    /// The journal is there but cannot be read now (the guard's word: `link`, `io`, ...).
    Unreadable(&'static str),
    /// The change itself said no.
    Declined(E),
    /// The new journal could not be put in place (the guard's word; `too_big`: it would be larger
    /// than the cap, a file the companion could not read back).
    Unwritten(&'static str),
}

impl<E> Refused<E> {
    /// The code word for `error.state` (a declined change's own word is its caller's to give).
    pub fn word(&self) -> &'static str {
        match self {
            Refused::Busy => "busy",
            Refused::Unavailable(w) | Refused::Unreadable(w) | Refused::Unwritten(w) => w,
            Refused::Damaged => "damaged",
            Refused::Declined(_) => "declined",
        }
    }
}

/// A companion's one write of the journal at `path` (F17), all of it under the lock: the file
/// read afresh from disk (no copy from before is trusted), `change` run on that (it chooses new
/// ids from what it sees there, and may decline: then nothing is written), and the result put in
/// place whole by the held folder's handle (`OwnFolder::write`: a temporary file written and
/// flushed to disk, then renamed over the journal) before the lock is let go and before this
/// returns. So a record is on disk before its caller makes the change the record is about. A
/// journal that does not parse, or is over `cap` bytes, is never written (`Damaged`: the window
/// keeps its own repair); a missing one starts as the default (and its folder is made).
///
/// One call per batch: a companion puts all of a command's changes into ONE `update_locked`
/// (and one more for their outcomes), never a loop of them. And after it lets go, the same
/// process waits at least `COMPANION_GAP` before it may take the lock again, so a waiting window
/// (which looks again at least every 20 ms) gets its turn by design.
pub fn update_locked<T, R, E>(path: &Path, wait: Duration, cap: u64, change: impl FnOnce(&mut T) -> Result<R, E>) -> Result<R, Refused<E>>
where
    T: Serialize + DeserializeOwned + Default,
{
    let last = || LAST_LET_GO.lock().unwrap_or_else(|e| e.into_inner());
    let since = last().map(|t| t.elapsed());
    if let Some(left) = since.and_then(|s| COMPANION_GAP.checked_sub(s)) {
        std::thread::sleep(left);
    }
    let r = write_locked(path, wait, cap, change);
    *last() = Some(Instant::now());
    r
}

/// The least time a companion leaves the lock free after letting it go before the same process
/// takes it again (`update_locked`).
pub const COMPANION_GAP: Duration = Duration::from_millis(25);

/// When this process's `update_locked` last let the lock go (or gave up on it).
static LAST_LET_GO: std::sync::Mutex<Option<Instant>> = std::sync::Mutex::new(None);

/// `update_locked`'s work, the lock let go when it returns.
fn write_locked<T, R, E>(path: &Path, wait: Duration, cap: u64, change: impl FnOnce(&mut T) -> Result<R, E>) -> Result<R, Refused<E>>
where
    T: Serialize + DeserializeOwned + Default,
{
    let (Some(dir), Some(name)) = (path.parent().filter(|d| !d.as_os_str().is_empty()), path.file_name().and_then(|n| n.to_str())) else {
        return Err(Refused::Unavailable("odd_name"));
    };
    let held = take(dir, name, wait).map_err(|e| match e {
        NotTaken::Busy | NotTaken::Stuck => Refused::Busy,
        NotTaken::Unavailable(w) => Refused::Unavailable(w),
    })?;
    let mut value: T = match held.folder().read_capped(name, cap) {
        Ok(b) => serde_json::from_slice(&b).map_err(|_| Refused::Damaged)?,
        Err(guard::ReadRefusal::Missing) => T::default(),
        Err(guard::ReadRefusal::TooBig) => return Err(Refused::Damaged),
        Err(e) => return Err(Refused::Unreadable(e.word())),
    };
    let out = change(&mut value).map_err(Refused::Declined)?;
    let body = serde_json::to_vec_pretty(&value).map_err(|_| Refused::Unwritten("io"))?;
    if body.len() as u64 > cap {
        return Err(Refused::Unwritten("too_big"));
    }
    held.folder().write(name, &body, true).map_err(|e| Refused::Unwritten(e.word()))?;
    Ok(out)
}
