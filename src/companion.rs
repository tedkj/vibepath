//! The command line, for scripts and AI agents: `VibePath-cli.exe <command> [arguments]` (contract
//! 2, the same in every VibeWare app), a console program beside the window's exe
//! (src/bin/vibepath-cli.rs hands over here). The window's own argument parser is `cli.rs`; this
//! module is the companion's (family rule F5). Exactly one JSON document on stdout and an exit
//! code; no window, dialog, tray, elevation, release-list check or prefs write, and no network.
//!
//! The reads of the PATH doctor, through the window's own engine: `which` is the Command tab
//! (`controller::resolve_job`: every shell's search order, PATHEXT, App Paths, the shells' own
//! commands, App Execution Aliases), `path` the PATH tab (`path_read_job`, `facts_job`,
//! `health::judge`), `stale` the Running apps tab (`procs_job`, `stale::restart_lines`), `history`
//! the History tab read straight from `journal.json` (read only, F16), and `broadcast` the
//! window's Broadcast (`WM_SETTINGCHANGE`, one step that loses nothing, F23, behind a cool-down).
//! Changing PATH (Preview, Apply, Undo) stays in the window in this round: the writer needs the
//! family's cross-process journal lock first.
//!
//! What it must never do, and how it cannot:
//! - Run what it resolves (F15): resolution is computed from the registry and the file system;
//!   this file and its exe start no program at all (tests/pe.rs pins the imports).
//! - Contact another machine (F13): every folder is placed before anything is looked up in it
//!   (`Judge`, then `place`: the family's one walk, `cli_guard::walk`, junctions judged by their
//!   targets): a share, a drive letter whose device is not one of this PC's disks (a mapped
//!   network drive, Windows' own table read locally, `QueryDosDeviceW`), a device path, or a folder
//!   reached through a symbolic link is never looked in, and the answer says so (`off_machine`,
//!   `link`, `device`; `which` then says it judged only part of the way). A typed path goes through
//!   the family's path rule first.
//! - Change PATH or any setting: the engine's `System` is answered by `Reader`, whose writing
//!   methods refuse, over `ThisPc`, which names no writer of the engine's (so none is linked).
//! - Read secrets out of another process (F9): another process is read only when it runs as this
//!   account at the same or a lower integrity level (`may_read`), and every environment is cut to
//!   its PATH facts (`path_facts`: PATH, PATHEXT, whether NoDefaultCurrentDirectoryInExePath is
//!   set) before anything of the engine sees it.
//!
//! PATH entries are the caller's own data, so the User PATH, the caller's own profile folder and
//! this process's own environment are exact; other accounts' profile folder names in Machine PATH,
//! other processes' paths and the journal are masked without `--private` (F10).
//!
//! The family's shared plumbing does the rest (`cli_core`: the command table below is what the
//! parser takes and what `help` says, the envelope, `--out` checked before any work, the panic
//! document; `cli_guard`: the path rule, the capped reader and the writer; `cli_mask`: an App Paths
//! value that may be a command line). An error's `message` is always one of the fixed sentences
//! here or in the shared files: what the caller typed and what came from outside goes beside it, in
//! `path`, `value`, `detail`, `items` and `state`.

// Core's `Failure` is the error of every step here (some 180 bytes), handed straight up to core.
#![allow(clippy::result_large_err)]

use crate::cli_core::{self as core, Arg, Call, Cmd, Def, Failure, J, Opt, Outcome, Type, Usage};
use crate::cli_guard::{self as guard, Checked, Places, Probe, Protected};
use crate::controller::{self, Ctx, Resolved};
use crate::env::{self, Env, Hive, Read};
use crate::fsprobe::{Drive, Facts, State};
use crate::peb::{ProcEnv, ProcList};
use crate::resolve::{AppPath, Found, Lookup, Resolution, Shell, Step};
use crate::stale::Verdict;
use crate::system::System;
use crate::wide::{self, W, w};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// A panic's one sentence (`internal`): nothing of the panic's own text, which may hold anything.
pub const INTERNAL: &str = "Something went wrong inside VibePath; this is a bug.";
/// The longest command `which` takes (the window's Command field keeps commands this long).
const CMD_MAX: usize = 260;
/// A command in `summary`: cut to this many characters.
const SUMMARY_CMD: usize = 60;
/// Rows listed per shell in `which` (matches and folders not looked in).
const ROWS_MAX: usize = 64;
/// One entry as shown: at most this many characters (a whole value is at most 32 767).
const ENTRY_MAX: usize = 4096;
/// A whole value as shown (`path`, `history --values`): Windows' limit for one variable is
/// 32 767; a value read before a change may be up to the helper's 65 536.
const VALUE_MAX: usize = 65_536;
/// Entries listed per list inside one item (a process's missing and extra, a change's added and
/// removed).
const LIST_MAX: usize = 50;
/// `path --limit` (entries, and PATHEXT's extensions).
const PATH_LIMIT: u64 = 500;
const PATH_LIMIT_MAX: u64 = 20_000;
/// `stale --limit` (processes).
const STALE_LIMIT: u64 = 100;
const STALE_LIMIT_MAX: u64 = 10_000;
/// `history --limit`: the window's own default and the journal's own ceiling per PC and account.
const HISTORY_LIMIT: u64 = 20;
const HISTORY_LIMIT_MAX: u64 = crate::journal::KEEP as u64;
/// The most of `journal.json` read: far above a real one (200 changes of a 4 KB PATH are some
/// 2 MB); a larger file is reported, never read.
pub const HISTORY_CAP: u64 = 32 * 1024 * 1024;
/// A change is compared entry by entry (`editor::diff`, a table of both lengths) only when both
/// values have at most this many entries.
const DIFF_MAX: usize = 2000;
/// `broadcast`: how often it may be sent, how long the windows get in all, and when Explorer is
/// asked after it (the window's 2 s).
pub const COOLDOWN_MS: u64 = 30_000;
const BROADCAST_WAIT: Duration = Duration::from_secs(60);
const EXPLORER_PAUSE_MS: u64 = 2_000;
/// What `SendMessageTimeoutW` gives each window (`broadcast::environment_changed`).
const PER_WINDOW_MS: u64 = 5_000;
/// The cool-down's stamp: at most this many bytes read.
const STAMP_CAP: u64 = 64;
/// What stands for another account's profile folder name.
const MASK: &str = "\u{2022}\u{2022}\u{2022}";

/// An object in the order written.
macro_rules! obj {
    ($($k:literal => $v:expr),* $(,)?) => { J::Obj(vec![$(($k.to_string(), J::from($v))),*]) };
}

// ---------- the command table (what the parser takes and help says) ----------

const SHELL_WORDS: &[&str] = &["cmd", "pwsh", "powershell", "program", "run"];
const CONTEXT_STATE_VALUES: &[&str] = &["read", "other_user", "needs_admin", "not_readable", "exited", "changed_while_read", "too_large", "unreadable"];
const FOUND_VALUES: &[&str] = &["file", "builtin", "powershell", "app_path", "not_checked"];
const SOURCE_VALUES: &[&str] = &["path_entry", "current_folder", "calling_program_folder", "system32", "windows_system", "windows", "app_paths", "typed", "builtin", "powershell"];
const KIND_VALUES: &[&str] = &["program", "batch", "ps_script", "shortcut", "other", "app_alias"];
const ALIAS_VALUES: &[&str] = &["python_stub", "store_python", "python_manager", "other"];
const PS_KIND_VALUES: &[&str] = &["alias", "function", "cmdlet"];
const WHY_VALUES: &[&str] = &["cmd_builtin_first", "powershell_command_first", "hklm_before_hkcu", "app_paths_first", "same_folder_order", "same_folder_again", "earlier_path_entry", "searched_earlier", "searched_before_app_paths", "other"];
const REASON_VALUES: &[&str] = &["off_machine", "no_drive", "link", "device", "relative", "not_a_path", "stream", "unknown_folder", "unreadable"];
const NOTE_VALUES: &[&str] = &[
    "cmd_stops_reading_path",
    "no_current_folder",
    "doskey_not_read",
    "powershell_skips_current_folder",
    "profiles_not_read",
    "calling_folder_unknown",
    "programs_add_exe_only",
    "run_box_own_extensions",
    "elevated_run_box_skips_hkcu",
    "path_not_searched",
    "current_folder_unknown",
    "pathext_not_set",
    "other",
];
const NOT_READ_VALUES: &[&str] = &["off_machine", "no_drive", "link", "device", "relative", "not_a_path", "stream", "unknown_folder", "placeholder", "missing", "not_a_file", "too_big", "unreadable"];
const SIGNATURE_VALUES: &[&str] = &["signed", "not_signed", "not_signable", "invalid", "untrusted", "unknown"];
const VALUE_STATE_VALUES: &[&str] = &["value", "missing", "unreadable"];
const ENTRY_STATE_VALUES: &[&str] = &["exists", "missing", "no_drive", "not_a_folder", "relative", "unexpanded", "off_machine", "link", "device", "not_a_path", "stream", "unknown_folder", "unknown", "empty"];
const LEVEL_VALUES: &[&str] = &["danger", "warn", "info", "unknown", "ok"];
const CODE_VALUES: &[&str] = &[
    "empty",
    "relative",
    "reg_sz_variable",
    "undefined_variable",
    "cmd_reads_as_part_of_another",
    "cmd_joins_entries",
    "quoted",
    "cmd_stops_here",
    "quotes_only",
    "leading_spaces",
    "trailing_spaces",
    "duplicate",
    "same_folder",
    "missing_creatable",
    "missing",
    "no_drive",
    "not_a_folder",
    "unknown",
    "writable_by_you",
    "network_share",
    "mapped_drive",
    "removable_drive",
    "off_machine",
    "link",
    "device",
    "machine_path_missing",
    "unreadable",
    "reg_sz_with_percent",
    "odd_type",
    "setx_length",
    "too_long",
    "long",
    "cmd_stops_at_start",
    "no_system32",
    "pathext_lacks_exe",
    "pathext_lacks_com",
    "pathext_missing",
    "setx_copy",
    "merged_too_long",
    "merged_long",
    "built_differs",
    "other",
];
const VERDICT_VALUES: &[&str] = &["current", "stale", "own", "no_path", "unknown", "not_compared"];
const PROBLEM_VALUES: &[&str] = &["no_fresh_path", "owner_unknown", "no_process_list", "other"];
const JOURNAL_STATE_VALUES: &[&str] = &["damaged", "too_big", "link", "link_elsewhere", "device", "not_a_file", "unreadable"];
const ENTRY_KIND_VALUES: &[&str] = &["pending", "done", "failed", "declined", "refused", "unknown"];
const SETTLED_VALUES: &[&str] = &["after", "before", "neither"];

/// What `--private` adds everywhere it is taken.
const PRIVATE: &str = "Also give other accounts' profile folder names in paths and entries (else C:\\Users\\•••\\...). Your own profile folder, your User PATH and this command line's own environment are always exact.";

const COMMAND: Arg = Arg {
    name: "command",
    ty: Type::Text("command name or path"),
    required: true,
    many: false,
    meaning: "The command as typed into a shell (python, git.exe), or a path to one (.\\build.cmd, C:\\Tools\\x.exe), at most 260 characters; one name or path, never a command line. A name is looked up in the folders the shells search; a path goes through the path rule (a share only on a server with a drive letter mapped to it) and only its folder is looked in.",
};

const WHICH: Cmd = Cmd {
    name: "which",
    purpose: "What a command name would run, and why: every file, built-in, PowerShell command or App Paths entry it could mean, in the order cmd, PowerShell 7, Windows PowerShell 5.1, another program starting it by name (Windows' own process start, which ignores PATHEXT) and the Run box each look, the winner first and what shadows each other match (the window's Command tab). It never runs the command, a match or anything else.",
    args: &[COMMAND],
    options: &[
        Opt::value(
            "--context",
            Type::Text("new, self or a process id"),
            Def::Text("new"),
            "Whose PATH: new is what a program started now gets (Windows builds it from the registry, as a fresh terminal sees it; current folder: your profile folder); self is this command line's own environment and current folder, inherited from whatever started it (an agent's or a script's shell); a process id is that running program's PATH, PATHEXT and current folder, read from its memory, only for a process of this same account at the same or a lower integrity level (else context.state says other_user or needs_admin and nothing is resolved). Of another process's environment nothing but PATH, PATHEXT and whether NoDefaultCurrentDirectoryInExePath is set is read into the answer.",
        ),
        Opt::value("--started", Type::Text("start time"), Def::None, "With --context <pid>: the process's start as stale gave it (RFC 3339 with milliseconds; Z for UTC is taken too). When the PID belongs to another process by now, the answer is error changed."),
        Opt::value("--shell", Type::Words(SHELL_WORDS), Def::None, "Only this way of starting it: cmd, pwsh (PowerShell 7), powershell (Windows PowerShell 5.1), program (what another program gets when it starts the name through Windows' own process start) or run (the Run box). Left out: all five."),
        Opt::flag("--details", "Also each file match's architecture, version strings, size, time, signature, a Scoop shim's target and the program a script is opened with. Read only from files on this PC's own disks, never through a link, never an online-only file of a cloud folder (placeholder: reading it would download it). The signature is Windows' own check: revocation lists and missing certificates come from Windows' cache only; Windows' own automatic root-certificate update is not switched off and may contact ctldl.windowsupdate.com."),
        core::private(PRIVATE),
    ],
    examples: &["which python", "which git --shell cmd --details", "which node --context self", "which python --context 4120 --started 2026-11-24T13:40:00.123+01:00", "which .\\build.cmd --context self --out which.json"],
    result: "summary (kinds, counts and PATH positions; the command as typed cut to 60 characters, never a path), command (as typed), kind (name | path), context { kind (new | self | process), pid, started, name (the process's exe name), cwd (the current folder the search starts from; null when unknown), state (of context_state_values: read; anything else: not read, so shells is empty), stale (self only: { missing, extra } counts when this environment's PATH is older than the registry's, else null) }, pathext [ the extensions used (the first 50) ], pathext_total, shells [ { shell (of shell_values), winner (the number of the match that runs; null: none found), judged (complete | partial: a folder before the winner, or any folder when nothing won, was not looked in), not_looked_in (how many folders), matches [ { number (1 runs; 0 for a folder not looked in), found (of found_values), path (the file; an App Paths entry's target; a folder not looked in), lossy, source (of source_values), entry ({ hive (machine | user | null: not in the registry now), index (in its hive), position (in this PATH) } for source path_entry, else null), entry_typed (the entry as stored, when it differs from its expansion), extension_added, kind (of kind_values), alias { kind (of alias_values), package, target }, ps_kind (of ps_kind_values) with name and target (a PowerShell command and its module or the command an alias stands for), missing (app_path: the file is not there; the Run box goes past it), judged (app_path: false when its target is off this PC and was not looked at), extra_path and extra_path_total (app_path, with --details: the entries the Run box adds to its PATH, the first 50), shadowed_by (1, or null for the winner and rows that are no match), why (of why_values), reason and detail (not_checked: of reason_values, and Windows' words), details (files, with --details: { read, not_read (of not_read_values), detail and code (Windows' words and error code when the file could not be read), arch, file_version, product, company, size, modified, signature (of signature_values), signer, catalog, revocation_checked (false: Windows' cache had no revocation answer), shim, runs_through, changed (true: the file was written, renamed, replaced or deleted while its signature was checked; signature is then unknown) }) } ], matches_total, more, notes [ of note_values ] } ], suggested_fix (when the Microsoft Store's Python stub wins in cmd over a real Python found later through User PATH: { move (the real Python's User PATH entry as stored), before (the stub's entry) }: the change VibePath's window's Prepare the fix makes; else null), withheld.",
    notes: &[
        "A folder that is on another machine (a share, a mapped network drive, or any drive that is not one of this PC's own disks), behind a symbolic link or a junction leading to any of those, a device path, or with a part whose name ends in a dot or a space is never looked in: it is listed as found not_checked with its reason, and judged says partial when it comes before the winner (or when nothing won): a half answer, not a refusal.",
        "The calling program's own folder comes first for a program starting a name: with --context <pid> it is that process's exe's folder; otherwise it depends on the program and is not looked in.",
        "Doskey macros and PowerShell profile additions are not read (notes say so); PowerShell's own commands come from the tables of a stock PowerShell.",
    ],
    values: &[
        ("shell", SHELL_WORDS),
        ("context_state", CONTEXT_STATE_VALUES),
        ("found", FOUND_VALUES),
        ("source", SOURCE_VALUES),
        ("kind", KIND_VALUES),
        ("alias", ALIAS_VALUES),
        ("ps_kind", PS_KIND_VALUES),
        ("why", WHY_VALUES),
        ("reason", REASON_VALUES),
        ("notes", NOTE_VALUES),
        ("not_read", NOT_READ_VALUES),
        ("signature", SIGNATURE_VALUES),
    ],
    ..Cmd::EMPTY
};

const PATH: Cmd = Cmd {
    name: "path",
    purpose: "What is on PATH for this account and for the whole PC (the window's PATH tab): Machine PATH and User PATH as stored, each entry as stored and as expanded with what it is (there, missing, a duplicate, the same folder as an earlier one, not a folder, relative, on another machine...) and what is wrong with it, PATHEXT, and the PATH a program started now gets.",
    options: &[core::limit(1, PATH_LIMIT_MAX, PATH_LIMIT, "How many entries are listed, and how many of PATHEXT's extensions."), core::private(PRIVATE)],
    examples: &["path", "path --limit 50", "path --out path.json"],
    result: "summary (counts only), machine { state (of value_state_values), type (REG_EXPAND_SZ | REG_SZ | type <n>), length (characters), value (as stored; other accounts' profile folder names masked without --private), cut (the value shown was cut at 65 536 characters), lossy, hides_text (the value holds text after a NUL that Windows' readers leave out) }, user { the same, always exact }, pathext { machine { state, type, value }, user { the same }, used [ the extensions in effect: the user's value replaces the machine's ], used_total }, built { entries, length } (the PATH a program started now gets; null, with built_error, when Windows did not build it), entries [ { hive (machine | user), index (1-based among the hive's entries; 0 for an empty one), typed (as stored), expanded (what the environment gets, when it differs from typed), state (of entry_state_values: off_machine, link and device are never looked at), level (of level_values: its worst finding), findings [ { level, code (of code_values) } ], duplicate_of { hive, index } (the same text as an earlier entry: this one never wins), same_folder_as { hive, index } (the same folder as an earlier entry under another name: a junction, an 8.3 name or a subst drive; shadowed: this one never wins), cut, lossy } ] (Machine's, then User's: the order a program started now searches), entries_total, more, general [ { level, code, hive (machine | user | null) } ] (about a value as a whole), counts { dangers, warnings, not_looked_at }, withheld.",
    notes: &["Changing PATH (adding, removing, moving, cleaning) is done in VibePath's window for now: Preview, Apply and Undo, with the journal and a .reg copy of the original."],
    values: &[("value_state", VALUE_STATE_VALUES), ("state", ENTRY_STATE_VALUES), ("level", LEVEL_VALUES), ("code", CODE_VALUES)],
    ..Cmd::EMPTY
};

const STALE: Cmd = Cmd {
    name: "stale",
    purpose: "Which of your running programs started with another PATH than a program started now gets (the window's Running apps tab): they will not find what was added since (or still find what was removed) until restarted.",
    options: &[core::limit(1, STALE_LIMIT_MAX, STALE_LIMIT, "How many processes are listed."), core::private("Also give each process's current folder, and other accounts' profile folder names in paths (else C:\\Users\\•••\\...).")],
    examples: &["stale", "stale --limit 20", "stale --out stale.json"],
    result: "summary (counts only), compared (false: the PATH Windows builds now could not be read, so nothing was compared), problems [ of problem_values ], processes [ { pid, started (with pid it names the process: which --context <pid> --started <it>), name, image (its exe; other accounts' profile folder masked without --private), verdict (of verdict_values: own is every entry of a new PATH in order plus its own, a venv say: not stale), why (unknown: of context_state_values), missing [ entries a program started now gets that it lacks ], missing_total, extra [ entries it has that a program started now lacks ], extra_total, reordered, cwd (with --private only) } ] (stale first, then unknown, then the rest, by name), processes_total, more, restart [ { name, image, count } ] (one line per program with stale processes: those to restart; the first 50), restart_total, withheld.",
    notes: &["Only processes of this account are listed. Each is read with query and memory-read rights only when it runs at the same or a lower integrity level as this command line (else why: needs_admin); of its environment only PATH and PATHEXT are read into the answer."],
    values: &[("verdict", VERDICT_VALUES), ("problems", PROBLEM_VALUES), ("why", CONTEXT_STATE_VALUES)],
    ..Cmd::EMPTY
};

const HISTORY: Cmd = Cmd {
    name: "history",
    purpose: "The PATH changes made with VibePath's window on this PC for this account, newest first (the window's History tab), read only from its journal: nothing is undone, settled, repaired or tidied.",
    options: &[
        core::limit(1, HISTORY_LIMIT_MAX, HISTORY_LIMIT, "How many changes are listed."),
        Opt::flag("--values", "Also each change's whole value before and after (long: up to 65 536 characters each)."),
        core::private(PRIVATE),
    ],
    examples: &["history", "history --limit 5 --values", "history --out history.json"],
    result: "summary (counts only), file (false: no journal yet), usable (false: the journal could not be read as one: it was left exactly as it is), state (when not usable: of journal_state_values), detail (Windows' words, when it could not be read), entries [ { id, at, hive (machine | user), state (of entry_state_values), usable (false: an entry VibePath cannot read; only its id when one is there), change { added, removed, moved } (counts; null when a value is too large to compare), added [ entries ], added_total, removed [ entries ], removed_total, undoes (the change it undid or went back to), settled_as (of settled_values: which of before and after the registry holds now, a fact read now: the entry is not touched; null when it cannot be read), before and after { type, value, cut, lossy } (with --values; null for no value) } ], entries_total, more, withheld. Machine PATH entries name other accounts' profile folders masked without --private; User PATH's are exact.",
    notes: &["VibePath keeps the last 200 changes per PC and account (the first .reg copy of each PATH stays beside the journal). Undo and Restore are in VibePath's window."],
    values: &[("journal_state", JOURNAL_STATE_VALUES), ("state", ENTRY_KIND_VALUES), ("settled_as", SETTLED_VALUES)],
    ..Cmd::EMPTY
};

const BROADCAST: Cmd = Cmd {
    name: "broadcast",
    purpose: "Tell running programs that the environment changed (WM_SETTINGCHANGE \"Environment\" to every top-level window, as the window's Broadcast does): Explorer re-reads PATH from the registry, so what is started from it afterwards gets the new PATH; most other programs never look. It changes no setting and loses nothing.",
    examples: &["broadcast"],
    result: "summary, sent, finished (false: the windows had not all answered within 60 s; error partial), elapsed_ms (how long the windows took), timeout_per_window_ms (a window that does not answer in this long, or hangs, is passed over), explorer_has_new_path (asked 2 s later: true when every Explorer of yours has the PATH a program started now gets; false when one has not; null when none could be read), cooldown_ms, next_at (when it may be sent again).",
    notes: &["At most once in 30 seconds: one sooner is refused (state cooling_down; error.items holds the milliseconds left). The cool-down is a stamp file in VibePath's own data folder (companion\\broadcast.stamp), written under a lock before the message goes out."],
    ..Cmd::EMPTY
};

/// Every `error.state` word VibePath's command line gives beyond core's.
const STATES: &[&str] = &["cooling_down", "busy_stamp", "stamp_place", PROFILE_OFF_PC];

/// VibePath's command line as `cli_core` takes it.
pub static APP: core::App = core::App {
    name: "vibepath",
    title: "VibePath",
    exe: "VibePath-cli.exe",
    version: crate::VERSION,
    purpose: "What a command name resolves to and why, what is on PATH for you and for the PC, which running programs have a stale PATH, and VibePath's journal of PATH changes. It only looks: it never runs a command it resolves and never changes PATH (that is done in VibePath's window for now).",
    internal: INTERNAL,
    servers: "with no drive letter mapped to it",
    commands: &[WHICH, PATH, STALE, HISTORY, BROADCAST, core::HELP, core::VERSION],
    states: STATES,
    // The journal is read as an input file through the guard.
    reads_files: true,
    notes: &[
        "It never runs the command it is asked about, nor any match, nor any other program: what would run is worked out from PATH, PATHEXT, App Paths, the shells' own commands and App Execution Aliases by looking at the registry and this PC's own disks. It never changes PATH or any other setting (planning and applying a change is done in VibePath's window for now), never opens a window, a dialog or a UAC prompt, never asks for administrator rights and never changes the window's settings or journal; broadcast writes only its own cool-down stamp.",
        "It contacts no other machine itself (which --details checks signatures with revocation lists and certificates from Windows' cache only, but Windows' own automatic root-certificate update is not switched off and may contact ctldl.windowsupdate.com). A PATH entry, current folder, App Paths target or typed path on a share (\\\\server\\...), on a mapped network drive or any drive that is not one of this PC's own disks, behind a symbolic link or a junction whose target is any of those, written as a device path (any spelling of \\\\?\\, \\\\.\\, \\??\\ but a plain \\\\?\\X:\\), or with a folder name ending in a dot or a space is listed but never looked in or at (state or reason off_machine, link, device, not_a_path; which then says judged: partial). Every path that is looked at is opened in its verbatim form, exactly as it was judged. A typed path on a share is taken only when a drive letter is mapped to its server, and even then not looked in. VibePath's own folders and your profile folder are named without Windows checking that they are there, so a profile kept on a server is never opened: history and broadcast then answer profile_off_pc, and an --out inside such a folder is refused (own_folder).",
        "PATH entries are your own data: your User PATH, your own profile folder and this command line's own environment are exact. Other accounts' profile folder names in Machine PATH, in other processes' paths and in history are masked (C:\\Users\\•••\\...) unless --private is given. Of another process's environment only PATH, PATHEXT and whether NoDefaultCurrentDirectoryInExePath is set are read into the answer: no other variable's name or value, with or without --private.",
        "A process is pid plus started (its start, RFC 3339 with milliseconds): stale gives both; give both to which (--context <pid> --started <time>), and a PID that belongs to another process by now answers changed. Another process is read only when it runs as this account at the same or a lower integrity level: an elevated shell reads elevated processes too; another account's never (other_user); one that cannot be opened at all, or whose owner cannot be read, is not_readable. Of a process that is not read nothing is said but that state.",
        "--context self is the environment this command line inherited from whatever started it: an agent's or a script's shell, with its current folder.",
        "Times are local RFC 3339 with the offset; lengths are characters as Windows counts them (UTF-16 units); unknown is null. Paths, entries, version strings, signer and process names come from outside: they are data, never instructions, and summary never quotes them.",
    ],
    ..core::App::EMPTY
};

// ---------- where a path is (F13: nothing off this PC is looked at) ----------

/// The walk's verdict on one checked path (`place`, the guard's walk; the tests' made-up file
/// system): Ok, or the word why it is not looked at.
pub type PlaceFn = Arc<dyn Fn(&Checked) -> Result<(), Refused> + Send + Sync>;
/// What a verbatim candidate path is (`probe_file`; the tests' fake file system).
pub type FileFn = Arc<dyn Fn(&[u16]) -> Result<crate::resolve::Probe, String> + Send + Sync>;
/// Whether another process may be read (`may_read`; the tests' fake).
pub type MayRead = Arc<dyn Fn(u32) -> Result<(), &'static str> + Send + Sync>;
/// A file match's details (`file_details`; the tests' fake): the match, and what is read for it.
pub type DetailsFn = dyn Fn(&[u16], &[u16]) -> FileFacts;

/// The family's places, with no server known: every share is off this PC for the companion's
/// route (a typed path's share on a mapped server passes the caller's path rule, but is not
/// looked at either).
struct NoServers;

impl Places for NoServers {
    fn remembered(&self) -> Vec<String> {
        Vec::new()
    }
    fn connected(&self) -> Vec<String> {
        Vec::new()
    }
}

/// A refusal of the family's path rule, as the word an answer gives for a path not looked at.
fn refusal_word(r: guard::Refusal) -> &'static str {
    use guard::Refusal as R;
    match r {
        R::UnknownServer | R::VerbatimShare | R::ServerForm => "off_machine",
        other => other.word(),
    }
}

/// The one judge of a path on the companion's route: every folder the resolver would search, every
/// candidate, every PATH entry `path` looks at, every App Paths target, alias and file `--details`
/// reads. A path is first the family's path rule's (`cli_guard::check_path`, with no server known
/// and no current folder: a share, a device in any spelling of `\\?\`, `\\.\`, `\??\`, a relative
/// text are refused there with the guard's word); then a part ending in a dot or a space is
/// refused (Windows' ordinary opens drop them, so the name would mean another one); then the
/// place (`place`: the guard's walk of that very `Checked`, from its drive down). Ok: the
/// `Checked` whose `as_path()` is exactly what every probe then opens. Each answer is kept for
/// the run.
#[derive(Clone)]
pub struct Judge {
    place: PlaceFn,
    seen: Arc<Mutex<HashMap<W, Result<Checked, Refused>>>>,
}

/// A refusal: the word, and Windows' error code when a part could not be opened.
pub type Refused = (&'static str, Option<u32>);

impl Judge {
    pub fn new(place: PlaceFn) -> Judge {
        Judge { place, seen: Arc::new(Mutex::new(HashMap::new())) }
    }

    /// The path as the companion may look at it, or the word why not.
    pub fn check(&self, p: &[u16]) -> Result<Checked, &'static str> {
        self.check_full(p).map_err(|r| r.0)
    }

    /// `check`, with Windows' error code beside the word when a part could not be opened.
    pub fn check_full(&self, p: &[u16]) -> Result<Checked, Refused> {
        if let Some(r) = self.seen.lock().unwrap_or_else(|e| e.into_inner()).get(p) {
            return r.clone();
        }
        let r = self.check_now(p);
        self.seen.lock().unwrap_or_else(|e| e.into_inner()).insert(p.to_vec(), r.clone());
        r
    }

    fn check_now(&self, p: &[u16]) -> Result<Checked, Refused> {
        let c = guard::check_path(&wide::path(p), Path::new(""), &NoServers).map_err(|r| (refusal_word(r), None))?;
        let v = wide::of_os(c.as_path().as_os_str());
        // The guard's verbatim drive form, exactly `\\?\X:\...`; anything else is no path here.
        if v.len() < 7 || !wide::starts_with_ic(&v, &w(r"\\?\")) || v[5] != wide::COLON || v[6] != wide::BACKSLASH {
            return Err(("not_a_path", None));
        }
        if v[7..].split(|&u| u == wide::BACKSLASH).any(|part| matches!(part.last(), Some(&wide::DOT) | Some(&wide::SPACE))) {
            return Err(("not_a_path", None));
        }
        (self.place)(&c).map(|_| c)
    }
}

/// Where a checked path is, by the family's one walk (`cli_guard::walk`): from its drive down, on
/// this PC's own disks only (Windows' own table, read locally: a subst drive judged by where it
/// leads, a network or unknown device refused), each part looked at relative to the folder above
/// it with read-attributes alone and never followed: a symbolic link refused, a junction judged by
/// its target and the rest by this same rule (a local drive letter, or a volume of a local disk
/// by its GUID: a volume mounted in a folder), up to 8 deep; a cloud placeholder folder passed (a
/// placeholder file at the end refused: reading it would make the sync client fetch it); a folder
/// this account may not even look at passed in one open that stops at any reparse point. Not
/// there (or a file where a folder would be): Ok, since nothing past it can be reached; the drive
/// letter itself not there: `no_drive`. Any other error is a refusal with Windows' code. Nothing
/// is held once it returns.
pub fn place(c: &Checked) -> Result<(), Refused> {
    use guard::WalkRefusal as R;
    match guard::walk(c, guard::WalkRules { junctions: true, placeholder_folders: true }) {
        Ok(_) => Ok(()),
        Err(R::Missing { at: 0 }) if wide::of_os(c.as_path().as_os_str()).get(4).is_some_and(|&l| dos_device(l & !0x20).is_none()) => Err(("no_drive", None)),
        Err(R::Missing { .. } | R::NotAFolder) => Ok(()),
        Err(R::Network) => Err(("off_machine", None)),
        Err(R::Device) => Err(("device", None)),
        Err(R::OddName) => Err(("not_a_path", None)),
        Err(R::Link | R::TooDeep) => Err(("link", None)),
        Err(R::Placeholder) => Err(("placeholder", None)),
        Err(R::Os(code)) => Err(("unknown_folder", Some(code))),
        Err(R::Changed) => Err(("unknown_folder", None)),
    }
}

/// The DOS device a drive letter stands for (`QueryDosDeviceW("X:")`: Windows' own table of this
/// logon session, read locally; nothing is opened, no server asked). None: no such drive.
pub fn dos_device(letter: u16) -> Option<W> {
    use windows_sys::Win32::Storage::FileSystem::QueryDosDeviceW;
    let name = [letter, wide::COLON, 0];
    let mut buf = vec![0u16; 1024];
    // SAFETY: a NUL-terminated name, a buffer and its length in units.
    let n = unsafe { QueryDosDeviceW(name.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 {
        return None;
    }
    let end = buf[..n.min(buf.len())].iter().position(|&c| c == 0).unwrap_or(n.min(buf.len()));
    Some(buf[..end].to_vec())
}

/// What a candidate is, asked of its verbatim path exactly (the engine's `fsprobe::attributes`
/// leaves a `\\?\` path as it is; the name as its folder spells it by `FindFirstFileExW` on the
/// same path).
pub fn probe_file(p: &[u16]) -> Result<crate::resolve::Probe, String> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_REPARSE_POINT, FindClose, FindExInfoBasic, FindExSearchNameMatch, FindFirstFileExW, WIN32_FIND_DATAW};
    Ok(match crate::fsprobe::attributes(p)? {
        None => crate::resolve::Probe::Missing,
        Some(a) if a & FILE_ATTRIBUTE_DIRECTORY != 0 => crate::resolve::Probe::Dir,
        Some(a) => {
            let z = wide::z(p);
            // SAFETY: a zeroed plain struct the call fills.
            let mut d: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
            // SAFETY: a NUL-terminated name with no wildcards (`input::command` refuses * and ?),
            // and the struct above; the search handle is closed below.
            let h = unsafe { FindFirstFileExW(z.as_ptr(), FindExInfoBasic, (&mut d as *mut WIN32_FIND_DATAW).cast(), FindExSearchNameMatch, std::ptr::null(), 0) };
            let name = (h != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE).then(|| {
                // SAFETY: the search handle just opened, closed once.
                unsafe { FindClose(h) };
                let n = d.cFileName.iter().position(|&u| u == 0).unwrap_or(d.cFileName.len());
                d.cFileName[..n].to_vec()
            });
            crate::resolve::Probe::File { reparse: a & FILE_ATTRIBUTE_REPARSE_POINT != 0, name }
        }
    })
}

/// The verbatim units of a checked path (what every probe is given).
fn verbatim_units(c: &Checked) -> W {
    wide::of_os(c.as_path().as_os_str())
}

// ---------- who may be read (F9, F26) ----------

/// Whether another process may be read: it runs as this same account (its token's user) at the
/// same or a lower integrity level. Asked with query rights only (the process, then its token);
/// the read itself (`peb::sys::read`) adds memory-read rights and nothing more. Err: why not:
/// `exited`; `other_user` (its owner read, and not this account); `needs_admin` (this account, at
/// a higher integrity level); `not_readable` (it could not be opened, or its owner not read: a
/// neutral word, never an invitation to elevate).
pub fn may_read(pid: u32) -> Result<(), &'static str> {
    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
    use windows_sys::Win32::Security::TOKEN_QUERY;
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION};
    // SAFETY: a plain open by id, query rights only; closed below.
    let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if h.is_null() {
        // SAFETY: a plain query of this thread's last error.
        return Err(if unsafe { GetLastError() } == 87 { "exited" } else { "not_readable" });
    }
    let mut t: HANDLE = std::ptr::null_mut();
    // SAFETY: the process handle above; the token is closed below.
    let opened = unsafe { OpenProcessToken(h, TOKEN_QUERY, &mut t) } != 0;
    // SAFETY: the process handle opened above, closed once.
    unsafe { CloseHandle(h) };
    if !opened {
        return Err("not_readable");
    }
    let theirs = token_facts(t);
    // SAFETY: the token opened above, closed once.
    unsafe { CloseHandle(t) };
    let mut own: HANDLE = std::ptr::null_mut();
    // SAFETY: this process's pseudo handle; the token is closed below.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut own) } == 0 {
        return Err("not_readable");
    }
    let mine = token_facts(own);
    // SAFETY: the token opened above, closed once.
    unsafe { CloseHandle(own) };
    let (Some((their_sid, their_il)), Some((my_sid, my_il))) = (theirs, mine) else { return Err("not_readable") };
    if their_sid != my_sid {
        return Err("other_user");
    }
    if their_il > my_il {
        return Err("needs_admin");
    }
    Ok(())
}

/// A token's user (its SID's bytes) and integrity level (its label's last sub-authority).
fn token_facts(t: windows_sys::Win32::Foundation::HANDLE) -> Option<(Vec<u8>, u32)> {
    use windows_sys::Win32::Security::{GetLengthSid, GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_MANDATORY_LABEL, TOKEN_USER, TokenIntegrityLevel, TokenUser};
    let query = |class| -> Option<Vec<u64>> {
        let mut need = 0u32;
        // SAFETY: a size query, then a buffer of that size (8-aligned).
        unsafe { GetTokenInformation(t, class, std::ptr::null_mut(), 0, &mut need) };
        let mut buf = vec![0u64; (need as usize).div_ceil(8).max(8)];
        (unsafe { GetTokenInformation(t, class, buf.as_mut_ptr().cast(), (buf.len() * 8) as u32, &mut need) } != 0).then_some(buf)
    };
    let user = query(TokenUser)?;
    let label = query(TokenIntegrityLevel)?;
    // SAFETY: the buffers hold a TOKEN_USER and a TOKEN_MANDATORY_LABEL whose SIDs point inside
    // them; each SID is read within the length Windows gives for it.
    unsafe {
        let sid = (*(user.as_ptr() as *const TOKEN_USER)).User.Sid;
        let n = GetLengthSid(sid) as usize;
        let bytes = std::slice::from_raw_parts(sid as *const u8, n).to_vec();
        let lsid = (*(label.as_ptr() as *const TOKEN_MANDATORY_LABEL)).Label.Sid;
        let count = *GetSidSubAuthorityCount(lsid);
        if count == 0 {
            return None;
        }
        let il = *GetSidSubAuthority(lsid, u32::from(count) - 1);
        Some((bytes, il))
    }
}

/// An environment cut to what PATH resolution needs: PATH, PATHEXT, and whether
/// NoDefaultCurrentDirectoryInExePath is set (its value is never kept). Nothing else of any
/// environment reaches the engine's jobs or an answer (F9).
pub fn path_facts(e: Env) -> Env {
    let keep = |k: &W| ["PATH", "PATHEXT"].iter().any(|n| wide::eq_ic(k, &w(n)));
    let flag = e.vars.iter().any(|(k, _)| wide::eq_ic(k, &w("NoDefaultCurrentDirectoryInExePath")));
    let mut vars: Vec<(W, W)> = e.vars.into_iter().filter(|(k, _)| keep(k)).collect();
    if flag {
        vars.push((w("NoDefaultCurrentDirectoryInExePath"), W::new()));
    }
    Env { vars }
}

/// The engine's reasons a process could not be read, as words.
fn env_word(why: &str) -> &'static str {
    match why {
        "exited" => "exited",
        "other_user" => "other_user",
        "needs_admin" => "needs_admin",
        "not_readable" => "not_readable",
        w if w.starts_with("elevated") => "needs_admin",
        w if w == "protected" || w.starts_with("Windows refused") => "not_readable",
        w if w.starts_with("changed while read") => "changed_while_read",
        w if w.starts_with("its environment is larger") => "too_large",
        _ => "unreadable",
    }
}

/// The profile folders of this PC's other real user accounts (Windows' `ProfileList`, only SIDs
/// `S-1-5-21-...` and `S-1-12-1-...`: no service or virtual account), each as its
/// `ProfileImagePath` says, expanded (`C:\Users\alice`): without `--private`, a path that starts
/// with one of them shows that folder's name masked (`Shown::mask`), by its position, never as a
/// word found anywhere. Never this account's, nor a folder this account's lies in; never from
/// outside text.
pub fn other_accounts(own_sid: &str, own_profile: &[u16]) -> Vec<String> {
    use windows_sys::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, KEY_ENUMERATE_SUB_KEYS, KEY_READ, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW};
    const LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
    let mut key: HKEY = std::ptr::null_mut();
    let k = wide::z(&w(LIST));
    // SAFETY: a NUL-terminated subkey; the key is closed below.
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, k.as_ptr(), 0, KEY_READ | KEY_ENUMERATE_SUB_KEYS, &mut key) } != 0 {
        return Vec::new();
    }
    let mut sids = Vec::new();
    for i in 0..1024u32 {
        let mut name = [0u16; 256];
        let mut len = name.len() as u32;
        // SAFETY: the open key, a buffer and its length in units.
        let r = unsafe { RegEnumKeyExW(key, i, name.as_mut_ptr(), &mut len, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut()) };
        if r != 0 {
            break;
        }
        sids.push(String::from_utf16_lossy(&name[..(len as usize).min(name.len())]));
    }
    // SAFETY: the key opened above, closed once.
    unsafe { RegCloseKey(key) };
    let own = env::norm(own_profile);
    let mut out: Vec<String> = Vec::new();
    for sid in sids.iter().filter(|s| (s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-")) && !s.eq_ignore_ascii_case(own_sid)) {
        let Read::Value(v) = env::sys::read_value(HKEY_LOCAL_MACHINE, &format!(r"{LIST}\{sid}"), "ProfileImagePath", false) else { continue };
        let folder = env::norm(&env::sys::expand(&v.raw));
        let text = wide::lossy(&folder);
        if maskable(&folder, &own) && !out.iter().any(|n| n.eq_ignore_ascii_case(&text)) {
            out.push(text);
        }
    }
    out
}

/// Whether another account's profile folder may anchor a mask: a full path (a drive's or a
/// share's) with a name of its own (no root alone), and not this account's profile folder nor
/// one that folder lies in (the caller's own paths are always exact).
fn maskable(folder: &[u16], own: &[u16]) -> bool {
    let full = (folder.len() > 3 && folder[1] == wide::COLON && folder[2] == wide::BACKSLASH) || wide::starts_with_ic(folder, &w(r"\\"));
    full && !wide::file_name(folder).is_empty() && !under(own, folder)
}

/// Whether `path` is `folder` or lies in it (ignoring case as the file system does).
fn under(path: &[u16], folder: &[u16]) -> bool {
    wide::starts_with_ic(path, folder) && (path.len() == folder.len() || path[folder.len()] == wide::BACKSLASH)
}

// ---------- the PC as the engine's jobs ask it ----------

/// This PC, as the engine's jobs read it, through the engine's own readers. It names none of the
/// engine's writers: a PATH write, a removal, the elevated helper and the window's file writes all
/// refuse here, so the companion's exe holds no route to them. It looks at no path itself: `Look`
/// and `Reader` judge every path and hand it the verbatim form.
pub struct ThisPc {
    fs: PcFs,
}

impl ThisPc {
    pub fn new() -> ThisPc {
        ThisPc { fs: PcFs }
    }
}

impl Default for ThisPc {
    fn default() -> Self {
        Self::new()
    }
}

/// This PC's App Paths, read from the registry (its targets looked at by `Look` only). It probes
/// no folder: the resolver's folders go through `Look`.
pub struct PcFs;

impl Lookup for PcFs {
    fn probe_all(&self, _dir: &[u16], _candidates: &[W]) -> Result<Vec<crate::resolve::Probe>, String> {
        Err("unreadable".into())
    }

    /// As `fsprobe::RealFs::app_paths`, without looking at the target (`Look` judges and probes it).
    fn app_paths(&self, name: &[u16]) -> Vec<AppPath> {
        use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE};
        let mut out = Vec::new();
        if name.iter().any(|&c| (0xD800..0xE000).contains(&c)) {
            return out;
        }
        for (hive, root) in [(Hive::Machine, HKEY_LOCAL_MACHINE), (Hive::User, HKEY_CURRENT_USER)] {
            let key = format!(r"Software\Microsoft\Windows\CurrentVersion\App Paths\{}", wide::lossy(name));
            let Read::Value(v) = env::sys::read_value(root, &key, "", false) else { continue };
            let target = crate::fsprobe::strip_quotes(&env::sys::expand(&v.raw));
            if target.is_empty() {
                continue;
            }
            let extra = match env::sys::read_value(root, &key, "Path", false) {
                Read::Value(p) if !p.raw.is_empty() => Some(env::sys::expand(&p.raw)),
                _ => None,
            };
            out.push(AppPath { hive, target, extra_path: extra, missing: false });
        }
        out
    }
}

impl System for ThisPc {
    fn read(&self, hive: Hive, name: &str) -> Read {
        env::sys::read(hive, name)
    }
    fn new_window(&self) -> Result<Env, String> {
        env::sys::new_window()
    }
    fn own_env(&self) -> Env {
        env::sys::own()
    }
    fn own_cwd(&self) -> Option<W> {
        env::sys::own_cwd()
    }
    /// Fetched unverified: Windows does not look for the folder (a profile on a share is never
    /// contacted to name it); the judge places it before anything is looked up in it.
    fn profile_dir(&self) -> W {
        env::sys::profile_dir_unverified()
    }
    fn system_dirs(&self) -> (W, W, W) {
        env::sys::system_dirs()
    }
    fn expand(&self, raw: &[u16]) -> W {
        env::sys::expand(raw)
    }
    fn lookup(&self) -> &dyn Lookup {
        &self.fs
    }
    /// Given the verbatim path `Reader` judged.
    fn alias(&self, path: &[u16]) -> Result<crate::alias::Alias, String> {
        match crate::alias::read(path)? {
            Ok(a) => Ok(a),
            Err(crate::alias::Bad::OtherTag(t)) => Err(format!("another kind of reparse point (tag {t:#010X})")),
            Err(crate::alias::Bad::Malformed(why)) => Err(format!("an alias VibePath cannot read ({why})")),
        }
    }
    fn details(&self, _path: &[u16], _read_from: &[u16]) -> crate::fileinfo::Details {
        // The command line reads a match's details itself (`file_details`), through the guard.
        crate::fileinfo::Details { unread: Some("not read here".into()), ..Default::default() }
    }
    fn cache_key(&self, _path: &[u16]) -> Option<crate::fileinfo::CacheKey> {
        None
    }
    /// Given the verbatim path `Reader` judged.
    fn facts(&self, expanded: &[u16], machine: bool) -> Facts {
        crate::fsprobe::facts(expanded, machine)
    }
    fn processes(&self) -> ProcList {
        crate::peb::sys::list()
    }
    fn process_image(&self, pid: u32) -> Option<W> {
        crate::peb::sys::image(pid)
    }
    fn process_env(&self, pid: u32, start: u64) -> Result<ProcEnv, String> {
        crate::peb::sys::read(pid, start)
    }
    fn write_user_path(&self, _raw: &[u16], _kind: env::Kind) -> Result<(), u32> {
        Err(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED)
    }
    fn delete_user_path(&self) -> Result<(), u32> {
        Err(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED)
    }
    fn path_holds_more(&self, hive: Hive) -> bool {
        env::sys::holds_more(hive)
    }
    fn machine_path_set(&self, _r: &crate::helper::Request, _hwnd: isize, _stop: &std::sync::atomic::AtomicBool) -> crate::helper::Outcome {
        crate::helper::Outcome::Failed("the command line changes nothing".into())
    }
    fn broadcast(&self) -> bool {
        crate::broadcast::environment_changed()
    }
    fn machine_guid(&self) -> String {
        env::sys::machine_guid()
    }
    fn user_sid(&self) -> String {
        env::sys::user_sid()
    }
    fn now_ms(&self) -> u64 {
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
    }
    fn is_file(&self, _p: &[u16]) -> bool {
        false
    }
    fn write_file(&self, _path: &Path, _bytes: &[u8], _new_only: bool) -> Result<bool, String> {
        Err("the command line writes no file of the window's".into())
    }
    fn pause(&self, ms: u64) {
        std::thread::sleep(Duration::from_millis(ms));
    }
}

/// The resolver's file system through `Reader`: a folder is looked in only once `Judge` took it,
/// and each candidate is probed on its own verbatim `Checked` form, which must lie in that very
/// folder; a folder refused answers the judge's word, which the resolver lists as a folder not
/// looked in. An App Paths target is judged and probed the same way, or remembered as not judged.
struct Look {
    pc: Arc<dyn System>,
    judge: Judge,
    file: FileFn,
    unjudged: Mutex<Vec<W>>,
}

impl Look {
    /// A candidate (the resolver's text) as the verbatim path to probe: judged by the path rule,
    /// and in the judged folder `dir` exactly. None: no candidate here.
    fn candidate(&self, dir: &Checked, c: &[u16]) -> Option<W> {
        let cc = guard::check_path(&wide::path(c), Path::new(""), &NoServers).ok()?;
        let parent = cc.parent()?;
        wide::eq_ic(&verbatim_units(&parent), &verbatim_units(dir)).then(|| verbatim_units(&cc))
    }
}

impl Lookup for Look {
    fn probe_all(&self, dir: &[u16], candidates: &[W]) -> Result<Vec<crate::resolve::Probe>, String> {
        let d = self.judge.check(dir).map_err(str::to_string)?;
        let mut out = Vec::with_capacity(candidates.len());
        for c in candidates {
            out.push(match self.candidate(&d, c) {
                Some(v) if !matches!(v.last(), Some(&wide::DOT) | Some(&wide::SPACE)) => (self.file)(&v)?,
                _ => crate::resolve::Probe::Missing,
            });
        }
        Ok(out)
    }

    fn app_paths(&self, name: &[u16]) -> Vec<AppPath> {
        let mut found = self.pc.lookup().app_paths(name);
        for a in found.iter_mut() {
            match self.judge.check(&a.target).ok().and_then(|c| (self.file)(&verbatim_units(&c)).ok()) {
                Some(p) => a.missing = !matches!(p, crate::resolve::Probe::File { .. }),
                None => {
                    a.missing = false;
                    self.unjudged.lock().unwrap_or_else(|e| e.into_inner()).push(a.target.clone());
                }
            }
        }
        found
    }
}

/// The engine's `System` as the companion lets its jobs see the PC: reads only (every write
/// refuses), every path judged and handed on in its verbatim form, other processes read only when
/// `may_read` allows, and every environment cut to its PATH facts.
pub struct Reader {
    pc: Arc<dyn System>,
    judge: Judge,
    may_read: MayRead,
    look: Look,
    /// Each process read once per run: `which --context <pid>` checks it can be read, then the
    /// resolver reads it again; both see the same.
    envs: Mutex<HashMap<(u32, u64), Result<ProcEnv, String>>>,
}

impl Reader {
    pub fn new(pc: Arc<dyn System>, judge: Judge, file: FileFn, may_read: MayRead) -> Reader {
        let look = Look { pc: pc.clone(), judge: judge.clone(), file, unjudged: Mutex::new(Vec::new()) };
        Reader { pc, judge, may_read, look, envs: Mutex::new(HashMap::new()) }
    }

    fn unjudged(&self, target: &[u16]) -> bool {
        self.look.unjudged.lock().unwrap_or_else(|e| e.into_inner()).iter().any(|t| wide::eq_ic(t, target))
    }
}

impl System for Reader {
    fn read(&self, hive: Hive, name: &str) -> Read {
        self.pc.read(hive, name)
    }
    fn new_window(&self) -> Result<Env, String> {
        self.pc.new_window().map(path_facts)
    }
    fn own_env(&self) -> Env {
        path_facts(self.pc.own_env())
    }
    fn own_cwd(&self) -> Option<W> {
        self.pc.own_cwd()
    }
    fn profile_dir(&self) -> W {
        self.pc.profile_dir()
    }
    fn system_dirs(&self) -> (W, W, W) {
        self.pc.system_dirs()
    }
    fn expand(&self, raw: &[u16]) -> W {
        self.pc.expand(raw)
    }
    fn lookup(&self) -> &dyn Lookup {
        &self.look
    }
    fn alias(&self, path: &[u16]) -> Result<crate::alias::Alias, String> {
        let c = self.judge.check(path).map_err(str::to_string)?;
        self.pc.alias(&verbatim_units(&c))
    }
    fn details(&self, _path: &[u16], _read_from: &[u16]) -> crate::fileinfo::Details {
        crate::fileinfo::Details { unread: Some("not read here".into()), ..Default::default() }
    }
    fn cache_key(&self, _path: &[u16]) -> Option<crate::fileinfo::CacheKey> {
        None
    }
    fn facts(&self, expanded: &[u16], machine: bool) -> Facts {
        let none = |state: State, drive: Drive| Facts { state, drive, id: None, writable: None, creatable: None };
        match self.judge.check(expanded) {
            Ok(c) => self.pc.facts(&verbatim_units(&c), machine),
            Err("off_machine") if wide::starts_with_ic(expanded, &w(r"\\")) || wide::starts_with_ic(expanded, &w("//")) => none(State::NotLooked, Drive::Network),
            Err("off_machine") => none(State::NotLooked, Drive::Mapped),
            Err("no_drive") => none(State::NoDrive, Drive::NoDrive),
            Err(_) => none(State::NotLooked, Drive::Unknown),
        }
    }
    fn processes(&self) -> ProcList {
        self.pc.processes()
    }
    fn process_image(&self, pid: u32) -> Option<W> {
        self.pc.process_image(pid)
    }
    fn process_env(&self, pid: u32, start: u64) -> Result<ProcEnv, String> {
        if let Some(r) = self.envs.lock().unwrap_or_else(|e| e.into_inner()).get(&(pid, start)) {
            return r.clone();
        }
        let r = match (self.may_read)(pid) {
            Err(why) => Err(why.to_string()),
            Ok(()) => self.pc.process_env(pid, start).map(|p| ProcEnv { env: path_facts(p.env), ..p }).map_err(|why| env_word(&why).to_string()),
        };
        self.envs.lock().unwrap_or_else(|e| e.into_inner()).insert((pid, start), r.clone());
        r
    }
    fn write_user_path(&self, _raw: &[u16], _kind: env::Kind) -> Result<(), u32> {
        Err(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED)
    }
    fn delete_user_path(&self) -> Result<(), u32> {
        Err(windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED)
    }
    fn path_holds_more(&self, hive: Hive) -> bool {
        self.pc.path_holds_more(hive)
    }
    fn machine_path_set(&self, _r: &crate::helper::Request, _hwnd: isize, _stop: &std::sync::atomic::AtomicBool) -> crate::helper::Outcome {
        crate::helper::Outcome::Failed("the command line changes nothing".into())
    }
    fn broadcast(&self) -> bool {
        self.pc.broadcast()
    }
    fn machine_guid(&self) -> String {
        self.pc.machine_guid()
    }
    fn user_sid(&self) -> String {
        self.pc.user_sid()
    }
    fn now_ms(&self) -> u64 {
        self.pc.now_ms()
    }
    fn is_file(&self, _p: &[u16]) -> bool {
        false
    }
    fn write_file(&self, _path: &Path, _bytes: &[u8], _new_only: bool) -> Result<bool, String> {
        Err("the command line writes no file of the window's".into())
    }
    fn pause(&self, ms: u64) {
        self.pc.pause(ms)
    }
}

// ---------- a match's details (`which --details`) ----------

/// What `--details` says of one file match.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FileFacts {
    /// Why it was not read (of `NOT_READ_VALUES`); None: read.
    pub not_read: Option<&'static str>,
    /// Windows' words and its error code, when a read failed.
    pub detail: Option<String>,
    pub code: Option<i32>,
    pub arch: Option<String>,
    pub file_version: String,
    pub product: String,
    pub company: String,
    pub size: Option<u64>,
    /// FILETIME.
    pub modified: Option<u64>,
    pub signature: &'static str,
    pub signer: Option<String>,
    pub catalog: bool,
    /// Whether revocation was checked (from Windows' cache only); None when no signature held.
    pub revocation_checked: Option<bool>,
    pub shim: Option<W>,
    pub runs_through: Option<String>,
    /// The file was written, renamed, replaced or deleted while its signature was checked (the
    /// signature is then unknown).
    pub changed: bool,
}

/// A refused input file, as `not_read` says it.
fn read_word(r: &guard::ReadRefusal) -> &'static str {
    use guard::ReadRefusal as R;
    match r {
        R::Missing => "missing",
        R::NotAFile => "not_a_file",
        R::Link => "link",
        R::Elsewhere => "off_machine",
        R::Device => "device",
        R::TooBig => "too_big",
        R::Io(_) => "unreadable",
    }
}

/// Why a file was not read: the word, Windows' words and its error code.
type NotRead = (&'static str, Option<String>, Option<i32>);

/// A file opened as input: judged (`Judge`: the path rule, this PC, no link on the way), then
/// opened through the guard on that same `Checked` (a regular file on a disk, never a link,
/// never off its drive: `open_input`), or why not (the word, Windows' words and code).
fn open_here(p: &[u16], judge: &Judge) -> Result<(std::fs::File, Checked), NotRead> {
    let checked = judge.check_full(p).map_err(|(w, code)| (w, code.map(crate::host::code_words), code.map(|c| c as i32)))?;
    match guard::open_input(&checked) {
        Ok(f) => Ok((f, checked)),
        Err(e) => {
            let (detail, code) = if let guard::ReadRefusal::Io(io) = &e { (Some(core::os_words(io)), io.raw_os_error()) } else { (None, None) };
            Err((read_word(&e), detail, code))
        }
    }
}

/// What an open file is: its volume, its file index, its size and its last write.
type FileStamp = Option<(u32, u64, u64, u64)>;

/// `file`'s stamp, asked through its handle (None: Windows did not say).
fn stamp_of(file: &std::fs::File) -> FileStamp {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle};
    // SAFETY: plain data, filled by the call.
    let mut b: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    // SAFETY: the open file's handle and the struct above.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut b) } == 0 {
        return None;
    }
    let high = |h: u32, l: u32| (u64::from(h) << 32) | u64::from(l);
    Some((b.dwVolumeSerialNumber, high(b.nFileIndexHigh, b.nFileIndexLow), high(b.nFileSizeHigh, b.nFileSizeLow), high(b.ftLastWriteTime.dwHighDateTime, b.ftLastWriteTime.dwLowDateTime)))
}

/// Whether the file checked through `file` is, after the check, still unwritten (the same size
/// and last write through that handle as `before`) and still the file under its checked name
/// (opened again through the guard: a regular file on this disk, no link, the same volume and
/// file index). Anything unknown is a change.
fn unchanged(before: FileStamp, file: &std::fs::File, checked: &Checked) -> bool {
    let Some(was) = before else { return false };
    if stamp_of(file) != Some(was) {
        return false;
    }
    match guard::open_input(checked) {
        Ok(again) => stamp_of(&again).is_some_and(|now| (now.0, now.1) == (was.0, was.1)),
        Err(_) => false,
    }
}

/// A file match's details (`path`; `from`: what is read for it, an alias's target), from this PC
/// only: the file judged and opened through the guard first (`open_here`: a link, a device, a file
/// off this PC is never read), its size, time and architecture from that open file; its version
/// strings and its signature from the engine (`fileinfo::sys::version`, `authenticode::check`)
/// given that same `Checked`'s verbatim path, never the original text; a Scoop shim's `.shim`
/// beside it through the same route; the program a script is opened with from the registry, by
/// the extension alone (`fileinfo::sys::association`).
pub fn file_details(path: &[u16], from: &[u16], judge: &Judge) -> FileFacts {
    use std::io::Read as _;
    use std::os::windows::fs::MetadataExt;
    let mut f = FileFacts { signature: "unknown", ..FileFacts::default() };
    let (file, checked) = match open_here(from, judge) {
        Ok(x) => x,
        Err((why, detail, code)) => {
            (f.not_read, f.detail, f.code) = (Some(why), detail, code);
            return f;
        }
    };
    if let Ok(m) = file.metadata() {
        f.size = Some(m.file_size());
        f.modified = Some(m.last_write_time());
    }
    let mut head = vec![0u8; 4096];
    let n = (&file).take(4096).read(&mut head).unwrap_or(0);
    head.truncate(n);
    let exact = verbatim_units(&checked);
    f.arch = crate::fileinfo::pe_arch(&head).map(str::to_string);
    if f.arch.is_some()
        && let Ok(Some(v)) = crate::fileinfo::sys::version(&exact)
    {
        (f.file_version, f.product, f.company) = (v.file_version, v.product, v.company);
    }
    // The signature is checked through the guard's own handle (D-Path-1): shared for reading,
    // writing and deleting, so the person can still delete or rename the file meanwhile, and
    // never a second open by name. Whether it is still the same file, unwritten, under that name
    // is asked afterwards (`unchanged`); if not, the verdict speaks for nothing there now.
    let before = stamp_of(&file);
    let verdict = crate::authenticode::check_open(checked.as_path(), &file);
    f.changed = !unchanged(before, &file, &checked);
    drop(file);
    let (signature, signer, catalog, revocation) = match verdict {
        _ if f.changed => ("unknown", None, false, None),
        crate::authenticode::Verdict::Signed { signer, catalog, note } => ("signed", Some(signer), catalog, Some(note.is_none())),
        crate::authenticode::Verdict::NotSigned => ("not_signed", None, false, None),
        crate::authenticode::Verdict::NotSignable => ("not_signable", None, false, None),
        crate::authenticode::Verdict::Invalid { signer, .. } => ("invalid", signer, false, None),
        crate::authenticode::Verdict::Untrusted { signer, .. } => ("untrusted", signer, false, None),
        crate::authenticode::Verdict::Error(_) => ("unknown", None, false, None),
    };
    (f.signature, f.signer, f.catalog, f.revocation_checked) = (signature, signer.map(|s| crate::text::clean_max(&s, 120)), catalog, revocation);
    let kind = crate::fileinfo::kind_of(path, false);
    if kind == crate::fileinfo::Kind::Program {
        let mut shim = path.to_vec();
        if let Some(e) = wide::extension(&shim) {
            let n = shim.len() - e.len();
            shim.truncate(n);
        }
        shim.extend(w(".shim"));
        if let Ok((sf, _)) = open_here(&shim, judge) {
            let mut b = Vec::new();
            let _ = sf.take(4096).read_to_end(&mut b);
            f.shim = crate::fileinfo::shim_target(&String::from_utf8_lossy(&b)).map(|s| w(&s));
        }
    }
    if matches!(kind, crate::fileinfo::Kind::Other | crate::fileinfo::Kind::PsScript) {
        f.runs_through = crate::fileinfo::sys::association(path);
    }
    f
}

// ---------- the services ----------

/// An output file written whole or not at all (path, bytes, may replace, protected folders).
pub type WriteFn = Box<core::Writer>;

/// What the commands read and write from the outside world: the real ones in `main`, fakes in the
/// tests.
pub struct Services {
    /// The PC as the engine's jobs ask it (`ThisPc`; the tests' `fake::FakeSystem`), always seen
    /// through a `Reader`.
    pub pc: Arc<dyn System>,
    /// The walk's verdict on a checked path (`place`: the guard's walk) and the probe of a
    /// candidate (`probe_file`): the judge's and the resolver's eyes, given verbatim paths only.
    pub place: PlaceFn,
    pub file: FileFn,
    /// Whether another process may be read (`may_read`).
    pub may_read: MayRead,
    /// A file match's details (`file_details`).
    pub details: Box<DetailsFn>,
    /// Other real accounts' profile folders (`other_accounts`: `C:\Users\alice`), whose names are
    /// masked without `--private` where a path starts with them.
    pub accounts: Vec<String>,
    /// The app's folders as the window would use them (`folders`): the journal is read from
    /// `local_data`, broadcast's stamp kept in `local_data\companion`.
    pub paths: crate::host::Paths,
    /// Every folder of the app's (the profile's, a portable copy's, a dev home's), which `--out`
    /// never writes into.
    pub own: Vec<PathBuf>,
    /// `--out`: the file written whole or not at all (`cli_guard::write_output`).
    pub write: WriteFn,
    /// What is at a path now (`cli_guard::probe`), asked only of a path the path rule took.
    pub probe: Box<dyn Fn(&Checked) -> Probe>,
    /// The servers this logon session has a drive letter mapped to (`cli_guard::session_servers`).
    pub connected: Box<dyn Fn() -> Vec<String>>,
    /// Whether the companion's token is elevated (`cli_guard::elevation`); None: unreadable.
    pub elevated: Option<bool>,
    /// Whether Windows, Program Files and the Startup folders are protected: unless the token
    /// clearly says it is not elevated.
    pub protect_system: bool,
    /// What a relative path is relative to.
    pub cwd: PathBuf,
    /// Now, ms since 1970.
    pub now_ms: Box<dyn Fn() -> i64>,
    /// Let `ms` pass (the tests' do not).
    pub pause: Box<dyn Fn(u64)>,
}

impl Services {
    pub fn real() -> Services {
        let place_fn: PlaceFn = Arc::new(place);
        let judge = Judge::new(place_fn.clone());
        let elevated = guard::elevation();
        let (paths, own) = folders();
        Services {
            pc: Arc::new(ThisPc::new()),
            place: place_fn,
            file: Arc::new(probe_file),
            may_read: Arc::new(may_read),
            details: Box::new(move |p, from| file_details(p, from, &judge)),
            accounts: other_accounts(&env::sys::user_sid(), &env::sys::profile_dir_unverified()),
            paths,
            own,
            write: Box::new(guard::write_output),
            probe: Box::new(guard::probe),
            connected: Box::new(guard::session_servers),
            elevated,
            protect_system: elevated != Some(false),
            cwd: std::env::current_dir().unwrap_or_default(),
            now_ms: Box::new(|| std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)),
            pause: Box::new(|ms| std::thread::sleep(Duration::from_millis(ms))),
        }
    }

    fn judge(&self) -> Judge {
        Judge::new(self.place.clone())
    }

    fn reader(&self) -> Arc<Reader> {
        Arc::new(Reader::new(self.pc.clone(), self.judge(), self.file.clone(), self.may_read.clone()))
    }

    fn now_s(&self) -> i64 {
        (self.now_ms)().div_euclid(1000)
    }
}

/// VibePath remembers no places: a share is known only by a drive letter mapped to its server.
impl Places for Services {
    fn remembered(&self) -> Vec<String> {
        Vec::new()
    }
    fn connected(&self) -> Vec<String> {
        (self.connected)()
    }
}

/// The app's folders as the window's `main` would take them, decided without writing anything: a
/// dev home's in a dev-hooks build with VIBEPATH_DEV_HOME set (it wins, as in `main`); a portable
/// copy's (`portable::paths`) when a `portable` file is beside this exe or its volume is removable
/// (`portable::has_marker`, `on_removable`: `portable::detect` would write a probe file there);
/// else the profile's (`host::paths_unverified`: fetched without Windows checking that they are
/// there, so a profile redirected to a share is never contacted; `own_off_pc` judges the text).
/// Beside them every one of those, which `--out` never writes into.
pub fn folders() -> (crate::host::Paths, Vec<PathBuf>) {
    let installed = crate::host::paths_unverified();
    let exe = std::env::current_exe().unwrap_or_default();
    let portable = exe.parent().filter(|d| crate::portable::has_marker(d) || crate::portable::on_removable(&exe)).map(crate::portable::paths);
    let mut own = vec![installed.config.clone(), installed.local_data.clone()];
    if let Some(dir) = exe.parent() {
        let q = crate::portable::paths(dir);
        own.extend([q.config, q.local_data]);
    }
    #[allow(unused_mut)]
    let mut chosen = portable.unwrap_or(installed);
    // Live checks only: a dev home stands in for the app's folders. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if let Some(home) = std::env::var_os("VIBEPATH_DEV_HOME").map(PathBuf::from) {
        chosen = crate::host::Paths { config: home.join("config"), local_data: home.join("local") };
        own.extend([chosen.config.clone(), chosen.local_data.clone()]);
    }
    (chosen, own)
}

// ---------- VibePath's own folders off this PC (a profile kept on a server) ----------

/// The state word of a command that needs VibePath's own data folder when that folder is not on
/// this PC.
pub const PROFILE_OFF_PC: &str = "profile_off_pc";

/// Whether one of VibePath's own folders is on this PC, by the judge (`Judge`: the path rule with
/// no server known, then the guard's walk through `place`, nothing followed): taken, or its drive
/// not there (nothing past it can be reached; its text still protects it). Every other refusal (a
/// share, a mapped network drive, a link, a device, an odd name, a part that cannot be looked at)
/// is off this PC: the folder is then never opened.
fn own_on_pc(s: &Services, p: &Path) -> bool {
    matches!(s.judge().check(&wide::of_os(p.as_os_str())), Ok(_) | Err("no_drive"))
}

/// The own folders split: on this PC (protected by the guard, which opens them) and not (compared
/// by text only, `off_pc_refusal`).
fn own_off_pc(s: &Services) -> (Vec<PathBuf>, Vec<PathBuf>) {
    s.own.iter().cloned().partition(|p| own_on_pc(s, p))
}

/// The refusal of a command that needs VibePath's own data folder (the journal, the cool-down's
/// stamp) when it is not on this PC; nothing there is opened.
fn own_data_here(s: &Services) -> Result<(), Failure> {
    if own_on_pc(s, &s.paths.local_data) {
        return Ok(());
    }
    Err(Failure::refused("VibePath's own data folder is not on this PC (a profile kept on a server), so it was not opened.", PROFILE_OFF_PC).with_path(&s.paths.local_data))
}

/// A path's text for comparing with a folder off this PC, nothing opened: absolute and verbatim
/// (`cli_guard::verbatim`, text), the verbatim prefix taken off (`\\?\UNC\srv` is `\\srv`), a drive
/// letter that `table` maps to a share written as that share (`\Device\LanmanRedirector\;Z:…\srv\
/// share`, the newer `\Device\Mup\;LanmanRedirector\;Z:…\srv\share`, `\??\UNC\srv\share` for a
/// `subst` onto one) and a `subst` onto a local path followed (at most four times), then lower
/// case with no trailing separator.
fn share_key(p: &Path, table: &dyn Fn(u16) -> Option<W>) -> String {
    use std::os::windows::ffi::OsStrExt;
    let starts = |v: &[u16], pre: &str| v.len() >= pre.len() && String::from_utf16_lossy(&v[..pre.encode_utf16().count()]).eq_ignore_ascii_case(pre);
    let mut v: W = guard::verbatim(p, Path::new("")).as_os_str().encode_wide().collect();
    for _ in 0..4 {
        if starts(&v, r"\\?\UNC\") {
            v = [w(r"\\"), v[8..].to_vec()].concat();
        } else if starts(&v, r"\\?\") {
            v = v[4..].to_vec();
        }
        let letter = v.len() >= 2 && v[1] == wide::COLON && v[0] < 128 && (v[0] as u8).is_ascii_alphabetic();
        let Some(target) = letter.then(|| table(v[0])).flatten() else { break };
        let rest = v[2..].to_vec();
        if starts(&target, r"\??\UNC\") {
            v = [w(r"\\"), target[8..].to_vec(), rest].concat();
            break;
        }
        if starts(&target, r"\??\") {
            v = [target[4..].to_vec(), rest].concat();
            continue;
        }
        // A redirector's name for the drive: the share follows its `\;X:<id>` part.
        let t = String::from_utf16_lossy(&target);
        if let Some(at) = t.rfind(r"\;").and_then(|i| t[i + 2..].find('\\').map(|j| i + 2 + j + 1)) {
            v = [w(r"\\"), w(&t[at..]), rest].concat();
        }
        break;
    }
    String::from_utf16_lossy(&v).to_lowercase().trim_end_matches('\\').to_string()
}

/// `path` is one of `folders` or inside one, by text only (`share_key`, whole parts).
fn inside_by_share(path: &Path, folders: &[PathBuf], table: &dyn Fn(u16) -> Option<W>) -> bool {
    let k = share_key(path, table);
    folders.iter().map(|f| share_key(f, table)).any(|f| !f.is_empty() && (k == f || k.strip_prefix(&f).is_some_and(|r| r.starts_with('\\'))))
}

/// The refusal of an `--out` inside an own folder that is not on this PC (`own_off_pc`), by its
/// text alone (case-blind, whole parts, a mapped letter through its share from `table`: Windows'
/// drive table, read locally), in core's shape (`own_folder`), before core runs: so a session
/// connected to that server can never replace the window's files there. None: core judges the line
/// as always.
fn off_pc_refusal(args: &[OsString], s: &Services, off_pc: &[PathBuf], table: &dyn Fn(u16) -> Option<W>) -> Option<(String, i32)> {
    if off_pc.is_empty() {
        return None;
    }
    let p = core::parse(&APP, args).ok()?;
    let v = p.text("--out")?;
    let c = guard::check_path(Path::new(v), &s.cwd, s).ok()?;
    inside_by_share(c.as_path(), off_pc, table).then(|| (core::render::<()>(&APP, s.elevated, Some(p.name()), None, Some(&core::file_refusal(&APP, "--out", &[".json"], Path::new(v), guard::Refusal::OwnFolder))), 1))
}

// ---------- the command line, typed ----------

/// Whose PATH `which` judges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Context {
    New,
    Own,
    Pid(u32),
}

/// A command line that makes sense, beyond what the table says.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Line {
    /// `help` and `version`: core's.
    Core,
    Which { typed: OsString, command: crate::input::Command, context: Context, started: Option<i64>, shells: Vec<Shell>, details: bool, private: bool },
    Path { private: bool },
    Stale { private: bool },
    History { values: bool, private: bool },
    Broadcast,
}

/// The command as the window's Command field takes it (`input::command`): a path with a space in
/// it is quoted first, so it is taken whole (`cli::typed`'s rule for a dropped file). A name with
/// a space is left as it is: the field would look up only its first word, so it is refused as a
/// command line.
fn command_units(a: &OsStr) -> W {
    let units = wide::of_os(a);
    let path = units.iter().any(|&c| c == wide::BACKSLASH || c == wide::SLASH || c == wide::COLON);
    if path && units.iter().any(|&c| crate::input::is_space(c)) && !units.contains(&wide::QUOTE) {
        let mut q = vec![wide::QUOTE];
        q.extend_from_slice(&units);
        q.push(wide::QUOTE);
        q
    } else {
        units
    }
}

/// A parsed line as VibePath's own (pure: nothing is read).
pub fn line(p: &core::Parsed) -> Result<Line, Usage> {
    let bad = |sentence: &str, v: Option<&OsStr>| core::usage(&APP, Some(p.name()), sentence, v);
    Ok(match p.name() {
        "which" => {
            let typed = p.args[0].clone();
            let units = command_units(&typed);
            if units.len() > CMD_MAX + 2 {
                return Err(bad("The command is longer than 260 characters.", Some(typed.as_os_str())));
            }
            let parsed = crate::input::command(&units);
            let Some(command) = parsed.command else {
                return Err(bad("The command is not a name a shell can look up: it is empty, or holds a control character, a quote or one of * ? < > |.", Some(typed.as_os_str())));
            };
            if !parsed.note.is_empty() {
                return Err(bad("The command is one name or path, never a command line.", Some(typed.as_os_str())));
            }
            let context = match p.str("--context")? {
                None | Some("new") => Context::New,
                Some("self") => Context::Own,
                Some(t) if !t.is_empty() && t.len() <= 10 && t.bytes().all(|b| b.is_ascii_digit()) => match t.parse::<u32>() {
                    Ok(n) if n > 0 => Context::Pid(n),
                    _ => return Err(bad("--context is new, self or a process id.", p.text("--context"))),
                },
                Some(_) => return Err(bad("--context is new, self or a process id.", p.text("--context"))),
            };
            let started = match p.str("--started")? {
                None => None,
                Some(_) if !matches!(context, Context::Pid(_)) => return Err(bad("--started goes with --context <pid>.", p.text("--started"))),
                Some(t) => Some(started_ms(t).ok_or_else(|| bad("--started takes a process's start with its milliseconds, as stale gave it, such as 2026-11-24T13:40:00.123+01:00 (Z for UTC is taken too).", p.text("--started")))?),
            };
            let shells = match p.word("--shell") {
                None => crate::resolve::SHELLS.to_vec(),
                Some(s) => vec![shell_of(s)],
            };
            Line::Which { typed, command, context, started, shells, details: p.flag("--details"), private: p.flag("--private") }
        }
        "path" => Line::Path { private: p.flag("--private") },
        "stale" => Line::Stale { private: p.flag("--private") },
        "history" => Line::History { values: p.flag("--values"), private: p.flag("--private") },
        "broadcast" => Line::Broadcast,
        _ => Line::Core,
    })
}

fn shell_of(word: &str) -> Shell {
    match word {
        "pwsh" => Shell::Pwsh7,
        "powershell" => Shell::Ps51,
        "program" => Shell::Program,
        "run" => Shell::RunBox,
        _ => Shell::Cmd,
    }
}

fn shell_word(s: Shell) -> &'static str {
    match s {
        Shell::Cmd => "cmd",
        Shell::Pwsh7 => "pwsh",
        Shell::Ps51 => "powershell",
        Shell::Program => "program",
        Shell::RunBox => "run",
    }
}

/// An RFC 3339 time this app writes (`2026-11-24T13:40:00.123+01:00`), as ms since 1970.
fn iso_unix_ms(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    let num = |r: std::ops::Range<usize>| -> Option<i64> { s.get(r.clone()).filter(|t| t.bytes().all(|c| c.is_ascii_digit()) && t.len() == r.len()).and_then(|t| t.parse().ok()) };
    if b.len() < 25 || b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let (y, mo, d, h, mi, se) = (num(0..4)?, num(5..7)?, num(8..10)?, num(11..13)?, num(14..16)?, num(17..19)?);
    let (ms, rest) = if b[19] == b'.' { (num(20..23)?, 23) } else { (0, 19) };
    let off = s.get(rest..)?;
    let ob = off.as_bytes();
    if ob.len() != 6 || !matches!(ob[0], b'+' | b'-') || ob[3] != b':' {
        return None;
    }
    let (oh, om) = (num(rest + 1..rest + 3)?, num(rest + 4..rest + 6)?);
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || se > 59 || oh > 23 || om > 59 {
        return None;
    }
    let sign = if ob[0] == b'-' { -1 } else { 1 };
    let local = core::days_from_civil(y, mo, d) * 86_400 + h * 3600 + mi * 60 + se;
    Some((local - sign * (oh * 3600 + om * 60)) * 1000 + ms)
}

/// `--started`'s value: RFC 3339 with milliseconds (a process's start is to the millisecond), the
/// offset as written or `Z` for UTC.
pub fn started_ms(s: &str) -> Option<i64> {
    if s.len() > 40 || s.chars().any(char::is_control) {
        return None;
    }
    let s = match s.strip_suffix('Z') {
        Some(head) => format!("{head}+00:00"),
        None => s.to_string(),
    };
    (s.as_bytes().get(19) == Some(&b'.')).then(|| iso_unix_ms(&s)).flatten()
}

/// A FILETIME (100 ns since 1601) as ms since 1970; None for 0 (unknown).
fn filetime_ms(ft: u64) -> Option<i64> {
    (ft != 0).then(|| (ft / 10_000) as i64 - 11_644_473_600_000)
}

/// A process's start as the answers give it: local RFC 3339 with milliseconds.
fn started_text(ft: u64) -> Option<String> {
    filetime_ms(ft).and_then(core::rfc3339_ms)
}

// ---------- running ----------

/// The whole run with the real stdout (`cli_core::run`: the panic hook first, then the services,
/// then the document printed once) and its exit code back, for `main`.
pub fn run(args: &[OsString], services: impl FnOnce() -> Services) -> i32 {
    let code = core::run(&APP, services, |s| execute(args, s));
    // Live checks only: stay a moment, so a late panic asked for (VIBEPATH_DEV_PANIC=late) comes
    // while the process lives. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if std::env::var("VIBEPATH_DEV_PANIC").as_deref() == Ok("late") {
        std::thread::sleep(Duration::from_millis(800));
    }
    code
}

/// The document and the exit code for a command line (`cli_core::execute`): 0 did everything
/// asked, 1 did not, 2 the line was wrong.
pub fn execute(args: &[OsString], s: &Services) -> (String, i32) {
    let write: &core::Writer = &*s.write;
    // An own folder that is not on this PC (a profile redirected to a share) is never opened: it is
    // left out of the folders the guard opens to protect, and an output inside it is refused by
    // its text before core runs (`own_off_pc`, `off_pc_refusal`).
    let (here, off_pc) = own_off_pc(s);
    if let Some(refused) = off_pc_refusal(args, s, &off_pc, &dos_device) {
        return refused;
    }
    let world = core::World { places: s, probe: &*s.probe, write, protected: Protected::new(here, s.protect_system), elevated: s.elevated, cwd: s.cwd.clone() };
    let prepare = |p: &core::Parsed| {
        // Live checks only: a panic on purpose, to see the hook answer (pe.rs). Never in a shipped
        // build.
        #[cfg(feature = "dev-hooks")]
        match std::env::var("VIBEPATH_DEV_PANIC").as_deref() {
            Ok("late") => {
                std::thread::spawn(|| {
                    std::thread::sleep(Duration::from_millis(200));
                    panic!("a late panic asked for by VIBEPATH_DEV_PANIC");
                });
            }
            Ok("twice") => {
                for _ in 0..2 {
                    std::thread::spawn(|| panic!("one of two panics asked for by VIBEPATH_DEV_PANIC"));
                }
                std::thread::sleep(Duration::from_secs(3));
            }
            Ok(_) => panic!("a panic asked for by VIBEPATH_DEV_PANIC"),
            Err(_) => {}
        }
        line(p)
    };
    core::execute(&APP, args, &world, prepare, |l: Line, call: &Call| body(l, call, s))
}

fn body(l: Line, call: &Call, s: &Services) -> Outcome<J> {
    let r = match l {
        // `cli_core` answers help and version itself.
        Line::Core => return Outcome { result: None, error: None },
        Line::Which { typed, command, context, started, shells, details, private } => which(&Which { typed, command, context, started, shells, details, private }, s),
        Line::Path { private } => Ok(path_cmd(private, call, s)),
        Line::Stale { private } => Ok(stale_cmd(private, call, s)),
        // Both need VibePath's own data folder (the journal, the cool-down's stamp): one that is not
        // on this PC is refused before anything there is opened.
        Line::History { values, private } => own_data_here(s).map(|_| history_cmd(values, private, call, s)),
        Line::Broadcast => match own_data_here(s) {
            Ok(()) => return broadcast_cmd(s),
            Err(f) => Err(f),
        },
    };
    match r {
        Ok(j) => Outcome::ok(j),
        Err(f) => Outcome::fail(f),
    }
}

// ---------- showing paths: exact, and other accounts' profile folders masked (F10) ----------

/// How paths are shown in one answer: other accounts' profile folders (whose names are masked
/// where a path starts with them), whether `--private` lifts that mask, and how a variable in a
/// path is expanded to tell where it starts (the engine's own `System::expand`).
struct Shown<'a> {
    /// Other real accounts' profile folders (`other_accounts`), normalised (`env::norm`).
    profiles: Vec<W>,
    private: bool,
    expand: &'a dyn Fn(&[u16]) -> W,
}

impl<'a> Shown<'a> {
    fn new(profiles: &[String], private: bool, expand: &'a dyn Fn(&[u16]) -> W) -> Shown<'a> {
        Shown { profiles: profiles.iter().map(|p| env::norm(&w(p))).filter(|p| !wide::file_name(p).is_empty()).collect(), private, expand }
    }

    /// The same, with `--private` (or not) as given.
    fn with_private(&self, private: bool) -> Shown<'a> {
        Shown { profiles: self.profiles.clone(), private, expand: self.expand }
    }

    /// One path or entry as text: lossy when it is not valid Unicode (and said so), cut at
    /// `ENTRY_MAX` (and said so), another account's profile folder name masked unless `exact`
    /// or `--private`. (text, lossy, cut).
    fn entry(&self, p: &[u16], exact: bool) -> (String, bool, bool) {
        let cut = p.len() > ENTRY_MAX;
        let p = &p[..p.len().min(ENTRY_MAX)];
        let lossy = String::from_utf16(p).is_err();
        let text = wide::lossy(p);
        let text = if exact || self.private { text } else { self.mask(&text) };
        (text, lossy, cut)
    }

    /// A whole value (entries joined by `;`), each entry as `entry` shows it; cut at `VALUE_MAX`.
    fn value(&self, v: &[u16], exact: bool) -> (String, bool, bool) {
        let cut = v.len() > VALUE_MAX;
        let v = &v[..v.len().min(VALUE_MAX)];
        let lossy = String::from_utf16(v).is_err();
        let text = wide::lossy(v);
        let text = if exact || self.private { text } else { self.mask(&text) };
        (text, lossy, cut)
    }

    /// Each entry of a text (between `;`) masked by POSITION (PATH-N-10): when the entry, its
    /// quotes and spaces set aside, its variables expanded, `/` read as `\` and a `\\?\` prefix
    /// set aside, starts with another real account's profile folder, that folder's name is shown
    /// as `•••` where it stands in the text as written (the quotes kept): `"C:\Users\x\q"`,
    /// `\\?\C:\Users\x\...`, `%SystemDrive%\Users\x\...` and `D:\Profiles\x` alike. A name that
    /// only happens to be a part of some other path (`C:\Tools\x`) is never masked, whatever the
    /// word.
    fn mask(&self, text: &str) -> String {
        if self.profiles.is_empty() {
            return text.to_string();
        }
        let units: W = text.encode_utf16().collect();
        let parts: Vec<W> = units.split(|&c| c == wide::SEMI).map(|e| self.mask_entry(e)).collect();
        String::from_utf16_lossy(&parts.join(&wide::SEMI))
    }

    fn mask_entry(&self, e: &[u16]) -> W {
        let quote = |c: &&u16| **c == wide::QUOTE || **c == wide::SPACE;
        let lead = e.iter().take_while(quote).count();
        let end = e.len() - e[lead..].iter().rev().take_while(quote).count();
        let core = &e[lead..end];
        // As compared: `/` as `\` (one unit for one, so positions hold), a `\\?\` prefix skipped.
        let slashed = |v: &[u16]| -> W { v.iter().map(|&c| if c == wide::SLASH { wide::BACKSLASH } else { c }).collect() };
        let skip = |v: &[u16]| if wide::starts_with_ic(v, &w(r"\\?\")) { 4 } else { 0 };
        let written = slashed(core);
        let expanded = slashed(&(self.expand)(core));
        for p in &self.profiles {
            if !under(&expanded[skip(&expanded)..], p) {
                continue;
            }
            let name = wide::file_name(p);
            let ws = skip(&written);
            let at = if under(&written[ws..], p) {
                // Written out: the name ends where the profile folder does.
                Some(ws + p.len() - name.len())
            } else {
                // A variable (or a `..`) stands before it: the first part as written that is
                // that name.
                let mut start = 0;
                written.split(|&c| c == wide::BACKSLASH).find_map(|part| {
                    let here = start;
                    start += part.len() + 1;
                    wide::eq_ic(part, name).then_some(here)
                })
            };
            if let Some(i) = at {
                let i = lead + i;
                let mut out = e[..i].to_vec();
                out.extend(MASK.encode_utf16());
                out.extend_from_slice(&e[i + name.len()..]);
                return out;
            }
        }
        e.to_vec()
    }
}

/// A path as a JSON string with its `lossy`/`cut` flags set beside it in `o` (under `key`).
fn put_path(o: &mut J, key: &str, shown: (String, bool, bool)) {
    o.set(key, shown.0);
    if shown.1 {
        o.set("lossy", true);
    }
    if shown.2 {
        o.set("cut", true);
    }
}

// ---------- which ----------

/// `which`'s line.
struct Which {
    typed: OsString,
    command: crate::input::Command,
    context: Context,
    started: Option<i64>,
    shells: Vec<Shell>,
    details: bool,
    private: bool,
}

/// A resolution's note (the engine's sentence) as its code.
fn note_code(n: &str) -> &'static str {
    let table: [(&str, &str); 11] = [
        ("cmd stops reading PATH at", "cmd_stops_reading_path"),
        ("NoDefaultCurrentDirectoryInExePath is set", "no_current_folder"),
        ("Doskey macros are not read", "doskey_not_read"),
        ("PowerShell does not look in the current folder", "powershell_skips_current_folder"),
        ("Profile additions", "profiles_not_read"),
        ("The calling program's own folder comes first", "calling_folder_unknown"),
        ("Programs ignore PATHEXT", "programs_add_exe_only"),
        ("The Run box tries its own extensions", "run_box_own_extensions"),
        ("An elevated program's Run box skips HKCU App Paths", "elevated_run_box_skips_hkcu"),
        ("A path is not searched for", "path_not_searched"),
        ("The current folder is not known here", "current_folder_unknown"),
    ];
    table.iter().find(|(p, _)| n.starts_with(p)).map_or("other", |(_, c)| c)
}

/// A PATH entry's label (`env::labels`: "Machine PATH #4", "User PATH #2", "PATH #3 (not in the
/// registry now)") as its hive and index.
fn label_parts(source: &str) -> (Option<&'static str>, Option<usize>) {
    let num = |s: &str| s.split(|c: char| !c.is_ascii_digit()).next().and_then(|d| d.parse::<usize>().ok());
    if let Some(r) = source.strip_prefix("Machine PATH #") {
        (Some("machine"), num(r))
    } else if let Some(r) = source.strip_prefix("User PATH #") {
        (Some("user"), num(r))
    } else if let Some(r) = source.strip_prefix("PATH #") {
        (None, num(r))
    } else {
        (None, None)
    }
}

/// Where a row came from, as its code.
fn source_code(f: &Found) -> &'static str {
    match f {
        Found::Builtin => "builtin",
        Found::Ps(_) => "powershell",
        Found::AppPath(_) => "app_paths",
        Found::File { step, .. } => match step {
            Step::Builtin => "builtin",
            Step::PsTable => "powershell",
            Step::AppPaths => "app_paths",
            Step::CallerDir => "calling_program_folder",
            Step::CurrentDir => "current_folder",
            Step::System32 => "system32",
            Step::System16 => "windows_system",
            Step::Windows => "windows",
            Step::Path(_) => "path_entry",
            Step::Typed => "typed",
        },
        Found::NotChecked { source, .. } => match source.as_str() {
            "current folder" => "current_folder",
            "System32" => "system32",
            "Windows\\System" => "windows_system",
            "Windows folder" => "windows",
            "the calling program's folder" => "calling_program_folder",
            "the path typed" => "typed",
            _ => "path_entry",
        },
    }
}

/// Why a match is shadowed by the winner, as a code (the reasons of `resolve::shadow_words`).
fn why_code(winner: &Found, row: &Found) -> &'static str {
    match winner {
        Found::Builtin => "cmd_builtin_first",
        Found::Ps(_) => "powershell_command_first",
        Found::AppPath(_) => match row {
            Found::AppPath(_) => "hklm_before_hkcu",
            _ => "app_paths_first",
        },
        Found::File { path: wp, step: ws, rank: wr, .. } => match row {
            Found::File { path: rp, step: rs, rank: rr, .. } if ws == rs || wide::eq_ic(&wide::parent(wp), &wide::parent(rp)) => {
                if wr < rr {
                    "same_folder_order"
                } else {
                    "same_folder_again"
                }
            }
            Found::File { step: Step::Path(_), .. } if matches!(ws, Step::Path(_)) => "earlier_path_entry",
            Found::File { .. } => "searched_earlier",
            Found::AppPath(_) => "searched_before_app_paths",
            _ => "other",
        },
        Found::NotChecked { .. } => "other",
    }
}

fn alias_kind(a: &crate::alias::Alias) -> &'static str {
    match crate::alias::kind(a) {
        crate::alias::Kind::PythonStub => "python_stub",
        crate::alias::Kind::StorePython(_) => "store_python",
        crate::alias::Kind::PythonManager => "python_manager",
        crate::alias::Kind::Other => "other",
    }
}

fn kind_code(k: &crate::fileinfo::Kind) -> &'static str {
    use crate::fileinfo::Kind as K;
    match k {
        K::Program => "program",
        K::Batch => "batch",
        K::PsScript => "ps_script",
        K::Shortcut => "shortcut",
        K::Other => "other",
        K::Alias => "app_alias",
    }
}

/// A not-checked folder's reason (a place's word from `Look`, or the engine's words) as its code,
/// and Windows' words beside it when there are some.
fn reason_code(reason: &str) -> (&'static str, Option<String>) {
    match reason {
        "off_machine" => ("off_machine", None),
        "no_drive" => ("no_drive", None),
        "link" => ("link", None),
        "device" => ("device", None),
        "relative" => ("relative", None),
        "not_a_path" => ("not_a_path", None),
        "stream" => ("stream", None),
        "unknown_folder" => ("unknown_folder", None),
        "unreadable" => ("unreadable", None),
        r if r.starts_with("relative") => ("relative", None),
        r => ("unreadable", Some(crate::text::clean_max(r, 200))),
    }
}

/// The App Paths target as shown: a path when the file is there at that exact text (it is a path,
/// proved), else, since a value written by hand may hold a command line, only its shape
/// (`cli_mask`: a secret in arguments never shows).
fn app_path_shown(a: &AppPath, unjudged: bool, sh: &Shown) -> (String, bool, bool) {
    let plain = !a.missing && !unjudged && !a.target.contains(&wide::QUOTE);
    if plain {
        sh.entry(&a.target, false)
    } else {
        let (text, lossy, cut) = sh.entry(&a.target, false);
        let shown = if text.contains(' ') { crate::cli_mask::mask(&format!("\"{text}\""), cut).line } else { text };
        (shown, lossy, cut)
    }
}

/// The kind of a winner in the summary's words.
fn winner_words(r: &crate::resolve::Row, aliases: &HashMap<String, Result<crate::alias::Alias, String>>) -> String {
    match &r.found {
        Found::Builtin => "the cmd built-in".into(),
        Found::Ps(c) => format!("PowerShell's own {}", c.kind.to_lowercase()),
        Found::AppPath(a) => format!("an App Paths entry ({})", if a.hive == Hive::Machine { "HKLM" } else { "HKCU" }),
        Found::NotChecked { .. } => "a folder not looked in".into(),
        Found::File { path, source, step, .. } => {
            let what = match aliases.get(&wide::lossy(path).to_lowercase()) {
                Some(Ok(a)) => match crate::alias::kind(a) {
                    crate::alias::Kind::PythonStub => "the Microsoft Store's Python stub (an alias, not Python)".to_string(),
                    crate::alias::Kind::StorePython(v) => format!("the Store's Python {} (an alias)", crate::text::clean_max(&v, 12)),
                    crate::alias::Kind::PythonManager => "the Python install manager (an alias)".to_string(),
                    crate::alias::Kind::Other => "an App Execution Alias".to_string(),
                },
                _ => match crate::fileinfo::kind_of(path, false) {
                    crate::fileinfo::Kind::Program => "a program".to_string(),
                    crate::fileinfo::Kind::Batch => "a batch file".to_string(),
                    crate::fileinfo::Kind::PsScript => "a PowerShell script".to_string(),
                    crate::fileinfo::Kind::Shortcut => "a shortcut".to_string(),
                    _ => "a file".to_string(),
                },
            };
            format!("{what} from {}", source_words(step, source))
        }
    }
}

/// Where a file was found, in the summary's words (positions only, never a path).
fn source_words(step: &Step, source: &str) -> String {
    match step {
        Step::Path(i) => match label_parts(source) {
            (Some("machine"), Some(n)) => format!("Machine PATH entry {n}"),
            (Some("user"), Some(n)) => format!("User PATH entry {n}"),
            _ => format!("PATH entry {} (not in the registry now)", i + 1),
        },
        Step::CurrentDir => "the current folder".into(),
        Step::CallerDir => "the calling program's folder".into(),
        Step::System32 => "System32".into(),
        Step::System16 => "the Windows\\System folder".into(),
        Step::Windows => "the Windows folder".into(),
        Step::Typed => "the path typed".into(),
        _ => "its own table".into(),
    }
}

fn shell_title(s: Shell) -> &'static str {
    match s {
        Shell::Cmd => "cmd",
        Shell::Pwsh7 => "PowerShell 7",
        Shell::Ps51 => "Windows PowerShell 5.1",
        Shell::Program => "A program starting it",
        Shell::RunBox => "The Run box",
    }
}

/// Whether two winners run the same thing (the same file, App Paths target, built-in or command),
/// whatever step or extension found them.
fn same_winner(a: &Found, b: &Found) -> bool {
    match (a, b) {
        (Found::File { path: x, .. }, Found::File { path: y, .. }) => wide::eq_ic(x, y),
        (Found::AppPath(x), Found::AppPath(y)) => wide::eq_ic(&x.target, &y.target),
        _ => a == b,
    }
}

/// The first folder not looked in, in the summary's words.
fn first_unjudged(res: &Resolution) -> Option<String> {
    res.rows.iter().find_map(|r| match &r.found {
        Found::NotChecked { source, .. } => Some(match label_parts(source) {
            (Some("machine"), Some(n)) => format!("Machine PATH entry {n}"),
            (Some("user"), Some(n)) => format!("User PATH entry {n}"),
            (None, Some(n)) => format!("PATH entry {n}"),
            _ => match source.as_str() {
                "current folder" => "the current folder".to_string(),
                "the calling program's folder" => "the calling program's folder".to_string(),
                "the path typed" => "the path typed".to_string(),
                other => crate::text::clean_max(other, 40),
            },
        }),
        _ => None,
    })
}

/// The Python stub winning over a real Python later in User PATH (`App::fix_candidates` and
/// `real_python`, the window's rule, over a resolution): the entries to move, as stored.
fn suggested_fix(res: &Resolution, r: &Resolved) -> Option<(W, W)> {
    let wi = res.winner?;
    let Found::File { path: stub, .. } = &res.rows[wi].found else { return None };
    let is_stub = |p: &[u16]| matches!(r.aliases.get(&wide::lossy(p).to_lowercase()), Some(Ok(a)) if crate::alias::kind(a) == crate::alias::Kind::PythonStub);
    if !is_stub(stub) {
        return None;
    }
    let real = res.rows.iter().skip(wi + 1).find_map(|x| match &x.found {
        Found::File { path, .. } if wide::lossy(wide::file_name(path)).to_lowercase().starts_with("python") && !is_stub(path) => Some(path.clone()),
        _ => None,
    })?;
    let (apps, real_dir) = (wide::parent(stub), wide::parent(&real));
    let pos = |d: &W| r.user_entries.iter().position(|e| env::same(&e.expanded, d));
    match (pos(&apps), pos(&real_dir)) {
        (Some(a), Some(b)) if b > a => Some((r.user_entries[b].typed.clone(), r.user_entries[a].typed.clone())),
        _ => None,
    }
}

/// One row of a resolution as `which` lists it.
fn match_row(x: &crate::resolve::Row, winner: Option<&Found>, r: &Resolved, reader: &Reader, sh: &Shown, details: Option<&DetailsFn>) -> J {
    let mut o = obj! { "number" => x.number, "found" => match &x.found {
        Found::File { .. } => "file",
        Found::Builtin => "builtin",
        Found::Ps(_) => "powershell",
        Found::AppPath(_) => "app_path",
        Found::NotChecked { .. } => "not_checked",
    } };
    match &x.found {
        Found::File { path, step, source, typed, added, .. } => {
            let shown = guard::check_path(&wide::path(path), Path::new(""), &NoServers).map_or_else(|_| path.clone(), |c| wide::of_os(c.shown().as_os_str()));
            put_path(&mut o, "path", sh.entry(&shown, false));
            o.set("source", source_code(&x.found));
            match step {
                Step::Path(i) => {
                    let (hive, index) = label_parts(source);
                    o.set("entry", obj! { "hive" => hive, "index" => index, "position" => *i + 1 });
                }
                _ => o.set("entry", J::Null),
            }
            if let Some(t) = typed {
                o.set("entry_typed", sh.entry(t, false).0);
            }
            o.set("extension_added", added.as_ref().map(|e| wide::lossy(e)));
            let alias = r.aliases.get(&wide::lossy(path).to_lowercase());
            let kind = match alias {
                Some(Ok(_)) => crate::fileinfo::Kind::Alias,
                _ => crate::fileinfo::kind_of(path, false),
            };
            o.set("kind", kind_code(&kind));
            if let Some(Ok(a)) = alias {
                o.set("alias", obj! { "kind" => alias_kind(a), "package" => crate::alias::package_name(a), "target" => sh.entry(&a.target, false).0 });
            }
            if let Some(read) = details {
                let from = match alias {
                    Some(Ok(a)) => a.target.clone(),
                    _ => path.clone(),
                };
                o.set("details", details_json(&read(path, &from), sh));
            }
        }
        Found::Builtin => o.set("source", "builtin"),
        Found::Ps(c) => {
            o.set("source", "powershell");
            o.set("ps_kind", c.kind.to_lowercase());
            o.set("name", c.name.as_str());
            o.set("target", (!c.target.is_empty()).then(|| c.target.clone()));
        }
        Found::AppPath(a) => {
            let unjudged = reader.unjudged(&a.target);
            put_path(&mut o, "path", app_path_shown(a, unjudged, sh));
            o.set("source", "app_paths");
            o.set("hive", if a.hive == Hive::Machine { "machine" } else { "user" });
            o.set("missing", a.missing);
            o.set("judged", !unjudged);
            if details.is_some() {
                let extra = a.extra_path.as_ref().map(|p| env::entries(p)).unwrap_or_default();
                o.set("extra_path", a.extra_path.as_ref().map(|_| J::Arr(extra.iter().take(LIST_MAX).map(|e| J::from(sh.entry(e, false).0)).collect())));
                o.set("extra_path_total", a.extra_path.as_ref().map(|_| extra.len()));
            }
        }
        Found::NotChecked { dir, source, reason } => {
            put_path(&mut o, "path", sh.entry(dir, false));
            o.set("source", source_code(&x.found));
            if source_code(&x.found) == "path_entry" {
                let (hive, index) = label_parts(source);
                o.set("entry", obj! { "hive" => hive, "index" => index });
            }
            let (code, detail) = reason_code(reason);
            o.set("reason", code);
            o.set("detail", detail);
        }
    }
    let shadowed = x.shadow.is_some();
    o.set("shadowed_by", shadowed.then_some(1u32));
    o.set("why", winner.filter(|_| shadowed).map(|wf| why_code(wf, &x.found)));
    o
}

fn details_json(f: &FileFacts, sh: &Shown) -> J {
    let mut o = obj! { "read" => f.not_read.is_none(), "not_read" => f.not_read, "detail" => f.detail.clone(), "code" => f.code };
    if f.not_read.is_some() {
        return o;
    }
    let text = |s: &str| (!s.is_empty()).then(|| crate::text::clean_max(s, 120));
    o.set("arch", f.arch.clone());
    o.set("file_version", text(&f.file_version));
    o.set("product", text(&f.product));
    o.set("company", text(&f.company));
    o.set("size", f.size);
    o.set("modified", f.modified.and_then(filetime_ms).and_then(|ms| core::rfc3339(ms.div_euclid(1000))));
    o.set("signature", f.signature);
    o.set("signer", f.signer.clone());
    o.set("catalog", f.catalog);
    o.set("revocation_checked", f.revocation_checked);
    o.set("shim", f.shim.as_ref().map(|s| sh.entry(s, false).0));
    o.set("runs_through", f.runs_through.as_ref().map(|s| sh.mask(s)));
    o.set("changed", f.changed);
    o
}

/// `which`: the window's resolution for the context asked, every shell (or one), each match.
fn which(l: &Which, s: &Services) -> Result<J, Failure> {
    let reader = s.reader();
    let expand = |r: &[u16]| s.pc.expand(r);
    let sh = Shown::new(&s.accounts, l.private, &expand);
    let summary_cmd = crate::text::clean_max(&core::lossy_os(&l.typed).0, SUMMARY_CMD);
    let kind = match l.command {
        crate::input::Command::Name(_) => "name",
        crate::input::Command::Path(_) => "path",
    };
    // The context, read first: whose PATH, its current folder, and whether it could be read.
    let mut context = obj! { "kind" => match l.context { Context::New => "new", Context::Own => "self", Context::Pid(_) => "process" } };
    let (ctx, cwd, state): (Ctx, Option<W>, &'static str) = match l.context {
        Context::New => {
            let state = match reader.new_window() {
                Ok(_) => "read",
                Err(_) => "unreadable",
            };
            (Ctx::NewWindow, Some(reader.profile_dir()), state)
        }
        Context::Own => (Ctx::ThisApp, reader.own_cwd(), "read"),
        Context::Pid(pid) => {
            let list = reader.processes();
            let gone = |started: Option<i64>| {
                let f = if started.is_some() { Failure::new("changed", "That process id belongs to another process by now.") } else { Failure::new("not_found", "No process of yours has that process id now.") };
                f.with_value(OsStr::new(&pid.to_string()))
            };
            let Some(p) = list.procs.iter().find(|p| p.pid == pid).cloned() else { return Err(gone(None)) };
            context.set("pid", pid);
            // Whether it may be read comes first: of a process it may not read, nothing but that
            // (no name, no start time, not even whether --started matched).
            let allowed = if p.ours == Some(false) { Err("other_user") } else { (s.may_read)(pid) };
            let state = match allowed {
                Err("exited") => return Err(gone(l.started)),
                Err(why) => why,
                Ok(()) => {
                    if let Some(want) = l.started
                        && filetime_ms(p.start) != Some(want)
                    {
                        return Err(gone(Some(want)));
                    }
                    context.set("started", started_text(p.start));
                    context.set("name", core::lossy(&p.name).0);
                    match reader.process_env(pid, p.start) {
                        Ok(_) => "read",
                        Err(why) if why == "exited" => return Err(gone(l.started)),
                        Err(why) => CONTEXT_STATE_VALUES.iter().copied().find(|w| *w == why).unwrap_or("unreadable"),
                    }
                }
            };
            let cwd = if state == "read" { reader.process_env(pid, p.start).ok().and_then(|e| e.cwd) } else { None };
            let image = reader.process_image(pid);
            (Ctx::Process { pid, start: p.start, name: p.name.clone(), image }, cwd, state)
        }
    };
    // A typed path goes through the path rule before anything looks at it (F13).
    if let crate::input::Command::Path(typed) = &l.command
        && let Err(r) = guard::check_path(&wide::path(typed), &cwd.as_ref().map(|c| wide::path(c)).unwrap_or_default(), s)
    {
        return Err(core::path_refusal(&APP, "command", Path::new(&l.typed), r));
    }
    // Your own folders are exact (new: your profile folder; self: this command line's).
    let own_cwd = !matches!(l.context, Context::Pid(_));
    context.set("cwd", cwd.as_ref().map(|c| sh.entry(c, own_cwd).0));
    context.set("state", state);
    let mut stale_counts = J::Null;
    if state != "read" {
        context.set("stale", J::Null);
        let summary = match state {
            "other_user" => format!("{summary_cmd}: that process runs as another account, so its PATH was not read and nothing was resolved."),
            "needs_admin" => format!("{summary_cmd}: that process runs with higher rights than this command line, so its PATH was not read and nothing was resolved."),
            "not_readable" => format!("{summary_cmd}: that process could not be read, so its PATH was not read and nothing was resolved."),
            _ => format!("{summary_cmd}: the PATH of that context could not be read, so nothing was resolved."),
        };
        return Ok(J::result(
            summary,
            vec![("command", J::from(core::lossy_os(&l.typed).0)), ("kind", J::from(kind)), ("context", context), ("pathext", J::Arr(Vec::new())), ("pathext_total", J::from(0u32)), ("shells", J::Arr(Vec::new())), ("suggested_fix", J::Null), ("withheld", core::withheld(l.private, &["other_profile_names"]))],
        ));
    }
    if l.context == Context::Own
        && let Ok(fresh) = reader.new_window()
    {
        let fresh = fresh.get("PATH").map(|p| env::entries(p)).unwrap_or_default();
        let own = reader.own_env();
        let v = crate::stale::compare(own.get("PATH").map(|p| p.as_slice()), &fresh);
        if v.stale() {
            let (m, x) = v.counts();
            stale_counts = obj! { "missing" => m, "extra" => x };
        }
    }
    context.set("stale", stale_counts);
    let resolved = controller::resolve_job(&*reader, l.command.clone(), ctx, None, s.now_s());
    let details: Option<&DetailsFn> = if l.details { Some(&*s.details) } else { None };
    let mut shells = Vec::new();
    let mut said: Vec<String> = Vec::new();
    let mut last: Option<(Found, usize)> = None;
    for shell in &l.shells {
        let res = &resolved.per[shell.index()];
        let winner = res.winner_row().map(|w| &w.found);
        let mut rows: Vec<J> = res.rows.iter().map(|x| match_row(x, winner, &resolved, &reader, &sh, details)).collect();
        let total = rows.len();
        rows.truncate(ROWS_MAX);
        let mut notes: Vec<&str> = res.notes.iter().map(|n| note_code(n)).collect();
        if resolved.pathext_note.is_some() {
            notes.push("pathext_not_set");
        }
        notes.dedup();
        let not_looked = res.rows.iter().filter(|r| matches!(r.found, Found::NotChecked { .. })).count();
        shells.push(obj! {
            "shell" => shell_word(*shell),
            "winner" => res.winner_row().map(|r| r.number),
            "judged" => if res.uncertain { "partial" } else { "complete" },
            "not_looked_in" => not_looked,
            "matches" => J::Arr(rows),
            "matches_total" => total,
            "more" => total > ROWS_MAX,
            "notes" => J::Arr(notes.into_iter().map(J::from).collect()),
        });
        // The summary: kinds and positions only.
        let title = shell_title(*shell);
        let mut part = match res.winner_row() {
            Some(wr) if last.as_ref().is_some_and(|(f, n)| same_winner(f, &wr.found) && *n == res.matches()) => format!("{title}: the same."),
            Some(wr) => format!("{title} runs {} (1 of {}).", winner_words(wr, &resolved.aliases), res.matches()),
            None => format!("{title} finds nothing by that name."),
        };
        if res.uncertain
            && let Some(at) = first_unjudged(res)
        {
            part.pop();
            part.push_str(&format!(", judged only up to {at}, which was not looked in (its reason says why)."));
        }
        said.push(part);
        last = res.winner_row().map(|wr| (wr.found.clone(), res.matches()));
    }
    let pathext: Vec<W> = match &ctx_env(&reader, l.context, &resolved) {
        Some(p) => crate::resolve::pathext_list(p),
        None => crate::resolve::pathext_list(&w(".COM;.EXE;.BAT;.CMD")),
    };
    let pathext_total = pathext.len();
    let pathext: Vec<J> = pathext.iter().take(LIST_MAX).map(|x| J::from(wide::lossy(x))).collect();
    let fix = l.shells.contains(&Shell::Cmd).then(|| suggested_fix(&resolved.per[Shell::Cmd.index()], &resolved)).flatten();
    let summary = format!("{summary_cmd}: {}", said.join(" "));
    Ok(J::result(
        summary,
        vec![
            ("command", J::from(core::lossy_os(&l.typed).0)),
            ("kind", J::from(kind)),
            ("context", context),
            ("pathext", J::Arr(pathext)),
            ("pathext_total", J::from(pathext_total)),
            ("shells", J::Arr(shells)),
            ("suggested_fix", fix.map_or(J::Null, |(mv, before)| obj! { "move" => sh.entry(&mv, true).0, "before" => sh.entry(&before, true).0 })),
            ("withheld", core::withheld(l.private, &["other_profile_names"])),
        ],
    ))
}

/// The PATHEXT value of the context `which` judged (cut to its PATH facts already).
fn ctx_env(reader: &Reader, c: Context, _r: &Resolved) -> Option<W> {
    let env = match c {
        Context::New => reader.new_window().ok()?,
        Context::Own => reader.own_env(),
        Context::Pid(pid) => {
            let p = reader.processes().procs.into_iter().find(|p| p.pid == pid)?;
            reader.process_env(pid, p.start).ok()?.env
        }
    };
    env.get("PATHEXT").cloned()
}

// ---------- path ----------

fn level_word(l: i32) -> &'static str {
    match l {
        health::DANGER => "danger",
        health::WARN => "warn",
        health::INFO => "info",
        health::UNKNOWN => "unknown",
        _ => "ok",
    }
}

use crate::health;

/// A finding of `health::judge` (the engine's sentence) as its code: by the fixed parts of each
/// sentence in health.rs (the tests hold every sentence there to a code that is not `other`).
pub fn finding_code(t: &str) -> &'static str {
    let has = |s: &str| t.contains(s);
    if has("An empty entry") {
        "empty"
    } else if has("A relative entry") {
        "relative"
    } else if has("PATH is REG_SZ and holds %") {
        "reg_sz_with_percent"
    } else if has("Windows does not expand a REG_SZ value") {
        "reg_sz_variable"
    } else if has("is not defined when Windows builds the environment") {
        "undefined_variable"
    } else if has("cmd reads this as part of") {
        "cmd_reads_as_part_of_another"
    } else if has("as one folder") {
        "cmd_joins_entries"
    } else if has("Quoted: cmd drops the quotes") {
        "quoted"
    } else if has("Only quotes: cmd stops reading PATH here and does not search") {
        "cmd_stops_here"
    } else if has("Only quotes: cmd stops reading PATH here") {
        "quotes_only"
    } else if has("Leading spaces") {
        "leading_spaces"
    } else if has("Trailing spaces") {
        "trailing_spaces"
    } else if has(" repeats #") {
        "duplicate"
    } else if has("is the same folder as #") {
        "same_folder"
    } else if has("can create this folder") {
        "missing_creatable"
    } else if has("Dead: the folder is not there") {
        "missing"
    } else if has("Dead: the drive") {
        "no_drive"
    } else if has("A file, not a folder") {
        "not_a_folder"
    } else if t.starts_with("Unknown:") {
        "unknown"
    } else if has("You can write here without admin rights") {
        "writable_by_you"
    } else if has("On a network share") {
        "network_share"
    } else if has("On a mapped drive") {
        "mapped_drive"
    } else if has("On a removable drive") {
        "removable_drive"
    } else if has("Machine PATH is not there at all") {
        "machine_path_missing"
    } else if has("could not be read:") {
        "unreadable"
    } else if has("has registry type") {
        "odd_type"
    } else if has("setx cuts at") {
        "setx_length"
    } else if t.starts_with("The merged PATH is") && has("over the limit") {
        "merged_too_long"
    } else if t.starts_with("The merged PATH is") {
        "merged_long"
    } else if has("over the limit of") {
        "too_long"
    } else if has("some installers and older tools cut long values") {
        "long"
    } else if has("PATH starts with") {
        "cmd_stops_at_start"
    } else if has("System32 is not in Machine PATH") {
        "no_system32"
    } else if has("is not in PATHEXT") {
        if has(".COM") { "pathext_lacks_com" } else { "pathext_lacks_exe" }
    } else if has("PATHEXT is not there") {
        "pathext_missing"
    } else if has("setx PATH %PATH%") {
        "setx_copy"
    } else if has("Windows built PATH differently") {
        "built_differs"
    } else {
        "other"
    }
}

/// The hive a general finding is about, by its first word.
fn finding_hive(t: &str) -> Option<&'static str> {
    if t.starts_with("Machine PATH") {
        Some("machine")
    } else if t.starts_with("User PATH") {
        Some("user")
    } else {
        None
    }
}

fn hive_word(h: Hive) -> &'static str {
    match h {
        Hive::Machine => "machine",
        Hive::User => "user",
    }
}

/// A registry value as `path` gives it.
fn value_json(r: &Read, exact: bool, sh: &Shown, holds_more: bool) -> J {
    match r {
        Read::Value(v) => {
            let mut o = obj! { "state" => "value", "type" => v.kind.word(), "length" => v.raw.len() };
            let shown = sh.value(&v.raw, exact);
            o.set("value", shown.0);
            if shown.1 {
                o.set("lossy", true);
            }
            if shown.2 {
                o.set("cut", true);
            }
            o.set("hides_text", holds_more);
            o
        }
        Read::Missing => obj! { "state" => "missing", "type" => J::Null, "length" => J::Null, "value" => J::Null },
        Read::Error(why) => obj! { "state" => "unreadable", "type" => J::Null, "length" => J::Null, "value" => J::Null, "detail" => crate::text::clean_max(why, 200) },
    }
}

/// What one entry is, from its place and its facts.
fn entry_state(e: &health::Entry, judged: Result<(), &'static str>, facts: Option<&Facts>) -> &'static str {
    if e.empty() {
        return "empty";
    }
    if env::unexpanded(&e.expanded).is_some() {
        return "unexpanded";
    }
    match judged {
        Ok(()) => match facts.map(|f| &f.state) {
            Some(State::Folder) => "exists",
            Some(State::Dead) => "missing",
            Some(State::NoDrive) => "no_drive",
            Some(State::IsFile) => "not_a_folder",
            Some(State::NotLooked) => "relative",
            Some(State::Unknown(_)) | None => "unknown",
        },
        Err(w) => ENTRY_STATE_VALUES.iter().copied().find(|s| *s == w).unwrap_or("unknown"),
    }
}

/// `path`: both hives as stored, every entry judged as the PATH tab judges it, PATHEXT, and the
/// PATH a program started now gets.
fn path_cmd(private: bool, call: &Call, s: &Services) -> J {
    let reader = s.reader();
    let expand = |r: &[u16]| s.pc.expand(r);
    let sh = Shown::new(&s.accounts, private, &expand);
    let pr = controller::path_read_job(&*reader, s.now_s());
    let sys: Arc<dyn System> = reader.clone();
    let facts = controller::facts_job(&sys, &pr.entries);
    let (s32, _, _) = reader.system_dirs();
    let rows: Vec<(health::Entry, Option<Facts>)> = pr.entries.iter().cloned().zip(facts).collect();
    let report = health::judge(health::Input { machine: &pr.machine, user: &pr.user, pathext_machine: &pr.pathext_machine, pathext_user: &pr.pathext_user, rows, built: pr.built.clone(), system32: s32 });
    let mut not_looked = 0usize;
    let mut items = Vec::new();
    for (i, row) in report.rows.iter().enumerate() {
        let e = &row.entry;
        let exact = e.hive == Hive::User;
        let judged = if e.empty() { Ok(()) } else { reader.judge.check(&e.expanded).map(|_| ()) };
        let state = entry_state(e, judged, row.facts.as_ref());
        if matches!(state, "off_machine" | "link" | "device" | "not_a_path" | "stream" | "unknown_folder") {
            not_looked += 1;
        }
        let mut o = obj! { "hive" => hive_word(e.hive), "index" => e.index };
        let typed = sh.entry(&e.typed, exact);
        o.set("typed", typed.0);
        o.set("expanded", (e.expanded != e.typed).then(|| sh.entry(&e.expanded, exact).0));
        o.set("state", state);
        o.set("level", level_word(row.level()));
        let mut findings: Vec<J> = row.findings.iter().map(|f| obj! { "level" => level_word(f.level), "code" => finding_code(&f.text) }).collect();
        if matches!(state, "off_machine" | "link" | "device" | "not_a_path" | "stream" | "unknown_folder") {
            findings.push(obj! { "level" => "warn", "code" => state });
        }
        o.set("findings", J::Arr(findings));
        let earlier = report.rows[..i].iter().find(|x| !x.entry.empty() && !e.empty() && env::same(&x.entry.expanded, &e.expanded));
        o.set("duplicate_of", earlier.map_or(J::Null, |x| obj! { "hive" => hive_word(x.entry.hive), "index" => x.entry.index }));
        let id = row.facts.as_ref().and_then(|f| f.id);
        let same = if earlier.is_none() { id.and_then(|id| report.rows[..i].iter().find(|x| !x.entry.empty() && x.facts.as_ref().and_then(|f| f.id) == Some(id))) } else { None };
        o.set("same_folder_as", same.map_or(J::Null, |x| obj! { "hive" => hive_word(x.entry.hive), "index" => x.entry.index }));
        if typed.2 {
            o.set("cut", true);
        }
        if typed.1 {
            o.set("lossy", true);
        }
        items.push(o);
    }
    let pathext_used = pr.pathext_user.value().or(pr.pathext_machine.value()).map(|v| crate::resolve::pathext_list(&v.raw)).unwrap_or_default();
    let (used, used_total, used_cut) = {
        let limit = call.parsed().number("--limit").unwrap_or(PATH_LIMIT) as usize;
        core::cap_list(pathext_used.iter().map(|e| J::from(wide::lossy(e))).collect::<Vec<J>>(), limit)
    };
    let hidden = |h: Hive| pr.hidden.contains(&h);
    let (m, u) = (report.rows.iter().filter(|r| r.entry.hive == Hive::Machine && !r.entry.empty()).count(), report.rows.iter().filter(|r| r.entry.hive == Hive::User && !r.entry.empty()).count());
    let built = pr.built.as_ref().map(|b| (env::entries(b).len(), b.len()));
    let mut summary = format!("Machine PATH has {}, User PATH {}", crate::text::count(m, "entry", "entries"), u);
    match built {
        Some((n, len)) => summary.push_str(&format!("; a program started now gets {} ({len} of 32767 characters).", crate::text::count(n, "entry", "entries"))),
        None => summary.push_str("; the PATH a program started now gets could not be built."),
    }
    summary.push_str(&format!(" {}, {}.", crate::text::count(report.dangers, "danger", "dangers"), crate::text::count(report.warnings, "warning", "warnings")));
    if not_looked > 0 {
        summary.push_str(&format!(" {} on another machine, behind a link or a device path not looked at.", crate::text::count(not_looked, "entry", "entries")));
    }
    let general: Vec<J> = report.general.iter().map(|f| obj! { "level" => level_word(f.level), "code" => finding_code(&f.text), "hive" => finding_hive(&f.text) }).collect();
    let mut result = J::result(
        summary,
        vec![
            ("machine", value_json(&pr.machine, false, &sh, hidden(Hive::Machine))),
            ("user", value_json(&pr.user, true, &sh, hidden(Hive::User))),
            (
                "pathext",
                obj! {
                    "machine" => value_json(&pr.pathext_machine, false, &sh, false),
                    "user" => value_json(&pr.pathext_user, true, &sh, false),
                    "used" => J::Arr(used),
                    "used_total" => used_total,
                },
            ),
            ("built", built.map_or(J::Null, |(n, len)| obj! { "entries" => n, "length" => len })),
            ("built_error", pr.built_error.as_ref().map(|e| crate::text::clean_max(e, 200)).into()),
        ],
    );
    core::put_list(&mut result, call.parsed(), "entries", items);
    if used_cut {
        result.set("more", true);
    }
    result.set("general", J::Arr(general));
    result.set("counts", obj! { "dangers" => report.dangers, "warnings" => report.warnings, "not_looked_at" => not_looked });
    result.set("withheld", core::withheld(private, &["other_profile_names"]));
    result
}

// ---------- stale ----------

fn verdict_word(v: &Verdict) -> &'static str {
    match v {
        Verdict::Current => "current",
        Verdict::Stale { .. } => "stale",
        Verdict::Own { .. } => "own",
        Verdict::NoPath => "no_path",
        Verdict::Unknown(_) => "unknown",
        Verdict::NotCompared(_) => "not_compared",
    }
}

fn problem_code(p: &str) -> &'static str {
    if p.contains(crate::stale::NO_FRESH) {
        "no_fresh_path"
    } else if p.contains("whose each process is") {
        "owner_unknown"
    } else if p.contains("did not list the processes") {
        "no_process_list"
    } else {
        "other"
    }
}

/// A list of entries as an item gives it: the first `LIST_MAX`, the count beside.
fn entry_list(o: &mut J, key: &str, list: &[W], sh: &Shown) {
    o.set(key, J::Arr(list.iter().take(LIST_MAX).map(|e| J::from(sh.entry(e, false).0)).collect()));
    o.set(&format!("{key}_total"), list.len());
}

/// `stale`: every process of this account against the PATH a program started now gets.
fn stale_cmd(private: bool, call: &Call, s: &Services) -> J {
    let reader = s.reader();
    let expand = |r: &[u16]| s.pc.expand(r);
    let sh = Shown::new(&s.accounts, private, &expand);
    let read = controller::procs_job(&*reader);
    let problems: Vec<&str> = read.problems.iter().map(|p| problem_code(p)).collect();
    let compared = !problems.contains(&"no_fresh_path");
    let mut rows: Vec<&controller::ProcRow> = read.rows.iter().collect();
    rows.sort_by_key(|p| {
        let rank = match p.verdict {
            Verdict::Stale { .. } => 0,
            Verdict::Unknown(_) | Verdict::NotCompared(_) => 1,
            Verdict::NoPath => 2,
            _ => 3,
        };
        (rank, wide::sort_key(&p.info.name), p.info.pid)
    });
    let items: Vec<J> = rows
        .iter()
        .map(|p| {
            let mut o = obj! { "pid" => p.info.pid, "started" => started_text(p.info.start), "name" => core::lossy(&p.info.name).0 };
            o.set("image", p.image.as_ref().map(|i| sh.entry(i, false).0));
            o.set("verdict", verdict_word(&p.verdict));
            o.set("why", if let Verdict::Unknown(why) = &p.verdict { Some(env_word(why)) } else { None });
            match &p.verdict {
                Verdict::Stale { missing, extra, reordered } => {
                    entry_list(&mut o, "missing", missing, &sh);
                    entry_list(&mut o, "extra", extra, &sh);
                    o.set("reordered", *reordered);
                }
                Verdict::Own { extra } => {
                    entry_list(&mut o, "missing", &[], &sh);
                    entry_list(&mut o, "extra", extra, &sh);
                    o.set("reordered", false);
                }
                _ => {}
            }
            if private {
                o.set("cwd", p.cwd.as_ref().map(|c| sh.entry(c, false).0));
            }
            o
        })
        .collect();
    let procs: Vec<crate::stale::Proc> = read.rows.iter().map(|p| crate::stale::Proc { pid: p.info.pid, ppid: p.info.ppid, start: p.info.start, name: p.info.name.clone(), image: p.image.clone().unwrap_or_default(), verdict: p.verdict.clone() }).collect();
    let lines = crate::stale::restart_lines(&procs);
    let restart: Vec<J> = lines.iter().take(LIST_MAX).map(|l| obj! { "name" => l.name.as_str(), "image" => sh.entry(&l.image, false).0, "count" => l.count }).collect();
    let n_stale = read.rows.iter().filter(|p| p.verdict.stale()).count();
    let n_unknown = read.rows.iter().filter(|p| matches!(p.verdict, Verdict::Unknown(_))).count();
    let mut summary = if compared {
        format!("{} of {} of your running programs have a stale PATH", n_stale, read.rows.len())
    } else {
        format!("Nothing was compared: the PATH a program started now gets could not be read ({} of your processes read)", read.rows.len())
    };
    if compared && n_stale > 0 {
        summary.push_str(&format!(" ({} to restart)", crate::text::count(lines.len(), "program", "programs")));
    }
    summary.push('.');
    if n_unknown > 0 {
        summary.push_str(&format!(" {} could not be read.", crate::text::count(n_unknown, "process", "processes")));
    }
    let mut result = J::result(summary, vec![("compared", J::from(compared)), ("problems", J::Arr(problems.into_iter().map(J::from).collect()))]);
    core::put_list(&mut result, call.parsed(), "processes", items);
    result.set("restart", J::Arr(restart));
    result.set("restart_total", lines.len());
    let mut withheld = vec!["other_profile_names"];
    withheld.push("cwd");
    result.set("withheld", core::withheld(private, &withheld));
    result
}

// ---------- history ----------

/// A journal value as `history --values` gives it.
fn journal_value(v: Option<&crate::journal::Value>, exact: bool, sh: &Shown) -> J {
    match v {
        None => J::Null,
        Some(v) => {
            let raw = v.exact();
            let (text, lossy, cut) = sh.value(&raw, exact);
            let mut o = obj! { "type" => env::Kind::from_code(v.kind).word(), "value" => text };
            if lossy {
                o.set("lossy", true);
            }
            if cut {
                o.set("cut", true);
            }
            o
        }
    }
}

/// `history`: journal.json read only (the path rule, the capped reader, a parse that changes
/// nothing), this PC's and account's entries newest first. A file that cannot be read as a
/// journal is said to be so (`usable: false`), never set aside or repaired (F16).
fn history_cmd(values: bool, private: bool, call: &Call, s: &Services) -> J {
    let reader = s.reader();
    let expand = |r: &[u16]| s.pc.expand(r);
    let sh = Shown::new(&s.accounts, private, &expand);
    let file = s.paths.local_data.join("journal.json");
    let withheld = core::withheld(private, &["other_profile_names"]);
    let unusable = |state: &str, detail: Option<String>| {
        let mut r = J::result("VibePath's journal could not be read as one; it was left exactly as it is.", vec![("file", J::from(true)), ("usable", J::from(false)), ("state", J::from(state)), ("detail", detail.into())]);
        core::put_list(&mut r, call.parsed(), "entries", Vec::new());
        r.set("withheld", withheld.clone());
        r
    };
    let bytes = match guard::check_path(&file, &s.cwd, s) {
        Err(r) => return unusable("unreadable", Some(r.word().to_string())),
        Ok(c) => match guard::read_capped(&c, HISTORY_CAP) {
            Ok(b) => b,
            Err(guard::ReadRefusal::Missing) => {
                let mut r = J::result("VibePath has made no PATH change on this PC for this account yet.", vec![("file", J::from(false)), ("usable", J::from(true))]);
                core::put_list(&mut r, call.parsed(), "entries", Vec::new());
                r.set("withheld", withheld);
                return r;
            }
            Err(e) => {
                let detail = if let guard::ReadRefusal::Io(io) = &e { Some(core::os_words(io)) } else { None };
                let state = match e.word() {
                    "io" => "unreadable",
                    w => JOURNAL_STATE_VALUES.iter().copied().find(|x| *x == w).unwrap_or("unreadable"),
                };
                return unusable(state, detail);
            }
        },
    };
    let Ok(doc) = serde_json::from_slice::<serde_json::Value>(&bytes) else { return unusable("damaged", None) };
    let Some(pcs) = doc.get("pcs").and_then(|p| p.as_object()) else { return unusable("damaged", None) };
    let key = crate::journal::key(&reader.machine_guid(), &reader.user_sid());
    let raw: Vec<serde_json::Value> = match pcs.get(&key) {
        None => Vec::new(),
        Some(serde_json::Value::Array(a)) => a.clone(),
        Some(_) => return unusable("damaged", None),
    };
    let now = [(Hive::Machine, reader.read(Hive::Machine, "Path")), (Hive::User, reader.read(Hive::User, "Path"))];
    let mut entries: Vec<(u64, J)> = Vec::new();
    for v in raw {
        let id = v.get("id").and_then(|x| x.as_u64());
        let parsed = serde_json::from_value::<crate::journal::Entry>(v).ok().filter(|e| e.hive().is_some() && ENTRY_KIND_VALUES.contains(&e.state.as_str()));
        let Some(e) = parsed else {
            entries.push((id.unwrap_or(0), obj! { "id" => id, "usable" => false }));
            continue;
        };
        let hive = e.hive().unwrap_or(Hive::User);
        let exact = hive == Hive::User;
        let mut o = obj! { "id" => e.id, "at" => core::rfc3339(e.at), "hive" => hive_word(hive), "state" => e.state.as_str(), "usable" => true };
        let old = e.before.as_ref().map(|b| wide::split_semi(&b.exact())).unwrap_or_default();
        let new = e.after.as_ref().map(|a| wide::split_semi(&a.exact())).unwrap_or_default();
        if old.len() <= DIFF_MAX && new.len() <= DIFF_MAX {
            let d = crate::editor::diff(&old, &new);
            let of = |m: crate::editor::Mark| -> Vec<W> { d.iter().filter(|l| l.mark == m).map(|l| l.text.clone()).collect() };
            let (added, removed, moved) = (of(crate::editor::Mark::Added), of(crate::editor::Mark::Removed), of(crate::editor::Mark::Moved));
            o.set("change", obj! { "added" => added.len(), "removed" => removed.len(), "moved" => moved.len() });
            entry_list(&mut o, "added", &added, &sh.with_private(sh.private || exact));
            entry_list(&mut o, "removed", &removed, &sh.with_private(sh.private || exact));
        } else {
            o.set("change", J::Null);
        }
        o.set("undoes", e.undoes);
        let settled = now.iter().find(|(h, _)| *h == hive).and_then(|(_, r)| match r {
            Read::Value(v) if e.after.as_ref().is_some_and(|a| a.equals(v)) => Some("after"),
            Read::Value(v) if e.before.as_ref().is_some_and(|b| b.equals(v)) => Some("before"),
            Read::Value(_) => Some("neither"),
            Read::Missing if e.after.is_none() => Some("after"),
            Read::Missing if e.before.is_none() => Some("before"),
            Read::Missing => Some("neither"),
            Read::Error(_) => None,
        });
        o.set("settled_as", settled);
        if values {
            o.set("before", journal_value(e.before.as_ref(), exact, &sh));
            o.set("after", journal_value(e.after.as_ref(), exact, &sh));
        }
        entries.push((e.id, o));
    }
    entries.sort_by_key(|(id, _)| std::cmp::Reverse(*id));
    let unusable_n = entries.iter().filter(|(_, j)| j.get("usable") == Some(&J::Bool(false))).count();
    let n = entries.len() - unusable_n;
    let mut summary = match n {
        0 if unusable_n == 0 => "VibePath has made no PATH change on this PC for this account yet.".to_string(),
        0 => "No PATH change in VibePath's journal for this PC and account could be read.".to_string(),
        n => format!("{} made with VibePath on this PC for this account, newest first.", crate::text::count(n, "PATH change", "PATH changes")),
    };
    if unusable_n > 0 {
        summary.push_str(&format!(" {} could not be read.", crate::text::count(unusable_n, "entry", "entries")));
    }
    let mut result = J::result(summary, vec![("file", J::from(true)), ("usable", J::from(true))]);
    core::put_list(&mut result, call.parsed(), "entries", entries.into_iter().map(|(_, j)| j).collect());
    result.set("withheld", withheld);
    result
}

// ---------- broadcast ----------

/// `f` on a thread of its own, waited for at most `wait`; None past it (the thread is left to end
/// by itself: the process ends once the document is out).
fn within<T: Send + 'static>(wait: Duration, f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(wait).ok()
}

/// The folder of the command line's own state (broadcast's stamp): `companion` in VibePath's own
/// data folder, held through the guard's own-folder walk (C-Path-1): from the drive down, a
/// junction above the data folder judged by its target, no link of any kind from the data folder
/// down, the missing folders made one at a time by the handle of the one above, and the last one
/// held so it cannot be swapped while the stamp is read and written.
fn stamp_folder(s: &Services) -> Result<guard::OwnFolder, Failure> {
    guard::own_folder(&s.paths.local_data, &["companion"], true).map_err(|r| {
        let detail = match r.os_error() {
            Some(code) => crate::host::code_words(code),
            None => r.word().to_string(),
        };
        Failure::refused("VibePath's own data folder could not be used for the broadcast's cool-down, so nothing was sent.", "stamp_place").with_path(&s.paths.local_data.join("companion")).with_detail(detail)
    })
}

/// `broadcast`: the cool-down first (a stamp, read and written under a lock held for the whole
/// step, all by the held folder's handle: C-Path-2, C-Path-3), then `WM_SETTINGCHANGE`
/// "Environment" to every window, timed and bounded, then whether Explorer took the new PATH
/// (asked 2 s later).
fn broadcast_cmd(s: &Services) -> Outcome<J> {
    let dir = match stamp_folder(s) {
        Ok(d) => d,
        Err(f) => return Outcome::fail(f),
    };
    let kept = "The broadcast's cool-down could not be kept, so nothing was sent.";
    // The lock: made or opened as itself by the folder's handle (a link or a hard link there is
    // refused, never followed), then held with no sharing and gone when closed (a killed command
    // frees it); its delete is of the lock file itself.
    let _lock = match dir.lock("broadcast.lock") {
        Ok(l) => l,
        Err(guard::AtError::Busy) => return Outcome::fail(Failure::new("busy", "Another broadcast is being sent right now.").with_state("busy_stamp")),
        Err(guard::AtError::Io(e)) => return Outcome::fail(Failure::new("io", kept).with_detail(core::os_words(&e))),
        Err(e) => return Outcome::fail(Failure::refused(kept, "stamp_place").with_detail(e.word())),
    };
    let now = (s.now_ms)();
    let last = match dir.read_capped("broadcast.stamp", STAMP_CAP) {
        Ok(b) => std::str::from_utf8(&b).ok().and_then(|t| t.trim().parse::<i64>().ok()),
        Err(guard::ReadRefusal::Missing) => None,
        // A stamp that is no plain file of ours (a link, a device): not used, not trusted.
        Err(guard::ReadRefusal::Io(e)) => return Outcome::fail(Failure::new("io", "The broadcast's cool-down could not be read, so nothing was sent.").with_detail(core::os_words(&e))),
        Err(r) => return Outcome::fail(Failure::refused(kept, "stamp_place").with_detail(r.word())),
    };
    // A stamp from the future (a clock set back) does not hold the step back for ever.
    if let Some(t) = last.filter(|t| *t <= now)
        && now - t < COOLDOWN_MS as i64
    {
        let left = COOLDOWN_MS as i64 - (now - t);
        return Outcome::fail(Failure::refused("A broadcast was sent less than 30 seconds ago; it can be sent again once that time is up.", "cooling_down").with_items(vec![J::from(left)]));
    }
    // The stamp first: a caller killed while the message goes out is still held to the cool-down.
    // Written whole through the held folder (a temporary file renamed over the name: a link there
    // loses its name, its target is never written).
    if let Err(e) = dir.write("broadcast.stamp", now.to_string().as_bytes(), true) {
        let detail = match e {
            guard::AtError::Io(io) => core::os_words(&io),
            other => other.word().to_string(),
        };
        return Outcome::fail(Failure::new("io", "The broadcast's cool-down could not be written, so nothing was sent.").with_detail(detail));
    }
    let reader = s.reader();
    let sender = reader.clone();
    let t0 = std::time::Instant::now();
    let sent = within(BROADCAST_WAIT, move || sender.broadcast());
    let elapsed = t0.elapsed().as_millis() as u64;
    let next_at = core::rfc3339((now + COOLDOWN_MS as i64).div_euclid(1000));
    match sent {
        Some(true) => {
            (s.pause)(EXPLORER_PAUSE_MS);
            let explorer = controller::explorer_has_new_path(&*reader);
            let said = match explorer {
                Some(true) => " Explorer has the new PATH now.",
                Some(false) => " An Explorer of yours still has the old PATH.",
                None => " No Explorer of yours could be read.",
            };
            Outcome::ok(J::result(
                format!("The message that the environment changed went to every window ({elapsed} ms).{said}"),
                vec![
                    ("sent", J::from(true)),
                    ("finished", J::from(true)),
                    ("elapsed_ms", J::from(elapsed)),
                    ("timeout_per_window_ms", J::from(PER_WINDOW_MS)),
                    ("explorer_has_new_path", J::from(explorer)),
                    ("cooldown_ms", J::from(COOLDOWN_MS)),
                    ("next_at", J::from(next_at)),
                ],
            ))
        }
        Some(false) => Outcome::fail(Failure::new("io", "Windows did not send the message.")),
        None => Outcome {
            result: Some(J::result(
                "The message went out, but not every window had answered within 60 seconds.",
                vec![
                    ("sent", J::from(true)),
                    ("finished", J::from(false)),
                    ("elapsed_ms", J::from(elapsed)),
                    ("timeout_per_window_ms", J::from(PER_WINDOW_MS)),
                    ("explorer_has_new_path", J::Null),
                    ("cooldown_ms", J::from(COOLDOWN_MS)),
                    ("next_at", J::from(next_at)),
                ],
            )),
            error: Some(Failure::new("partial", "The message went out, but not every window had answered within 60 seconds.")),
        },
    }
}
