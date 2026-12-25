//! The command line, for scripts and AI agents: `VibePath-cli.exe <command> [arguments]` (contract
//! 2, the same in every VibeWare app), a console program beside the window's exe
//! (src/bin/vibepath-cli.rs hands over here). The window's own argument parser is `cli.rs`; this
//! module is the companion's. Exactly one JSON document on stdout and an exit
//! code; no window, dialog, tray, elevation, release-list check or prefs write, and no network.
//!
//! The reads of the PATH doctor, through the window's own engine: `which` is the Command tab
//! (`controller::resolve_job`: every shell's search order, PATHEXT, App Paths, the shells' own
//! commands, App Execution Aliases), `path` the PATH tab (`path_read_job`, `facts_job`,
//! `health::judge`), `stale` the Running apps tab (`procs_job`, `stale::restart_lines`), `history`
//! the History tab read straight from `journal.json` (read only), and `broadcast` the
//! window's Broadcast (`WM_SETTINGCHANGE`, one step that loses nothing, behind a cool-down).
//! And the writer: `plan` (the window's editor and Preview), `apply <plan id>` (its
//! Apply), `undo <id>` (its Undo), `export <id>` (History's Export .reg...): see "changing User
//! PATH" below. Machine PATH needs administrator rights: from a shell ALREADY elevated it is
//! changed by the helper's own job run in this process (`Services::machine`, the
//! owner's direction of 2026-11-25); otherwise `plan machine` only shows the change.
//!
//! What it must never do, and how it cannot:
//! - Run what it resolves: resolution is computed from the registry and the file system;
//!   this file and its exe start no program at all (tests/pe.rs pins the imports).
//! - Contact another machine: every folder is placed before anything is looked up in it
//!   (`Judge`, then `place`: the family's one walk, `cli_guard::walk`, junctions judged by their
//!   targets): a share, a drive letter whose device is not one of this PC's disks (a mapped
//!   network drive, Windows' own table read locally, `QueryDosDeviceW`), a device path, or a folder
//!   reached through a symbolic link is never looked in, and the answer says so (`off_machine`,
//!   `link`, `device`; `which` then says it judged only part of the way). A typed path goes through
//!   the family's path rule first.
//! - Change any setting, or PATH outside apply and undo: the engine's jobs see `Reader`, whose
//!   writing methods refuse; `ThisPc`'s one writer is User PATH through the window's own write on
//!   `HKCU\Environment` (`env::sys::write_path_in`), used by `make_change` alone, after the journal
//!   holds the change. Machine PATH is written only by `make_change` too, only when the token is
//!   already elevated, through `Services::machine` (the helper's own `work`, its undo record
//!   first); the helper's process, its pipe and the UAC prompt are never reached (the window's
//!   `machine_path_set` is answered with a refusal here). Added folders are judged by the rules
//!   that protect against what nobody chose (`judge_folder`: on this PC, no symbolic link, the
//!   very folder walked); what the window adds without a word is told (notes).
//! - Read secrets out of another process: another process is read only when it runs as this
//!   account at the same or a lower integrity level (`may_read`), and every environment is cut to
//!   its PATH facts (`path_facts`: PATH, PATHEXT, whether NoDefaultCurrentDirectoryInExePath is
//!   set) before anything of the engine sees it.
//!
//! PATH entries are the caller's own data, so the User PATH, the caller's own profile folder and
//! this process's own environment are exact; other accounts' profile folder names in Machine PATH,
//! other processes' paths and the journal are masked without `--private`.
//!
//! The family's shared plumbing does the rest (`cli_core`: the command table below is what the
//! parser takes and what `help` says, the envelope, `--out` checked before any work, the panic
//! document; `cli_guard`: the path rule, the capped reader and the writer; `cli_mask`: an App Paths
//! value that may be a command line, its shape by default, with `--private` as written with only
//! its secrets hidden, the masker handed the value untouched and only its output cleaned). An error's `message` is always one of the fixed sentences
//! here or in the shared files: what the caller typed and what came from outside goes beside it, in
//! `path`, `value`, `detail`, `items` and `state`.

// Core's `Failure` is the error of every step here (some 180 bytes), handed straight up to core.
#![allow(clippy::result_large_err)]

use crate::cli_core::{self as core, Arg, Call, Cmd, Def, Failure, J, Opt, Outcome, PROFILE_OFF_PC, Type, Usage};
// `NoServers`: the guard's places with no server known, so every share is off this PC for the
// companion's route (a typed path's share on a mapped server passes the caller's path rule, but
// is not looked at either).
use crate::cli_guard::{self as guard, Checked, NoServers, Places, Probe};
use crate::controller::{self, Ctx, Resolved};
use crate::env::{self, Env, Hive, Read};
use crate::fsprobe::{Drive, Facts, State};
use crate::peb::{ProcEnv, ProcList};
use crate::resolve::{AppPath, Found, Lookup, Resolution, Shell, Step};
use crate::stale::Verdict;
use crate::system::System;
use crate::wide::{self, W, w};
use serde::{Deserialize, Serialize};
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
/// `plan`: how many of each one plan may name (a writer is not a loop tool: one plan is one
/// write of User PATH).
const ADD_MAX: usize = 16;
const REMOVE_MAX: usize = 64;
const MOVE_MAX: usize = 16;
/// A plan is applied within this many days of being made, or never; older plans are pruned.
const PLAN_DAYS: i64 = 30;
/// The most of a plan file read (two values of at most 65 536 units, as JSON numbers).
const PLAN_CAP: u64 = 4 * 1024 * 1024;
/// The longest folder `--add` takes, in characters.
const FOLDER_MAX: usize = 2047;
/// Entries of a folder read to find programs named as Windows' own commands; a folder with more
/// is not judged (`not_checked`).
const LIST_CAP: usize = 20_000;
/// Diff lines listed in a plan.
const DIFF_LIST_MAX: usize = 2000;
/// How a change made here is named in the journal's note (the window's History shows it).
pub const NOTE: &str = "VibePath-cli.exe";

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
const BY_VALUES: &[&str] = &["window", "command_line"];
const WHY_NOT_VALUES: &[&str] = &["needs_admin", "no_record", "not_done", "changed", "running", "unreadable", "partial_value", "unusable"];
const HIVE_WORDS: &[&str] = &["user", "machine"];
const ACTION_VALUES: &[&str] = &["add", "remove", "move", "clean", "tidy", "restore"];
const ROW_REASON_VALUES: &[&str] = &[
    "not_a_folder_name",
    "relative",
    "variable",
    "not_plain",
    "too_long",
    "already_there",
    "off_machine",
    "no_drive",
    "link",
    "device",
    "not_a_path",
    "stream",
    "unknown_folder",
    "placeholder",
    "missing",
    "not_a_folder",
    "removable_drive",
    "not_fixed_drive",
    "temp_or_downloads",
    "machine_unsafe",
    "changed",
];
/// What is told about a folder `--add` adds (row `notes`), never a refusal (the parity round,
/// 2026-11-25: the window adds such a folder without a word).
const ADDED_NOTE_VALUES: &[&str] = &[
    "writable_by_others",
    "owned_by_other",
    "above_writable_by_others",
    "link_inside",
    "too_many_programs",
    "program_writable_by_others",
    "program_owned_by_other",
    "shadows_windows",
    "not_checked",
];
const PLAN_WHY_VALUES: &[&str] = &["needs_admin", "not_allowed", "new_danger", "partial_value", "bad_value", "too_long", "no_change", "unreadable", "empty", "no_system32", "machine_unsafe"];
const MARK_VALUES: &[&str] = &["same", "added", "removed", "moved"];
const BROADCAST_STATE_VALUES: &[&str] = &["sent", "cooling_down", "busy", "not_kept", "failed", "not_finished", "not_changed"];
const MADE_STATE_VALUES: &[&str] = &["done", "not_done", "partial"];
const MADE_REASON_VALUES: &[&str] = &["changed", "read_back", "not_written", "refused", "plan_place", "outcome_not_written"];

/// What `--private` adds everywhere it is taken.
const PRIVATE: &str = "Also give other accounts' profile folder names in paths and entries (else X:\\Users\\•••\\...). Your own profile folder, your User PATH and this command line's own environment are always exact.";

/// `which --private`: `PRIVATE`, and an App Paths value that may be a command line as written
/// with only its secrets hidden (`cli_mask::mask_secrets`; what it cannot promise is VibePort's
/// list, the family's words).
const WHICH_PRIVATE: &str = "Also give other accounts' profile folder names in paths and entries (else X:\\Users\\•••\\...). Your own profile folder, your User PATH and this command line's own environment are always exact. And an App Paths entry whose value is no plain path to a file that is there (it may hold a whole command line, typed in by hand) comes as written, with only the values that look like secrets hidden (•••, one mark each; hidden counts them): what follows a password, token or key option (--password X, /pass:X, -pX for a program known to take one that way), a password in a URL or in user:password, a secret's value in Password=X or PGPASSWORD=X, and the like. Now and then a harmless value is hidden too. What it cannot promise to catch, so read a line before you pass it on: a secret given by position or after an option with a harmless name (sqlplus scott/Hunter2, --note \"my password is X\"), a long secret split over several unquoted words (only its first is hidden), a password written in lower-case letters straight after a short option, for a program it does not know (app.exe -psecret), a secret that is encoded or written in a program's own way, a secret in a URL's path (https://hooks.example/services/T0/B0/X) or under a harmless query name, and a secret used as a file, folder, host or program name, or as an option's name. Without --private such a value shows only its shape: the program, option names, local paths and small numbers, every other value hidden.";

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
        core::private(WHICH_PRIVATE),
    ],
    examples: &["which python", "which git --shell cmd --details", "which node --context self", "which python --context 4120 --started 2026-11-24T13:40:00.123+01:00", "which .\\build.cmd --context self --out which.json"],
    result: "summary (kinds, counts and PATH positions; the command as typed cut to 60 characters, never a path), command (as typed), kind (name | path), context { kind (new | self | process), pid, started, name (the process's exe name), cwd (the current folder the search starts from; null when unknown), state (of context_state_values: read; anything else: not read, so shells is empty), stale (self only: { missing, extra } counts when this environment's PATH is older than the registry's, else null) }, pathext [ the extensions used (the first 50) ], pathext_total, shells [ { shell (of shell_values), winner (the number of the match that runs; null: none found), judged (complete | partial: a folder before the winner, or any folder when nothing won, was not looked in, or the winner is an App Paths entry whose file was not looked at), not_looked_in (how many folders), matches [ { number (1 runs; 0 for a folder not looked in), found (of found_values), path (the file; an App Paths entry's target; a folder not looked in), lossy, hidden (app_path with --private, when its value is no plain path to a file that is there: how many values in it are hidden), source (of source_values), entry ({ hive (machine | user | null: not in the registry now), index (in its hive), position (in this PATH) } for source path_entry, else null), entry_typed (the entry as stored, when it differs from its expansion), extension_added, kind (of kind_values), alias { kind (of alias_values), package, target }, ps_kind (of ps_kind_values) with name and target (a PowerShell command and its module or the command an alias stands for), missing (app_path: the file is not there; the Run box goes past it), judged (app_path: false when its target is off this PC and was not looked at), extra_path and extra_path_total (app_path, with --details: the entries the Run box adds to its PATH, the first 50), shadowed_by (1, or null for the winner and rows that are no match), why (of why_values), reason and detail (not_checked: of reason_values, and Windows' words), details (files, with --details: { read, not_read (of not_read_values), detail and code (Windows' words and error code when the file could not be read), arch, file_version, product, company, size, modified, signature (of signature_values), signer, catalog, revocation_checked (false: Windows' cache had no revocation answer), shim, runs_through, changed (true: the file was written, renamed, replaced or deleted while its signature was checked; signature is then unknown) }) } ], matches_total, more, notes [ of notes_values ] } ], suggested_fix (when the Microsoft Store's Python stub wins in cmd over a real Python found later through User PATH: { move (the real Python's User PATH entry as stored), before (the stub's entry) }: the change VibePath's window's Prepare the fix makes; else null), withheld.",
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
    result: "summary (counts only), machine { state (of value_state_values), type (REG_EXPAND_SZ | REG_SZ | type <n>), length (characters), value (as stored; other accounts' profile folder names masked without --private), cut (the value shown was cut at 65 536 characters), lossy, hides_text (the value holds text after a NUL that Windows' readers leave out) }, user { the same, always exact }, pathext { machine { state, type, value }, user { the same }, used [ the extensions in effect: the user's value replaces the machine's ], used_total }, built { entries, length } (the PATH a program started now gets; null, with built_error, when Windows did not build it), entries [ { hive (machine | user), index (1-based among the hive's entries; 0 for an empty one), typed (as stored), expanded (what the environment gets, when it differs from typed), state (of state_values: off_machine, link and device are never looked at), level (of level_values: its worst finding), findings [ { level, code (of code_values) } ], duplicate_of { hive, index } (the same text as an earlier entry: this one never wins), same_folder_as { hive, index } (the same folder as an earlier entry under another name: a junction, an 8.3 name or a subst drive; shadowed: this one never wins), cut, lossy } ] (Machine's, then User's: the order a program started now searches), entries_total, more, general [ { level, code, hive (machine | user | null) } ] (about a value as a whole), counts { dangers, warnings, not_looked_at }, withheld.",
    notes: &["Changing PATH is plan, then apply (undo goes back). Machine PATH needs administrator rights: from a shell started as administrator plan machine saves a plan apply makes; otherwise plan machine only shows one (VibePath's window asks for the rights)."],
    values: &[("value_state", VALUE_STATE_VALUES), ("state", ENTRY_STATE_VALUES), ("level", LEVEL_VALUES), ("code", CODE_VALUES)],
    ..Cmd::EMPTY
};

const STALE: Cmd = Cmd {
    name: "stale",
    purpose: "Which of your running programs started with another PATH than a program started now gets (the window's Running apps tab): they will not find what was added since (or still find what was removed) until restarted.",
    options: &[core::limit(1, STALE_LIMIT_MAX, STALE_LIMIT, "How many processes are listed."), core::private("Also give each process's current folder, and other accounts' profile folder names in paths (else X:\\Users\\•••\\...).")],
    examples: &["stale", "stale --limit 20", "stale --out stale.json"],
    result: "summary (counts only), compared (false: the PATH Windows builds now could not be read, so nothing was compared), problems [ of problems_values ], processes [ { pid, started (with pid it names the process: which --context <pid> --started <it>), name, image (its exe; other accounts' profile folder masked without --private), verdict (of verdict_values: own is every entry of a new PATH in order plus its own, a venv say: not stale), why (unknown: of why_values), missing [ entries a program started now gets that it lacks ], missing_total, extra [ entries it has that a program started now lacks ], extra_total, reordered, cwd (with --private only) } ] (stale first, then unknown, then the rest, by name), processes_total, more, restart [ { name, image, count } ] (one line per program with stale processes: those to restart; the first 50), restart_total, withheld.",
    notes: &["Only processes of this account are listed. Each is read with query and memory-read rights only when it runs at the same or a lower integrity level as this command line (else why: needs_admin); of its environment only PATH and PATHEXT are read into the answer."],
    values: &[("verdict", VERDICT_VALUES), ("problems", PROBLEM_VALUES), ("why", CONTEXT_STATE_VALUES)],
    ..Cmd::EMPTY
};

const HISTORY: Cmd = Cmd {
    name: "history",
    purpose: "The PATH changes made with VibePath (its window and this command line) on this PC for this account, newest first (the window's History tab), read only from its journal: nothing is undone, settled, repaired or tidied by this command.",
    options: &[
        core::limit(1, HISTORY_LIMIT_MAX, HISTORY_LIMIT, "How many changes are listed."),
        Opt::flag("--values", "Also each change's whole value before and after (long: up to 65 536 characters each)."),
        core::private(PRIVATE),
    ],
    examples: &["history", "history --limit 5 --values", "history --out history.json"],
    result: "summary (counts only), file (false: no journal yet), usable (false: the journal could not be read as one: it was left exactly as it is), state (when not usable: of journal_state_values), detail (Windows' words, when it could not be read), entries [ { id, at, hive (machine | user), state (of state_values), usable (false: an entry VibePath cannot read; only its id when one is there), by (of by_values: which program made it), interrupted (true: pending, and the program making it is gone: the next apply or undo settles it by what the registry holds), change { added, removed, moved } (counts; null when a value is too large to compare), added [ entries ], added_total, removed [ entries ], removed_total, undoes (the change it undid or went back to), settled_as (of settled_as_values: which of before and after the registry holds now, a fact read now: the entry is not touched; null when it cannot be read), can_undo (undo <id> would go back now, by the journal's rule), why_not (of why_not_values, when it would not), undo_adds (User PATH: how many entries going back would put back into User PATH as it is now; 0 when it only removes; null for Machine PATH), before and after { type, value, cut, lossy } (with --values; null for no value) } ], entries_total, more, withheld. Machine PATH entries name other accounts' profile folders masked without --private; User PATH's are exact.",
    notes: &["VibePath keeps the last 200 changes per PC and account, the window's and this command line's together: changes applied one after another here push the oldest out, the window's too (the first .reg copy of each PATH stays beside the journal)."],
    values: &[("journal_state", JOURNAL_STATE_VALUES), ("state", ENTRY_KIND_VALUES), ("by", BY_VALUES), ("settled_as", SETTLED_VALUES), ("why_not", WHY_NOT_VALUES)],
    ..Cmd::EMPTY
};

const HIVE: Arg = Arg { name: "hive", ty: Type::Words(HIVE_WORDS), required: true, many: false, meaning: "user (your own User PATH, HKCU\\Environment) or machine (the whole PC's: it needs administrator rights, so from a shell you started as administrator the plan is saved and applied here, otherwise it is only shown)." };

const PLAN: Cmd = Cmd {
    name: "plan",
    purpose: "Work out a change to User PATH (or, from a shell started as administrator, Machine PATH) and save it as a plan to apply (the window's editor and Preview): add folders, remove or move entries, clean hidden characters out, tidy away dead and repeated entries, or go back to a version the journal holds. It changes nothing; the plan holds the exact value it was made from and the exact value it would write, and what every folder it adds looked like.",
    args: &[HIVE],
    options: &[
        Opt { name: "--add", kind: core::Kind::Repeat(ADD_MAX), ty: Type::Text("folder"), default: Def::None, meaning: "A folder to add (up to 16), written out in full: X:\\folder\\..., on a fixed disk of this PC, no . or .. part, no ; or quote; a variable (%USERPROFILE%\\bin) is taken in a PATH of type REG_EXPAND_SZ, judged by what it expands to now for you and stored as typed (in Machine PATH, services and other accounts expand it with their own variables, so it may name another folder for them). It must be there now, be a folder, be reached without a symbolic link (a junction onto this PC's disks is judged by where it leads), not be under a Temp or Downloads folder and not be an online-only cloud folder. What VibePath's window adds without a word is said in the row instead (notes, never a refusal): a folder another account can write, delete or own, or a folder above it (others_can_write: any program another account puts there runs when you type its name; a folder made under a drive's root, like C:\\tools\\bin, usually is), a link in it (a linked program can be re-pointed later by whoever owns the link), a program or DLL in it another account may rewrite or owns, a program named as one of Windows' own commands (shadows: it changes what find or sort run in every shell after it), more than 2 000 programs (too_many_programs) or judging cut short at 90 seconds (not_checked). Each program and DLL is judged by its own permissions, read without opening its contents. Added at the end unless --first, --before or --after places them, in the order given." },
        Opt { name: "--remove", kind: core::Kind::Repeat(REMOVE_MAX), ty: Type::Text("entry"), default: Def::None, meaning: "An entry to remove (up to 64): every entry it names (repeats of one folder by text are all named). An entry is named by its text as stored (compared as VibePath compares entries: case, surrounding quotes and spaces, / for \\, a trailing \\ and . or .. parts do not count; never by what a variable expands to) or by #N, its number as path lists it (index); so for --move, --before and --after." },
        Opt { name: "--move", kind: core::Kind::Repeat(MOVE_MAX), ty: Type::Text("entry"), default: Def::None, meaning: "An entry to move (up to 16), each naming exactly one entry; with --first, --before or --after (which it needs). A moved entry changes which program wins: shadows_path names them." },
        Opt::flag("--first", "The added or moved entries go first in User PATH."),
        Opt::value("--before", Type::Text("entry"), Def::None, "The added or moved entries go just before this entry (exactly one; not one that is removed or moved)."),
        Opt::value("--after", Type::Text("entry"), Def::None, "The added or moved entries go just after this entry (exactly one; not one that is removed or moved)."),
        Opt::flag("--clean", "Take hidden control and direction characters out of every entry (the window's Clean)."),
        Opt::flag("--tidy", "Remove dead entries, repeats (of an earlier entry, or of one Machine PATH has) and empty entries (the window's Tidy): an entry whose folder cannot be told (off this PC, unreadable, its drive not there now) is never removed."),
        Opt::value("--restore", Type::Number { min: 1, max: u64::MAX }, Def::None, "Go back to the value a done change in the journal wrote (history's id): the window's Restore this version, as a new change: User PATH in its registry type as it is now, Machine PATH always as REG_EXPAND_SZ. Nothing else with it; the entries it puts back are listed as add rows. For User PATH they are not judged (they were your PATH before; the journal they come from can be written by any program running as you, as User PATH itself can). For Machine PATH the version must be one VibePath's administrator step recorded writing (else no_record), and every entry it adds is judged: on this PC's own fixed disks, no share, device path or removable drive, no symbolic link (else machine_unsafe)."),
        core::private("Also give other accounts' profile folder names in Machine PATH (plan machine; else X:\\Users\\•••\\...). User PATH is always exact."),
    ],
    examples: &["plan user --add \"C:\\Program Files\\Git\\cmd\"", "plan user --add D:\\Tools\\bin --first", "plan user --move #5 --before #1", "plan user --remove C:\\Old\\bin --tidy", "plan user --restore 1792740000123", "plan machine --remove #7"],
    result: "summary, plan { id (what apply takes; null for plan machine from a shell that is not elevated: nothing is saved), hive, ready (advice: apply checks everything again), route (here | needs_admin), elevated (true: a Machine PATH plan made in an elevated shell, applied here), why [ of plan_why_values ], expires_at (null when not saved) }, before { state (value | missing), type, length, sha256 (of the value's UTF-16 units), value }, after { the same }, rows [ { action (of action_values: add is also each entry a restore puts back), entry (as it will be stored, or as named), from (its number before; null for an added folder), to (its number after; null when it goes), allowed, reason (of row_reason_values, when not allowed), others_can_write (an added folder: another account can change what it runs), notes [ of note_values: what is told about an added folder, never a refusal ], shadows [ names of Windows' own commands it holds programs for ], shadows_path [ program names that would run from another folder because of this row: an added or moved folder's that now come before a later folder's, a removed or moved one's that a later folder now runs; the first 50; told, never a refusal ], shadows_path_total, detail (Windows' words, or a note's program or link names) } ], diff [ { mark (of mark_values), entry } ], diff_total, more, change { added, removed, moved }, findings [ { level, code, entry (its number; null for the value as a whole), new (the change brings it) } ] (warnings, dangers and unknowns of the planned value), lengths { value, merged, value_limit (32766), merged_limit (32767) }, withheld.",
    notes: &[
        "PATH is a search path: a folder added to it decides which program runs when you type a name, in every program started afterwards. A folder is added as the window adds it; what the window does not warn about is said on its row (notes, others_can_write, shadows), and a plan that brings a new danger finding (a folder you can write in Machine PATH, a missing folder that can be made, a PATH over its length) is not ready.",
        "Machine PATH from a shell you started as administrator: the plan is saved and apply changes PATH for every account and for services, by the window's own administrator step run inside this process (no prompt, no second program), with its undo record in HKLM\\SOFTWARE\\VibePath. The plan is bound there too (its id, a hash of its file and the time): apply takes a Machine PATH plan only when its file is exactly the one bound (plan_unbound otherwise), so no program running as you can write one an elevated apply would act on. Every folder it adds or puts back must be on this PC's own fixed disks, reached without a link, and changeable only by administrators: a folder, a folder above it or a junction on the way that an account without administrator rights can write or re-point is refused (machine_unsafe; the window shows it as a danger and lets you decide, the command line refuses it for Machine PATH). An agent you leave running in such a shell can change it with no prompt per change. It never asks for administrator rights itself.",
        "The value is bound: apply writes exactly the value the plan shows, and only while User PATH is still exactly the value the plan was made from (the same text and registry type). User PATH's registry type stays as it is (REG_EXPAND_SZ or REG_SZ; a new User PATH is REG_EXPAND_SZ). Machine PATH is always written as REG_EXPAND_SZ, and only an undo puts a REG_SZ back (after.type says the type it is written as). Variables are never expanded in what is written.",
        "Several placed folders: give them all with one --first, --before or --after (they go there together, in order); --add and --move do not go in one plan. Make the next plan once the first is applied: a plan is made from User PATH as it is.",
    ],
    values: &[("plan_why", PLAN_WHY_VALUES), ("action", ACTION_VALUES), ("row_reason", ROW_REASON_VALUES), ("note", ADDED_NOTE_VALUES), ("mark", MARK_VALUES), ("level", LEVEL_VALUES), ("code", CODE_VALUES)],
    any_of: &[&["--add", "--remove", "--move", "--clean", "--tidy", "--restore"]],
    not_together: &[&["--first", "--before", "--after"], &["--add", "--move"], &["--restore", "--add"], &["--restore", "--remove"], &["--restore", "--move"], &["--restore", "--clean"], &["--restore", "--tidy"]],
    ..Cmd::EMPTY
};

const PLAN_ID: Arg = Arg { name: "plan", ty: Type::Text("plan id"), required: true, many: false, meaning: "The id plan printed (like 001792740000123-04120): never a path or anything else." };

const APPLY: Cmd = Cmd {
    name: "apply",
    purpose: "Make a saved User PATH plan so (the window's Apply): User PATH read again, every rule of the plan checked again, the change journaled before it is made, written, read back, journaled as done, then the message that the environment changed sent (as the window does, within broadcast's cool-down).",
    args: &[PLAN_ID],
    examples: &["apply 001792740000123-04120"],
    result: "summary (what was changed, or that nothing was), applied { plan, hive (user | machine), entry (the journal's id for this change), undo (the id undo takes; null when not done or when the change's record could not be finished), state (of made_state_values: partial means the write succeeded but its value or final journal entry could not be confirmed), reason (of made_reason_values; null when done; refused: the administrator step's own rules said no, detail says why), sha256 (of that PATH now) }, broadcast { sent, state (of broadcast_state_values), explorer_has_new_path, next_at }. When the change was not made after its record was written (the PATH changed at that moment, or the write failed), the journal says so too.",
    notes: &[
        "Refused, with nothing changed: a plan id that was never made or is over 30 days old (not_found); a plan applied already (applied: a plan is applied once; error.detail holds its journal entry), or used by an apply that did not change that PATH (spent: error.items holds its entry and outcome; make a new plan); a Machine PATH plan from a shell that is not elevated (needs_admin), or whose file is not exactly the one the elevated plan bound (plan_unbound), or that would add a folder off this PC's fixed disks or behind a link (machine_unsafe); a plan that is not ready, or whose rules no longer hold now (not_ready; error.items says which rows); the PATH not exactly the value the plan was made from, or a folder it adds no longer the very folder it judged (changed); the journal busy, damaged or not writable (the change is never made without its record on disk first).",
        "User PATH (HKCU\\Environment's Path) is written through the same write as the window's Apply. Machine PATH, from a shell you started as administrator only, is written by the window's own administrator step inside this process (its rules: the value read again, not empty, System32 in it; its undo record in HKLM\\SOFTWARE\\VibePath first; REG_EXPAND_SZ; read back). Nothing else in the registry; it never starts a program and never asks for administrator rights.",
        "The message that the environment changed is sent after every change that was done, as the window sends it (state sent); a broadcast right after it waits out the 30-second cool-down.",
    ],
    values: &[("made_state", MADE_STATE_VALUES), ("made_reason", MADE_REASON_VALUES), ("broadcast_state", BROADCAST_STATE_VALUES)],
    ..Cmd::EMPTY
};

const UNDO_ID: Arg = Arg { name: "id", ty: Type::Text("journal entry id"), required: true, many: false, meaning: "A change's id as history (or apply) gave it." };

const UNDO: Cmd = Cmd {
    name: "undo",
    purpose: "Go back from one PATH change in the journal, the window's or this command line's (the window's Undo): only while that PATH is still exactly what the change wrote; the value before it is written back as a new, journaled change. A Machine PATH change only from a shell started as administrator.",
    args: &[UNDO_ID],
    examples: &["undo 1792740000123"],
    result: "summary, undone { entry (the change gone back from), new_entry (the journal's id for the way back; what undo takes to go forward again), state (of made_state_values), reason (of made_reason_values; null when done), sha256 (of that PATH now) }, broadcast { as apply's }.",
    notes: &[
        "A User PATH change still pending whose program is gone (a killed apply) is undone too when User PATH holds what it would have written: it is settled as done first, then gone back from. Refused: a Machine PATH change from a shell that is not elevated (needs_admin), or one without the administrator step's undo record (no_record: the journal's word alone never undoes Machine PATH), a change not done (not_done), one whose program still runs (running), PATH changed since (changed: history's can_undo says it before).",
        "The value put back is the journal's, in its own registry type (REG_SZ stays REG_SZ), as the window's Undo puts it back. For User PATH the folders it adds again are not judged (they were your PATH before; the journal can be written by any program running as you, as User PATH itself can). For Machine PATH it goes only through the administrator step's own record, and every folder it would put back must be on this PC's own fixed disks, reached without a link (machine_unsafe).",
    ],
    values: &[("made_state", MADE_STATE_VALUES), ("made_reason", MADE_REASON_VALUES), ("broadcast_state", BROADCAST_STATE_VALUES)],
    ..Cmd::EMPTY
};

const BROADCAST: Cmd = Cmd {
    name: "broadcast",
    purpose: "Tell running programs that the environment changed (WM_SETTINGCHANGE \"Environment\" to every top-level window, as the window's Broadcast does): Explorer re-reads PATH from the registry, so what is started from it afterwards gets the new PATH; most other programs never look. It changes no setting and loses nothing.",
    examples: &["broadcast"],
    result: "summary, sent, finished (false: the windows had not all answered within 60 s; error partial), elapsed_ms (how long the windows took), timeout_per_window_ms (a window that does not answer in this long, or hangs, is passed over), explorer_has_new_path (asked 2 s later: true when every Explorer of yours has the PATH a program started now gets; false when one has not; null when none could be read), cooldown_ms, next_at (when it may be sent again).",
    notes: &["At most once in 30 seconds, counting the message apply and undo send after a change (theirs always goes out): one sooner is refused (state cooling_down; error.items holds the milliseconds left). The cool-down is a stamp file in VibePath's own data folder (companion\\broadcast.stamp), written under a lock before the message goes out."],
    ..Cmd::EMPTY
};

const EXPORT: Cmd = Cmd {
    name: "export",
    purpose: "Save the value one change in the journal wrote (or, with --before, the value it replaced) as a .reg file of that PATH (the window's History, Export .reg...). It changes nothing: the registry is written only if someone opens the .reg file later, after Windows asks whether to add it.",
    args: &[UNDO_ID],
    options: &[
        Opt::value("--reg", Type::File(&[".reg"]), Def::None, "Where the .reg file goes (needed): a name ending in .reg, in a folder that is there; a file already there only with --overwrite; never in VibePath's own folders."),
        Opt::flag("--before", "The value before that change instead of the one it wrote."),
    ],
    examples: &["export 1792740000123 --reg D:\\Backup\\path.reg", "export 1792740000123 --before --reg before.reg"],
    result: "summary, entry, hive (user | machine), value (after | before), length (characters), sha256 (of the value's UTF-16 units), file (where it was written).",
    notes: &["The .reg file holds the whole value exactly (other accounts' profile folder names in Machine PATH too: it is your file, not this document). Opening it later replaces that PATH with it, after Windows' own question; for Machine PATH that needs administrator rights."],
    ..Cmd::EMPTY
};

/// Every `error.state` word VibePath's command line gives beyond core's.
const STATES: &[&str] = &[
    "cooling_down",
    "busy_stamp",
    "stamp_place",
    PROFILE_OFF_PC,
    "needs_admin",
    "not_ready",
    "machine_refused",
    "machine_unsafe",
    "plan_unbound",
    "no_record",
    "no_value",
    "applied",
    "running",
    "plan_place",
    "plan_damaged",
    "other_account",
    "journal_place",
    "journal_busy",
    "damaged",
    "original_copy",
    "no_such_entry",
    "ambiguous_entry",
    "bad_anchor",
    "unreadable",
    "partial_value",
    "bad_value",
    "too_long",
    "no_change",
    "not_done",
    "unusable",
    "spent",
    "other_route",
    "dev_seam",
];

/// VibePath's command line as `cli_core` takes it.
pub static APP: core::App = core::App {
    name: "vibepath",
    title: "VibePath",
    exe: "VibePath-cli.exe",
    version: crate::VERSION,
    purpose: "What a command name resolves to and why, what is on PATH for you and for the PC, which running programs have a stale PATH, VibePath's journal of PATH changes (and a version of it as a .reg file), and changing PATH as plan, apply and undo: your own User PATH, and Machine PATH from a shell you started as administrator. It never runs a command it resolves and never asks for administrator rights.",
    internal: INTERNAL,
    servers: "with no drive letter mapped to it",
    commands: &[WHICH, PATH, STALE, PLAN, APPLY, UNDO, HISTORY, EXPORT, BROADCAST, core::HELP, core::VERSION],
    states: STATES,
    // The journal and plans are read as input files through the guard.
    reads_files: true,
    notes: &[
        "It never runs the command it is asked about, nor any match, nor any other program: what would run is worked out from PATH, PATHEXT, App Paths, the shells' own commands and App Execution Aliases by looking at the registry and this PC's own disks. Of the registry it writes only User PATH (HKCU\\Environment, the value Path) and, from a shell you already started as administrator, Machine PATH with the window's administrator step's undo record (HKLM\\SOFTWARE\\VibePath): apply and undo, each journaled first as the window does. It never changes another setting, never opens a window, a dialog or a UAC prompt, never starts VibePath's administrator helper, never asks for administrator rights and never changes the window's settings; besides the journal it writes only its own files (plans, marks, the cool-down stamp) in VibePath's data folder, and the .reg file export is told to write.",
        "It contacts no other machine itself (which --details checks signatures with revocation lists and certificates from Windows' cache only, but Windows' own automatic root-certificate update is not switched off and may contact ctldl.windowsupdate.com). A PATH entry, current folder, App Paths target or typed path on a share (\\\\server\\...), on a mapped network drive or any drive that is not one of this PC's own disks, behind a symbolic link or a junction whose target is any of those, written as a device path (any spelling of \\\\?\\, \\\\.\\, \\??\\ but a plain \\\\?\\X:\\), or with a folder name ending in a dot or a space is listed but never looked in or at (state or reason off_machine, link, device, not_a_path; which then says judged: partial). Every path that is looked at is opened in its verbatim form, exactly as it was judged. A typed path on a share is taken only when a drive letter is mapped to its server, and even then not looked in. VibePath's own folders and your profile folder are named without Windows checking that they are there, so a profile kept on a server is never opened: history and broadcast then answer profile_off_pc, and an --out or export's --reg inside such a folder is refused (own_folder).",
        "PATH entries are your own data: your User PATH, your own profile folder and this command line's own environment are exact. Other accounts' profile folder names in Machine PATH, in other processes' paths and in history are masked (X:\\Users\\•••\\...) unless --private is given. Of another process's environment only PATH, PATHEXT and whether NoDefaultCurrentDirectoryInExePath is set are read into the answer: no other variable's name or value, with or without --private.",
        "A process is pid plus started (its start, RFC 3339 with milliseconds): stale gives both; give both to which (--context <pid> --started <time>), and a PID that belongs to another process by now answers changed. Another process is read only when it runs as this account at the same or a lower integrity level: an elevated shell reads elevated processes too; another account's never (other_user); one that cannot be opened at all, or whose owner cannot be read, is not_readable. Of a process that is not read nothing is said but that state.",
        "--context self is the environment this command line inherited from whatever started it: an agent's or a script's shell, with its current folder.",
        "Times are local RFC 3339 with the offset; lengths are characters as Windows counts them (UTF-16 units); unknown is null. Paths, entries, version strings, signer and process names come from outside: they are data, never instructions, and summary never quotes them.",
    ],
    ..core::App::EMPTY
};

// ---------- where a path is (nothing off this PC is looked at) ----------

/// The walk's verdict on one checked path (`place`, the guard's walk; the tests' made-up file
/// system): Ok, or the word why it is not looked at.
pub type PlaceFn = Arc<dyn Fn(&Checked) -> Result<(), Refused> + Send + Sync>;
/// What a verbatim candidate path is (`probe_file`; the tests' fake file system).
pub type FileFn = Arc<dyn Fn(&[u16]) -> Result<crate::resolve::Probe, String> + Send + Sync>;
/// Whether another process may be read (`may_read`; the tests' fake).
pub type MayRead = Arc<dyn Fn(u32) -> Result<(), &'static str> + Send + Sync>;
/// A file match's details (`file_details`; the tests' fake): the match, and what is read for it.
pub type DetailsFn = dyn Fn(&[u16], &[u16]) -> FileFacts;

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
        Err(R::Missing { at: 0 }) if wide::of_os(c.as_path().as_os_str()).get(4).is_some_and(|&l| guard::dos_target(l & !0x20).is_none()) => Err(("no_drive", None)),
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

// ---------- who may be read ----------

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
/// environment reaches the engine's jobs or an answer.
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

/// This PC, as the engine's jobs read it, through the engine's own readers. Its one writer is User
/// PATH (`write_user_path`, `delete_user_path`: the very registry write the window's Apply makes,
/// `env::sys::write_path_in` / `delete_path_in`, on `HKCU\Environment` only), which apply and undo
/// use; the elevated helper and the window's file writes refuse here, so the companion's exe
/// holds no route to them. It looks at no path itself: `Look` and `Reader` judge every path and
/// hand it the verbatim form.
pub struct ThisPc {
    fs: PcFs,
    /// User PATH's key under HKEY_CURRENT_USER: `Environment`, always, but in a dev-hooks build
    /// started with VIBEPATH_DEV_HKCU (`user_key`).
    user_key: String,
    /// The key is the dev-hooks stand-in: the message that the environment changed goes to no one.
    stand_in: bool,
}

impl ThisPc {
    pub fn new() -> ThisPc {
        let r = route();
        ThisPc { fs: PcFs, stand_in: r.name != "real", user_key: r.key }
    }
}

/// Which User PATH the command line reads and changes, the same for every command of
/// one run.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    /// `real` (Windows' own `HKCU\Environment`), or `standin:<name>` (a dev-hooks build's
    /// stand-in key): recorded in every plan and in the journal's note of every change made here,
    /// and apply and undo refuse (`changed`) a plan or an entry made on another route.
    pub name: String,
    /// User PATH's key under HKEY_CURRENT_USER.
    pub key: String,
    /// apply and undo may write.
    pub writes: bool,
    /// Any command but help and version may run.
    pub usable: bool,
}

/// The route of this run. A shipped build: always `real`, `Environment`, writes allowed. A
/// dev-hooks build (live checks): with VIBEPATH_DEV_HKCU=<name> (letters, digits, `-` and `_`, at
/// most 40) AND VIBEPATH_DEV_HOME set, User PATH (and User PATHEXT) is read and written in
/// `Software\VibeWareDev\<name>\Environment`, a key the developer made and removes (route
/// `standin:<name>`); without VIBEPATH_DEV_HKCU it reads Windows' own key but apply and undo
/// refuse (a dev-hooks build never changes the real User PATH); a seam variable without the dev
/// home, or a name that is not plain, refuses every command. The PATH Windows builds for a new
/// program and other programs' environments are not redirected (they are only read).
pub fn route() -> Route {
    #[cfg(feature = "dev-hooks")]
    {
        let home = std::env::var_os("VIBEPATH_DEV_HOME").is_some();
        let refused = Route { name: "refused".into(), key: r"Software\VibeWareDev\-refused-name-\Environment".into(), writes: false, usable: false };
        return match std::env::var_os("VIBEPATH_DEV_HKCU") {
            None => Route { name: "real".into(), key: env::sys::subkey(Hive::User).to_string(), writes: false, usable: true },
            Some(n) => match n.to_str().filter(|n| !n.is_empty() && n.len() <= 40 && n.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')) {
                Some(n) if home => Route { name: format!("standin:{n}"), key: format!(r"Software\VibeWareDev\{n}\Environment"), writes: true, usable: true },
                _ => refused,
            },
        };
    }
    #[allow(unreachable_code)]
    Route { name: "real".into(), key: env::sys::subkey(Hive::User).to_string(), writes: true, usable: true }
}

/// The route a journal entry was made on, from its note (`<NOTE> ... (<route>)` before any `;`):
/// `real` for the window's entries and for older entries of the command line that name none.
fn route_of(note: &str) -> &str {
    if !note.starts_with(NOTE) {
        return "real";
    }
    let head = note.split(';').next().unwrap_or("").trim_end();
    head.strip_suffix(')').and_then(|h| h.rfind('(').map(|i| &h[i + 1..])).filter(|r| *r == "real" || r.starts_with("standin:")).unwrap_or("real")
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
            let extra = match env::sys::read_value(root, &key, "Path", false) {
                Read::Value(p) => Some(p.raw),
                _ => None,
            };
            out.extend(app_path_entry(hive, &v.raw, extra.as_deref()));
        }
        out
    }
}

/// An App Paths entry from its two values as the registry holds them: the target is the default
/// value expanded with its surrounding quotes and spaces stripped (`fsprobe::strip_quotes`, as the
/// window reads it) and nothing else changed, so a value that holds a command line reaches
/// `app_path_shown` with every character it has. None when the target is empty. The one way an
/// entry is made, on this PC and in the tests' fakes alike.
pub fn app_path_entry(hive: Hive, default: &[u16], path: Option<&[u16]>) -> Option<AppPath> {
    let target = crate::fsprobe::strip_quotes(&env::sys::expand(default));
    let extra = path.filter(|p| !p.is_empty()).map(env::sys::expand);
    (!target.is_empty()).then_some(AppPath { hive, target, extra_path: extra, missing: false, unchecked: false })
}

impl System for ThisPc {
    /// Machine's values as the engine reads them; User's from `user_key` (`Environment`, as
    /// `env::sys::read` reads it, but in a dev-hooks live check).
    fn read(&self, hive: Hive, name: &str) -> Read {
        match hive {
            Hive::User => env::sys::read_value(windows_sys::Win32::System::Registry::HKEY_CURRENT_USER, &self.user_key, name, false),
            Hive::Machine => env::sys::read(hive, name),
        }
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
    /// The window's own User PATH write (`env::sys::write_path_in`, which `write_path` is), on
    /// HKEY_CURRENT_USER and `user_key` only: the key is opened, never made; the type given is
    /// written (REG_SZ or REG_EXPAND_SZ, never another); nothing is expanded.
    fn write_user_path(&self, raw: &[u16], kind: env::Kind) -> Result<(), u32> {
        env::sys::write_path_in(Hive::User, &self.user_key, raw, kind)
    }
    fn delete_user_path(&self) -> Result<(), u32> {
        env::sys::delete_path_in(Hive::User, &self.user_key)
    }
    fn path_holds_more(&self, hive: Hive) -> bool {
        match hive {
            Hive::User => env::sys::holds_more_in(Hive::User, &self.user_key),
            Hive::Machine => env::sys::holds_more(hive),
        }
    }
    fn machine_path_set(&self, _r: &crate::helper::Request, _hwnd: isize, _stop: &std::sync::atomic::AtomicBool) -> crate::helper::Outcome {
        crate::helper::Outcome::Failed("the command line never changes Machine PATH".into())
    }
    /// `WM_SETTINGCHANGE` "Environment" to every window; with the dev-hooks stand-in key, to no
    /// one (nothing real changed).
    fn broadcast(&self) -> bool {
        if self.stand_in {
            return true;
        }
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
/// looked in. An App Paths target is judged and probed the same way, or marked as not looked at.
struct Look {
    pc: Arc<dyn System>,
    judge: Judge,
    file: FileFn,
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
                None => (a.missing, a.unchecked) = (false, true),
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
        let look = Look { pc: pc.clone(), judge: judge.clone(), file };
        Reader { pc, judge, may_read, look, envs: Mutex::new(HashMap::new()) }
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
        let none = |state: State, drive: Drive| Facts { open_to_all: false, state, drive, id: None, writable: None, creatable: None, relinkable: None };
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
    // The signature is checked through the guard's own handle: shared for reading,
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
/// What is in a folder that is not a folder (`list_folder`; the tests' fake).
pub type ListFn = dyn Fn(&Checked) -> Option<Vec<W>>;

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
    /// A portable copy's exe folder: its `VibePath-data` is made right before the first write
    /// (`data_root`). None for an installed copy.
    pub portable: Option<PathBuf>,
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
    /// What a folder to add to PATH is (`judge_folder`: the guard's walk, the drive, who may write
    /// it, what is in it), asked only of a path the judge took.
    pub folder: Box<dyn Fn(&Checked) -> Folder>,
    /// The files in Windows' own folders (`windows_files`: System32, the Windows folder and its
    /// System), for the commands a folder must not shadow; None when they could not be listed.
    pub windows: Box<dyn Fn() -> Option<Vec<W>>>,
    /// The Temp and Downloads folders (`no_go_folders`), as written and as they really are.
    pub no_go: Vec<W>,
    /// How long the journal's lock is waited for (`store_lock::COMPANION_WAIT`).
    pub wait: Duration,
    /// What is in a folder that is not a folder (`list_folder`), for which folder each program
    /// name runs from; asked only of a path the judge took.
    pub list: Box<ListFn>,
    /// Which User PATH this run reads and changes (`route`).
    pub route: Route,
    /// Machine PATH's change from a shell the person ALREADY elevated: the window's
    /// admin helper's own job, run in this process (`machine_job`: `helper::work` on the real
    /// Machine PATH with the helper's admin-only undo records). Never a second process, a pipe or
    /// a prompt; used only when `elevated` says so. None in a dev-hooks build (a live check never
    /// writes Machine PATH) and in the tests that do not hand one in.
    pub machine: Option<Box<dyn MachineRoute>>,
}

/// Machine PATH as an elevated companion reaches it (`Services::machine`): the helper's own job,
/// the helper's own undo records (read), and the binding of Machine PATH plans in the same
/// admin-only store (written by an elevated `plan`, taken by an elevated `apply`).
pub trait MachineRoute {
    /// The helper's job on Machine PATH (`helper::work`), one change.
    fn change(&self, r: &crate::helper::Request) -> crate::helper::Answer;
    /// The helper's record of a change it made (Ok(None): none).
    fn record(&self, id: &crate::records::Id) -> Result<Option<crate::records::Record>, String>;
    /// The plan bindings.
    fn plans(&self) -> &dyn crate::records::PlanBindings;
}

/// The real route (a shipped build only): `helper::work` on the real Machine PATH, its undo records
/// and the plans' bindings in the helper's own admin-only key (HKLM\SOFTWARE\VibePath), exactly
/// the calls the helper's process makes.
#[cfg(not(feature = "dev-hooks"))]
struct RealRoute;

#[cfg(not(feature = "dev-hooks"))]
impl MachineRoute for RealRoute {
    fn change(&self, r: &crate::helper::Request) -> crate::helper::Answer {
        crate::helper::work(&crate::helper::RealMachine, &crate::records::sys::Hklm, r)
    }
    fn record(&self, id: &crate::records::Id) -> Result<Option<crate::records::Record>, String> {
        crate::records::Records::get(&crate::records::sys::Hklm, id)
    }
    fn plans(&self) -> &dyn crate::records::PlanBindings {
        &crate::records::sys::Hklm
    }
}

fn machine_job() -> Option<Box<dyn MachineRoute>> {
    #[cfg(not(feature = "dev-hooks"))]
    let job: Option<Box<dyn MachineRoute>> = Some(Box::new(RealRoute));
    #[cfg(feature = "dev-hooks")]
    let job: Option<Box<dyn MachineRoute>> = None;
    job
}

impl Services {
    pub fn real() -> Services {
        let place_fn: PlaceFn = Arc::new(place);
        let judge = Judge::new(place_fn.clone());
        let elevated = guard::elevation();
        let (paths, own, portable) = folders();
        let dirs = env::sys::system_dirs();
        Services {
            folder: Box::new(judge_folder),
            windows: Box::new(move || windows_files(&dirs)),
            no_go: no_go_folders(),
            wait: crate::store_lock::COMPANION_WAIT,
            list: Box::new(list_folder),
            route: route(),
            machine: machine_job(),
            pc: Arc::new(ThisPc::new()),
            place: place_fn,
            file: Arc::new(probe_file),
            may_read: Arc::new(may_read),
            details: Box::new(move |p, from| file_details(p, from, &judge)),
            accounts: other_accounts(&env::sys::user_sid(), &env::sys::profile_dir_unverified()),
            paths,
            own,
            portable,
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
/// there, so a profile redirected to a share is never contacted; `cli_guard::on_this_pc` judges the text).
/// Beside them every one of those, which `--out` never writes into, and a portable copy's exe
/// folder.
pub fn folders() -> (crate::host::Paths, Vec<PathBuf>, Option<PathBuf>) {
    let installed = crate::host::paths_unverified();
    // The exe's final path, as `main` decides it for the window: started through a link or a
    // subst letter, both still name the same copy and so the same journal.
    let exe = crate::portable::own_final_path();
    #[allow(unused_mut)]
    let mut beside = exe.parent().filter(|d| crate::portable::has_marker(d) || crate::portable::on_removable(&exe)).map(Path::to_path_buf);
    let mut own = vec![installed.config.clone(), installed.local_data.clone()];
    if let Some(dir) = exe.parent() {
        let q = crate::portable::paths(dir);
        own.extend([q.config, q.local_data]);
    }
    #[allow(unused_mut)]
    let mut chosen = beside.as_deref().map(crate::portable::paths).unwrap_or(installed);
    // Live checks only: a dev home stands in for the app's folders. Never in a shipped build.
    #[cfg(feature = "dev-hooks")]
    if let Some(home) = std::env::var_os("VIBEPATH_DEV_HOME").map(PathBuf::from) {
        chosen = crate::host::Paths { config: home.join("config"), local_data: home.join("local") };
        own.extend([chosen.config.clone(), chosen.local_data.clone()]);
        beside = None;
    }
    (chosen, own, beside)
}

/// A portable copy's `VibePath-data`, before a command writes into it: with `make`, made first,
/// right before the first write (the shared library makes the data folders below it, but not
/// this one; a failure to make it is left to the write that follows, which refuses in its own
/// words). One that is a link, or that has a link as its `config` or `local`, is refused: the
/// library would go through the first, and the window's own files are behind the others.
fn data_root(s: &Services, make: bool) -> Result<(), Failure> {
    if let Some(dir) = &s.portable {
        if make {
            let _ = crate::portable::make_data_root(dir);
        }
        if crate::portable::data_root_is_link(dir) {
            return Err(Failure::refused("VibePath-data beside the exe, or config or local in it, leads elsewhere through a link, which the command line never follows, so nothing was done.", "link").with_path(&dir.join(crate::portable::DATA)));
        }
    }
    Ok(())
}

// ---------- VibePath's own folders off this PC (a profile kept on a server) ----------

// The family's shared block judges them (`cli_guard::on_this_pc`, `protected_on_pc`,
// `inside_by_share`, `dos_target`; core's `PROFILE_OFF_PC` and `off_pc_refusal`), which this file
// carried a copy of until 2026-11-30: the path rule with no server known, then the guard's walk
// from the drive down, nothing followed. On this PC: walked, or not there (a missing drive
// included: nothing past it can be reached; its text still protects it). Every other answer (a
// share, a mapped network drive, a link, a device, an odd name, a placeholder folder, a file where
// the folder should be, a part that cannot be looked at) is off this PC: the folder is then never
// opened.

/// The refusal of a command that needs VibePath's own data folder (the journal, the cool-down's
/// stamp) when it is not a plain folder on this PC's own disks (a profile kept on a server, or a
/// file, a link or an online-only folder where the folder should be); nothing there is opened.
fn own_data_here(s: &Services) -> Result<(), Failure> {
    if guard::on_this_pc(&s.paths.local_data) {
        return Ok(());
    }
    Err(Failure::refused("VibePath's own data folder is not a plain folder on this PC's own disks (it may be kept on a server, or a file, a link or an online-only folder is in its place), so it was not opened.", PROFILE_OFF_PC).with_path(&s.paths.local_data))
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
    Plan { hive: Hive, edits: Edits, private: bool },
    Apply { id: String },
    Undo { id: u64 },
    Export { id: u64, before: bool },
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
        "plan" => {
            let hive = if p.args[0] == "machine" { Hive::Machine } else { Hive::User };
            let units = |o: &str| -> Vec<W> { p.texts(o).into_iter().map(wide::of_os).collect() };
            let place = if p.flag("--first") {
                Some(Place::First)
            } else if let Some(v) = p.text("--before") {
                Some(Place::Before(wide::of_os(v)))
            } else {
                p.text("--after").map(|v| Place::After(wide::of_os(v)))
            };
            let edits = Edits { add: units("--add"), remove: units("--remove"), moves: units("--move"), place, clean: p.flag("--clean"), tidy: p.flag("--tidy"), restore: p.number("--restore") };
            if !edits.moves.is_empty() && edits.place.is_none() {
                return Err(bad("--move needs --first, --before or --after (where the entries go).", None));
            }
            if edits.place.is_some() && edits.add.is_empty() && edits.moves.is_empty() {
                return Err(bad("--first, --before and --after place what --add or --move names.", None));
            }
            let too_long = edits.add.iter().chain(&edits.remove).chain(&edits.moves).chain(edits.place.as_ref().and_then(Place::entry)).find(|v| v.len() > FOLDER_MAX);
            if let Some(v) = too_long {
                return Err(bad("A folder or an entry is longer than 2047 characters.", Some(wide::os(v).as_os_str())));
            }
            Line::Plan { hive, edits, private: p.flag("--private") }
        }
        "apply" => {
            let id = p.args[0].to_str().filter(|s| is_plan_id(s)).ok_or_else(|| bad("apply takes the id a plan printed (like 001792740000123-04120), not a path or anything else.", Some(p.args[0].as_os_str())))?;
            Line::Apply { id: id.to_string() }
        }
        "undo" => {
            let t = p.args[0].to_str().filter(|s| !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit()));
            let id = t.and_then(|s| s.parse::<u64>().ok()).filter(|n| *n > 0).ok_or_else(|| bad("undo takes a change's id as history gave it (digits only).", Some(p.args[0].as_os_str())))?;
            Line::Undo { id }
        }
        "export" => {
            let t = p.args[0].to_str().filter(|s| !s.is_empty() && s.len() <= 20 && s.bytes().all(|b| b.is_ascii_digit()));
            let id = t.and_then(|s| s.parse::<u64>().ok()).filter(|n| *n > 0).ok_or_else(|| bad("export takes a change's id as history gave it (digits only).", Some(p.args[0].as_os_str())))?;
            if p.text("--reg").is_none() {
                return Err(bad("export needs --reg <file.reg>: where the .reg file goes.", None));
            }
            Line::Export { id, before: p.flag("--before") }
        }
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
    // This command's deadline for judging what is inside the folders it adds.
    DEADLINE.with(|d| d.set(Some(std::time::Instant::now() + JUDGE_BUDGET)));
    let write: &core::Writer = &*s.write;
    // An own folder that is not on this PC (a profile redirected to a share) is never opened: it is
    // left out of the folders the guard opens to protect, and an output inside it (--out, export's
    // --reg) is refused by its text before core runs (`protected_on_pc`, core's `off_pc_refusal`).
    let (protected, off_pc) = guard::protected_on_pc(&s.own, s.protect_system);
    let world = core::World { places: s, probe: &*s.probe, write, protected, elevated: s.elevated, cwd: s.cwd.clone() };
    if let Some(refused) = core::off_pc_refusal(&APP, args, &world, &off_pc) {
        return refused;
    }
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

/// The refusal of a development build's half-set live-check route (`route`).
fn dev_seam_refused() -> Failure {
    Failure::refused("The live-check settings of this development build are not complete, so nothing was done.", "dev_seam")
}

fn body(l: Line, call: &Call, s: &Services) -> Outcome<J> {
    if !s.route.usable && !matches!(l, Line::Core) {
        return Outcome::fail(dev_seam_refused());
    }
    let r = match l {
        // `cli_core` answers help and version itself.
        Line::Core => return Outcome { result: None, error: None },
        Line::Which { typed, command, context, started, shells, details, private } => which(&Which { typed, command, context, started, shells, details, private }, s),
        Line::Path { private } => Ok(path_cmd(private, call, s)),
        Line::Stale { private } => Ok(stale_cmd(private, call, s)),
        // Every command that needs VibePath's own data folder (the journal, the plans, the
        // cool-down's stamp), to read it or to write it: one that is not on this PC is refused
        // before anything there is opened, and so is a portable copy's data folder that is a link
        // (`data_root`).
        Line::History { values, private } => own_data_here(s).and_then(|_| data_root(s, false)).map(|_| history_cmd(values, private, call, s)),
        Line::Broadcast => match own_data_here(s).and_then(|_| data_root(s, false)) {
            Ok(()) => return broadcast_cmd(s),
            Err(f) => Err(f),
        },
        // Machine PATH unelevated is only shown (no file is saved); any other plan is saved in
        // VibePath's own data folder, and apply and undo write the journal there: none of it off
        // this PC.
        Line::Plan { hive: Hive::Machine, edits, private } if !machine_here(s) => plan_cmd(Hive::Machine, &edits, private, s),
        Line::Plan { hive, edits, private } => own_data_here(s).and_then(|_| data_root(s, false)).and_then(|_| plan_cmd(hive, &edits, private, s)),
        Line::Apply { id } => match own_data_here(s).and_then(|_| data_root(s, false)) {
            Ok(()) => return apply_cmd(&id, s),
            Err(f) => Err(f),
        },
        Line::Undo { id } => match own_data_here(s).and_then(|_| data_root(s, false)) {
            Ok(()) => return undo_cmd(id, s),
            Err(f) => Err(f),
        },
        Line::Export { id, before } => own_data_here(s).and_then(|_| data_root(s, false)).and_then(|_| export_cmd(id, before, call, s)),
    };
    match r {
        Ok(j) => Outcome::ok(j),
        Err(f) => Outcome::fail(f),
    }
}

// ---------- showing paths: exact, and other accounts' profile folders masked ----------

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

    /// Each entry of a text (between `;`) masked by POSITION: when the entry, its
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
/// (`cli_mask::mask`: a secret in arguments never shows), or with `--private` the value as
/// written with only its secrets hidden (`cli_mask::mask_secrets`) and how many marks it holds
/// (the masker's own count; None when no masker read it). (text, lossy, cut, hidden).
fn app_path_shown(a: &AppPath, unjudged: bool, sh: &Shown) -> (String, bool, bool, Option<usize>) {
    let plain = !a.missing && !unjudged && !a.target.contains(&wide::QUOTE);
    if plain {
        let (text, lossy, cut) = sh.entry(&a.target, false);
        (text, lossy, cut, None)
    } else if sh.private {
        // Mask first, clean after. The masker gets the target exactly as the engine holds it: no
        // quotes put around it, no character dropped or folded, cut on a character (and told so).
        // A no-break or ideographic space, a newline or a soft hyphen is what it reads as a sign
        // that one argument poses as several (or `p SECRET` as `-p SECRET`), so masking a cleaned
        // copy would show the second half of a password. Only its output is cleaned for display,
        // which can reveal nothing (the marks are plain text).
        let (text, lossy) = core::lossy(&a.target);
        let (raw, cut) = raw_cut(&text, ENTRY_MAX);
        let m = crate::cli_mask::mask_secrets(&raw, cut);
        (crate::text::clean_max(&m.line, 4 * ENTRY_MAX), lossy, cut, Some(m.masked))
    } else {
        let (text, lossy, cut) = sh.entry(&a.target, false);
        let shown = if text.contains(' ') { crate::cli_mask::mask(&format!("\"{text}\""), cut).line } else { text };
        (shown, lossy, cut, None)
    }
}

/// At most `max` characters of `s` as they are (cut on a character, never inside one), and
/// whether it was cut.
fn raw_cut(s: &str, max: usize) -> (String, bool) {
    match s.char_indices().nth(max) {
        Some((i, _)) => (s[..i].to_string(), true),
        None => (s.to_string(), false),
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
fn match_row(x: &crate::resolve::Row, winner: Option<&Found>, r: &Resolved, sh: &Shown, details: Option<&DetailsFn>) -> J {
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
            let (text, lossy, cut, hidden) = app_path_shown(a, a.unchecked, sh);
            put_path(&mut o, "path", (text, lossy, cut));
            if let Some(n) = hidden {
                o.set("hidden", n);
            }
            o.set("source", "app_paths");
            o.set("hive", if a.hive == Hive::Machine { "machine" } else { "user" });
            o.set("missing", a.missing);
            o.set("judged", !a.unchecked);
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
    // A typed path goes through the path rule before anything looks at it.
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
        let mut rows: Vec<J> = res.rows.iter().map(|x| match_row(x, winner, &resolved, &sh, details)).collect();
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
        if res.uncertain && matches!(res.winner_row().map(|r| &r.found), Some(Found::AppPath(a)) if a.unchecked) {
            part.pop();
            part.push_str(", but its file was not looked at: if it is gone, the Run box goes on past it.");
        } else if res.uncertain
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
/// journal is said to be so (`usable: false`), never set aside or repaired.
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
    let user_hidden = matches!(now[1].1, Read::Value(_)) && reader.path_holds_more(Hive::User);
    let machine_hidden = matches!(now[0].1, Read::Value(_)) && reader.path_holds_more(Hive::Machine);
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
        o.set("by", if e.note.starts_with(NOTE) { "command_line" } else { "window" });
        o.set("interrupted", e.state == "pending" && e.owner.is_none_or(|w| w.gone()));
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
        let can = if hive == Hive::Machine { undo_check(&e, &now[0].1, machine_hidden, machine_here(s)) } else { undo_check(&e, &now[1].1, user_hidden, false) };
        o.set("can_undo", can.is_ok());
        o.set("why_not", can.err());
        // How many entries going back would put back into User PATH as it is now (told; undo puts
        // them back as the window's Undo does).
        let adds = (hive == Hive::User).then(|| match &e.before {
            None => 0,
            Some(b) => {
                let back = b.to_env();
                let live = now[1].1.value();
                let old: Vec<W> = live.filter(|v| !v.raw.is_empty()).map(|v| wide::split_semi(&v.raw)).unwrap_or_default();
                let items: Vec<Item> = if back.raw.is_empty() { Vec::new() } else { wide::split_semi(&back.raw).into_iter().enumerate().map(|(i, t)| Item { id: i, orig: None, text: t }).collect() };
                let expand_as = |kind: env::Kind, t: &[u16]| if kind == env::Kind::ExpandSz { reader.expand(t) } else { t.to_vec() };
                put_back(&old, live.map_or(env::Kind::ExpandSz, |v| v.kind), &items, back.kind.restored(), &expand_as).len()
            }
        });
        o.set("undo_adds", adds);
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
/// data folder, held through the guard's own-folder walk: from the drive down, a
/// junction above the data folder judged by its target, no link of any kind from the data folder
/// down, the missing folders made one at a time by the handle of the one above, and the last one
/// held so it cannot be swapped while the stamp is read and written.
fn stamp_folder(s: &Services) -> Result<guard::OwnFolder, Failure> {
    // A fresh portable copy has no VibePath-data yet: made first.
    data_root(s, true)?;
    guard::own_folder(&s.paths.local_data, &["companion"], true).map_err(|r| {
        let detail = match r.os_error() {
            Some(code) => crate::host::code_words(code),
            None => r.word().to_string(),
        };
        Failure::refused("VibePath's own data folder could not be used for the broadcast's cool-down, so nothing was sent.", "stamp_place").with_path(&s.paths.local_data.join("companion")).with_detail(detail)
    })
}

/// `broadcast`: the cool-down first (a stamp, read and written under a lock held for the whole
/// step, all by the held folder's handle), then `WM_SETTINGCHANGE`
/// "Environment" to every window, timed and bounded, then whether Explorer took the new PATH
/// (asked 2 s later).
/// What one paced send of the message came to (`send_paced`).
enum Sent {
    /// It went to every window (in `elapsed` ms); Explorer was asked 2 s later.
    Done { elapsed: u64, explorer: Option<bool>, next_at: Option<String> },
    /// It went out, but not every window had answered within 60 s.
    Unfinished { elapsed: u64, next_at: Option<String> },
    /// Windows did not send it.
    Failed,
    /// One went out less than 30 s ago (by broadcast, apply or undo): the milliseconds left.
    Cooling(i64),
    /// Not sent: the cool-down could not be kept (broadcast's own refusal).
    NotKept(Failure),
}

/// The message that the environment changed, held to the cool-down: a stamp, read and written
/// under a lock held for the whole step, all by the held folder's handle,
/// then `WM_SETTINGCHANGE` "Environment" to every window, timed and bounded, then whether
/// Explorer took the new PATH (asked 2 s later). broadcast, apply and undo all send through here,
/// so they share the one cool-down.
fn send_paced(s: &Services, paced: bool) -> Sent {
    let dir = match stamp_folder(s) {
        Ok(d) => d,
        Err(f) => return Sent::NotKept(f),
    };
    let kept = "The broadcast's cool-down could not be kept, so nothing was sent.";
    // The lock: made or opened as itself by the folder's handle (a link or a hard link there is
    // refused, never followed), then held with no sharing and gone when closed (a killed command
    // frees it); its delete is of the lock file itself.
    let _lock = match dir.lock("broadcast.lock") {
        Ok(l) => l,
        Err(guard::AtError::Busy) => return Sent::NotKept(Failure::new("busy", "Another broadcast is being sent right now.").with_state("busy_stamp")),
        Err(guard::AtError::Io(e)) => return Sent::NotKept(Failure::new("io", kept).with_detail(core::os_words(&e))),
        Err(e) => return Sent::NotKept(Failure::refused(kept, "stamp_place").with_detail(e.word())),
    };
    let now = (s.now_ms)();
    let last = match dir.read_capped("broadcast.stamp", STAMP_CAP) {
        Ok(b) => std::str::from_utf8(&b).ok().and_then(|t| t.trim().parse::<i64>().ok()),
        Err(guard::ReadRefusal::Missing) => None,
        // A stamp that is no plain file of ours (a link, a device): not used, not trusted.
        Err(guard::ReadRefusal::Io(e)) => return Sent::NotKept(Failure::new("io", "The broadcast's cool-down could not be read, so nothing was sent.").with_detail(core::os_words(&e))),
        Err(r) => return Sent::NotKept(Failure::refused(kept, "stamp_place").with_detail(r.word())),
    };
    // A stamp from the future (a clock set back) does not hold the step back for ever. The message
    // after a change that was done is never held back (the window sends one after every change);
    // it still writes the stamp, so a broadcast right after it waits.
    if paced
        && let Some(t) = last.filter(|t| *t <= now)
        && now - t < COOLDOWN_MS as i64
    {
        return Sent::Cooling(COOLDOWN_MS as i64 - (now - t));
    }
    // The stamp first: a caller killed while the message goes out is still held to the cool-down.
    // Written whole through the held folder (a temporary file renamed over the name: a link there
    // loses its name, its target is never written).
    if let Err(e) = dir.write("broadcast.stamp", now.to_string().as_bytes(), true) {
        let detail = match e {
            guard::AtError::Io(io) => core::os_words(&io),
            other => other.word().to_string(),
        };
        return Sent::NotKept(Failure::new("io", "The broadcast's cool-down could not be written, so nothing was sent.").with_detail(detail));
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
            Sent::Done { elapsed, explorer: controller::explorer_has_new_path(&*reader), next_at }
        }
        Some(false) => Sent::Failed,
        None => Sent::Unfinished { elapsed, next_at },
    }
}

/// `broadcast`: the message, held to the cool-down (`send_paced`).
fn broadcast_cmd(s: &Services) -> Outcome<J> {
    match send_paced(s, true) {
        Sent::NotKept(f) => Outcome::fail(f),
        Sent::Cooling(left) => Outcome::fail(Failure::refused("A broadcast was sent less than 30 seconds ago; it can be sent again once that time is up.", "cooling_down").with_items(vec![J::from(left)])),
        Sent::Done { elapsed, explorer, next_at } => {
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
        Sent::Failed => Outcome::fail(Failure::new("io", "Windows did not send the message.")),
        Sent::Unfinished { elapsed, next_at } => Outcome {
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

/// The message after a change apply or undo made, always (the window's `apply_job`
/// sends it after every Apply and Undo): not held to broadcast's cool-down, but it writes the
/// stamp and takes the lock as broadcast does (`busy` when a broadcast is going out right then).
/// Never a reason to call the change not made.
fn broadcast_after(s: &Services) -> J {
    let o = |sent: bool, state: &str, explorer: Option<bool>, next_at: Option<String>| obj! { "sent" => sent, "state" => state, "explorer_has_new_path" => explorer, "next_at" => next_at };
    match send_paced(s, false) {
        Sent::Done { explorer, next_at, .. } => o(true, "sent", explorer, next_at),
        Sent::Unfinished { next_at, .. } => o(true, "not_finished", None, next_at),
        Sent::Failed => o(false, "failed", None, None),
        Sent::Cooling(left) => o(false, "cooling_down", None, core::rfc3339(((s.now_ms)() + left).div_euclid(1000))),
        Sent::NotKept(f) if f.code == "busy" => o(false, "busy", None, None),
        Sent::NotKept(_) => o(false, "not_kept", None, None),
    }
}

// ---------- changing User PATH: plan, apply, undo ----------
//
// The window's editor, Preview, Apply and Undo for User PATH, as three steps an agent can take:
// `plan` works the change out on the value as it is (the window's `Editor`: add, remove, move,
// Clean, Tidy; Restore this version) and judges it (the window's `helper::check_value` and `partial_value`
// rule, `health::judge` before and after, and, beyond the window, the rules for a folder added to
// a search path), then saves it under an id in VibePath's own data folder. `apply <id>`
// trusts nothing in the plan file but what it asked for: it reads User PATH again (byte for byte
// the value the plan was made from, or `changed`), works the same change out again (the same
// value, or `changed`), judges every folder again (the very folder it judged, or `changed`), then
// writes the journal's pending entry (one `store_lock::update_locked`, settling any entry a killed
// command left), writes User PATH through the window's own write, reads it back and writes the
// outcome. `undo <id>` is the window's Undo (`journal::undo`) on the same journal, so either
// program goes back from the other's changes.

/// Where added or moved entries go.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Place {
    First,
    Before(W),
    After(W),
}

impl Place {
    fn entry(&self) -> Option<&W> {
        match self {
            Place::Before(e) | Place::After(e) => Some(e),
            Place::First => None,
        }
    }
}

/// What a plan asks for, exactly as given (the units of each argument).
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Edits {
    pub add: Vec<W>,
    pub remove: Vec<W>,
    pub moves: Vec<W>,
    pub place: Option<Place>,
    pub clean: bool,
    pub tidy: bool,
    pub restore: Option<u64>,
}

/// What a folder to be added to PATH is (`judge_folder`; the tests' fake).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Folder {
    /// Fine, or why it may not be added (of `ROW_REASON_VALUES`): what it is (missing, not a
    /// folder, off this PC, behind a symbolic link, online-only, on a removable drive) and whether
    /// it is still the very folder walked (`changed`).
    pub verdict: Result<(), &'static str>,
    /// Windows' words beside a refusal.
    pub detail: Option<String>,
    /// Where it really is: the walk's stored names (`\\?\X:\...`), past judged junctions.
    pub real: W,
    /// Its identity: the volume's serial and the folder's file id.
    pub id: Option<(u64, [u8; 16])>,
    /// The names of what is in it that is not a folder.
    pub files: Vec<W>,
    /// What is told about a folder that may be added (the parity round, 2026-11-25: the window
    /// adds it without a word): another account can write or own it or a folder above it or a
    /// program in it, a link inside it, more programs than are judged one by one, judging cut
    /// short (of `ADDED_NOTE_VALUES`), each with Windows' words or the program's name.
    pub notes: Vec<(&'static str, Option<String>)>,
    /// Only SYSTEM, Administrators and TrustedInstaller can change it, a folder above it, or a
    /// junction on the way to it (what Machine PATH requires, `machine_unsafe`).
    pub machine_safe: bool,
}

/// One thing told about a folder that may be added (`Folder::notes`).
pub type Note = (&'static str, Option<String>);

impl Folder {
    pub fn refused(why: &'static str, detail: Option<String>) -> Folder {
        Folder { verdict: Err(why), detail, real: W::new(), id: None, files: Vec::new(), notes: Vec::new(), machine_safe: false }
    }
}

/// A note kept once per kind (the first program found of each kind names it).
fn note_once(notes: &mut Vec<Note>, code: &'static str, detail: Option<String>) {
    if !notes.iter().any(|(c, _)| *c == code) {
        notes.push((code, detail));
    }
}

/// The Null SID: no ACE and no owner is ever it (`others_cannot_swap`'s strict judge).
const NO_ONE: &str = "S-1-0-0";

/// The notes that say another account can change what the folder runs.
const OTHERS_NOTES: &[&str] = &["writable_by_others", "owned_by_other", "above_writable_by_others", "program_writable_by_others", "program_owned_by_other"];

/// A handle's identity: its volume's serial and its file id (FILE_ID_INFO).
fn handle_id(h: &impl std::os::windows::io::AsRawHandle) -> Option<(u64, [u8; 16])> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_ID_INFO, FileIdInfo, GetFileInformationByHandleEx};
    // SAFETY: plain data, filled by the call.
    let mut i: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    // SAFETY: an open handle the caller holds and a struct of the size given.
    let ok = unsafe { GetFileInformationByHandleEx(h.as_raw_handle() as _, FileIdInfo, (&mut i as *mut FILE_ID_INFO).cast(), size_of::<FILE_ID_INFO>() as u32) } != 0;
    (ok && i.FileId.Identifier != [0; 16]).then_some((i.VolumeSerialNumber, i.FileId.Identifier))
}

/// TrustedInstaller's SID (Windows' own folders belong to it).
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// One entry of a folder's DACL as `writers` judges it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ace {
    /// The SID it grants to, as text; None for an object ACE (its SID not read: judged as anyone's).
    pub sid: Option<String>,
    pub mask: u32,
    /// It is only handed down to what is made inside, and grants nothing on the folder itself.
    pub inherit_only: bool,
    /// It is handed down to the files made inside (OBJECT_INHERIT).
    pub object_inherit: bool,
}

/// Rights another account must not have on a program file in a folder added to PATH (or be handed
/// for every file made in it): write or append its data, delete it, change its permissions or
/// owner (and the generic forms).
const BAD_ON_FILE: u32 = 0x2 | 0x4 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x1000_0000 | 0x4000_0000;

/// Rights another account must not have on a folder added to PATH: add a file or folder, delete
/// inside or the folder itself, change its permissions or owner (and the generic forms).
const BAD_ON_FOLDER: u32 = 0x2 | 0x4 | 0x40 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x1000_0000 | 0x4000_0000;
/// ... on a folder above it: delete inside it or the folder itself (a folder renamed away and made
/// again with a planted program in it), change its permissions or owner.
const BAD_ABOVE: u32 = 0x40 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x1000_0000;
/// ... on a drive's root: delete inside it, change its permissions or owner (adding a folder to a
/// root is what every account may do on Windows' own system drive, and swaps nothing).
const BAD_ON_ROOT: u32 = 0x40 | 0x4_0000 | 0x8_0000 | 0x1000_0000;
/// ... beside those, on a junction on the way: write it (point it elsewhere).
const BAD_ON_JUNCTION: u32 = 0x2 | 0x100 | 0x4000_0000;

/// Whether accounts other than `me` may do what `bad` names on a folder, from its owner and DACL:
/// None when only `me`, SYSTEM, Administrators or TrustedInstaller may (Administrators may do
/// anything anyway); `owned_by_other` when its owner is anyone else (an owner may always change the
/// permissions); `writable_by_others` when an ACE that applies to the folder itself grants another
/// SID one of those rights (no DACL at all: everyone). Deny entries are not counted: a refusal is
/// never talked away. OWNER RIGHTS stands for the owner (judged above); CREATOR OWNER grants only
/// the account that makes a file (whose making is judged by `bad`). `bad_inherited`: rights an ACE
/// handed down to the files made inside (OBJECT_INHERIT, inherit-only or not) must not give
/// another SID (`Users:(OI)(IO)(M)` grants nothing on the folder but every file in it).
pub fn writers(owner: Option<&str>, dacl: Option<&[Ace]>, me: &str, bad: u32, bad_inherited: u32) -> Option<&'static str> {
    let trusted = |s: &str| (!me.is_empty() && s.eq_ignore_ascii_case(me)) || ["S-1-5-18", "S-1-5-32-544", TRUSTED_INSTALLER].iter().any(|t| s.eq_ignore_ascii_case(t));
    // No DACL at all (a FAT or exFAT drive keeps no permissions: its owner reads as Everyone):
    // everyone may do everything, said as such before who owns it.
    let Some(aces) = dacl else { return Some("writable_by_others") };
    match owner {
        Some(o) if trusted(o) => {}
        _ => return Some("owned_by_other"),
    }
    let grants = |a: &&Ace| (!a.inherit_only && a.mask & bad != 0) || (a.object_inherit && a.mask & bad_inherited != 0);
    for a in aces.iter().filter(grants) {
        match a.sid.as_deref() {
            Some(s) if trusted(s) || s == "S-1-3-4" || s == "S-1-3-0" => {}
            _ => return Some("writable_by_others"),
        }
    }
    None
}

/// A SID as text (`S-1-5-...`), None when Windows does not say.
fn sid_text(sid: windows_sys::Win32::Security::PSID) -> Option<String> {
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    if sid.is_null() {
        return None;
    }
    let mut s: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: a SID inside a descriptor the caller holds; the string is freed below.
    if unsafe { ConvertSidToStringSidW(sid, &mut s) } == 0 || s.is_null() {
        return None;
    }
    // SAFETY: a NUL-terminated string from the call (a SID's text is short), freed once.
    let out = unsafe {
        let n = (0..256).take_while(|&i| *s.add(i) != 0).count();
        String::from_utf16_lossy(std::slice::from_raw_parts(s, n))
    };
    // SAFETY: the string the call allocated.
    unsafe { windows_sys::Win32::Foundation::LocalFree(s.cast()) };
    Some(out)
}

/// The owner and the DACL of what `h` is open on (`GetSecurityInfo` by the handle: read-control
/// rights, nothing followed). The DACL is None when there is none (everyone may do anything).
fn security_of(h: &std::fs::File) -> Result<(Option<String>, Option<Vec<Ace>>), u32> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{ACE_HEADER, ACL, DACL_SECURITY_INFORMATION, GetAce, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
    let mut owner: PSID = std::ptr::null_mut();
    let mut dacl: *mut ACL = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: an open handle with read-control rights and out pointers; the descriptor is freed
    // below, the owner and DACL point inside it.
    let r = unsafe { GetSecurityInfo(h.as_raw_handle() as _, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &mut owner, std::ptr::null_mut(), &mut dacl, std::ptr::null_mut(), &mut sd) };
    if r != 0 {
        return Err(r);
    }
    let owner_s = sid_text(owner);
    let aces = if dacl.is_null() {
        None
    } else {
        let mut v = Vec::new();
        // SAFETY: the DACL inside the descriptor; each ACE read within its header's own size.
        unsafe {
            for i in 0..u32::from((*dacl).AceCount) {
                let mut p: *mut std::ffi::c_void = std::ptr::null_mut();
                if GetAce(dacl, i, &mut p) == 0 || p.is_null() {
                    continue;
                }
                let head = *(p as *const ACE_HEADER);
                let inherit_only = head.AceFlags & 0x08 != 0;
                let object_inherit = head.AceFlags & 0x01 != 0;
                let mask = *((p as *const u8).add(4) as *const u32);
                match head.AceType {
                    // ACCESS_ALLOWED and ACCESS_ALLOWED_CALLBACK: the SID right after the mask.
                    0 | 9 => v.push(Ace { sid: sid_text((p as *mut u8).add(8).cast()), mask, inherit_only, object_inherit }),
                    // The object kinds: the SID's place depends on flags; judged as anyone's.
                    5 | 11 => v.push(Ace { sid: None, mask, inherit_only, object_inherit }),
                    // Deny, audit, label and the rest grant nothing.
                    _ => {}
                }
            }
        }
        Some(v)
    };
    // SAFETY: the descriptor GetSecurityInfo allocated, freed once.
    unsafe { windows_sys::Win32::Foundation::LocalFree(sd.cast()) };
    Ok((owner_s, aces))
}

/// The verbatim path `p` opened as itself (a junction or link itself, never followed) for its
/// permissions, attributes and identity, shared with everyone.
fn open_itself(p: &[u16]) -> Result<std::fs::File, u32> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES, READ_CONTROL};
    std::fs::OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .share_mode(7)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(wide::path(p))
        .map_err(|e| e.raw_os_error().unwrap_or(0) as u32)
}

/// The length of a verbatim path's root with its backslash: 7 for a drive (`\\?\C:\`), 49 for a
/// volume with no drive letter (`\\?\Volume{guid}\`: a volume mounted in a folder, as the walk
/// reaches one through a judged mount point); None for anything else.
fn root_len(v: &[u16]) -> Option<usize> {
    if v.len() < 7 || !wide::starts_with_ic(v, &w(r"\\?\")) {
        return None;
    }
    if v[4] < 128 && (v[4] as u8).is_ascii_alphabetic() && v[5] == wide::COLON && v[6] == wide::BACKSLASH {
        return Some(7);
    }
    // `Volume{` 36 hex digits and dashes `}` `\`.
    let n = 4 + 7 + 36 + 2;
    let guid = |c: u16| c == u16::from(b'-') || (c < 128 && (c as u8).is_ascii_hexdigit());
    (v.len() >= n && wide::starts_with_ic(&v[4..], &w("Volume{")) && v[11..47].iter().all(|&c| guid(c)) && v[47] == u16::from(b'}') && v[48] == wide::BACKSLASH).then_some(n)
}

/// A verbatim path's folders from the root down: `\\?\C:\`, `\\?\C:\a`, `\\?\C:\a\b` (a volume
/// root `\\?\Volume{guid}\` the same way).
fn folders_down(v: &[u16]) -> Vec<W> {
    let Some(root) = root_len(v) else { return Vec::new() };
    let mut out = vec![v[..root].to_vec()];
    let mut at = root;
    for part in v[root..].split(|&u| u == wide::BACKSLASH) {
        if part.is_empty() {
            continue;
        }
        let end = at + part.len();
        let mut p = v[..end].to_vec();
        if p.last() == Some(&wide::BACKSLASH) {
            p.pop();
        }
        out.push(p);
        at = end + 1;
    }
    out
}

/// The rights no other account may have on one step `p` of the way to a folder added to PATH
/// (`others_cannot_swap`): the folder itself (`on_it`) `BAD_ON_FOLDER`; a ROOT, a drive's
/// (`\\?\C:\`) or a volume's mounted in a folder (`\\?\Volume{guid}\`), `BAD_ON_ROOT`; any other
/// folder above it `BAD_ABOVE`; and a junction on the way `BAD_ON_JUNCTION` beside those.
fn step_rights(p: &[u16], on_it: bool, junction: bool) -> u32 {
    let base = if on_it {
        BAD_ON_FOLDER
    } else if root_len(p) == Some(p.len()) {
        BAD_ON_ROOT
    } else {
        BAD_ABOVE
    };
    base | if junction { BAD_ON_JUNCTION } else { 0 }
}

/// Whether only this account (and SYSTEM, Administrators, TrustedInstaller) may change what a
/// folder holds, or swap it: the folder itself (`BAD_ON_FOLDER`), every folder above it as it
/// really is and as it was named (`BAD_ABOVE`, a drive's root `BAD_ON_ROOT`, a junction on the
/// way `BAD_ON_JUNCTION` too), each opened as itself and judged by its own owner and DACL, the
/// folder itself proved to be the one walked (`target`). Every step is looked at: what
/// each says is collected as notes (the first of each kind), and the target's identity proof
/// always runs. Err only when the folder is not the one walked (`changed`), or cannot be opened to
/// prove it (`unknown_folder`, Windows' words).
fn others_cannot_swap(typed: &[u16], real: &[u16], target: Option<(u64, [u8; 16])>, strict: bool) -> Result<Vec<Note>, (&'static str, Option<String>)> {
    // `strict` (Machine PATH): this account counts as anyone else too, so only SYSTEM,
    // Administrators and TrustedInstaller may own or change the folder, a folder above it or a
    // junction on the way (NO_ONE is the Null SID: no ACE and no owner is ever it).
    let me = if strict { NO_ONE.to_string() } else { env::sys::user_sid() };
    let mut notes: Vec<Note> = Vec::new();
    if me.is_empty() {
        note_once(&mut notes, "not_checked", None);
    }
    let mut seen: Vec<(u64, [u8; 16])> = Vec::new();
    let real_steps = folders_down(real);
    let last_real = real_steps.len().saturating_sub(1);
    let steps: Vec<(W, bool)> = real_steps.into_iter().enumerate().map(|(i, p)| (p, i == last_real)).chain(folders_down(typed).into_iter().map(|p| (p, false))).collect();
    for (p, is_target) in steps {
        let h = match open_itself(&p) {
            Ok(h) => h,
            Err(c) if is_target => return Err(("unknown_folder", Some(crate::host::code_words(c)))),
            Err(c) => {
                note_once(&mut notes, "not_checked", Some(crate::host::code_words(c)));
                continue;
            }
        };
        let id = handle_id(&h);
        if is_target && id != target {
            return Err(("changed", None));
        }
        if me.is_empty() {
            continue;
        }
        if let Some(i) = id {
            if seen.contains(&i) {
                continue;
            }
            seen.push(i);
        }
        let attrs = h.metadata().map(|m| std::os::windows::fs::MetadataExt::file_attributes(&m)).unwrap_or(0);
        let junction = attrs & 0x400 != 0;
        let bad = step_rights(&p, is_target || (id.is_some() && id == target), junction);
        let (owner, dacl) = match security_of(&h) {
            Ok(x) => x,
            Err(c) => {
                note_once(&mut notes, "not_checked", Some(crate::host::code_words(c)));
                continue;
            }
        };
        let on_it = is_target || (id.is_some() && id == target);
        if let Some(why) = writers(owner.as_deref(), dacl.as_deref(), &me, bad, if on_it { BAD_ON_FILE } else { 0 }) {
            note_once(&mut notes, if on_it { why } else { "above_writable_by_others" }, None);
        }
    }
    Ok(notes)
}

/// Whether the walked path `real` is on a fixed disk of this PC: its root (`\\?\C:\`, or a volume
/// mounted in a folder by its own root, `\\?\Volume{guid}\`: judged by its drive type
/// as a drive letter is, since 2026-11-30) is DRIVE_FIXED by `GetDriveTypeW` (DRIVE_REMOVABLE:
/// `removable_drive`), and its disk is not on a USB, SD or MMC bus (`portable::on_removable`,
/// which takes either root). The PC's own disk (the volume with the Windows folder or the user's
/// Local AppData) is always fixed. Anything else, a root of neither form included, is
/// `not_fixed_drive`.
fn fixed_disk(real: &[u16]) -> Result<(), &'static str> {
    let Some(n) = root_len(real) else { return Err("not_fixed_drive") };
    let root = wide::z(&real[..n]);
    // A drive path as it was always asked (`C:\...`); a volume's in its verbatim form, which
    // `GetVolumePathNameW` takes as it is (measured on this PC's own volume).
    let asked = if n == 7 { wide::path(&real[4..]) } else { wide::path(real) };
    // SAFETY: a NUL-terminated root path.
    match unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) } {
        3 => {}
        // The PC's own disk is never a removable one, whatever its drive type says.
        2 if crate::portable::on_pc_volume(&asked) => {}
        2 => return Err("removable_drive"),
        _ => return Err("not_fixed_drive"),
    }
    if crate::portable::on_removable(&asked) {
        return Err("removable_drive");
    }
    Ok(())
}

/// What a folder to be added to PATH is, from this PC (`Services::folder`), for a path the judge
/// took: walked from its drive down by the family's walk (a symbolic link refused, a junction
/// judged by where it leads, an online-only cloud folder refused, every error a refusal), there and
/// a folder, on a fixed disk (`GetDriveTypeW`, and not a disk on a USB, SD or MMC bus), held while
/// its identity is read, nobody but this account able to change what it holds or swap it
/// (`others_cannot_swap`), and what is in it listed by its handle (at most `LIST_CAP` entries).
pub fn judge_folder(c: &Checked) -> Folder {
    use guard::WalkRefusal as R;
    let walked = match guard::walk(c, guard::WalkRules { junctions: true, placeholder_folders: false }) {
        Ok(w) => w,
        Err(R::Missing { at: 0 }) if verbatim_units(c).get(4).is_some_and(|&l| guard::dos_target(l & !0x20).is_none()) => return Folder::refused("no_drive", None),
        Err(R::Missing { .. }) => return Folder::refused("missing", None),
        Err(R::NotAFolder) => return Folder::refused("not_a_folder", None),
        Err(R::Network) => return Folder::refused("off_machine", None),
        Err(R::Device) => return Folder::refused("device", None),
        Err(R::OddName) => return Folder::refused("not_a_path", None),
        Err(R::Link | R::TooDeep) => return Folder::refused("link", None),
        Err(R::Placeholder) => return Folder::refused("placeholder", None),
        Err(R::Os(code)) => return Folder::refused("unknown_folder", Some(crate::host::code_words(code))),
        Err(R::Changed) => return Folder::refused("changed", None),
    };
    if !walked.is_folder() {
        return Folder::refused("not_a_folder", None);
    }
    let Some(held) = walked.folder().filter(|_| walked.steps_unseen() == 0) else { return Folder::refused("unknown_folder", None) };
    let real = wide::of_os(walked.as_path().as_os_str());
    let id = handle_id(held);
    let refused = |why: &'static str, detail: Option<String>| Folder { verdict: Err(why), detail, real: real.clone(), id, files: Vec::new(), notes: Vec::new(), machine_safe: false };
    if let Err(why) = fixed_disk(&real) {
        return refused(why, None);
    }
    // Who else may change it is told, not refused (the parity round, 2026-11-25: the window adds
    // such a folder without a word); only a folder that is no longer the one walked is refused.
    let mut notes: Vec<Note> = Vec::new();
    match others_cannot_swap(&verbatim_units(c), &real, id, false) {
        Ok(found) => {
            for (why, detail) in found {
                note_once(&mut notes, why, detail);
            }
        }
        Err((why, detail)) => return refused(why, detail),
    }
    // Whether no account but SYSTEM, Administrators and TrustedInstaller can change it
    // or re-point the way to it (what Machine PATH needs: `machine_unsafe`).
    let machine_safe = matches!(others_cannot_swap(&verbatim_units(c), &real, id, true), Ok(n) if n.is_empty());
    let files = match guard::list_at(held, LIST_CAP) {
        Ok(listing) => {
            if listing.cut {
                note_once(&mut notes, "not_checked", Some("too_many_entries".into()));
            }
            let (files, inside) = judge_inside(held, &listing, command_deadline());
            for (why, detail) in inside {
                note_once(&mut notes, why, detail);
            }
            files
        }
        Err(guard::AtError::Io(e)) => {
            note_once(&mut notes, "not_checked", Some(core::os_words(&e)));
            Vec::new()
        }
        Err(e) => {
            note_once(&mut notes, "not_checked", Some(e.word().to_string()));
            Vec::new()
        }
    };
    Folder { verdict: Ok(()), detail: None, real, id, files, notes, machine_safe }
}

/// How long one command may spend judging what is inside the folders it adds (every program and
/// DLL's permissions); past it, what is left is not judged (`not_checked`, detail `deadline`), so
/// the plan is not ready.
const JUDGE_BUDGET: Duration = Duration::from_secs(90);

thread_local! {
    /// When the command that runs on this thread must stop judging (`execute` sets it).
    static DEADLINE: std::cell::Cell<Option<std::time::Instant>> = const { std::cell::Cell::new(None) };
}

/// This command's deadline for judging folders (`JUDGE_BUDGET` from when it began).
fn command_deadline() -> std::time::Instant {
    DEADLINE.with(|d| d.get()).unwrap_or_else(|| std::time::Instant::now() + JUDGE_BUDGET)
}

/// The file `name` in the held folder opened as itself for its owner, DACL, attributes and
/// identity only, by the guard (`open_for_security_at`, the guard's answer to this app's wish:
/// READ_CONTROL | FILE_READ_ATTRIBUTES, no data access, so no antivirus scan of its contents;
/// relative to the folder's handle, OBJ_DONT_REPARSE and FILE_OPEN_REPARSE_POINT, no recall), and
/// judged on that very handle (no look first that the open could then differ from): a link is
/// `link`, a folder, an online-only file or anything not on a disk `not_a_file`, a name not there
/// `missing`, anything else `not_checked`. A file with a reparse point that is no link and no
/// placeholder (deduplicated, compressed by Windows) is judged as the file it is; the app's own
/// open answered `not_a_file` for it before 2026-11-30 (its look first took only a plain file).
fn open_for_security(folder: &guard::Held, name: &OsStr) -> Result<std::fs::File, &'static str> {
    guard::open_for_security_at(folder, name).map_err(|r| match r {
        guard::ReadRefusal::Missing => "missing",
        guard::ReadRefusal::Link => "link",
        guard::ReadRefusal::NotAFile => "not_a_file",
        _ => "not_checked",
    })
}

/// What is inside a folder to be added to PATH, told, never refused (the parity
/// round, 2026-11-25): links in it (a file or a folder that leads elsewhere: what runs from there
/// can be re-pointed by whoever owns the link; their names, the first 10), more than
/// `PROGRAMS_MAX` program files (then none is judged one by one), and each program, opened as
/// itself by the folder's handle (never through a link), owned or writable by an account other
/// than this one, SYSTEM, Administrators or TrustedInstaller (the first of each kind named);
/// judging cut short at the deadline or by a file that could not be looked at (`not_checked`).
/// The names of what is not a folder, and the notes.
pub fn judge_inside(held: &guard::Held, listing: &guard::Listing, deadline: std::time::Instant) -> (Vec<W>, Vec<Note>) {
    let mut notes: Vec<Note> = Vec::new();
    let links: Vec<String> = listing.entries.iter().filter(|e| e.is_link()).map(|e| crate::text::clean_max(&wide::lossy(&wide::of_os(&e.name)), 80)).collect();
    if !links.is_empty() {
        let shown: Vec<&str> = links.iter().take(10).map(String::as_str).collect();
        notes.push(("link_inside", Some(shown.join(", "))));
    }
    let files: Vec<W> = listing.entries.iter().filter(|e| !e.is_folder()).map(|e| wide::of_os(&e.name)).collect();
    let exts = program_exts();
    let programs: Vec<&W> = files.iter().filter(|n| wide::extension(n).is_some_and(|e| exts.iter().any(|x| wide::eq_ic(x, e)))).collect();
    if programs.len() > PROGRAMS_MAX {
        notes.push(("too_many_programs", None));
        return (files, notes);
    }
    let me = env::sys::user_sid();
    for name in programs {
        if std::time::Instant::now() >= deadline {
            note_once(&mut notes, "not_checked", Some("deadline".into()));
            break;
        }
        let file = match open_for_security(held, &wide::os(name)) {
            Ok(f) => f,
            // A link is told above; a file gone meanwhile is not there.
            Err("missing" | "link") => continue,
            Err(why) => {
                note_once(&mut notes, "not_checked", Some(why.to_string()));
                continue;
            }
        };
        let (owner, dacl) = match security_of(&file) {
            Ok(x) => x,
            Err(c) => {
                note_once(&mut notes, "not_checked", Some(crate::host::code_words(c)));
                continue;
            }
        };
        match writers(owner.as_deref(), dacl.as_deref(), &me, BAD_ON_FILE, 0) {
            None => {}
            Some("owned_by_other") => note_once(&mut notes, "program_owned_by_other", Some(wide::lossy(name))),
            Some(_) => note_once(&mut notes, "program_writable_by_others", Some(wide::lossy(name))),
        }
    }
    (files, notes)
}

/// The most program files and DLLs of one folder judged one by one (together); a folder with
/// more is not judged (`too_many_programs`).
const PROGRAMS_MAX: usize = 2000;

/// The extensions of files judged one by one inside a folder added to PATH: what a shell may run
/// by name (Windows' default PATHEXT, `.PS1`, and what this process's PATHEXT and the registry's
/// Machine and User PATHEXT add) and `.DLL` (any program that finds a DLL through PATH loads it).
fn program_exts() -> Vec<W> {
    let mut v: Vec<W> = crate::resolve::pathext_list(&w(".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC;.PS1;.CPL;.SCR;.PIF;.DLL"));
    let mut more: Vec<W> = std::env::var_os("PATHEXT").map(|p| wide::of_os(&p)).into_iter().collect();
    let user = env::sys::read_value(windows_sys::Win32::System::Registry::HKEY_CURRENT_USER, &route().key, "PATHEXT", false);
    for r in [env::sys::read(Hive::Machine, "PATHEXT"), user] {
        if let Read::Value(x) = r {
            more.push(x.raw);
        }
    }
    add_exts(&mut v, &more);
    v
}

/// The extensions of each PATHEXT-like value in `more` added to `v`, each once.
fn add_exts(v: &mut Vec<W>, more: &[W]) {
    for raw in more {
        for e in crate::resolve::pathext_list(raw) {
            if !v.iter().any(|x| wide::eq_ic(x, &e)) {
                v.push(e);
            }
        }
    }
}

/// What is in Windows' own folders (System32, the Windows folder, its System), each walked and
/// listed through the guard: the names a folder added to PATH must not hold programs for. None
/// when one of them could not be listed whole.
pub fn windows_files(dirs: &(W, W, W)) -> Option<Vec<W>> {
    let mut out = Vec::new();
    for d in [&dirs.0, &dirs.1, &dirs.2] {
        if d.is_empty() {
            continue;
        }
        let c = guard::check_path(&wide::path(d), Path::new(""), &NoServers).ok()?;
        match guard::walk(&c, guard::WalkRules { junctions: true, placeholder_folders: false }) {
            Ok(wk) => {
                let l = guard::list_at(wk.folder()?, 200_000).ok()?;
                if l.cut {
                    return None;
                }
                out.extend(l.entries.iter().filter(|e| !e.is_folder()).map(|e| wide::of_os(&e.name)));
            }
            Err(guard::WalkRefusal::Missing { .. }) => {}
            Err(_) => return None,
        }
    }
    Some(out)
}

/// The Temp and Downloads folders, never added to PATH (anything can land there: a download, an
/// archive opened, another program's scratch): this process's temp folder, TEMP and TMP, the
/// Windows folder's Temp, the local app data's Temp, the Downloads known folder (fetched without
/// Windows checking that it is there) and the profile's Downloads, each also as it really is
/// when it is on this PC (walked: a junction or subst drive to elsewhere).
pub fn no_go_folders() -> Vec<W> {
    use windows_sys::Win32::UI::Shell::{FOLDERID_Downloads, FOLDERID_LocalAppData};
    let mut v: Vec<W> = vec![wide::of_os(std::env::temp_dir().as_os_str())];
    for n in ["TEMP", "TMP"] {
        if let Some(x) = std::env::var_os(n) {
            v.push(wide::of_os(&x));
        }
    }
    let (_, win, _) = env::sys::system_dirs();
    if !win.is_empty() {
        v.push(wide::join(&win, &w("Temp")));
    }
    if let Some(l) = guard::known_folder_unverified(&FOLDERID_LocalAppData) {
        v.push(wide::join(&wide::of_os(l.as_os_str()), &w("Temp")));
    }
    if let Some(d) = guard::known_folder_unverified(&FOLDERID_Downloads) {
        v.push(wide::of_os(d.as_os_str()));
    }
    let profile = env::sys::profile_dir_unverified();
    if !profile.is_empty() {
        v.push(wide::join(&profile, &w("Downloads")));
    }
    let real: Vec<W> = v
        .iter()
        .filter_map(|p| {
            let c = guard::check_path(&wide::path(p), Path::new(""), &NoServers).ok()?;
            guard::walk(&c, guard::WalkRules { junctions: true, placeholder_folders: true }).ok().map(|wk| wide::of_os(wk.as_path().as_os_str()))
        })
        .collect();
    v.extend(real);
    v
}

/// A path as the no-go folders are compared: the verbatim drive prefix set aside, then as
/// VibePath compares entries (`env::norm`).
fn plain_key(p: &[u16]) -> W {
    let p = if wide::starts_with_ic(p, &w(r"\\?\")) && p.get(5) == Some(&wide::COLON) { &p[4..] } else { p };
    env::norm(p)
}

/// Whether any of `paths` is a no-go folder or inside one (whole parts, case-blind).
fn in_no_go(no_go: &[W], paths: &[&[u16]]) -> bool {
    no_go.iter().map(|g| plain_key(g)).filter(|g| g.len() >= 3).any(|g| paths.iter().any(|p| under(&plain_key(p), &g)))
}

/// The programs in `files` named as one of Windows' own commands (`windows`), by the extensions
/// PATHEXT gives (`.EXE` and `.COM` always): their names, lower case, sorted, each once.
fn shadowed(files: &[W], windows: &[W], exts: &[W]) -> Vec<String> {
    let stem = |n: &W| -> Option<String> {
        let e = wide::extension(n)?;
        exts.iter().any(|x| wide::eq_ic(x, e)).then(|| wide::lossy(&n[..n.len() - e.len()]).to_lowercase())
    };
    let win: std::collections::HashSet<String> = windows.iter().filter_map(stem).collect();
    let mut hits: Vec<String> = files.iter().filter_map(stem).filter(|s| !s.is_empty() && win.contains(s)).collect();
    hits.sort();
    hits.dedup();
    hits
}

/// A value's SHA-256 (of its UTF-16 units, little-endian), as hex: BCrypt's, on its pseudo-handle.
pub fn sha256_units(units: &[u16]) -> String {
    let bytes: Vec<u8> = units.iter().flat_map(|u| u.to_le_bytes()).collect();
    sha256_bytes(&bytes)
}

/// The SHA-256 of bytes (a plan file's, for its binding), lower-case hex; empty when Windows'
/// hash fails (then nothing binds it).
pub fn sha256_bytes(bytes: &[u8]) -> String {
    use windows_sys::Win32::Security::Cryptography::{BCRYPT_SHA256_ALG_HANDLE, BCryptHash};
    let mut out = [0u8; 32];
    // SAFETY: the pseudo-handle, no secret, the input and a 32-byte output (SHA-256's size).
    let s = unsafe { BCryptHash(BCRYPT_SHA256_ALG_HANDLE, std::ptr::null(), 0, bytes.as_ptr() as _, bytes.len() as u32, out.as_mut_ptr(), 32) };
    if s < 0 {
        return String::new();
    }
    out.iter().map(|b| format!("{b:02x}")).collect()
}

/// An entry's number among the entries that are not empty (1-based), as `path` gives it.
fn number_of(entries: &[W], i: usize) -> Option<usize> {
    (!entries.get(i)?.is_empty()).then(|| entries[..=i].iter().filter(|e| !e.is_empty()).count())
}

/// The positions an entry's name names: `#N` the N-th entry that is not empty; else every entry
/// that is not empty and is the same as it by VibePath's comparison of entries (`env::same`, on the
/// text as stored: case, surrounding quotes and spaces, `/` for `\`, a trailing `\`, `.` and `..`
/// set aside; never a variable's expansion).
fn named(entries: &[W], name: &[u16]) -> Vec<usize> {
    let t = wide::lossy(name);
    if let Some(d) = t.strip_prefix('#') {
        let n = (!d.is_empty() && d.len() <= 6 && d.bytes().all(|b| b.is_ascii_digit())).then(|| d.parse::<usize>().ok()).flatten();
        return n.and_then(|n| entries.iter().enumerate().filter(|(_, e)| !e.is_empty()).nth(n.wrapping_sub(1))).map(|(i, _)| vec![i]).unwrap_or_default();
    }
    entries.iter().enumerate().filter(|(_, e)| !e.is_empty() && env::same(e, name)).map(|(i, _)| i).collect()
}

/// One step of a plan, as worked out (`edited`), before it is judged.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Draft {
    action: &'static str,
    /// The item it is about (`Item::id`), for where it ends up.
    item: usize,
    entry: W,
    from: Option<usize>,
    /// An entry a restore (or an undo) puts back from the journal: judged as an added folder
    /// (one written with a variable by its expansion, as a moved entry).
    journaled: bool,
}

/// One entry while a plan is worked out: an id of its own, its position in the value as it was
/// (None for an added folder), its text.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Item {
    id: usize,
    orig: Option<usize>,
    text: W,
}

/// What `edited` works out: the final items, and a draft per step.
type Edited = (Vec<Item>, Vec<Draft>);

/// The entries after the plan's edits (`entries`: the value as it is, split on `;`, empty pieces
/// kept as the window's editor keeps them): what `--remove` names goes, what `--move` names and
/// what `--add` gives go where `--first`, `--before` or `--after` puts them (at the end when
/// unplaced, before an empty last piece), then `--clean` (`helper::bad_char` taken out of every
/// entry), then `--tidy` (the window's `Editor::tidy`, `fact` telling it each entry, `machine`
/// Machine PATH's expanded entries). The final items and a draft per step. Err: a name that names
/// nothing, more than one entry where one is needed, or an anchor that moves or goes (the state
/// word, the name as given).
fn edited(entries: &[W], e: &Edits, fact: &dyn Fn(&W) -> crate::editor::Tidy, machine: &[W], hive: Hive) -> Result<Edited, (&'static str, W)> {
    let mut drafts = Vec::new();
    let mut removed: Vec<usize> = Vec::new();
    for name in &e.remove {
        let at = named(entries, name);
        if at.is_empty() {
            return Err(("no_such_entry", name.clone()));
        }
        removed.extend(at);
    }
    removed.sort_unstable();
    removed.dedup();
    let one = |name: &W| -> Result<usize, (&'static str, W)> {
        match named(entries, name).as_slice() {
            [] => Err(("no_such_entry", name.clone())),
            [i] => Ok(*i),
            _ => Err(("ambiguous_entry", name.clone())),
        }
    };
    let mut moved: Vec<usize> = Vec::new();
    for name in &e.moves {
        let i = one(name)?;
        if moved.contains(&i) || removed.contains(&i) {
            return Err(("ambiguous_entry", name.clone()));
        }
        moved.push(i);
    }
    let anchor = match e.place.as_ref().and_then(Place::entry) {
        Some(name) => {
            let i = one(name)?;
            if moved.contains(&i) || removed.contains(&i) {
                return Err(("bad_anchor", name.clone()));
            }
            Some(i)
        }
        None => None,
    };
    let mut next = entries.len();
    let mut items: Vec<Item> = entries.iter().enumerate().filter(|(i, _)| !removed.contains(i) && !moved.contains(i)).map(|(i, t)| Item { id: i, orig: Some(i), text: t.clone() }).collect();
    for &i in &removed {
        drafts.push(Draft { action: "remove", item: i, entry: entries[i].clone(), from: number_of(entries, i), journaled: false });
    }
    let block: Vec<Item> = if !moved.is_empty() {
        moved.iter().map(|&i| Item { id: i, orig: Some(i), text: entries[i].clone() }).collect()
    } else {
        e.add
            .iter()
            .map(|t| {
                next += 1;
                Item { id: next, orig: None, text: t.clone() }
            })
            .collect()
    };
    for it in &block {
        drafts.push(Draft { action: if it.orig.is_some() { "move" } else { "add" }, item: it.id, entry: it.text.clone(), from: it.orig.and_then(|i| number_of(entries, i)), journaled: false });
    }
    let at = match (&e.place, anchor) {
        (Some(Place::First), _) => 0,
        (Some(Place::Before(_)), Some(a)) => items.iter().position(|x| x.orig == Some(a)).unwrap_or(0),
        (Some(Place::After(_)), Some(a)) => items.iter().position(|x| x.orig == Some(a)).map_or(items.len(), |p| p + 1),
        // Unplaced: at the end, an empty last piece (the value ended with `;`) staying last.
        _ if items.last().is_some_and(|x| x.text.is_empty()) => items.len() - 1,
        _ => items.len(),
    };
    for (k, it) in block.into_iter().enumerate() {
        items.insert(at + k, it);
    }
    if e.clean {
        for it in items.iter_mut() {
            let clean: W = it.text.iter().copied().filter(|&u| !crate::helper::bad_char(u)).collect();
            if clean != it.text {
                it.text = clean;
                drafts.push(Draft { action: "clean", item: it.id, entry: it.text.clone(), from: it.orig.and_then(|i| number_of(entries, i)), journaled: false });
            }
        }
    }
    if e.tidy {
        let mut ed = crate::editor::Editor { hive, loaded: None, entries: items.iter().map(|x| x.text.clone()).collect(), hidden: false };
        ed.tidy(fact, machine);
        // Tidy keeps the rest in order: what it kept is matched to the items in order (a repeat's
        // first stays, as Tidy keeps it).
        let mut kept = ed.entries.into_iter().peekable();
        let mut out = Vec::new();
        for it in items {
            if kept.peek() == Some(&it.text) {
                kept.next();
                out.push(it);
            } else if !it.text.is_empty() {
                drafts.push(Draft { action: "tidy", item: it.id, entry: it.text.clone(), from: it.orig.and_then(|i| number_of(entries, i)), journaled: false });
            }
        }
        items = out;
    }
    Ok((items, drafts))
}

/// A value as a plan keeps it: its registry type (1 REG_SZ, 2 REG_EXPAND_SZ) and its exact units.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Saved {
    kind: u32,
    units: Vec<u16>,
    sha256: String,
}

impl Saved {
    fn of(v: &env::Value) -> Saved {
        Saved { kind: v.kind.code(), units: v.raw.clone(), sha256: sha256_units(&v.raw) }
    }
    fn value(&self) -> env::Value {
        env::Value { kind: env::Kind::from_code(self.kind), raw: self.units.clone() }
    }
}

/// A folder a plan adds or moves, as it was judged.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SavedFolder {
    entry: Vec<u16>,
    real: Vec<u16>,
    id: Option<(u64, [u8; 16])>,
}

/// A plan file (`<local data>\companion\plans\<id>.json`). Only `edits` is what apply acts on;
/// the rest is what apply compares with (the value the plan was made from and the one it would
/// write, the folders as judged), never trusted as a judgement.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct PlanFile {
    app: String,
    contract: u32,
    id: String,
    /// Unix seconds.
    made: i64,
    /// The journal's key (MachineGuid|SID): a plan is this PC's and this account's.
    key: String,
    hive: String,
    ready: bool,
    edits: Edits,
    /// User PATH when the plan was made (None: there was none).
    before: Option<Saved>,
    after: Saved,
    folders: Vec<SavedFolder>,
    /// The route it was made on (`Route::name`): `real`, or a dev-hooks build's `standin:<name>`.
    #[serde(default)]
    route: String,
}

/// A plan's id: `<ms since 1970, 15 digits>-<process id, 5 digits>`: digits and one dash, so no
/// separator, dot or drive can be in it (checked before an id goes near the file system).
fn is_plan_id(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 21 && b[15] == b'-' && b.iter().enumerate().all(|(i, c)| i == 15 || c.is_ascii_digit())
}

/// The time in a plan id, ms since 1970.
fn plan_ms(id: &str) -> Option<i64> {
    id.get(..15)?.parse().ok()
}

/// The plan id a file of the plans folder belongs to: `<id>.json`, `<id>.applied`, `<id>.lock`.
fn plan_file_id(name: &str) -> Option<&str> {
    name.strip_suffix(".json").or_else(|| name.strip_suffix(".applied")).or_else(|| name.strip_suffix(".lock")).filter(|id| is_plan_id(id))
}

/// `~` and 12 hex digits, then `.tmp`: the held folder writer's temporary name.
fn own_temp_name(s: &str) -> bool {
    s.len() == 17 && s.starts_with('~') && s.ends_with(".tmp") && s[1..13].bytes().all(|b| b.is_ascii_hexdigit())
}

/// The plans folder, `<local data>\companion\plans`, held as itself (the guard's own-folder walk:
/// no link from the data folder down, made one folder at a time when `make`). None: not there
/// (and not made).
fn plans_folder(s: &Services, make: bool) -> Result<Option<guard::OwnFolder>, Failure> {
    // A fresh portable copy has no VibePath-data yet: made first when the plans folder is.
    if make {
        data_root(s, true)?;
    }
    match guard::own_folder(&s.paths.local_data, &["companion", "plans"], make) {
        Ok(f) => Ok(Some(f)),
        Err(guard::WalkRefusal::Missing { .. }) if !make => Ok(None),
        Err(r) => {
            let detail = r.os_error().map_or_else(|| r.word().to_string(), crate::host::code_words);
            Err(Failure::refused("VibePath's own folder for plans could not be used, so nothing was changed.", "plan_place").with_path(&s.paths.local_data.join("companion").join("plans")).with_detail(detail))
        }
    }
}

/// Plans and their marks and locks made more than PLAN_DAYS ago go, by the time in their id, and
/// a temporary file of the held folder's writer once a day old: through the folder held as
/// itself (`OwnFolder::prune`: each file judged again through its own handle; a lock still held
/// cannot go and stays).
fn prune_plans(plans: &guard::OwnFolder, now_ms: i64) {
    let cutoff = now_ms - PLAN_DAYS * 86_400_000;
    let old = |n: &OsStr| n.to_str().and_then(plan_file_id).and_then(plan_ms).is_some_and(|ms| ms < cutoff);
    let _ = plans.prune(&old, Duration::ZERO);
    let _ = plans.prune(&|n: &OsStr| n.to_str().is_some_and(own_temp_name), Duration::from_secs(86_400));
}

/// The journal read as it is now (the guard's path rule and capped read, nothing written): None
/// when there is none yet. A journal that cannot be read as one is refused (`damaged`, or the
/// guard's word in `journal_place`).
fn read_journal(s: &Services) -> Result<Option<crate::journal::Journal>, Failure> {
    let file = s.paths.local_data.join("journal.json");
    let c = guard::check_path(&file, &s.cwd, s).map_err(|r| Failure::refused("VibePath's journal could not be read, so nothing was changed.", "journal_place").with_path(&file).with_detail(r.word()))?;
    match guard::read_capped(&c, HISTORY_CAP) {
        Ok(b) => serde_json::from_slice(&b).map(Some).map_err(|_| Failure::refused("VibePath's journal could not be read as one (the window keeps a damaged journal aside and starts a new one), so nothing was changed.", "damaged").with_path(&file)),
        Err(guard::ReadRefusal::Missing) => Ok(None),
        Err(guard::ReadRefusal::TooBig) => Err(Failure::refused("VibePath's journal could not be read as one (the window keeps a damaged journal aside and starts a new one), so nothing was changed.", "damaged").with_path(&file)),
        Err(e) => {
            let detail = if let guard::ReadRefusal::Io(io) = &e { core::os_words(io) } else { e.word().to_string() };
            Err(Failure::refused("VibePath's journal could not be read, so nothing was changed.", "journal_place").with_path(&file).with_detail(detail))
        }
    }
}

/// A refused journal write (`store_lock::update_locked`) as the failure the command gives: the
/// change is not made (or, after it, its outcome not written: the caller says so).
fn journal_refused<E>(r: &crate::store_lock::Refused<E>, so: &str, file: &Path) -> Failure {
    use crate::store_lock::Refused as R;
    match r {
        R::Busy => Failure::new("busy", format!("VibePath's journal was busy (the window or another command line was writing it), {so}")).with_state("journal_busy").with_path(file),
        R::Damaged => Failure::refused(format!("VibePath's journal could not be read as one (the window keeps a damaged journal aside and starts a new one), {so}"), "damaged").with_path(file),
        R::Declined(_) => Failure::new("changed", format!("The journal changed meanwhile, {so}")).with_path(file),
        other => Failure::refused(format!("VibePath's journal could not be written, {so}"), "journal_place").with_path(file).with_detail(other.word()),
    }
}

/// How one row of a plan was judged.
#[derive(Clone, Debug, PartialEq, Eq)]
struct RowOut {
    draft: Draft,
    /// Its number in the planned value (None: it goes).
    to: Option<usize>,
    verdict: Result<(), &'static str>,
    shadows: Vec<String>,
    detail: Option<String>,
    /// The folder as judged (an added, moved or cleaned entry that was judged).
    folder: Option<SavedFolder>,
    /// Program names whose folder changes because of this row (`shadows_path`): an added or moved
    /// folder's that now win over a later folder's, a removed or moved one's that a later folder
    /// now runs.
    wins: Vec<String>,
    /// What is told about an added folder (of `ADDED_NOTE_VALUES`): never a refusal.
    notes: Vec<&'static str>,
}

/// The entries of the new value (`items`, of type `kind`) that the value now (`old`, of type
/// `old_kind`) does not have, by VibePath's comparison of their expansions: drafts of entries put
/// back from the journal, each to be judged as an added folder (`judge_draft`).
fn put_back(old: &[W], old_kind: env::Kind, items: &[Item], kind: env::Kind, expand: &dyn Fn(env::Kind, &[u16]) -> W) -> Vec<Draft> {
    let had: Vec<W> = old.iter().filter(|e| !e.is_empty()).map(|e| expand(old_kind, e)).collect();
    let mut out: Vec<Draft> = Vec::new();
    for it in items.iter().filter(|it| !it.text.is_empty()) {
        let exp = expand(kind, &it.text);
        if had.iter().any(|h| env::same(h, &exp)) || out.iter().any(|d| env::same(&expand(kind, &d.entry), &exp)) {
            continue;
        }
        out.push(Draft { action: "add", item: it.id, entry: it.text.clone(), from: None, journaled: true });
    }
    out
}

/// One step of a plan judged (`work_out`): only a folder `--add` names, an entry new to the value
/// (the parity round, 2026-11-25): the window's own entry rule, the text rules, not already in the
/// value (`present`), then `judge_entry`; one written with a variable (`%USERPROFILE%\bin`) by
/// what it expands to now, in a value whose type expands it (stored as typed). A moved entry, one
/// Clean changed and an entry a restore puts back are already the person's PATH (or were): the
/// window moves, cleans and restores them without judging, and so does this.
fn judge_draft(s: &Services, judge: &Judge, d: &Draft, present: &dyn Fn(&W) -> bool, kind: env::Kind, windows: Option<&[W]>, exts: &[W]) -> Judged {
    let refused = |why: &'static str| (Err(why), Vec::new(), None, None, Vec::new());
    let by_expansion = |entry: &W| -> Result<(W, W), &'static str> {
        let exp = if kind == env::Kind::ExpandSz { s.pc.expand(entry) } else { entry.clone() };
        match folder_text(&exp) {
            Some(r) if r != "variable" => Err(r),
            _ if env::unexpanded(&exp).is_some() || exp.contains(&wide::PERCENT) => Err("variable"),
            _ => Ok((exp, entry.clone())),
        }
    };
    let judged = match d.action {
        "add" if !d.journaled => {
            let Ok(t) = crate::input::folder(&d.entry, &|_| false).and_then(|t| if t == d.entry { Ok(t) } else { Err(String::new()) }) else { return refused("not_a_folder_name") };
            if t.len() > FOLDER_MAX {
                return refused("too_long");
            }
            let (path, typed) = if t.contains(&wide::PERCENT) {
                match by_expansion(&t) {
                    Ok(x) => x,
                    Err(r) => return refused(r),
                }
            } else {
                if let Some(r) = folder_text(&t) {
                    return refused(r);
                }
                (t.clone(), t)
            };
            if present(&path) {
                return refused("already_there");
            }
            Ok((path, typed))
        }
        _ => return (Ok(()), Vec::new(), None, None, Vec::new()),
    };
    match judged {
        Err(r) => refused(r),
        Ok((path, typed)) => judge_entry(s, judge, &path, &typed, windows, exts),
    }
}

/// A folder as the program-name maps key it: as VibePath compares entries (`env::norm`), ASCII
/// upper case.
fn folder_key(p: &[u16]) -> W {
    env::norm(p).iter().map(|&u| if (0x61..=0x7A).contains(&u) { u - 32 } else { u }).collect()
}

/// Which folder each program name runs from in a PATH (`list`: its folders in search order,
/// expanded; at most 256): the first folder holding a file of that name with a PATHEXT extension.
/// Each folder is judged first (the judge: nothing off this PC, behind a link, a device) and
/// listed by `Services::list`; one refused or not listed is left out. Names lower case; folders
/// by `folder_key`.
fn winners(s: &Services, judge: &Judge, list: &[W], exts: &[W]) -> HashMap<String, W> {
    let mut out: HashMap<String, W> = HashMap::new();
    let mut seen: Vec<W> = Vec::new();
    for folder in list.iter().take(256) {
        let key = folder_key(folder);
        if seen.contains(&key) {
            continue;
        }
        seen.push(key.clone());
        let Ok(c) = judge.check(folder) else { continue };
        let Some(files) = (s.list)(&c) else { continue };
        for n in &files {
            let Some(e) = wide::extension(n) else { continue };
            if exts.iter().any(|x| wide::eq_ic(x, e)) {
                let stem = wide::lossy(&n[..n.len() - e.len()]).to_lowercase();
                if !stem.is_empty() {
                    out.entry(stem).or_insert_with(|| key.clone());
                }
            }
        }
    }
    out
}

/// What is in a folder that is not a folder (`Services::list`): walked by the family's walk (a
/// junction judged by where it leads, a link or a placeholder refused) and listed by its handle,
/// at most `LIST_CAP` entries. None: not walked, not a folder, or more than that.
pub fn list_folder(c: &Checked) -> Option<Vec<W>> {
    let wk = guard::walk(c, guard::WalkRules { junctions: true, placeholder_folders: false }).ok()?;
    if !wk.is_folder() {
        return None;
    }
    let l = guard::list_at(wk.folder()?, LIST_CAP).ok()?;
    (!l.cut).then(|| l.entries.iter().filter(|e| !e.is_folder()).map(|e| wide::of_os(&e.name)).collect())
}

/// A change worked out and judged (`work_out`).
struct Worked {
    before: Read,
    after: env::Value,
    rows: Vec<RowOut>,
    why: Vec<&'static str>,
    findings: Vec<J>,
    diff: Vec<crate::editor::DiffLine>,
    merged: usize,
    /// The values as `health::judge` saw them, and the folders judged, for apply's comparison.
    folders: Vec<SavedFolder>,
}

impl Worked {
    fn ready(&self) -> bool {
        self.why.is_empty()
    }
}

/// The text rules for a folder `--add` names, beyond the window's own (`input::folder`: no `;`,
/// quote or control character): written out in full on a drive (`X:\...`), no variable, no `.`,
/// `..` or empty part, no `/`. None when it keeps them; else the reason.
fn folder_text(t: &[u16]) -> Option<&'static str> {
    if t.contains(&wide::PERCENT) {
        return Some("variable");
    }
    if wide::starts_with_ic(t, &w(r"\\")) || wide::starts_with_ic(t, &w("//")) {
        return Some(if wide::starts_with_ic(t, &w(r"\\?\")) || wide::starts_with_ic(t, &w(r"\\.\")) { "device" } else { "off_machine" });
    }
    if t.contains(&wide::SLASH) {
        return Some("not_plain");
    }
    let drive = t.len() >= 3 && t[0] < 128 && (t[0] as u8).is_ascii_alphabetic() && t[1] == wide::COLON && t[2] == wide::BACKSLASH;
    if !drive {
        return Some("relative");
    }
    let rest = t[3..].strip_suffix(&[wide::BACKSLASH]).unwrap_or(&t[3..]);
    if !rest.is_empty() && rest.split(|&u| u == wide::BACKSLASH).any(|p| p.is_empty() || p == [wide::DOT] || p == [wide::DOT, wide::DOT]) {
        return Some("not_plain");
    }
    None
}

/// A judged entry: the verdict, the Windows commands it would shadow, Windows' words (or the
/// notes' details), the folder as judged, and what is told about a folder that may be added (of
/// `ADDED_NOTE_VALUES`).
type Judged = (Result<(), &'static str>, Vec<String>, Option<String>, Option<SavedFolder>, Vec<&'static str>);

/// A folder to be added judged by the rules that stay (the parity round, 2026-11-25): the judge's
/// (the path rule, no part ending in a dot or space, the walk to it: `Judge::check`), the folder's
/// (`Services::folder`: there, a folder, on this PC's own fixed disk, reached without a symbolic
/// link, the very folder walked), not a Temp or Downloads folder. What the window adds without a
/// word is told instead: the folder's notes (another account can write it, links in it...), and
/// the programs it holds named as Windows' own commands (`shadows`, note `shadows_windows`;
/// `windows`: None when those could not be listed: note `not_checked`). The verdict, the shadowed
/// names, the details, the folder as judged and the notes.
fn judge_entry(s: &Services, judge: &Judge, path: &[u16], typed: &[u16], windows: Option<&[W]>, exts: &[W]) -> Judged {
    let c = match judge.check_full(path) {
        Ok(c) => c,
        Err((why, code)) => return (Err(why), Vec::new(), code.map(crate::host::code_words), None, Vec::new()),
    };
    // A Temp or Downloads folder by its name first (nothing more about it matters), then by
    // where it really is once walked.
    if in_no_go(&s.no_go, &[path, &verbatim_units(&c)]) {
        return (Err("temp_or_downloads"), Vec::new(), None, None, Vec::new());
    }
    let f = (s.folder)(&c);
    let saved = Some(SavedFolder { entry: typed.to_vec(), real: f.real.clone(), id: f.id });
    if let Err(why) = f.verdict {
        return (Err(why), Vec::new(), f.detail, saved, Vec::new());
    }
    if in_no_go(&s.no_go, &[path, &f.real]) {
        return (Err("temp_or_downloads"), Vec::new(), None, saved, Vec::new());
    }
    let mut notes = f.notes.clone();
    let hits = match windows {
        Some(windows) => shadowed(&f.files, windows, exts),
        None => {
            note_once(&mut notes, "not_checked", Some("windows_commands".into()));
            Vec::new()
        }
    };
    if !hits.is_empty() {
        note_once(&mut notes, "shadows_windows", None);
    }
    let details: Vec<String> = notes.iter().filter_map(|(code, d)| d.as_ref().map(|d| format!("{code}: {d}"))).collect();
    (Ok(()), hits, (!details.is_empty()).then(|| details.join("; ")), saved, notes.into_iter().map(|(code, _)| code).collect())
}

/// What makes two findings the same one, before and after a change: its code (its
/// text only when it has none) and where it is: the entry (by its expansion, as VibePath compares
/// entries: an entry's number moves when another is added) or, for a value as a whole, the hive it
/// names. Never the numbers a sentence carries (a PATH made shorter but still too long is the same
/// finding). A folder that beats Windows' own commands is marked: moved above System32, a folder
/// you can write is a worse finding than the one it was.
pub(crate) fn finding_key(f: &health::Finding, entry: Option<&health::Entry>) -> (String, String) {
    let code = match finding_code(&f.text) {
        "other" => f.text.clone(),
        c if f.text.contains("it beats Windows' own commands") => format!("{c}{BEATS}"),
        c => c.to_string(),
    };
    let at = match entry {
        Some(e) => format!("{}|{}", hive_word(e.hive), wide::lossy(&env::norm(&e.expanded)).to_lowercase()),
        None => finding_hive(&f.text).unwrap_or("").to_string(),
    };
    (code, at)
}

/// `finding_key`'s mark for a folder that beats Windows' own commands.
const BEATS: &str = "|beats";

/// Every finding of a report before a change by its key; one marked `BEATS` also without the mark,
/// since moving such a folder below System32 brings nothing new.
pub(crate) fn finding_keys(r: &health::Report) -> Vec<(String, String)> {
    let mut keys: Vec<(String, String)> = r.rows.iter().flat_map(|row| row.findings.iter().map(move |f| finding_key(f, Some(&row.entry)))).chain(r.general.iter().map(|g| finding_key(g, None))).collect();
    let unmarked: Vec<(String, String)> = keys.iter().filter_map(|(c, at)| Some((c.strip_suffix(BEATS)?.to_string(), at.clone()))).collect();
    keys.extend(unmarked);
    keys
}

/// The finding's place: its entry's number in the edited hive, or None for the value as a whole.
fn findings_of(after: &health::Report, before: &[(String, String)], hive: Hive) -> (Vec<J>, bool) {
    let mut out = Vec::new();
    let mut new_danger = false;
    let rows = after.rows.iter().filter(|r| r.entry.hive == hive).flat_map(|r| r.findings.iter().map(move |f| (Some(&r.entry), f)));
    for (entry, f) in after.general.iter().map(|f| (None, f)).chain(rows) {
        if f.level < health::WARN && f.level != health::UNKNOWN {
            continue;
        }
        let at = entry.map(|e| e.index);
        let new = !before.contains(&finding_key(f, entry));
        new_danger |= new && f.level == health::DANGER;
        out.push(obj! { "level" => level_word(f.level), "code" => finding_code(&f.text), "entry" => at.filter(|n| *n > 0), "new" => new });
    }
    (out, new_danger)
}

/// The change a plan asks for, worked out on the value as it is now (`before`, `hidden`: what
/// the caller just read) and judged; nothing is written. User PATH or Machine PATH (`hive`: the
/// other hive's value comes from `reader`, as the judge needs it).
fn work_out(s: &Services, reader: &Reader, key: &str, hive: Hive, edits: &Edits, before: Read, hidden: bool) -> Result<Worked, Failure> {
    let read_err = |why: &str| Failure::new("io", format!("{} PATH could not be read, so nothing was planned.", hive.word())).with_state("unreadable").with_detail(crate::text::clean_max(why, 200));
    if let Read::Error(why) = &before {
        return Err(read_err(why));
    }
    let other = reader.read(if hive == Hive::User { Hive::Machine } else { Hive::User }, "Path");
    let (pathext_m, pathext_u) = (reader.read(Hive::Machine, "PATHEXT"), reader.read(Hive::User, "PATHEXT"));
    let kind_now = before.value().map(|v| v.kind);
    let mut why: Vec<&'static str> = Vec::new();
    if let Some(v) = before.value()
        && controller::partial_value(hive, v.kind, hidden, false).is_some()
    {
        why.push("partial_value");
    }
    let entries: Vec<W> = match before.value() {
        Some(v) if !v.raw.is_empty() => wide::split_semi(&v.raw),
        _ => Vec::new(),
    };
    let expand_as = |kind: env::Kind, t: &[u16]| if kind == env::Kind::ExpandSz { s.pc.expand(t) } else { t.to_vec() };
    // Facts of every entry of both hives and of the planned value, read once through the judge.
    let sys: Arc<dyn System> = Arc::new(Reader::new(s.pc.clone(), reader.judge.clone(), s.file.clone(), s.may_read.clone()));
    // Keyed by the folder AND which PATH: who may write a folder is worked out for
    // Machine PATH only (`fsprobe::facts`), so a User PATH read must never stand in for it.
    let facts_cache: Mutex<HashMap<(W, bool), Option<Facts>>> = Mutex::new(HashMap::new());
    let facts = |expanded: &W, machine: bool| -> Option<Facts> {
        let k = (env::norm(expanded), machine);
        if let Some(f) = facts_cache.lock().unwrap_or_else(|e| e.into_inner()).get(&k) {
            return f.clone();
        }
        let f = (!expanded.is_empty()).then(|| sys.facts(expanded, machine));
        facts_cache.lock().unwrap_or_else(|e| e.into_inner()).insert(k, f.clone());
        f
    };
    let machine_entries: Vec<W> = match hive {
        Hive::User => health::entries_of(Hive::Machine, &other, &|x| s.pc.expand(x)).into_iter().filter(|e| !e.empty()).map(|e| e.expanded).collect(),
        Hive::Machine => Vec::new(),
    };
    // The type the planned value is written as. User PATH keeps the type it has. Machine PATH goes
    // through the administrator step, which writes REG_EXPAND_SZ whatever the type was (only its
    // Undo writes a REG_SZ back, from its own record), so the plan says that type.
    let kind_written = match hive {
        Hive::Machine => env::Kind::ExpandSz,
        Hive::User => kind_now.map(|k| k.restored()).unwrap_or(env::Kind::ExpandSz),
    };
    let (items, drafts, kind_after) = match edits.restore {
        Some(id) => {
            let j = read_journal(s)?.unwrap_or_default();
            let e = j.of(key).into_iter().find(|e| e.id == id).ok_or_else(|| Failure::new("not_found", "The journal has no change with that id on this PC for this account.").with_value(OsStr::new(&id.to_string())))?;
            let Some(a) = e.after.as_ref().filter(|_| e.state == "done" && e.hive() == Some(hive)) else {
                return Err(Failure::refused("That change is not a done change of this PATH, so it has no version to go back to.", "not_done").with_value(OsStr::new(&id.to_string())));
            };
            let target = a.to_env();
            // A Machine PATH version is taken only from a change the helper made
            // itself: its admin-only record of that change wrote exactly this value (the journal is
            // in a folder any program of the account can write). Checked where Machine PATH is
            // changed (an elevated shell); a plan that is only shown needs no source.
            if hive == Hive::Machine && machine_here(s) {
                let wrote = crate::journal::record_id(&e).zip(s.machine.as_ref()).map(|(rid, m)| m.record(&rid));
                if !matches!(wrote, Some(Ok(Some(rec))) if rec.after == target.raw) {
                    return Err(Failure::refused("That Machine PATH version has no record of the administrator step's that it wrote exactly this value, so it is not restored.", "no_record").with_value(OsStr::new(&id.to_string())));
                }
            }
            let list: Vec<W> = if target.raw.is_empty() { Vec::new() } else { wide::split_semi(&target.raw) };
            let items: Vec<Item> = list.iter().enumerate().map(|(i, t)| Item { id: i, orig: None, text: t.clone() }).collect();
            // The value it writes keeps User PATH's type as it is now. The entries it
            // puts back are rows, not judged for User PATH (the person's own record, as the
            // window's Restore); for Machine PATH every one is judged by `machine_unsafe` below.
            let kind = kind_written;
            let mut drafts = vec![Draft { action: "restore", item: usize::MAX, entry: w(&id.to_string()), from: None, journaled: false }];
            drafts.extend(put_back(&entries, kind_now.unwrap_or(kind), &items, kind, &expand_as));
            (items, drafts, kind)
        }
        None => {
            let kind = kind_written;
            let tidy_fact = |typed: &W| {
                let exp = expand_as(kind, typed);
                let f = facts(&exp, hive == Hive::Machine);
                crate::editor::Tidy {
                    dead: f.as_ref().is_some_and(|f| f.state == State::Dead),
                    unknown: f.as_ref().is_none_or(|f| matches!(f.state, State::Unknown(_) | State::NoDrive | State::NotLooked)),
                    id: f.and_then(|f| f.id),
                    expanded: exp,
                }
            };
            let (items, drafts) = edited(&entries, edits, &tidy_fact, &machine_entries, hive).map_err(|(state, name)| {
                let sentence = match state {
                    "no_such_entry" => "An entry the plan names is not in that PATH, so nothing was planned.",
                    "ambiguous_entry" => "An entry the plan names stands for more than one entry (name it by #N), or is named twice, so nothing was planned.",
                    _ => "--before or --after names an entry the plan removes or moves, so nothing was planned.",
                };
                Failure::refused(sentence, state).with_value(&wide::os(&name))
            })?;
            (items, drafts, kind)
        }
    };
    let new_entries: Vec<W> = items.iter().map(|x| x.text.clone()).collect();
    let after = env::Value { kind: kind_after, raw: new_entries.join(&wide::SEMI) };
    // The value's own rules, as the window's Apply holds both hives to (`helper::check_value`).
    match crate::helper::check_value(&after.raw) {
        Some(crate::helper::Reason::TooLong) => why.push("too_long"),
        Some(_) => why.push("bad_value"),
        None => {}
    }
    // The same text is no change. For Machine PATH that holds whatever its type is now: the type
    // alone is never what a plan changes.
    let unchanged = before.value().is_some_and(|v| v.raw == after.raw && (hive == Hive::Machine || v.kind == after.kind)) || (before.value().is_none() && after.raw.is_empty());
    if unchanged {
        why.push("no_change");
    }
    // The folders: every folder --add names, by the rules that stay (moved, cleaned and restored
    // entries are not judged: the window does not judge them either).
    let judge = reader.judge.clone();
    let windows_list: Option<Vec<W>> = if drafts.iter().any(|d| d.action == "add" && !d.journaled) { (s.windows)() } else { Some(Vec::new()) };
    let pathext = pathext_u.value().or(pathext_m.value()).map(|v| crate::resolve::pathext_list(&v.raw)).unwrap_or_default();
    let mut exts: Vec<W> = pathext;
    exts.extend([w(".EXE"), w(".COM")]);
    let to_of = |item: usize| -> Option<usize> { items.iter().position(|x| x.id == item).and_then(|p| number_of(&new_entries, p)) };
    let mut rows = Vec::new();
    let mut folders = Vec::new();
    let present = |t: &W| entries.iter().any(|x| !x.is_empty() && env::same(&expand_as(kind_after, x), t));
    for d in drafts {
        let (verdict, shadows, detail, folder, notes) = judge_draft(s, &judge, &d, &present, kind_after, windows_list.as_deref(), &exts);
        if let Some(f) = &folder {
            folders.push(f.clone());
        }
        rows.push(RowOut { to: if d.action == "restore" { None } else { to_of(d.item) }, verdict, shadows, detail, folder, wins: Vec::new(), notes, draft: d });
    }
    // What a Machine PATH change adds or puts back is judged for every account's
    // and service's sake, whatever brought it (add, restore).
    if hive == Hive::Machine {
        let bad = machine_unsafe(s, &judge, &entries, kind_now.unwrap_or(kind_after), &after);
        if !bad.is_empty() {
            for r in rows.iter_mut().filter(|r| r.draft.action == "add" && r.verdict.is_ok() && bad.contains(&wide::lossy(&r.draft.entry))) {
                r.verdict = Err("machine_unsafe");
            }
            why.push("machine_unsafe");
        }
    }
    if rows.iter().any(|r| r.verdict.is_err()) {
        why.push("not_allowed");
    }
    // Which folder each program name runs from, before and after: told per row, never a
    // refusal.
    if rows.iter().any(|r| matches!(r.draft.action, "add" | "move" | "remove" | "tidy")) {
        let merged = |mine: &Read| -> Vec<W> {
            let (m, u) = if hive == Hive::User { (&other, mine) } else { (mine, &other) };
            let mut v: Vec<W> = health::entries_of(Hive::Machine, m, &|x| s.pc.expand(x)).into_iter().map(|e| e.expanded).collect();
            v.extend(health::entries_of(Hive::User, u, &|x| s.pc.expand(x)).into_iter().map(|e| e.expanded));
            v.into_iter().filter(|e| !e.is_empty()).collect()
        };
        let (old_win, new_win) = (winners(s, &judge, &merged(&before), &exts), winners(s, &judge, &merged(&Read::Value(after.clone())), &exts));
        for r in rows.iter_mut() {
            let f = folder_key(&expand_as(kind_after, &r.draft.entry));
            let mut names: Vec<String> = Vec::new();
            if matches!(r.draft.action, "add" | "move") {
                names.extend(new_win.iter().filter(|(n, g)| **g == f && old_win.get(*n).is_some_and(|o| *o != f)).map(|(n, _)| n.clone()));
            }
            if matches!(r.draft.action, "remove" | "move" | "tidy") {
                names.extend(old_win.iter().filter(|(n, g)| **g == f && new_win.get(*n).is_some_and(|o| *o != f)).map(|(n, _)| n.clone()));
            }
            names.sort();
            names.dedup();
            r.wins = names;
        }
    }
    // PATH health before and after (the window's Preview: the planned value judged as the PATH
    // table would judge it); a danger the plan brings makes it not ready, a restore's too.
    let pr = |h: Hive, r: &Read| -> Vec<(health::Entry, Option<Facts>)> { health::entries_of(h, r, &|x| s.pc.expand(x)).into_iter().map(|e| { let f = if e.empty() { None } else { facts(&e.expanded, h == Hive::Machine) }; (e, f) }).collect() };
    let (s32, _, _) = reader.system_dirs();
    let after_read = Read::Value(after.clone());
    let report = |mine: &Read| -> health::Report {
        let (m, u) = if hive == Hive::User { (&other, mine) } else { (mine, &other) };
        let mut rows = pr(Hive::Machine, m);
        rows.extend(pr(Hive::User, u));
        health::judge(health::Input { machine: m, user: u, pathext_machine: &pathext_m, pathext_user: &pathext_u, rows, built: Some(health::merged(m, u, &|x| s.pc.expand(x))), system32: s32.clone() })
    };
    let before_report = report(&before);
    let after_report = report(&after_read);
    let (findings, new_danger) = findings_of(&after_report, &finding_keys(&before_report), hive);
    if new_danger {
        why.push("new_danger");
    }
    if hive == Hive::Machine {
        // The helper's own rules for a new Machine PATH (`helper::check_new`: not empty, System32
        // in it), as its job will hold it to.
        match crate::helper::check_new(&after.raw, &PlannedMachine { sys32: s32.clone(), s }) {
            Some(crate::helper::Reason::Empty) => why.push("empty"),
            Some(crate::helper::Reason::NoSystem32) => why.push("no_system32"),
            _ => {}
        }
        // Done here only from a shell already elevated (the helper's job in this process); else
        // it needs administrator rights (VibePath's window asks for them).
        if !machine_here(s) {
            why.insert(0, "needs_admin");
        }
    }
    let old: Vec<W> = entries.clone();
    let diff = crate::editor::diff(&old, &new_entries);
    Ok(Worked { before, after, rows, why, findings, diff, merged: after_report.merged_len, folders })
}

/// Machine PATH as a plan judges a new value by the helper's rules (`helper::check_new`): this
/// PC's System32 and the expansion as the plan reads it. Never read or written through this.
struct PlannedMachine<'a> {
    sys32: W,
    s: &'a Services,
}

impl crate::helper::MachinePath for PlannedMachine<'_> {
    fn read(&self) -> Read {
        Read::Error("not read here".into())
    }
    fn write(&self, _raw: &[u16], _kind: env::Kind) -> Result<(), u32> {
        Err(5)
    }
    fn system32(&self) -> W {
        self.sys32.clone()
    }
    fn expand(&self, raw: &[u16]) -> W {
        self.s.pc.expand(raw)
    }
}

/// Whether Machine PATH is changed here: the shell is already elevated (the companion
/// never raises itself) and this build has the helper's job to run in this process (a shipped
/// build; a dev-hooks build and the tests without one never write Machine PATH).
fn machine_here(s: &Services) -> bool {
    s.elevated == Some(true) && s.machine.is_some()
}

/// The entries a Machine PATH change would add or put back (the new value's entries
/// the value now does not have: an add, a restore, the undo of a remove), each judged for what
/// protects every account and every service that searches Machine PATH: written out in full, on
/// this PC's own fixed disks, not a share, a device path or a removable drive, not behind a
/// symbolic link (`folder_text`, the judge's walk, then the folder's own verdict). A refusal here
/// is hijack protection, not a caller limit. The entries that fail, as stored.
fn machine_unsafe(s: &Services, judge: &Judge, old: &[W], old_kind: env::Kind, new: &env::Value) -> Vec<String> {
    let expand_as = |kind: env::Kind, t: &[u16]| if kind == env::Kind::ExpandSz { s.pc.expand(t) } else { t.to_vec() };
    let items: Vec<Item> = if new.raw.is_empty() { Vec::new() } else { wide::split_semi(&new.raw).into_iter().enumerate().map(|(i, t)| Item { id: i, orig: None, text: t }).collect() };
    put_back(old, old_kind, &items, new.kind, &expand_as)
        .into_iter()
        .filter(|d| {
            let exp = expand_as(new.kind, &d.entry);
            // And only SYSTEM, Administrators and TrustedInstaller can change it, a
            // folder above it, or a junction on the way (`Folder::machine_safe`).
            let safe = !exp.contains(&wide::PERCENT) && folder_text(&exp).is_none() && judge.check_full(&exp).is_ok_and(|c| {
                let f = (s.folder)(&c);
                f.verdict.is_ok() && f.machine_safe
            });
            !safe
        })
        .map(|d| wide::lossy(&d.entry))
        .collect()
}

/// A value as a plan's document gives it: exact for User PATH, other accounts' profile folder
/// names masked without `--private` for Machine PATH.
fn plan_value(v: Option<&env::Value>, exact: bool, sh: &Shown) -> J {
    match v {
        None => obj! { "state" => "missing", "type" => J::Null, "length" => J::Null, "sha256" => J::Null, "value" => J::Null },
        Some(v) => {
            let (text, lossy, cut) = sh.value(&v.raw, exact);
            let mut o = obj! { "state" => "value", "type" => v.kind.word(), "length" => v.raw.len(), "sha256" => sha256_units(&v.raw), "value" => text };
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

/// `plan`: the change worked out and judged on the value as it is (`work_out`); for User PATH
/// saved as a plan file under a new id (no-replace, in the plans folder held as itself, old plans
/// pruned); for Machine PATH shown only.
fn plan_cmd(hive: Hive, edits: &Edits, private: bool, s: &Services) -> Result<J, Failure> {
    let reader = s.reader();
    let key = crate::journal::key(&reader.machine_guid(), &reader.user_sid());
    let before = s.pc.read(hive, "Path");
    let hidden = matches!(before, Read::Value(_)) && s.pc.path_holds_more(hive);
    let wk = work_out(s, &reader, &key, hive, edits, before, hidden)?;
    let now = (s.now_ms)();
    let exact = hive == Hive::User;
    let expand = |r: &[u16]| s.pc.expand(r);
    let sh = Shown::new(&s.accounts, private, &expand);
    let mut id: Option<String> = None;
    // Saved for apply: a User PATH plan, and a Machine PATH plan from a shell already elevated.
    let saved = hive == Hive::User || machine_here(s);
    if saved {
        let plans = plans_folder(s, true)?.ok_or_else(|| Failure::refused("VibePath's own folder for plans could not be used, so nothing was changed.", "plan_place"))?;
        prune_plans(&plans, now);
        let mut ms = now;
        for _ in 0..8 {
            // SAFETY: a plain query of this process's id.
            let pid = unsafe { windows_sys::Win32::System::Threading::GetCurrentProcessId() };
            let candidate = format!("{:015}-{:05}", ms.max(0), pid % 100_000);
            let file = PlanFile { app: APP.name.into(), contract: core::CONTRACT, id: candidate.clone(), made: now.div_euclid(1000), key: key.clone(), hive: crate::journal::hive_key(hive).into(), ready: wk.ready(), edits: edits.clone(), before: wk.before.value().map(Saved::of), after: Saved::of(&wk.after), folders: wk.folders.clone(), route: s.route.name.clone() };
            let body = serde_json::to_vec_pretty(&file).map_err(|_| Failure::new("io", "The plan could not be saved, so nothing was changed."))?;
            match plans.write(&format!("{candidate}.json"), &body, false) {
                Ok(()) => {
                    // A Machine PATH plan is bound in the helper's admin-only store (its
                    // id, the SHA-256 of these exact bytes, the time): an elevated apply takes only
                    // a Machine PATH plan whose file is exactly the one bound, so no program of the
                    // account can write one (nor turn a User PATH plan into one).
                    if hive == Hive::Machine
                        && let Some(m) = &s.machine
                        && let Err(e) = m.plans().bind_plan(&candidate, &sha256_bytes(&body), now.div_euclid(1000))
                    {
                        let _ = guard::delete_at(plans.held(), OsStr::new(&format!("{candidate}.json")));
                        return Err(Failure::refused("The Machine PATH plan could not be bound in VibePath's administrator-only records, so nothing was planned.", "plan_unbound").with_detail(crate::text::clean_max(&e, 200)));
                    }
                    id = Some(candidate);
                    break;
                }
                Err(guard::AtError::Exists) => ms += 1,
                Err(e) => {
                    let detail = if let guard::AtError::Io(io) = &e { core::os_words(io) } else { e.word().to_string() };
                    return Err(Failure::new("io", "The plan could not be saved, so nothing was changed.").with_state("plan_place").with_path(plans.path()).with_detail(detail));
                }
            }
        }
        if id.is_none() {
            return Err(Failure::new("io", "The plan could not be saved, so nothing was changed.").with_state("plan_place"));
        }
    }
    let rows: Vec<J> = wk
        .rows
        .iter()
        .map(|r| {
            let shown = sh.entry(&r.draft.entry, exact);
            let mut o = obj! { "action" => r.draft.action, "entry" => shown.0, "from" => r.draft.from, "to" => r.to, "allowed" => r.verdict.is_ok(), "reason" => r.verdict.err() };
            // A folder judged and allowed: what is told about it (never a refusal).
            if r.verdict.is_ok() && r.folder.is_some() {
                o.set("others_can_write", r.notes.iter().any(|n| OTHERS_NOTES.contains(n)));
                o.set("notes", J::Arr(r.notes.iter().map(|n| J::from(*n)).collect()));
            }
            if !r.shadows.is_empty() {
                o.set("shadows", J::Arr(r.shadows.iter().take(LIST_MAX).map(|n| J::from(n.as_str())).collect()));
            }
            if !r.wins.is_empty() {
                o.set("shadows_path", J::Arr(r.wins.iter().take(LIST_MAX).map(|n| J::from(crate::text::clean_max(n, 80))).collect()));
                o.set("shadows_path_total", r.wins.len());
            }
            if let Some(d) = &r.detail {
                o.set("detail", crate::text::clean_max(d, 200));
            }
            o
        })
        .collect();
    let mark = |m: crate::editor::Mark| match m {
        crate::editor::Mark::Same => "same",
        crate::editor::Mark::Added => "added",
        crate::editor::Mark::Removed => "removed",
        crate::editor::Mark::Moved => "moved",
    };
    let count = |m: crate::editor::Mark| wk.diff.iter().filter(|d| d.mark == m).count();
    let (added, removed, moved) = (count(crate::editor::Mark::Added), count(crate::editor::Mark::Removed), count(crate::editor::Mark::Moved));
    let diff: Vec<J> = wk.diff.iter().map(|d| obj! { "mark" => mark(d.mark), "entry" => sh.entry(&d.text, exact).0 }).collect();
    let (diff, diff_total, diff_cut) = core::cap_list(diff, DIFF_LIST_MAX);
    let change = crate::editor::summary(&wk.diff);
    let which = hive.word();
    let mut summary = match (&id, wk.ready()) {
        (Some(id), true) => format!("A plan for {which} PATH ({change}) is ready: apply {id} makes it so."),
        (Some(id), false) => format!("A plan for {which} PATH ({change}) was saved as {id}, but it is not ready: apply would refuse it."),
        (None, _) => format!("Machine PATH ({change}) is shown only: changing it needs administrator rights (a shell started as administrator, or VibePath's window)."),
    };
    let refused = wk.rows.iter().filter(|r| r.verdict.is_err()).count();
    if refused > 0 {
        summary.push_str(&format!(" {} not allowed here.", crate::text::count(refused, "row is", "rows are")));
    }
    let others = wk.rows.iter().filter(|r| r.verdict.is_ok() && r.notes.iter().any(|n| OTHERS_NOTES.contains(n))).count();
    if others > 0 {
        summary.push_str(&format!(" {} a folder other accounts can change (see notes).", crate::text::count(others, "row adds", "rows add")));
    }
    let mut moved_names: Vec<&String> = wk.rows.iter().flat_map(|r| r.wins.iter()).collect();
    moved_names.sort();
    moved_names.dedup();
    if !moved_names.is_empty() {
        summary.push_str(&format!(" {} would run from another folder.", crate::text::count(moved_names.len(), "program name", "program names")));
    }
    let expires = id.as_ref().and_then(|_| core::rfc3339((now + PLAN_DAYS * 86_400_000).div_euclid(1000)));
    let mut result = J::result(
        summary,
        vec![
            ("plan", obj! { "id" => id.clone(), "hive" => hive_word(hive), "ready" => wk.ready(), "route" => if saved { "here" } else { "needs_admin" }, "elevated" => hive == Hive::Machine && saved, "why" => J::Arr(wk.why.iter().map(|w| J::from(*w)).collect()), "expires_at" => expires }),
            ("before", plan_value(wk.before.value(), exact, &sh)),
            ("after", plan_value(Some(&wk.after), exact, &sh)),
            ("rows", J::Arr(rows)),
            ("diff", J::Arr(diff)),
            ("diff_total", J::from(diff_total)),
            ("more", J::from(diff_cut)),
            ("change", obj! { "added" => added, "removed" => removed, "moved" => moved }),
            ("findings", J::Arr(wk.findings.clone())),
            ("lengths", obj! { "value" => wk.after.raw.len(), "merged" => wk.merged, "value_limit" => crate::helper::MAX_NEW, "merged_limit" => health::MAX_VAR }),
        ],
    );
    result.set("withheld", core::withheld(private || exact, &["other_profile_names"]));
    Ok(result)
}

/// A refusal with the rows that are not allowed in `items` (`{ action, entry, reason }`).
fn not_allowed_items(rows: &[RowOut]) -> Vec<J> {
    rows.iter().filter_map(|r| r.verdict.err().map(|why| obj! { "action" => r.draft.action, "entry" => wide::lossy(&r.draft.entry), "reason" => why })).collect()
}

/// The companion's lock for a change of User PATH (`companion\apply.lock`, held as itself by
/// the held folder's handle, no sharing, gone when closed): one apply or undo at a time from
/// VibePath-cli.exe, so a second one reads User PATH only once the first has written it (and is
/// then `changed`), waited for at most `wait`.
fn change_lock(s: &Services) -> Result<(guard::OwnFolder, guard::Lock), Failure> {
    let dir = stamp_folder(s).map_err(|f| Failure { message: "VibePath's own data folder could not be used, so nothing was changed.".into(), ..f })?;
    let end = std::time::Instant::now() + s.wait;
    loop {
        match dir.lock("apply.lock") {
            Ok(l) => return Ok((dir, l)),
            Err(guard::AtError::Busy) if std::time::Instant::now() < end => std::thread::sleep(Duration::from_millis(20)),
            Err(guard::AtError::Busy) => return Err(Failure::new("busy", "Another apply or undo of VibePath-cli.exe was running, so nothing was changed.").with_state("running")),
            Err(guard::AtError::Io(e)) => return Err(Failure::new("io", "VibePath's own data folder could not be used, so nothing was changed.").with_detail(core::os_words(&e))),
            Err(e) => return Err(Failure::refused("VibePath's own data folder could not be used, so nothing was changed.", "stamp_place").with_detail(e.word())),
        }
    }
}

/// Live checks only: VIBEPATH_DEV_PAUSE=<step> holds the command at that step of a change
/// (`pending`: its record on disk, User PATH not written; `written`: User PATH written, the
/// outcome not), so a live check can kill it there. Never in a shipped build.
fn dev_pause(step: &str) {
    #[cfg(feature = "dev-hooks")]
    if std::env::var("VIBEPATH_DEV_PAUSE").as_deref() == Ok(step) {
        std::thread::sleep(Duration::from_secs(60));
    }
    let _ = step;
}

/// Every pending entry of `key` for `hive` whose program is gone, settled by what that PATH holds
/// now (`live`): done when it holds the entry's after, failed (not done) when its before, unknown
/// otherwise; each through `Journal::settle_orphan` (only while still pending in this fresh read
/// and its owner gone). The ids settled. (A Machine PATH entry settled as done keeps no helper
/// record id: its Undo is refused, never guessed.)
fn settle_orphans(j: &mut crate::journal::Journal, key: &str, hive: Hive, live: &Read) -> Vec<u64> {
    let holds = |v: Option<&crate::journal::Value>| match (v, live) {
        (Some(x), Read::Value(now)) => x.equals(now),
        (None, Read::Missing) => true,
        _ => false,
    };
    let mut out = Vec::new();
    if matches!(live, Read::Error(_)) {
        return out;
    }
    let which = hive.word();
    for e in j.of(key).into_iter().filter(|e| e.state == "pending" && e.hive() == Some(hive)) {
        let (state, said) = if holds(e.after.as_ref()) {
            ("done", format!("settled: {which} PATH held the new value"))
        } else if holds(e.before.as_ref()) {
            ("failed", format!("settled: {which} PATH held the old value, so it was not done"))
        } else {
            ("unknown", format!("settled: {which} PATH held neither value"))
        };
        let note = if e.note.is_empty() { format!("{said} ({NOTE})") } else { format!("{}; {said} ({NOTE})", e.note) };
        let id = e.id;
        if j.settle_orphan(key, crate::journal::Entry { state: state.into(), note, ..e }, &|o| o.gone()) {
            out.push(id);
        }
    }
    out
}

/// One change of User PATH (or, from a shell already elevated, Machine PATH) as apply and undo
/// make it.
struct Change<'a> {
    /// Which PATH.
    hive: Hive,
    /// An Undo of a Machine PATH change: the helper's own record of it (what the helper checks;
    /// the journal's word alone never undoes Machine PATH).
    record: Option<crate::records::Id>,
    /// What User PATH must still be (None: no value).
    expected: Option<env::Value>,
    /// What it becomes (None: removed: undo of a change that made it).
    new: Option<env::Value>,
    undoes: Option<u64>,
    note: String,
    /// For apply: the plans folder and the plan's id (its mark).
    plan: Option<(&'a guard::OwnFolder, &'a str)>,
    /// For apply of a Machine PATH plan: the SHA-256 of the plan's file, which its binding in the
    /// administrator-only records names. The binding is taken once the journal holds the change.
    binding: Option<String>,
    /// For undo: the entry that must be done (or settled done) in the journal as read under its
    /// lock when the way back is recorded.
    requires_done: Option<u64>,
}

/// What a change came to.
enum Made {
    Done(u64),
    /// Not made, with the journal saying so (its entry id, the reason, Windows' words).
    NotDone(u64, &'static str, Option<String>),
    /// The write succeeded but the value could not be checked. Keep the original copy.
    Unverified(u64),
    /// Made, but its outcome could not be written: the entry stays pending (the next apply or
    /// undo settles it as done, by the value); `why` the journal's refusal word.
    Unrecorded(u64, &'static str),
}

/// A plan's mark, `<id>.applied`: `{"state":"started","entry":<id>}` once the journal holds its
/// pending entry, `{"state":"done",...}` after; written whole by the plans folder's writer.
fn write_mark(plans: &guard::OwnFolder, id: &str, state: &str, entry: u64) -> Result<(), guard::AtError> {
    let body = serde_json::to_vec_pretty(&serde_json::json!({ "state": state, "entry": entry })).unwrap_or_default();
    plans.write(&format!("{id}.applied"), &body, true)
}

/// One write of User PATH, the window's `apply_job` steps for User PATH on the companion's
/// journal writes: the original value's .reg copy (once per PC, never replaced), the pending entry
/// with this program as its owner in ONE `update_locked` (any entry a killed command left settled
/// first), the plan's mark, User PATH read again (still `expected`, or nothing is written), written
/// by the window's own write with the type given, read back, the outcome in one more
/// `update_locked`. A refusal before the pending entry is on disk is an `Err` (nothing changed).
/// `own_copy`: the original value's .reg copy (its folder and name), when this made it.
fn make_change(s: &Services, key: &str, c: Change, own_copy: &mut Option<(guard::OwnFolder, String)>) -> Result<Made, Failure> {
    if !s.route.writes {
        return Err(Failure::refused("This development build changes User PATH only in its live-check stand-in, so nothing was changed.", "dev_seam"));
    }
    let hive = c.hive;
    // Machine PATH only from a shell already elevated, through the helper's own job; never a
    // removal of it (the helper refuses an empty one).
    let machine = match hive {
        Hive::User => None,
        Hive::Machine => match (&s.machine, machine_here(s), &c.new) {
            (Some(m), true, Some(_)) => Some(m),
            _ => return Err(Failure::refused("Machine PATH is changed only from a shell started as administrator (or in VibePath's window), so nothing was changed.", "needs_admin")),
        },
    };
    let which = hive.word();
    let file = s.paths.local_data.join("journal.json");
    // A fresh portable copy has no VibePath-data yet: made before the copy and the journal.
    data_root(s, true)?;
    let me = crate::store_lock::Owner::me().ok_or_else(|| Failure::new("io", "This program's start could not be read, so its change could not be recorded and nothing was changed."))?;
    // 3. The first change on this PC: the original value as a .reg copy, never replaced.
    if let Some(orig) = &c.expected {
        let mut parts = key.split('|');
        let name = crate::journal::original_name(hive, parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        let dir = guard::own_folder(&s.paths.local_data, &[], true).map_err(|r| Failure::refused(format!("The copy of the original {which} PATH could not be saved, so nothing was changed."), "original_copy").with_detail(r.word()))?;
        match dir.write(&name, &crate::regfile::export(hive, orig), false) {
            Ok(()) => *own_copy = Some((dir, name)),
            Err(guard::AtError::Exists) => {}
            Err(e) => {
                let detail = if let guard::AtError::Io(io) = &e { core::os_words(io) } else { e.word().to_string() };
                return Err(Failure::new("io", format!("The copy of the original {which} PATH could not be saved, so nothing was changed.")).with_state("original_copy").with_path(&s.paths.local_data.join(&name)).with_detail(detail));
            }
        }
    }
    // 2. The pending entry, its id chosen under the journal's lock from the file as it is then.
    let live_user = s.pc.read(Hive::User, "Path");
    let live_machine = s.pc.read(Hive::Machine, "Path");
    let now = (s.now_ms)();
    let pending = crate::journal::Entry {
        id: 0,
        at: now.div_euclid(1000),
        hive: crate::journal::hive_key(hive).into(),
        before: c.expected.as_ref().map(crate::journal::Value::of),
        after: c.new.as_ref().map(crate::journal::Value::of),
        state: "pending".into(),
        note: c.note.clone(),
        undoes: c.undoes,
        record: None,
        owner: Some(me),
    };
    let required = c.requires_done;
    let id = crate::store_lock::update_locked::<crate::journal::Journal, u64, ()>(&file, s.wait, HISTORY_CAP, |j| {
        settle_orphans(j, key, Hive::User, &live_user);
        settle_orphans(j, key, Hive::Machine, &live_machine);
        if let Some(r) = required
            && !j.of(key).iter().any(|e| e.id == r && e.state == "done")
        {
            return Err(());
        }
        Ok(j.add(key, pending.clone(), now.max(0) as u64))
    })
    .map_err(|r| journal_refused(&r, "so nothing was changed.", &file))?;
    let entry = crate::journal::Entry { id, owner: None, ..pending };
    // The outcome; a Machine PATH change done also keeps the helper's record id (what its Undo
    // names) and the value as the helper read it back.
    let finish = |state: &str, said: &str, record: Option<String>, after: Option<&env::Value>| -> Result<(), crate::store_lock::Refused<()>> {
        let e = crate::journal::Entry {
            state: state.into(),
            note: if said.is_empty() { entry.note.clone() } else { format!("{}; {said}", entry.note) },
            record,
            after: after.map(crate::journal::Value::of).or_else(|| entry.after.clone()),
            ..entry.clone()
        };
        let put = |j: &mut crate::journal::Journal| {
            j.put(key, e.clone());
            Ok::<(), ()>(())
        };
        crate::store_lock::update_locked::<crate::journal::Journal, (), ()>(&file, s.wait, HISTORY_CAP, put).or_else(|_| crate::store_lock::update_locked::<crate::journal::Journal, (), ()>(&file, s.wait, HISTORY_CAP, put))
    };
    // A Machine PATH plan's binding is used up here, not sooner: the journal now holds the
    // change, so the plan is spent either way. A refusal before this point (the journal busy,
    // the original copy not saved) leaves the plan as it was, and the same apply can be tried
    // again.
    if let (Some(sha), Some(job), Some((_, plan))) = (&c.binding, machine, c.plan)
        && let Err(e) = job.plans().take_plan(plan, sha, now.div_euclid(1000))
    {
        let _ = finish("refused", "not done: the plan's binding in the administrator-only records could not be used", None, None);
        return Ok(Made::NotDone(id, "refused", Some(crate::text::clean_max(&e, 200))));
    }
    if let Some((plans, plan)) = c.plan
        && let Err(e) = write_mark(plans, plan, "started", id)
    {
        let _ = finish("failed", "not done: the plan could not be marked as applied", None, None);
        let detail = if let guard::AtError::Io(io) = &e { core::os_words(io) } else { e.word().to_string() };
        return Ok(Made::NotDone(id, "plan_place", Some(detail)));
    }
    dev_pause("pending");
    // The value once more right before the write (the registry has no compare-and-swap: this
    // keeps the window short); another program's value meanwhile is never written over.
    let again = s.pc.read(hive, "Path");
    let still = match (&again, &c.expected) {
        (Read::Value(v), Some(e)) => v == e && !s.pc.path_holds_more(hive),
        (Read::Missing, None) => true,
        _ => false,
    };
    if !still {
        let _ = finish("failed", &format!("not done: {which} PATH changed meanwhile"), None, None);
        return Ok(Made::NotDone(id, "changed", None));
    }
    let mut record: Option<String> = None;
    let mut written: Option<env::Value> = None;
    if let (Some(job), Some(new)) = (machine, &c.new) {
        // 4-5. Machine PATH: the helper's own job (`helper::work`: its rules, its record of this
        // change first, the write as REG_EXPAND_SZ or an Undo's recorded type, the read back),
        // run in this elevated process; the answer as the window's `apply_job` takes it.
        match job.change(&crate::helper::Request { expected: c.expected.clone(), new: new.raw.clone(), undo: c.record }) {
            crate::helper::Answer::Done(after, rid) => {
                record = Some(crate::records::hex(&rid));
                written = after;
            }
            crate::helper::Answer::Refused(crate::helper::Reason::Changed, _) => {
                let _ = finish("refused", crate::helper::Reason::Changed.words(), None, None);
                return Ok(Made::NotDone(id, "changed", None));
            }
            crate::helper::Answer::Refused(r, _) => {
                let _ = finish("refused", r.words(), None, None);
                return Ok(Made::NotDone(id, "refused", Some(r.words().to_string())));
            }
            crate::helper::Answer::Failed(0, None) => {
                let _ = finish("pending", "Machine PATH was written but its value could not be confirmed", None, None);
                return Ok(Made::Unverified(id));
            }
            crate::helper::Answer::Failed(0, Some(_)) => {
                let _ = finish("failed", "Machine PATH read back differently: another program changed it at the same moment", None, None);
                return Ok(Made::NotDone(id, "read_back", None));
            }
            crate::helper::Answer::Failed(code, _) => {
                let words = crate::host::code_words(code);
                let _ = finish("failed", &format!("Machine PATH could not be written ({words})"), None, None);
                return Ok(Made::NotDone(id, "not_written", Some(words)));
            }
        }
        dev_pause("written");
    } else {
        // 4-5. User PATH: the window's own write (the type given, nothing expanded), read back.
        let wrote = match &c.new {
            Some(v) => s.pc.write_user_path(&v.raw, v.kind),
            None => s.pc.delete_user_path(),
        };
        if let Err(code) = wrote {
            let words = crate::host::code_words(code);
            let _ = finish("failed", &format!("User PATH could not be written ({words})"), None, None);
            return Ok(Made::NotDone(id, "not_written", Some(words)));
        }
        dev_pause("written");
        let back = s.pc.read(Hive::User, "Path");
        if matches!(back, Read::Error(_)) {
            let _ = finish("pending", "User PATH was written but could not be read back", None, None);
            return Ok(Made::Unverified(id));
        }
        let landed = match (&back, &c.new) {
            (Read::Value(v), Some(n)) => v == n,
            (Read::Missing, None) => true,
            _ => false,
        };
        if !landed {
            let _ = finish("failed", "User PATH read back differently: another program changed it at the same moment", None, None);
            return Ok(Made::NotDone(id, "read_back", None));
        }
    }
    // 6. The outcome; then the plan's mark.
    if let Err(r) = finish("done", "", record, written.as_ref()) {
        return Ok(Made::Unrecorded(id, r.word()));
    }
    if let Some((plans, plan)) = c.plan {
        let _ = write_mark(plans, plan, "done", id);
    }
    Ok(Made::Done(id))
}

/// `make_change`; the original value's .reg copy it made itself goes again when nothing was changed,
/// as the window's does, and one that was there before is never touched.
fn change_path(s: &Services, key: &str, c: Change) -> Result<Made, Failure> {
    let mut own_copy = None;
    let made = make_change(s, key, c, &mut own_copy);
    if let (Some((dir, name)), Err(_) | Ok(Made::NotDone(..))) = (&own_copy, &made) {
        let _ = guard::delete_at(dir.held(), std::ffi::OsStr::new(name));
    }
    made
}

/// The document of a change made (or not) by apply or undo: `key` names its object (`applied`,
/// `undone`), `head` its own fields; the summary leads with what was changed.
fn made_doc(s: &Services, hive: Hive, made: Made, key: &str, head: Vec<(&str, J)>, what: &str) -> Outcome<J> {
    let which = hive.word();
    let now = s.pc.read(hive, "Path");
    let sha = now.value().map(|v| sha256_units(&v.raw));
    let mut o = J::obj(head);
    // apply: `entry` (this change) and `undo`; undo: `new_entry` (the way back), `entry` being the
    // change gone back from.
    let (id_key, undo_key) = if key == "applied" { ("entry", Some("undo")) } else { ("new_entry", None) };
    let (summary, error, broadcast) = match made {
        Made::Done(id) => {
            o.set(id_key, id);
            if let Some(k) = undo_key {
                o.set(k, id);
            }
            o.set("state", "done");
            o.set("reason", J::Null);
            (format!("{which} PATH changed: {what} (journal entry {id}; undo {id} goes back)."), None, Some(broadcast_after(s)))
        }
        Made::NotDone(id, why, detail) => {
            o.set(id_key, id);
            if let Some(k) = undo_key {
                o.set(k, J::Null);
            }
            o.set("state", "not_done");
            o.set("reason", why);
            let mut f = match why {
                "changed" | "read_back" => Failure::new("changed", format!("{which} PATH changed while the change was being made, so it was not made (the journal says so).")),
                "plan_place" => Failure::new("io", "The plan could not be marked as applied, so nothing was changed (the journal says so).").with_state("plan_place"),
                "refused" => Failure::refused("The administrator step's own rules refused the change, so nothing was changed (the journal says so; detail says why).", "machine_refused"),
                _ => Failure::new("io", format!("{which} PATH could not be written, so nothing was changed (the journal says so).")),
            };
            if let Some(d) = detail {
                f = f.with_detail(d);
            }
            (format!("{which} PATH was not changed: {what} was not made (journal entry {id} says so)."), Some(f), None)
        }
        Made::Unverified(id) => {
            o.set(id_key, id);
            if let Some(k) = undo_key {
                o.set(k, J::Null);
            }
            o.set("state", "partial");
            o.set("reason", "read_back");
            let message = format!("Windows accepted the write to {which} PATH but its value could not be confirmed. Journal entry {id} stays pending.");
            (message.clone(), Some(Failure::new("partial", message)), Some(obj! { "sent" => false, "state" => "not_finished", "explorer_has_new_path" => J::Null, "next_at" => J::Null }))
        }
        Made::Unrecorded(id, word) => {
            o.set(id_key, id);
            if let Some(k) = undo_key {
                o.set(k, J::Null);
            }
            o.set("state", "partial");
            o.set("reason", "outcome_not_written");
            (
                if hive == Hive::Machine {
                    format!("Machine PATH changed: {what}, but the journal could not be told it was done (entry {id} stays pending; the next apply or undo settles it as done, without the administrator step's record, so undo cannot go back from it).")
                } else {
                    format!("User PATH changed: {what}, but the journal could not be told it was done (entry {id} stays pending; the next apply or undo settles it as done, then undo {id} goes back).")
                },
                Some(Failure::new("partial", format!("{which} PATH was changed, but its record could not be finished: the journal entry stays pending until the next apply or undo settles it.")).with_detail(word)),
                Some(broadcast_after(s)),
            )
        }
    };
    o.set("sha256", sha);
    let mut rest = vec![(key, o)];
    rest.push(("broadcast", broadcast.unwrap_or_else(|| obj! { "sent" => false, "state" => "not_changed", "explorer_has_new_path" => J::Null, "next_at" => J::Null })));
    Outcome { result: Some(J::result(summary, rest)), error }
}

/// `apply <id>`: the plan loaded (the plans folder held, `<id>.lock` held while it runs, a mark
/// means applied), checked again from the start (`work_out` on User PATH as it is now: the same
/// value before, the same value after, every rule holding, every folder the very one judged), then
/// made (`make_change`).
fn apply_cmd(id: &str, s: &Services) -> Outcome<J> {
    let r = (|| -> Result<Outcome<J>, Failure> {
        if !s.route.writes {
            return Err(Failure::refused("This development build changes User PATH only in its live-check stand-in, so nothing was changed.", "dev_seam"));
        }
        let gone = || Failure::new("not_found", format!("There is no plan with that id: it was never made, or it is more than {PLAN_DAYS} days old.")).with_value(OsStr::new(id));
        let now = (s.now_ms)();
        if plan_ms(id).is_none_or(|ms| ms < now - PLAN_DAYS * 86_400_000 || ms > now + 86_400_000) {
            return Err(gone());
        }
        let Some(plans) = plans_folder(s, false)? else { return Err(gone()) };
        let _plan_lock = match plans.lock(&format!("{id}.lock")) {
            Ok(l) => l,
            Err(guard::AtError::Busy) => return Err(Failure::new("busy", "Another apply of this plan is running, so nothing was changed.").with_state("running")),
            Err(e) => return Err(Failure::refused("Something VibePath did not make is where this plan's lock file goes, so nothing was changed.", "plan_place").with_detail(e.word())),
        };
        let bytes = match plans.read_capped(&format!("{id}.json"), PLAN_CAP) {
            Ok(b) => b,
            Err(guard::ReadRefusal::Missing) => return Err(gone()),
            Err(e) => return Err(Failure::refused("The plan file is not a regular file VibePath can read, so nothing was changed.", "plan_place").with_detail(e.word())),
        };
        let plan: PlanFile = match serde_json::from_slice::<PlanFile>(&bytes) {
            Ok(p) if p.app == APP.name && p.contract == core::CONTRACT && p.id == id && matches!(p.hive.as_str(), "user" | "machine") => p,
            _ => return Err(Failure::refused("That plan is damaged or was changed by hand, so nothing was changed.", "plan_damaged")),
        };
        if plan.route != s.route.name {
            return Err(Failure::new("changed", "That plan was made for another User PATH (a development build's live-check stand-in, or the real one), so nothing was changed.").with_state("other_route"));
        }
        // Machine PATH only from a shell already elevated (the helper's job in this process).
        let hive = if plan.hive == "user" { Hive::User } else { Hive::Machine };
        if hive == Hive::Machine && !machine_here(s) {
            return Err(Failure::refused("Machine PATH is changed only from a shell started as administrator (or in VibePath's window): it needs administrator rights.", "needs_admin"));
        }
        let reader = s.reader();
        let key = crate::journal::key(&reader.machine_guid(), &reader.user_sid());
        if plan.key != key {
            return Err(Failure::new("changed", "That plan was made on another PC or for another account, so nothing was changed.").with_state("other_account"));
        }
        // A plan is applied once: its mark, or its entry in the journal (a command killed between
        // the two leaves the entry, whose note names the plan), says it was. A done entry: applied;
        // any other (an apply that did not change User PATH): spent.
        let base = format!("{NOTE} plan {id}");
        let ours = |e: &crate::journal::Entry| e.note.strip_prefix(&base).is_some_and(|rest| rest.is_empty() || rest.starts_with(' ') || rest.starts_with(';'));
        let marked = match plans.read_capped(&format!("{id}.applied"), 4096) {
            Err(guard::ReadRefusal::Missing) => None,
            Ok(b) => Some(serde_json::from_slice::<serde_json::Value>(&b).ok().and_then(|v| v.get("entry").and_then(|e| e.as_u64()))),
            Err(_) => Some(None),
        };
        let journal = read_journal(s)?.unwrap_or_default();
        let entry = journal.of(&key).into_iter().find(|e| marked.flatten() == Some(e.id) || ours(e));
        if marked.is_some() || entry.is_some() {
            return Err(match entry {
                Some(e) if e.state != "done" => {
                    let outcome = match e.state.as_str() {
                        "pending" => "pending",
                        "unknown" => "unknown",
                        _ => "not_done",
                    };
                    Failure::refused("This plan was used already. Check its journal entry and make a new plan.", "spent").with_detail(e.id.to_string()).with_items(vec![obj! { "entry" => e.id, "outcome" => outcome }])
                }
                Some(e) => Failure::refused("This plan was applied already: a plan is applied once. Make a new plan.", "applied").with_detail(e.id.to_string()),
                None => match marked.flatten() {
                    Some(id) => Failure::refused("This plan was applied already: a plan is applied once. Make a new plan.", "applied").with_detail(id.to_string()),
                    None => Failure::refused("This plan was applied already: a plan is applied once. Make a new plan.", "applied"),
                },
            });
        }
        let note = format!("{base}{} ({})", plan.edits.restore.map(|r| format!(" restore {r}")).unwrap_or_default(), s.route.name);
        let (_dir, _change_lock) = change_lock(s)?;
        // A Machine PATH plan is applied only when its file is exactly the one the
        // elevated plan bound in the helper's admin-only store. Asked here, before anything else
        // is looked at; the binding is taken (used once) by `make_change`, when the journal holds
        // the change, so an apply refused before that for a passing reason can be tried again. A
        // User PATH plan has no binding, so it can never become a Machine PATH apply.
        let binding = (hive == Hive::Machine).then(|| sha256_bytes(&bytes));
        if let Some(sha) = &binding {
            let held = s.machine.as_ref().ok_or_else(|| "no administrator step here".to_string()).and_then(|m| m.plans().holds_plan(id, sha, (s.now_ms)().div_euclid(1000)));
            if let Err(e) = held {
                return Err(Failure::refused("That Machine PATH plan is not the one an elevated plan bound in VibePath's administrator-only records (the file was changed, or never bound), so nothing was changed.", "plan_unbound").with_detail(crate::text::clean_max(&e, 200)));
            }
        }
        let which = hive.word();
        let before = s.pc.read(hive, "Path");
        let hidden = matches!(before, Read::Value(_)) && s.pc.path_holds_more(hive);
        let same_before = match (&before, &plan.before) {
            (Read::Value(v), Some(b)) => *v == b.value(),
            (Read::Missing, None) => true,
            _ => false,
        };
        if !same_before {
            let now_sha = before.value().map(|v| sha256_units(&v.raw)).unwrap_or_default();
            return Err(Failure::new("changed", format!("{which} PATH is not the value the plan was made from (another program, the window or another plan changed it), so nothing was changed. Make a new plan.")).with_detail(now_sha));
        }
        let wk = work_out(s, &reader, &key, hive, &plan.edits, before, hidden)?;
        if wk.after != plan.after.value() {
            return Err(Failure::new("changed", "The plan works out to another value now (a folder Tidy judged changed, or the journal's version did), so nothing was changed. Make a new plan."));
        }
        if !wk.ready() {
            let first = if wk.why.contains(&"machine_unsafe") && machine_here(s) { "machine_unsafe" } else { wk.why.first().copied().unwrap_or("not_ready") };
            let f = match first {
                "partial_value" => Failure::refused(format!("{which} PATH is shown only in part (another registry type, or text hidden after its first part), so writing it would replace all of it: nothing was changed."), "partial_value"),
                "bad_value" => Failure::refused("The planned value holds a control or direction character, so nothing was changed.", "bad_value"),
                "too_long" => Failure::refused("The planned value is over 32 766 characters, so nothing was changed.", "too_long"),
                "no_change" => Failure::refused("The plan changes nothing, so nothing was changed.", "no_change"),
                "needs_admin" => Failure::refused("Machine PATH is changed only from a shell started as administrator (or in VibePath's window): it needs administrator rights.", "needs_admin"),
                "machine_unsafe" => Failure::refused("The plan would put a folder into Machine PATH that is not on this PC's own fixed disks, or is reached through a link, so nothing was changed.", "machine_unsafe").with_items(not_allowed_items(&wk.rows)),
                "empty" | "no_system32" => Failure::refused("The planned Machine PATH would be empty or lack System32, which the administrator step never writes, so nothing was changed.", "machine_refused").with_detail(first),
                _ => Failure::refused("The plan is not ready: a folder it adds cannot be added (its reason in items), or the change brings a new danger finding: nothing was changed.", "not_ready").with_items(not_allowed_items(&wk.rows)).with_detail(wk.why.join(",")),
            };
            return Err(f);
        }
        // Every folder judged now is the very one judged for the plan: the same place, the same
        // identity (a folder without one is never taken as the same).
        let moved_folder = wk.folders.iter().any(|f| !plan.folders.iter().any(|p| p.entry == f.entry && p.real == f.real && p.id == f.id && p.id.is_some()));
        if moved_folder || wk.folders.len() != plan.folders.len() {
            return Err(Failure::new("changed", "A folder the plan adds or moves is no longer the very folder it judged, so nothing was changed. Make a new plan."));
        }
        let change = crate::editor::summary(&wk.diff);
        // A restore is a new change, as the window's Restore this version is (`undoes` stays for
        // an Undo; the restored entry's id is in the note).
        let made = change_path(s, &key, Change { hive, record: None, expected: wk.before.value().cloned(), new: Some(wk.after.clone()), undoes: None, note, plan: Some((&plans, id)), binding, requires_done: None })?;
        Ok(made_doc(s, hive, made, "applied", vec![("plan", J::from(id)), ("hive", J::from(crate::journal::hive_key(hive)))], &change))
    })();
    match r {
        Ok(o) => o,
        Err(f) => Outcome::fail(f),
    }
}

/// Whether `undo` would go back from `e` now, and to what (None: remove User PATH), or why not
/// (of `WHY_NOT_VALUES`): the window's rule (`journal::undo`: a done change, while PATH still holds
/// what it wrote), plus a pending User PATH entry whose program is gone while PATH holds what it
/// would have written (a killed apply). A Machine PATH change only from a shell already elevated
/// (`machine`), and only with the helper's own record of it (`no_record`: the journal's word
/// alone never undoes Machine PATH, as in the window). `now` and `hidden`: that PATH as just read.
fn undo_check(e: &crate::journal::Entry, now: &Read, hidden: bool, machine: bool) -> Result<Option<env::Value>, &'static str> {
    let hive = match e.hive() {
        Some(Hive::Machine) if !machine => return Err("needs_admin"),
        Some(Hive::Machine) if e.state == "done" && crate::journal::record_id(e).is_none() => return Err("no_record"),
        Some(Hive::Machine) if e.state != "done" => return Err("not_done"),
        Some(h) => h,
        None => return Err("unusable"),
    };
    if matches!(now, Read::Error(_)) {
        return Err("unreadable");
    }
    if let Read::Value(v) = now
        && controller::partial_value(hive, v.kind, hidden, true).is_some()
    {
        return Err("partial_value");
    }
    let holds = |x: Option<&crate::journal::Value>| match (x, now) {
        (Some(a), Read::Value(v)) => a.equals(v),
        (None, Read::Missing) => true,
        _ => false,
    };
    match e.state.as_str() {
        "done" => crate::journal::undo(e, now).map_err(|why| if why.starts_with("PATH changed since") { "changed" } else if why.starts_with("PATH could not be read") { "unreadable" } else { "not_done" }),
        "pending" if e.owner.is_some_and(|o| !o.gone()) => Err("running"),
        "pending" if holds(e.after.as_ref()) => Ok(e.before.as_ref().map(crate::journal::Value::to_env)),
        "pending" if holds(e.before.as_ref()) => Err("not_done"),
        "pending" => Err("changed"),
        _ => Err("not_done"),
    }
}

/// `undo <id>`: the entry found in the journal as it is now, checked (`undo_check`), then the way
/// back made as a new change (`make_change`), its type the one the value had (`Kind::restored`).
fn undo_cmd(id: u64, s: &Services) -> Outcome<J> {
    let r = (|| -> Result<Outcome<J>, Failure> {
        let reader = s.reader();
        let key = crate::journal::key(&reader.machine_guid(), &reader.user_sid());
        let idv = id.to_string();
        let find = || -> Result<crate::journal::Entry, Failure> {
            let j = read_journal(s)?.unwrap_or_default();
            j.of(&key).into_iter().find(|e| e.id == id).ok_or_else(|| Failure::new("not_found", "The journal has no change with that id on this PC for this account.").with_value(OsStr::new(&idv)))
        };
        // Nothing is made or locked for an entry that is not there; once the lock is held, the
        // entry is read again as it is then.
        let first = find()?;
        if !s.route.writes {
            return Err(Failure::refused("This development build changes User PATH only in its live-check stand-in, so nothing was changed.", "dev_seam"));
        }
        if route_of(&first.note) != s.route.name {
            return Err(Failure::new("changed", "That change was made on another User PATH (a development build's live-check stand-in, or the real one), so it is not undone here.").with_state("other_route").with_value(OsStr::new(&idv)));
        }
        let (_dir, _change_lock) = change_lock(s)?;
        let e = find()?;
        let hive = e.hive().unwrap_or(Hive::User);
        let which = hive.word();
        let now = s.pc.read(hive, "Path");
        let hidden = matches!(now, Read::Value(_)) && s.pc.path_holds_more(hive);
        let back = undo_check(&e, &now, hidden, machine_here(s)).map_err(|why| {
            let f = match why {
                "needs_admin" => Failure::refused("That is a Machine PATH change: undoing it needs administrator rights (a shell started as administrator, or VibePath's window).", "needs_admin"),
                "no_record" => Failure::refused("That Machine PATH change has no record of the administrator step's, so it is not undone (the journal's word alone never undoes Machine PATH).", "no_record"),
                "changed" => Failure::new("changed", format!("{which} PATH changed since that change, so undoing it would throw that away: nothing was changed.")),
                "running" => Failure::refused("The program making that change is still running, so it is not undone.", "running"),
                "unreadable" => Failure::new("io", format!("{which} PATH could not be read, so nothing was changed.")).with_state("unreadable"),
                "partial_value" => Failure::refused(format!("{which} PATH is shown only in part (another registry type, or text hidden after its first part), so writing it would replace all of it: nothing was changed."), "partial_value"),
                "unusable" => Failure::refused("That journal entry cannot be read as one of VibePath's, so it is not undone.", "unusable"),
                _ => Failure::refused("Only a change that was done can be undone.", "not_done"),
            };
            f.with_value(OsStr::new(&idv))
        })?;
        if let Some(v) = &back
            && let Some(r) = crate::helper::check_value(&v.raw)
        {
            return Err(match r {
                crate::helper::Reason::TooLong => Failure::refused("The value to go back to is over 32 766 characters, so nothing was changed.", "too_long"),
                _ => Failure::refused("The value to go back to holds a control or direction character, so nothing was changed.", "bad_value"),
            });
        }
        // What goes back is put back as the window's Undo puts it (`journal::undo`): the folders it
        // re-adds were the person's PATH before, and the window judges none of them either.
        let new = back.map(|v| env::Value { kind: v.kind.restored(), raw: v.raw });
        // What going back would put back into Machine PATH is judged for every
        // account's and service's sake (User PATH: as the window's Undo, unjudged).
        if hive == Hive::Machine
            && let Some(v) = &new
        {
            let old: Vec<W> = now.value().filter(|n| !n.raw.is_empty()).map(|n| wide::split_semi(&n.raw)).unwrap_or_default();
            let bad = machine_unsafe(s, &reader.judge, &old, now.value().map_or(env::Kind::ExpandSz, |n| n.kind), v);
            if !bad.is_empty() {
                return Err(Failure::refused("Going back would put a folder into Machine PATH that is not on this PC's own fixed disks, or is reached through a link, so nothing was changed.", "machine_unsafe").with_items(bad.into_iter().map(|b| obj! { "entry" => b }).collect()).with_value(OsStr::new(&idv)));
            }
        }
        let what = format!("went back from change {id}");
        let record = if hive == Hive::Machine { crate::journal::record_id(&e) } else { None };
        let made = change_path(s, &key, Change { hive, record, expected: now.value().cloned(), new, undoes: Some(id), note: format!("{NOTE} undo ({})", s.route.name), plan: None, binding: None, requires_done: Some(id) })?;
        Ok(made_doc(s, hive, made, "undone", vec![("entry", J::from(id))], &what))
    })();
    match r {
        Ok(o) => o,
        Err(f) => Outcome::fail(f),
    }
}

/// `export <id> --reg <file.reg>`: History's Export .reg... (the window's `export`): the value a
/// change in the journal wrote (with `--before`, the value it replaced) as a .reg file of that
/// PATH (`regfile::export`, the window's bytes), written by core's output writer under the
/// family's rules for an output file (checked before any work; never over a file unless
/// `--overwrite`; never into VibePath's own folders). The registry is not touched: a .reg file
/// writes it only when someone opens it later, after Windows' own question.
fn export_cmd(id: u64, before: bool, call: &Call, s: &Services) -> Result<J, Failure> {
    let reader = s.reader();
    let key = crate::journal::key(&reader.machine_guid(), &reader.user_sid());
    let idv = id.to_string();
    let j = read_journal(s)?.unwrap_or_default();
    let e = j.of(&key).into_iter().find(|e| e.id == id).ok_or_else(|| Failure::new("not_found", "The journal has no change with that id on this PC for this account.").with_value(OsStr::new(&idv)))?;
    let Some(hive) = e.hive() else { return Err(Failure::refused("That journal entry cannot be read as one of VibePath's, so nothing was exported.", "unusable").with_value(OsStr::new(&idv))) };
    let which = if before { "before" } else { "after" };
    let Some(v) = (if before { e.before.as_ref() } else { e.after.as_ref() }) else {
        return Err(Failure::refused("That PATH had no value there (it was not there, or the change removed it), so nothing was exported.", "no_value").with_value(OsStr::new(&idv)));
    };
    let value = v.to_env();
    call.write("--reg", &crate::regfile::export(hive, &value))?;
    let file = call.file("--reg").map(|f| f.path.shown().to_string_lossy().into_owned());
    let summary = format!("The {} PATH {} change {id} was saved as a .reg file; the registry was not changed.", hive.word(), if before { "from before" } else { "written by" });
    Ok(J::result(summary, vec![("entry", J::from(id)), ("hive", J::from(crate::journal::hive_key(hive))), ("value", J::from(which)), ("length", J::from(value.raw.len())), ("sha256", J::from(sha256_units(&value.raw))), ("file", J::from(file))]))
}
