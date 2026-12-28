# VibePath

Why does `python` run THAT one? VibePath shows why a command runs the program it does, and gives
you a safe way to clean up PATH, with a journal and undo. For Windows.

Type a command and see every file it could mean, in the order cmd, PowerShell 7, Windows
PowerShell 5.1, a program and the Run box would find them: which one wins, what it hides, and who
made and signed each file. Ask from a new window's point of view, from VibePath's own, or from any
running program of yours, such as that one terminal that acts up. Then PATH itself: what is dead,
doubled, broken or dangerous (a PC-wide PATH folder anyone can write to, for one), which running
programs still have an old PATH, and an editor with a preview before anything changes. It is
written in Rust with a native Slint interface, with no browser engine inside.

## What it does and doesn't do

- **It never runs a file it finds,** not even with `--version`, and never asks a shell. Everything
  comes from the registry, the file system and the running programs' memory.
- **Your PATH changes only when you apply an edit.** Every change is in the journal (the History
  tab) and can be undone, as long as PATH has not changed again since. Before the first change to a PATH, VibePath saves a `.reg` copy of it as
  it was.
- **Admin rights only for the PC-wide PATH:** one Windows prompt per change, in a short helper that
  does that one job and exits. Your own PATH needs none, and VibePath itself never runs elevated.
  The helper is this same program, started again with administrator rights. The Windows prompt
  shows its publisher. Check it before you agree.
- **Keeps** its settings in `%APPDATA%\com.tedkj.vibepath` and the PATH journal with the `.reg`
  copies in `%LOCALAPPDATA%\com.tedkj.vibepath`. The journal files each change under this PC's
  machine ID and your account's ID (its SID), so one stick can serve several PCs and people; both
  stay in that file and are never sent anywhere. For the PC-wide PATH only, the helper
  also keeps its own undo records in `HKLM\SOFTWARE\VibePath`, where only administrators can
  write.
- **Portable:** with a file named `portable` beside `VibePath.exe`, or on a USB stick or SD card,
  it keeps everything in `VibePath-data` beside the exe instead. A copy on the drive that holds
  Windows or your AppData folder is never taken for a stick or a card: there only the `portable`
  file makes it portable.

## What it connects to

Only network shares that are on your PATH, to see that they exist, and getvibeware.com when you
press About's "Check this install". No accounts, no ads, no telemetry.

The check of this copy's own files stays offline, so it does not ask whether the signing
certificate was revoked. It compares each file with the signed release list instead. An old copy
of that list can hide that a newer version exists. It cannot make a changed file pass.

## From a script or an AI agent

`VibePath-cli.exe`, installed beside `VibePath.exe` (by default in
`%LOCALAPPDATA%\Programs\VibePath`), is VibePath for scripts and AI agents: a console program that
answers with one JSON document on stdout (exit code 0 done, 1 not done, 2 wrong command line), so
`$x = & VibePath-cli.exe which python` in PowerShell waits for it and captures the answer.
`VibePath-cli.exe help` describes every command, option, field and error code, so an agent that
has never seen VibePath can use it from that alone. Every answer says whether the command line ran
`elevated` (it never elevates itself). `--out <file.json>` also writes the document to a file, on
every outcome but a wrong command line; it is refused before any work when its name does not end
in `.json`, when its folder does not exist, when it would land in VibePath's own folders (or,
elevated, in Windows, Program Files or a Startup folder), or when a file is already there (unless
`--overwrite`). A refusal carries a word in `error.state` (`exists`, `own_folder`, ...), never
advice.

| Command | What it does |
|---|---|
| `which <command> [--context new\|self\|<pid>] [--started <time>] [--shell cmd\|pwsh\|powershell\|program\|run] [--details] [--private]` | What the name would run in each shell, and why: every match in each shell's order, the winner, what shadows the rest; from a new window's PATH, this command line's own (its caller's shell), or a running program's |
| `path [--limit N] [--private]` | Machine PATH and User PATH as stored, each entry as stored and expanded with what it is (there, missing, duplicate, the same folder as an earlier one, relative, on another machine...) and what is wrong with it, PATHEXT, and the PATH a program started now gets |
| `stale [--limit N] [--private]` | Which of your running programs started with an older PATH, and which programs to restart |
| `plan user [--add <folder>]... [--remove <entry>]... [--move <entry>]... [--first \| --before <entry> \| --after <entry>] [--clean] [--tidy] [--restore <id>]` | Works out a change to your User PATH (the window's editor and Preview) and saves it as a plan; changes nothing |
| `plan machine ...` | The same for Machine PATH: from a shell you started as administrator it is saved as a plan; otherwise shown only (it needs administrator rights) |
| `apply <plan id>` | Makes a plan so (the window's Apply), once, only while that PATH is still exactly the value the plan was made from |
| `undo <id>` | Goes back from a change in the journal, the window's or the command line's (the window's Undo) |
| `history [--limit N] [--values] [--private]` | The PATH changes made with VibePath, newest first, read only from its journal: who made each, whether it can be undone now |
| `export <id> [--before] --reg <file.reg>` | Saves the value a change wrote (or the one it replaced) as a .reg file (the window's Export .reg...); changes nothing |
| `broadcast` | Tells running programs the environment changed (`WM_SETTINGCHANGE`), at most once in 30 seconds |
| `help`, `version` | Every command, option, default, example and result field; the app, its version, the contract version (2) and `elevated` |

It never runs the command it is asked about, nor any match, nor any other program: what would run
is worked out from PATH, PATHEXT, App Paths, the shells' own commands and App Execution Aliases,
by looking at the registry and this PC's disks. Of the registry it writes only your User PATH
(`HKCU\Environment`, the value `Path`), through the same write as the window's Apply, and, from a
shell you already started as administrator, Machine PATH, through the window's own administrator
step run inside the command line's process (its rules, and its undo record in
`HKLM\SOFTWARE\VibePath`, as the window keeps it). Only as plan then apply (or undo); never another
setting. It never asks for administrator rights and never starts VibePath's helper: unelevated,
Machine PATH is `needs_admin`. An agent left running in an elevated shell can change Machine PATH
for every account and for services with no prompt per change. Nothing a program running as you
can write steers that: a Machine PATH plan is bound in `HKLM\SOFTWARE\VibePath` (its id, a hash
of its file, the time) and applied only when its file is exactly the one bound (`plan_unbound`);
a Machine PATH restore or undo goes only through the administrator step's own record; and every
folder it adds or puts back must be on this PC's own fixed disks, reached without a link
(`machine_unsafe`).

PATH is a search path: a folder added to it decides which program runs when you type a name, in
every program started afterwards. `plan --add` adds what the window adds: a folder written out in
full on a drive (a variable such as `%USERPROFILE%\bin` is judged by what it expands to now and
stored as typed), there now on a fixed disk of this PC, reached without a symbolic link, not under
a Temp or Downloads folder. What the window adds without a word is said on the row instead of
refused: a folder other accounts can write (`others_can_write`: any program another account puts
there runs when you type its name; a folder made under a drive's root, like `C:\tools\bin`,
usually is), a link in it, a program in it another account may rewrite, a program named as one of
Windows' own commands (`shadows`: it changes what `find` or `sort` run). Moving, cleaning,
`--restore` and `undo` judge nothing they put back, as in the window. Each row also says which
program names would run from another folder (`shadows_path`). A plan that brings a new danger
finding (a folder you can write added to Machine PATH, a PATH over its length) is not ready
(`not_ready`). A plan holds the exact value it was made from and the exact value it writes;
`apply` reads the PATH again and refuses (`changed`) unless it is byte for byte that value,
requires the very folder it judged, keeps User PATH's registry type (`REG_SZ` stays `REG_SZ`)
and never expands a variable. Machine PATH is always written as `REG_EXPAND_SZ`, Windows' own
type for it, as the window writes it, and the plan says so (`after.type`); only an undo puts a
`REG_SZ` back. Every change is in the journal before it is made, as the window's are: a
change killed half way is settled by the next `apply` or `undo` by what the PATH holds, and `undo`
goes back from the window's changes as the window's Undo goes back from the command line's. After
every change it sends the message that the environment changed, as the window does.

It contacts no other machine itself. A PATH entry, current folder or App Paths target on a share,
on a mapped network drive (or any drive that is not one of this PC's own disks), behind a symbolic
link or a junction that leads to any of those, written as a device path, or with a folder name
ending in a dot or a space is listed but never looked in: its state says why (`off_machine`,
`link`, `device`, `not_a_path`), and `which` then says it judged only part of the way
(`judged: partial`). Every path it does look at is opened exactly as it was checked. A typed path
on a share is refused unless a drive letter is mapped to its server. `which --details` checks
signatures with revocation lists and certificates from Windows' cache only, but Windows' own
automatic root-certificate update is not switched off and may contact ctldl.windowsupdate.com.

A running program is read only when it runs as you at the same or a lower integrity level (another
account's answers `other_user`, one that cannot be opened `not_readable`, and nothing else is said
about either), and of
its environment only `PATH`, `PATHEXT` and whether `NoDefaultCurrentDirectoryInExePath` is set
reach the answer, never another variable (tokens and passwords live there). A process is its id
plus its start time: `stale` gives both, and `which --context <pid> --started <time>` answers
`changed` when the id belongs to another process by now. Your User PATH, your own profile folder and
the command line's own environment are shown exactly; other accounts' profile folder names (in
Machine PATH, other programs' paths, the journal) only with `--private`, and `withheld` says so.

VibePath never reads another program's command line. The one thing in its answers that can be a
command line is an App Paths entry's value, when it is not a plain path to a file that is there
(someone may have typed a whole command into it). By default `which` shows only its shape: the
program, option names, local paths and small numbers, every other value hidden (`•••`). With
`which --private` it comes as written, with only the values that look like secrets hidden: what
follows a password, token or key option (`--password X`, `/pass:X`, `-pX` for a program known to
take one that way), a password in a URL or in `user:password`, a secret's value in `Password=X` or
`PGPASSWORD=X`, and the like; `hidden` says how many. Now and then a harmless value is hidden too.
What it cannot promise to catch, so read a line before you pass it on: a secret given by position
or after an option with a harmless name (`sqlplus scott/Hunter2`, `--note "my password is X"`), a
long secret split over several unquoted words (only its first is hidden), a password written in
lower-case letters straight after a short option, for a program it does not know
(`app.exe -psecret`), a secret that is encoded or written in a program's own way, a secret in a
URL's path (`https://hooks.example/services/T0/B0/X`) or under a harmless query name, and a secret
used as a file, folder, host or program name, or as an option's name.

A real run, trimmed where it says `...` (the profile folder's name shown as `me`):

```text
> VibePath-cli.exe which python --shell cmd
{
  "app": "vibepath",
  "version": "0.8.0",
  "contract": 2,
  "elevated": false,
  "command": "which",
  "ok": true,
  "result": {
    "summary": "python: cmd runs a program from Machine PATH entry 2 (1 of 2).",
    "command": "python",
    "kind": "name",
    "context": {
      "kind": "new",
      "cwd": "C:\\Users\\me",
      "state": "read",
      "stale": null
    },
    "pathext": [ ".COM", ".EXE", ".BAT", ".CMD", ... ],
    "shells": [
      {
        "shell": "cmd",
        "winner": 1,
        "judged": "complete",
        "not_looked_in": 0,
        "matches": [
          {
            "number": 1,
            "found": "file",
            "path": "C:\\Python314\\python.exe",
            "source": "path_entry",
            "entry": { "hive": "machine", "index": 2, "position": 2 },
            "extension_added": ".EXE",
            "kind": "program",
            "shadowed_by": null,
            "why": null
          },
          {
            "number": 2,
            "found": "file",
            "path": "C:\\Users\\me\\AppData\\Local\\Microsoft\\WindowsApps\\python.exe",
            "source": "path_entry",
            "entry": { "hive": "user", "index": 3, "position": 23 },
            "extension_added": ".EXE",
            "kind": "app_alias",
            "alias": { "kind": "python_stub", "package": "Microsoft.DesktopAppInstaller", ... },
            "shadowed_by": 1,
            "why": "earlier_path_entry"
          }
        ],
        "matches_total": 2,
        "more": false,
        "notes": [ "doskey_not_read" ]
      }
    ],
    "suggested_fix": null,
    "withheld": [ "other_profile_names" ]
  }
}
```

It never opens a window, a dialog or a UAC prompt, never asks for administrator rights and never
changes the window's settings; beside the journal it keeps only its own files (plans, their marks,
the cool-down stamp) in VibePath's data folder, and writes the .reg file `export` is told to. `VibePath.exe` itself still takes no options of
the command line's.

The command line's shared plumbing (`cli_guard` and `cli_core`) is the [`vibeware-cli`](https://github.com/tedkj/vibeware-cli) library,
the same for every VibeWare app. Not every app uses every part of it.

## Download

Get the installer from [Releases](https://github.com/tedkj/vibepath/releases), or from
[getvibeware.com](https://getvibeware.com). It installs for your user only, without admin rights.
The installer, `VibePath.exe`, `VibePath-cli.exe` and the uninstaller are code signed by "Open Source Developer Ted
Kenneth Johansen" (the certificate's name; right-click, Properties › Digital Signatures). Compare
the installer's SHA-256 with the one on the release page:

```powershell
Get-FileHash .\VibePath_0.8.0_x64-setup.exe
```

Builds are not reproducible yet. The hash and the signature show that your download is the
published file. They do not show that it was built from this source.

Uninstalling (Settings › Apps) removes both exes, the uninstaller itself, the licence files, the
Start menu shortcut, the install folder when nothing else is left in it, and the uninstall entry
in the registry (`HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\VibePath`). It leaves
your settings in `%APPDATA%\com.tedkj.vibepath` and the PATH journal, the `.reg` copies and the
command line's files in `%LOCALAPPDATA%\com.tedkj.vibepath` where they are, so a reinstall finds
them. Delete those folders yourself to remove everything. The helper's undo records in
`HKLM\SOFTWARE\VibePath` stay too. To remove them, run this in a terminal started as
administrator:

```powershell
reg delete "HKLM\SOFTWARE\VibePath" /f
```

## What is in this repository

| Folder | What it is |
|--------|-----------|
| `src/` | The app: command resolution per shell, the PATH checks, the editor and journal, the elevated helper; the command line for scripts and agents (`companion.rs`, `bin/`). |
| `ui/` | The Slint interface (the VibeWare design system in `ui/vibeware/`). |
| `assets/` | The icon, the manifest and the PowerShell command tables (`tools/ps-builtins.ps1` writes them). |
| `installer/` | The NSIS installer and its build script. |
| `vendor/` | No crates: Slint 1.19.1 has the repaint fix the app once patched in; `vendor/README.md` says what it was. |

There is a portable copy too, `VibePath_<version>_x64-portable.zip`, on the same release page: the
same two signed exes with a file named `portable` beside them, and no installer. Unzip it to a folder of your own
and start `VibePath.exe`; it keeps what it saves in `VibePath-data` next to the exe. Its SHA-256 is in
`SHA256SUMS.txt` as well.

## Building from source

You need Rust on Windows (the MSVC target). `rust-toolchain.toml` pins Rust 1.99.1, and rustup
picks it up by itself.

```sh
cargo build --release --locked
```

The app is then at `target\release\vibepath.exe`, its command line at
`target\release\vibepath-cli.exe`.

The test suites are kept out of this repository. Comments in the code that name a file under
`tests/` refer to them. Mentions of SPEC or DECISIONS in comments
point to the author's own notes, which are not published.

`cargo audit` reports 0 vulnerabilities, and a handful of "unmaintained" notices for crates that
the UI toolkit (Slint) pulls in. Those have no fixed version upstream yet.
One advisory is set aside in `.cargo/audit.toml`: RUSTSEC-2026-0724 in `zbus`, a crate for
Linux desktops that is not part of the Windows app.

### Building the installer

`installer\build.ps1` builds the app, its command line and their installer,
`target\release\bundle\VibePath_<version>_x64-setup.exe`. It needs the official NSIS 3.13:
download `nsis-3.13.zip` from SourceForge (SHA-256
`ba63dffc4410ee89193e1cb5a41989991bd77c61068da17e3156d136b7b0b3d8`) and unpack it to
`_tools\nsis-3.13` in the folder that holds this repository (`..\_tools\nsis-3.13`). The script
checks that whole folder against a pinned hash before it runs anything from it.
`installer\notices.ps1` writes `THIRD-PARTY-NOTICES.txt` for each build (every crate the app
links, with its licence text), and the installer puts it and `LICENSE` next to the app.

## License

[AGPL-3.0](LICENSE). Use it, change it, share it. If you hand out a changed version, or run one as
a service for other people, you share your changes under the same license. Slint is used under
its GPLv3 option.

Made in Norway by Ted K. Johansen.
