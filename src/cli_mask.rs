//! A command line made safe to show: its SHAPE, never its secrets (family rules F9 and F10, the
//! companions' `--private`). Default-deny: every value is hidden unless a rule below keeps it.
//!
//! SHARED FILE. Its home is VibePort (`src/cli_mask.rs`); every other VibeWare app that shows a
//! process's command line (VibeBoot, VibeScamCheck, ...) copies it byte for byte and never edits
//! its copy. A change is made in VibePort, tested there, and copied out again (compare the
//! SHA-256). It names no app and reaches into none: std only, no `crate::` path.
//!
//! What it promises: `mask(line, cut)` returns the line as tokens, read the way Windows reads
//! them (`CommandLineToArgvW`), where only these are kept:
//! - the program (the first token): a bare name in the path alphabet, a relative path by the
//!   path rule (`com` counted as an extension), or a drive path whose folder names may hold
//!   ordinary spaces when it is quoted (each space followed by a letter or a digit that is no
//!   combining mark, or `(`; no ` -` or ` /`; no word with a dot before a space; never a space in
//!   the file name); a drive path may start with one of Windows' own variables instead of its
//!   drive (`PATH_VARS`: `%SystemRoot%\...`, `%ProgramFiles(x86)%\...`, judged as `C:\...`, and
//!   only ending in a listed extension, also as a value); never
//!   a rooted path; a program on a share only as `\\•••\•••.exe` (a listed extension);
//! - option names: `--name` (ASCII letters, digits, `_ . -`); `/name` (ASCII letters or `?`, at
//!   most 32), except right after a `--name` or `-x` option or a token hidden as a possible
//!   option, where it is a value (hidden); of a single-dash option only the dash and its first
//!   letter (`-pS3cret` and `-Password` show as `-p•••`, `-P•••`; a long `-Name` is still read
//!   whole to judge it), and nothing of it right after an option or a token hidden as a possible
//!   option; a dash followed by a digit is a value;
//! - a single-dash switch WORD, whole, in any case: a token that is `-` and exactly one word of
//!   the closed list `WORDS` (`-silent`, `-quiet`, `-NoProfile`, `-WindowStyle`, `-Embedding`, ...:
//!   ASCII letters, no secret name part, none led by `p`), nothing attached (`-silent:x`,
//!   `-silentpassword`, `-quiet4829` stay `-s•••`, `-q•••`); also right after an option, where it
//!   leaves the next token to be judged as after a hidden possible option but does not arm it (it
//!   is no unknown option: its name is read); never where the next token is hidden whatever it is
//!   (after a secret option, `Bearer`, a hidden dash-led token);
//! - two closed lists of values: right after a shown `-WindowStyle` / `-ExecutionPolicy`, one of
//!   PowerShell's own words for it (`VALUE_WORDS`: `Hidden`, `Bypass`, ...); right after the `-k`
//!   that follows a shown `svchost.exe` program, one of the service-host groups Windows names
//!   (`SVCHOST_GROUPS`: `netsvcs`, `DcomLaunch`, ...), the one place a value after `-k` shows;
//! - a local path: letters and digits of any script and `\ / . _ - ~ $ ( )`, nothing else (no
//!   whitespace, no format character (any Cf), no invisible filler, no combining mark of the
//!   generic blocks; no combining mark at the start of a segment and never more than 4 in a row),
//!   as `X:\...`, `.\...`, `..\...`, or a relative path ending in a known file extension; never
//!   right after an option whose name holds a secret part;
//! - a number of at most 5 digits, only as the value right after (or attached to) an option that
//!   was read and shown as an option, and whose name holds no secret part: never positional,
//!   never after a hidden token that may be an option, never after a name that cannot be read;
//! - of a URL its scheme and host (a port of 1 to 5 digits with it; an IPv6 literal only in its
//!   real shape, with at most one `::`), and nothing at all of it (`scheme://•••`) when an `@`
//!   appears anywhere after `://`;
//! - of a value made only of `name=value` parts (two or more, one separator kind, `;` or `&`, no
//!   `{ } ' "` in it; names of ASCII letters, digits, `_ . -` and spaces, at most 32 characters,
//!   2 digits and 2 spaces) the names, every value hidden; a part holding a secret name part
//!   anywhere (its name or its value) hides everything after it as well;
//! - of a drive path hidden only because it holds whitespace or a format character, the drive
//!   letter and a known extension (`C:\•••.json`).
//!
//! Secret name parts (anywhere in the name, any case): pass, pwd, pw, secret, token, key, auth,
//! cred, sas, sig, bearer, pin, otp, code, cvv, cvc, ssn, phrase, seed, mnemonic, priv, session,
//! cookie, jwt, salt, hmac, card, acct, account, iban, sessid; and the names `p` and `k`. The next
//! token is
//! hidden whatever it looks like after: such an option (also with an empty attached value,
//! `--password=` or `/pass:`), `Bearer`, `Basic`, `Authorization:`, an option name that cannot be
//! read (by the same rule the option branches use) or is empty (`-:`), and such a name after one
//! of the other dashes (`OTHER_DASHES`): PowerShell's own (U+2013, U+2014, U+2015), and those that
//! Windows' best-fit conversion turns into `-` for a program reading its command line in an ANSI
//! code page (U+00AD, U+2010, U+2011, U+2012, U+2212, U+FF0D: each measured as `-` in at least one
//! of the code pages 1252, 1251, 437, 850 and 932; U+FE58 and U+FE63 become `?` in all of them and
//! are no dash); a hidden token that is itself such a word arms the same for the token after it.
//! And the rule over all of these: ANY hidden token led by `-` or one of those dashes arms the
//! next one.
//!
//! The caller MUST pass `cut = true` whenever it shortened the line: the last token is then hidden
//! (with `cut = false`, `--port 482913` cut to `--port 48291` would show five digits, and
//! `https://Hunter2pw@db` cut before its `@` would show `https://Hunter2pw`).
//!
//! Every other value is hidden: one mark, `MASK`, whatever its length, and nothing in the output
//! is derived from a hidden value (no length, no prefix, no hash). Hidden tokens stay separate
//! marks (the count of arguments is shape); when the quotes do not balance the line is also read
//! by whitespace alone, a part is kept only when BOTH readings keep it, and the hidden pieces of
//! one Windows token are one mark (a shown option name's hidden rest included). The masker cleans
//! for itself: it never relies on its caller having removed odd characters. Linear in the line's
//! length.
//!
//! Look-alikes (both modes): each token is judged on its best-fit fold (`BEST_FIT`, a table of
//! what `WideCharToMultiByte` makes of every character in code pages 1252, 1251, 437, 850 and
//! 932: `／ ∕ ⁄` as `/`, `＝ ≤` as `=`, `： ∶ ։` as `:`, `ā ō ı ħ ķ` as plain letters, ...; the
//! dashes and odd characters stay themselves), as a program reading its line in an ANSI code page
//! receives it, a `"` the fold makes (`＂ ″ ʺ`) dropped as that program's parser would drop it.
//! So `／pass`, `/ｐāss`, `＂--password＂` and `--password＝` arm and hide as their ASCII twins. In
//! `mask` a token shows only as far as both readings (as written, and folded) show it, so a
//! look-alike is never shown more than before; in `mask_secrets` the folded reading decides and
//! the original text shows (a value built from a folded token's text, a URL or pairs, is hidden
//! whole). A line without those characters is read exactly as before.
//!
//! What it does not promise (accepted leftovers), each shown by the rules above: a secret used as
//! a file or folder name in a kept path; a number of up to 5 digits given to an option with a
//! harmless or shortened name (`--pas 4829`); a secret given as an option's name; the program
//! token; the names in a `name=value` value; a URL's scheme and host; a secret that is exactly a
//! word of the public lists above, or such a word without its first letter given attached to an
//! option letter of ANY program (`mask` knows no programs: `ldappasswd -silent` is the password
//! `ilent`, `ssh-keygen -NoProfile` the passphrase `oProfile`), never after an option whose name
//! holds a secret part. The rest of the line is never shown.
//!
//! Why the public lists cannot leak more (round 6): every text they show is a word of a fixed
//! list in this file, so the output says no more than "one of these words" (the `-x` first letter
//! the same token showed before is now its whole listed word); a listed word never stands where
//! the next token is hidden whatever it is. The one change of state: after `[option] -word` (a
//! listed word right after an option) the next token is judged by its own shape, where before a
//! hidden `-word` armed it and everything after it was hidden: `-u -silent C:\x\Hunter2.txt`,
//! `-u -silent https://Hunter2.example/x` (`https://Hunter2.example/•••`), `-u -silent --x 4829`
//! and `-u -silent --port=4829` now show as written. Each is an accepted leftover above (a secret
//! as a file name, a URL's host, an option's name, a small number after a harmless option name),
//! as after a harmless option at the line's start (`-s••• C:\x\a.txt` showed the path already).
//! The by-program gate of `-k netsvcs` only narrows where a group name may show; a renamed
//! program fools it into showing nothing but a group name.
//!
//! SECRET-ONLY MODE: `mask_secrets(line, cut)`, for an app's `--private`, where the person asked to
//! see command lines as written. The default above (`mask`) is unchanged. Every token is shown as
//! Windows reads it, except these, hidden (one mark a token; a quote run, digit groups, and the
//! hidden pieces in a row inside a folded line, one mark):
//! - a token holding an odd character (any whitespace but a space or a tab, a control, a format
//!   character, an invisible filler, a combining mark of the generic blocks), whole, and the token
//!   after it (such a character can make one argument look like several);
//! - the value after an option whose name holds a secret part (`key_name`: the parts above, with
//!   `encod`, `decod`, `codegen`, `author` (not `authoriz`), `keyboard`, `seed-version`,
//!   `key-file` and `keyfile` taken out first), cannot be read or is empty (`--password X`,
//!   `/pass X`, `--pass^word X`, `--token= X`, `/paſſ X`; schtasks' `/rp X` and `/p X` too, not
//!   cmd's `/k`), after `Bearer`, `Basic`; a hidden token that is itself such a word (or a user
//!   option) is read as one for the next token; a hidden value that opens a quote (`'`, `"`, a
//!   curly one, a look-alike) anywhere in it hides the tokens up to the one that closes it (a
//!   doubled quote inside is one literal quote, PowerShell's `'Hunter''s'`), and digit groups
//!   right after a hidden number go with it (`--card 4111 1111 ...`);
//! - a bare `-p`, `-P`, `-k` or `-K` hides the next token by the program: for the programs known
//!   to take a password there (`PW_SEPARATED`: the `mysql` family, `sshpass`, `psexec`, `sqlcmd`,
//!   `bcp`, `osql`, `zip`, `openssl`, `mongo`..., `docker`/`podman`/`az` after `login`) and for
//!   unknown ones; never for those known to take none there (`NOT_PW`: `svchost`, `ssh`, `curl`,
//!   `mkdir`, `cargo`, `pytest`, `sort`, `java`, `gcc`, `netstat`, `docker run`, ...). The program
//!   is named in program position (the line's or a fold's first token, after `&`, `|`, `;`, `{`,
//!   `(`, also inside a token, `dir&&net`, `Get-X;net`, a name's quotes and cmd's `@` dropped),
//!   by what a wrapper runs (`start`, `call`, `env`, `winpty`, `busybox`, `sudo`, `nohup`, `wsl`:
//!   its first positional; `ssh`: the positional after the host; `docker`/`podman exec|run`: the
//!   one after the container or image; `cargo`/`kubectl`/`npm`... `--`: the next token), by an
//!   interpreter's first script (`python deploy.py`, `java -jar app.jar`: an unknown program),
//!   and by any later token that names a known password program (`ssh host mysql -pX`);
//! - `Authorization:` / `Proxy-Authorization:`: inside a folded argument everything after it;
//!   else the token after it, and one more when that is a bare scheme word (`token X`,
//!   `Negotiate X`; `Authorization:Bearer X` the same);
//! - a secret key's attached value anywhere in a token, the rest of the token from its `=` or `:`
//!   on: `--db-password=X`, `/pass:X`, `-Password:X`, `Server=.;Password=X;...`, `"token":"X"`,
//!   `?sig=X` in a URL, `PGPASSWORD=X`, `set PASS^WORD=X` (a key: ASCII letters, digits, `_ . -`
//!   and cmd's `^`, dropped, holding a secret name part by `key_name`, never the single letters
//!   `p` or `k`, so `/p:Configuration=Release` shows; spaces, tabs or quotes may stand between it
//!   and its `=` or `:`); a token ENDING in such a key followed by a lone `=`, `:`, `=>` or `:=`
//!   token (`Password = X`, `$pass = 'X'`, `{"password" : "X"}`, `password => X`) hides the token
//!   after them, or the rest of a `=X` token;
//! - a single-dash option with its value attached (7-Zip's, mysql's, sqlcmd's `-pPW`, rar's
//!   `-hpPW`, the LDAP tools' `-wPW`) shows as `-p•••`, by the program: always for the known
//!   password takers (`PW_ATTACHED`, `PW_SEPARATED`), never for `NOT_PW` (`gcc -pthread`), for any
//!   other program unless what follows the letter reads as an option word (lower-case letters,
//!   `-pthread`, `-preset`, `-pw`; after a capital, letters starting lower-case, `-Password`,
//!   `-Path`, `-Port`) or an MSBuild property (`-p:Version=1.2`); it hides the next token when its
//!   name holds a secret part;
//! - `user:password` after or attached to a user option (`-u`, `-U`, any name ending in `user` or
//!   `username`: `--db-user`, `--proxy-username`, `/user`, `--user=`, `-ubob:pw`, after any
//!   dash): everything after the first `:`
//!   (or smbclient's `%`), a drive letter's colon not counted (`python -u C:\x\main.py` shows);
//! - programs whose secret goes by position or by an option of their own, named in program
//!   position: `net use [Z:|*] SHARE PW` (the share the first other positional, of any shape: the
//!   positional after it), `net user bob PW` (the positional after the user name), never `*` (it
//!   asks), never an option (`/user:` shows), every token still judged by the other rules;
//!   `ConvertTo-SecureString PW` anywhere in a token (`(ConvertTo-SecureString 'PW'`,
//!   `ConvertTo-SecureString('PW')`), its `-String PW` / `-String:PW`, and a quoted string piped
//!   into it (`'PW' | ConvertTo-SecureString`); the LDAP tools' `-w` (ldappasswd's `-s` too),
//!   redis-cli's `-a` and `AUTH`, ssh-keygen's `-N`; PowerShell's `-e`, `-ec`, `-ea` and any prefix
//!   of `-EncodedCommand` / `-EncodedArguments`, after `-` or `/` (a whole command, base64);
//! - a value set by name: after `set` or `config` (`aws configure set`, `npm config set`, `git
//!   config`, `dotnet user-secrets set`, `rclone config create`) and in `setx`, a bare token that
//!   ends in a secret key hides the next token that is no option (`... set API_TOKEN --body X`);
//!   `nuget setapikey X`; `reg add ... /v DefaultPassword /d X`; in set mode an option's attached
//!   value (`--body=X`); a comma list of quoted items (`-ArgumentList '-p','X'`, also in
//!   PowerShell's `@(...)` / `(...)`): the item after one that arms, and an item or a quoted token
//!   that is itself an attached password (`'-pX'`);
//! - of a URL, everything from `://` to the last `@` after it (`postgres://•••@db:5432/x`, also
//!   when the password holds `/`, `#` or `@`), and a port that is not 1 to 5 digits
//!   (`https://admin:•••`); of `user:password@host` without a scheme (a DSN,
//!   `root:PW@tcp(h:3306)/db`), the password;
//! - a token with spaces in it (a command line folded into one argument: `powershell -Command
//!   "..."`, `schtasks /tr "..."`) is read again by these same rules, at most three folds deep
//!   (deeper: hidden whole), and inside it a secret key's value hides everything after it
//!   (`"Server=.; Password=a b; Database=x"`); the rest of a line given to `cmd /c` (`/k`, `/r`)
//!   is read as cmd reads it (its first quote and its last dropped:
//!   `cmd /c "cmd /c "net use ...""`) as a command line of its own, one fold deeper, and shown as
//!   written but for its secrets;
//! - when the quotes do not balance, the last token (everything from the open quote on); with
//!   `cut`, the last token, as for `mask`.
//!
//! What this mode cannot promise (an app's help says so): a secret given positionally or after an
//! option whose name holds no secret part (`sqlplus scott/Hunter2`, `--pas 4829`,
//! `--note "my password is X"`), numbers included; the parts of a secret split over unquoted
//! arguments after its first (`Password=a b` unquoted shows `b`), but for quote runs and digit
//! groups; an attached password written in lower-case letters only, for a program not known to
//! take one attached (`app.exe -psecret` reads as the option word `-psecret`); a secret in a
//! program's own syntax this file does not know, or encoded, or in a URL's path
//! (`https://hooks.example/services/T0/B0/X`) or under a query name with no secret part; a secret
//! used as a file or folder name, a host, a program or an option's name; personal data (user
//! names, paths in a profile), which `--private` shows by design. It hides more than secrets now
//! and then: the value after a name like `--maxpwage:30` (`pw`), the rest of a token after a
//! secret key, the next token after a bare `-p`/`-k` for a program it does not know.
//!
//! Builds with edition 2024 and Rust 1.88 or newer, std only.

/// What a hidden value reads as: the same three dots whatever it hid.
pub const MASK: &str = "•••";

/// The dashes beside `-` that a program may take for an option's dash: PowerShell's own (U+2013,
/// U+2014, U+2015), and those Windows' best-fit conversion turns into `-` for a program that
/// reads its command line in an ANSI code page (U+00AD, U+2010, U+2011, U+2012, U+2212, U+FF0D;
/// measured with WideCharToMultiByte in the code pages 1252, 1251, 437, 850 and 932). U+FE58 and
/// U+FE63 are not among them: they become `?` in every one of those code pages.
const OTHER_DASHES: [char; 9] = ['\u{00AD}', '\u{2010}', '\u{2011}', '\u{2012}', '\u{2013}', '\u{2014}', '\u{2015}', '\u{2212}', '\u{FF0D}'];

/// `-` and the other dashes.
const DASHES: [char; 10] = ['-', '\u{00AD}', '\u{2010}', '\u{2011}', '\u{2012}', '\u{2013}', '\u{2014}', '\u{2015}', '\u{2212}', '\u{FF0D}'];

/// A command line as it may be shown: its tokens joined by single spaces (a kept token with a
/// space in it in double quotes), how many marks it holds, how many tokens were kept whole or in
/// part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Masked {
    pub line: String,
    pub masked: usize,
    pub kept: usize,
}

/// The extensions a relative path may end in and still be kept (and a hidden drive path may show).
const EXTENSIONS: &[&str] = &[
    "exe", "dll", "bat", "cmd", "ps1", "psm1", "psd1", "vbs", "js", "mjs", "cjs", "ts", "py", "pyw", "rb", "pl", "php", "lua", "sh", "jar", "class", "json", "yaml", "yml", "toml", "ini", "cfg",
    "conf", "config", "xml", "txt", "log", "csv", "md", "html", "htm", "css", "sql", "db", "sqlite", "lnk", "msi", "dat", "bin", "png", "jpg", "ico", "pdf",
];

/// Parts of an option's name that say its value is a secret.
const SECRET_PARTS: &[&str] = &[
    "pass", "pwd", "pw", "secret", "token", "key", "auth", "cred", "sas", "sig", "bearer", "pin", "otp", "code", "cvv", "cvc", "ssn", "phrase", "seed", "mnemonic", "priv", "session", "cookie", "jwt", "salt",
    "hmac", "card", "acct", "account", "iban", "sessid",
];

/// Single-dash switches shown whole (`-silent`, `-NoProfile`), any case: a token that is `-` and
/// exactly one of these words, nothing attached. A closed, public list, so what it shows is never
/// more than "one of these words" (`words_are_public_and_harmless` pins the rules: ASCII letters,
/// at least 3, no secret name part, none starts with `p`, so a password attached to `-p` never
/// reads as a word).
const WORDS: &[&str] = &[
    "silent", "verysilent", "quiet", "minimized", "minimize", "hidden", "hide", "background", "tray", "systray", "autostart", "autorun", "startup", "boot", "service", "daemon", "embedding",
    "automation", "nogui", "nosplash", "noui", "headless", "console", "noconsole", "debug", "verbose", "help", "version", "update", "upgrade", "install", "uninstall", "remove", "repair", "register",
    "unregister", "regserver", "unregserver", "restart", "norestart", "noreboot", "force", "wait", "unattended", "accepteula", "elevated", "sta", "mta", "nologo", "noprofile", "noninteractive",
    "noexit", "windowstyle", "executionpolicy", "file", "command", "jar", "server", "client",
];

/// PowerShell's options whose value is one word of a closed list, shown when it is one of them
/// (`-WindowStyle Hidden`, `-ExecutionPolicy Bypass`), any case.
const VALUE_WORDS: &[(&str, &[&str])] = &[
    ("-windowstyle", &["hidden", "normal", "minimized", "maximized"]),
    ("-executionpolicy", &["bypass", "unrestricted", "remotesigned", "allsigned", "restricted", "default", "undefined"]),
];

/// The service-host groups Windows itself names (the value names of
/// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost`, Windows 11 build 26200): the value
/// of `svchost.exe -k` shows when it is one of them, any case.
const SVCHOST_GROUPS: &[&str] = &[
    "aarsvcgroup", "appmodel", "appmodelredirectionguard", "appreadiness", "assignedaccessmanagersvc", "autotimesvc", "axinstsvgroup", "bcastdvruserservice", "bthappgroup", "camera",
    "cameramonitor", "cloudidservicegroup", "clipboardsvcgroup", "dcomlaunch", "defragsvc", "devicesflow", "diagnostics", "dialogblockingservice", "gpsvcgroup", "graphicsperfsvcgroup", "icservice",
    "imgsvc", "invsvcgroup", "isoenvbroker", "localservice", "localserviceandnoimpersonation", "localserviceandnoimpersonationredirectionguard", "localservicehttp",
    "localservicenetworkrestricted", "localservicenonetwork", "localservicenonetworkfirewall", "localserviceredirectionguard", "localsystemnetworkrestricted",
    "localsystemnetworkrestrictedredirectionguard", "mcmsvc", "mcpmanagementservicegroup", "netprofm", "netsvcs", "netsvcsredirectionguard", "networkservice", "networkserviceandnoimpersonation",
    "networkservicenetworkrestricted", "osprivacy", "p9rdrservice", "peerdist", "penservice", "print", "printscanbrokerservice", "printworkflow", "rdxgroup", "rpcss", "sdrsvc", "smbsvcs", "smphost",
    "swprv", "terminalservice", "termsvcs", "udksvcgroup", "unistacksvcgroup", "userprofileservice", "utcsvc", "wbiosvcgroup", "webthreatdefense", "wephostsvcgroup", "wersvcgroup", "whesvc",
    "wsaifabricsvcgroup", "wsappx", "wusvcs", "wuqisvcgroup", "zthelper",
];

/// Windows' own variables that may stand for a path's start (`%SystemRoot%\system32\x.exe`, as a
/// registry value of kind REG_EXPAND_SZ holds it), any case. Only the NAME shows, never a value.
const PATH_VARS: &[&str] = &[
    "systemroot", "windir", "systemdrive", "programfiles", "programfiles(x86)", "programw6432", "commonprogramfiles", "commonprogramfiles(x86)", "commonprogramw6432", "programdata",
    "allusersprofile", "public", "userprofile", "localappdata", "appdata", "temp", "tmp", "driverdata",
];

/// One token as a reading found it: its text, where it lies in the line (bytes), whether its raw
/// text held a quote (then its text is not a slice of the line).
#[derive(Clone, Debug)]
struct Token {
    text: String,
    start: usize,
    end: usize,
    quoted: bool,
}

/// What becomes of one token.
#[derive(Clone, Debug, PartialEq)]
enum Out {
    /// Shown as it is.
    Keep,
    /// Its first bytes shown (an option's name and its `=`), the rest one mark.
    Prefix(usize),
    /// One mark.
    Mask,
    /// Built from kept names and marks (a URL, `name=value` parts, an option with such a value).
    Built(String),
    /// The secret-only mode's reading of the rest of a line given to `cmd /c` (`secret_outs`),
    /// shown as it is (never quoted again); the tokens it covers are `Gone`.
    Raw(String),
    /// Shown as part of the `Raw` before it.
    Gone,
}

/// The line made safe to show; `cut`: it may have been shortened by the caller.
pub fn mask(line: &str, cut: bool) -> Masked {
    let (tokens, unbalanced) = windows_tokens(line);
    let outs = judged(&tokens, cut);
    if !unbalanced {
        return render(&tokens, &outs, None);
    }
    // Quotes that do not balance: read by whitespace too, and keep a part only when the Windows
    // reading kept those very bytes of the line as well.
    let mut shown = vec![false; line.len()];
    for (t, o) in tokens.iter().zip(&outs) {
        match o {
            Out::Keep => shown[t.start..t.end].iter_mut().for_each(|b| *b = true),
            Out::Prefix(n) if !t.quoted => shown[t.start..t.start + n].iter_mut().for_each(|b| *b = true),
            _ => {}
        }
    }
    let plain = whitespace_tokens(line);
    let strict: Vec<Out> = judged(&plain, cut)
        .into_iter()
        .zip(&plain)
        .map(|(o, t)| {
            // Whether the first `n` bytes of the token's text (its raw bytes, quotes dropped)
            // were all kept by the Windows reading.
            let kept = |n: usize| -> bool {
                let mut seen = 0;
                for (i, c) in line[t.start..t.end].char_indices().filter(|(_, c)| *c != '"') {
                    if seen >= n {
                        break;
                    }
                    let at = t.start + i;
                    if !shown[at..at + c.len_utf8()].iter().all(|b| *b) {
                        return false;
                    }
                    seen += c.len_utf8();
                }
                true
            };
            match o {
                Out::Keep if kept(t.text.len()) => Out::Keep,
                Out::Prefix(n) if kept(n) => Out::Prefix(n),
                _ => Out::Mask,
            }
        })
        .collect();
    // The hidden pieces of one Windows token are one mark (their count is a passphrase's words).
    // Both readings run left to right, so one pass pairs each piece with its Windows token.
    let mut w = 0;
    let groups: Vec<usize> = plain
        .iter()
        .map(|p| {
            while w < tokens.len() && tokens[w].end <= p.start {
                w += 1;
            }
            if w < tokens.len() && tokens[w].start <= p.start { w } else { usize::MAX }
        })
        .collect();
    render(&plain, &strict, Some(&groups))
}

/// Windows' best fit, as data: every character above U+007F that `WideCharToMultiByte` (flags 0:
/// best fit on, and only where no default character was used) turns into ONE printable ASCII byte
/// in code page 1252, 1251, 437, 850 or 932, the first of those code pages (in that order)
/// deciding (18 characters differ between them). Each entry is `(lo, hi, to, step)`: `lo..=hi`
/// become `to` (step 0) or `to`, `to + 1`, ... (step 1). Generated on Windows 11 (build 26200) by
/// a small program calling `WideCharToMultiByte` for every Unicode scalar value (scratch tool of
/// the 2026-11-30 round; 512 characters, 336 runs). Left out on purpose: characters that become
/// `-` (the dashes: `OTHER_DASHES` reads them itself, hidden and arming; folding them would SHOW
/// more, as `–x 12` would read as `-x 12`) and the space (it would split no token anyway).
const BEST_FIT: &[(u32, u32, u8, u8)] = &[
    (0x00A1, 0x00A1, b'!', 0), (0x00A5, 0x00A5, b'\\', 0), (0x00A6, 0x00A6, b'|', 0),
    (0x00A8, 0x00A8, b'"', 0), (0x00A9, 0x00A9, b'c', 0), (0x00AA, 0x00AA, b'a', 0),
    (0x00AE, 0x00AE, b'r', 0), (0x00AF, 0x00AF, b'_', 0), (0x00B2, 0x00B3, b'2', 1),
    (0x00B4, 0x00B4, b'\'', 0), (0x00B8, 0x00B8, b',', 0), (0x00B9, 0x00B9, b'1', 0),
    (0x00BA, 0x00BA, b'o', 0), (0x00BE, 0x00BE, b'_', 0), (0x00C0, 0x00C6, b'A', 0),
    (0x00C7, 0x00C7, b'C', 0), (0x00C8, 0x00CB, b'E', 0), (0x00CC, 0x00CF, b'I', 0),
    (0x00D0, 0x00D0, b'D', 0), (0x00D1, 0x00D2, b'N', 1), (0x00D3, 0x00D6, b'O', 0),
    (0x00D7, 0x00D7, b'x', 0), (0x00D8, 0x00D8, b'O', 0), (0x00D9, 0x00DC, b'U', 0),
    (0x00DD, 0x00DD, b'Y', 0), (0x00DE, 0x00DE, b'_', 0), (0x00DF, 0x00DF, b's', 0),
    (0x00E0, 0x00E6, b'a', 0), (0x00E7, 0x00E7, b'c', 0), (0x00E8, 0x00EB, b'e', 0),
    (0x00EC, 0x00EF, b'i', 0), (0x00F0, 0x00F0, b'd', 0), (0x00F1, 0x00F2, b'n', 1),
    (0x00F3, 0x00F6, b'o', 0), (0x00F8, 0x00F8, b'o', 0), (0x00F9, 0x00FC, b'u', 0),
    (0x00FD, 0x00FD, b'y', 0), (0x00FE, 0x00FE, b'_', 0), (0x00FF, 0x00FF, b'y', 0),
    (0x0100, 0x0100, b'A', 0), (0x0101, 0x0101, b'a', 0), (0x0102, 0x0102, b'A', 0),
    (0x0103, 0x0103, b'a', 0), (0x0104, 0x0104, b'A', 0), (0x0105, 0x0105, b'a', 0),
    (0x0106, 0x0106, b'C', 0), (0x0107, 0x0107, b'c', 0), (0x0108, 0x0108, b'C', 0),
    (0x0109, 0x0109, b'c', 0), (0x010A, 0x010A, b'C', 0), (0x010B, 0x010B, b'c', 0),
    (0x010C, 0x010C, b'C', 0), (0x010D, 0x010D, b'c', 0), (0x010E, 0x010E, b'D', 0),
    (0x010F, 0x010F, b'd', 0), (0x0110, 0x0110, b'D', 0), (0x0111, 0x0111, b'd', 0),
    (0x0112, 0x0112, b'E', 0), (0x0113, 0x0113, b'e', 0), (0x0114, 0x0114, b'E', 0),
    (0x0115, 0x0115, b'e', 0), (0x0116, 0x0116, b'E', 0), (0x0117, 0x0117, b'e', 0),
    (0x0118, 0x0118, b'E', 0), (0x0119, 0x0119, b'e', 0), (0x011A, 0x011A, b'E', 0),
    (0x011B, 0x011B, b'e', 0), (0x011C, 0x011C, b'G', 0), (0x011D, 0x011D, b'g', 0),
    (0x011E, 0x011E, b'G', 0), (0x011F, 0x011F, b'g', 0), (0x0120, 0x0120, b'G', 0),
    (0x0121, 0x0121, b'g', 0), (0x0122, 0x0122, b'G', 0), (0x0123, 0x0123, b'g', 0),
    (0x0124, 0x0124, b'H', 0), (0x0125, 0x0125, b'h', 0), (0x0126, 0x0126, b'H', 0),
    (0x0127, 0x0127, b'h', 0), (0x0128, 0x0128, b'I', 0), (0x0129, 0x0129, b'i', 0),
    (0x012A, 0x012A, b'I', 0), (0x012B, 0x012B, b'i', 0), (0x012C, 0x012C, b'I', 0),
    (0x012D, 0x012D, b'i', 0), (0x012E, 0x012E, b'I', 0), (0x012F, 0x012F, b'i', 0),
    (0x0130, 0x0130, b'I', 0), (0x0131, 0x0131, b'i', 0), (0x0134, 0x0134, b'J', 0),
    (0x0135, 0x0135, b'j', 0), (0x0136, 0x0136, b'K', 0), (0x0137, 0x0137, b'k', 0),
    (0x0139, 0x0139, b'L', 0), (0x013A, 0x013A, b'l', 0), (0x013B, 0x013B, b'L', 0),
    (0x013C, 0x013C, b'l', 0), (0x013D, 0x013D, b'L', 0), (0x013E, 0x013E, b'l', 0),
    (0x0141, 0x0141, b'L', 0), (0x0142, 0x0142, b'l', 0), (0x0143, 0x0143, b'N', 0),
    (0x0144, 0x0144, b'n', 0), (0x0145, 0x0145, b'N', 0), (0x0146, 0x0146, b'n', 0),
    (0x0147, 0x0147, b'N', 0), (0x0148, 0x0148, b'n', 0), (0x014C, 0x014C, b'O', 0),
    (0x014D, 0x014D, b'o', 0), (0x014E, 0x014E, b'O', 0), (0x014F, 0x014F, b'o', 0),
    (0x0150, 0x0150, b'O', 0), (0x0151, 0x0151, b'o', 0), (0x0152, 0x0152, b'O', 0),
    (0x0153, 0x0153, b'o', 0), (0x0154, 0x0154, b'R', 0), (0x0155, 0x0155, b'r', 0),
    (0x0156, 0x0156, b'R', 0), (0x0157, 0x0157, b'r', 0), (0x0158, 0x0158, b'R', 0),
    (0x0159, 0x0159, b'r', 0), (0x015A, 0x015A, b'S', 0), (0x015B, 0x015B, b's', 0),
    (0x015C, 0x015C, b'S', 0), (0x015D, 0x015D, b's', 0), (0x015E, 0x015E, b'S', 0),
    (0x015F, 0x015F, b's', 0), (0x0160, 0x0160, b'S', 0), (0x0161, 0x0161, b's', 0),
    (0x0162, 0x0162, b'T', 0), (0x0163, 0x0163, b't', 0), (0x0164, 0x0164, b'T', 0),
    (0x0165, 0x0165, b't', 0), (0x0166, 0x0166, b'T', 0), (0x0167, 0x0167, b't', 0),
    (0x0168, 0x0168, b'U', 0), (0x0169, 0x0169, b'u', 0), (0x016A, 0x016A, b'U', 0),
    (0x016B, 0x016B, b'u', 0), (0x016C, 0x016C, b'U', 0), (0x016D, 0x016D, b'u', 0),
    (0x016E, 0x016E, b'U', 0), (0x016F, 0x016F, b'u', 0), (0x0170, 0x0170, b'U', 0),
    (0x0171, 0x0171, b'u', 0), (0x0172, 0x0172, b'U', 0), (0x0173, 0x0173, b'u', 0),
    (0x0174, 0x0174, b'W', 0), (0x0175, 0x0175, b'w', 0), (0x0176, 0x0176, b'Y', 0),
    (0x0177, 0x0177, b'y', 0), (0x0178, 0x0179, b'Y', 1), (0x017A, 0x017A, b'z', 0),
    (0x017B, 0x017B, b'Z', 0), (0x017C, 0x017C, b'z', 0), (0x017D, 0x017D, b'Z', 0),
    (0x017E, 0x017E, b'z', 0), (0x0180, 0x0180, b'b', 0), (0x0189, 0x0189, b'D', 0),
    (0x0197, 0x0197, b'I', 0), (0x019A, 0x019A, b'l', 0), (0x019F, 0x01A0, b'O', 0),
    (0x01A1, 0x01A1, b'o', 0), (0x01A9, 0x01A9, b'S', 0), (0x01AB, 0x01AB, b't', 0),
    (0x01AE, 0x01AF, b'T', 1), (0x01B0, 0x01B0, b'u', 0), (0x01B6, 0x01B6, b'z', 0),
    (0x01C0, 0x01C0, b'|', 0), (0x01C3, 0x01C3, b'!', 0), (0x01CD, 0x01CD, b'A', 0),
    (0x01CE, 0x01CE, b'a', 0), (0x01CF, 0x01CF, b'I', 0), (0x01D0, 0x01D0, b'i', 0),
    (0x01D1, 0x01D1, b'O', 0), (0x01D2, 0x01D2, b'o', 0), (0x01D3, 0x01D3, b'U', 0),
    (0x01D4, 0x01D4, b'u', 0), (0x01D5, 0x01D5, b'U', 0), (0x01D6, 0x01D6, b'u', 0),
    (0x01D7, 0x01D7, b'U', 0), (0x01D8, 0x01D8, b'u', 0), (0x01D9, 0x01D9, b'U', 0),
    (0x01DA, 0x01DA, b'u', 0), (0x01DB, 0x01DB, b'U', 0), (0x01DC, 0x01DC, b'u', 0),
    (0x01DE, 0x01DE, b'A', 0), (0x01DF, 0x01DF, b'a', 0), (0x01E4, 0x01E4, b'G', 0),
    (0x01E5, 0x01E5, b'g', 0), (0x01E6, 0x01E6, b'G', 0), (0x01E7, 0x01E7, b'g', 0),
    (0x01E8, 0x01E8, b'K', 0), (0x01E9, 0x01E9, b'k', 0), (0x01EA, 0x01EA, b'O', 0),
    (0x01EB, 0x01EB, b'o', 0), (0x01EC, 0x01EC, b'O', 0), (0x01ED, 0x01ED, b'o', 0),
    (0x01F0, 0x01F0, b'j', 0), (0x0261, 0x0261, b'g', 0), (0x02B9, 0x02B9, b'\'', 0),
    (0x02BA, 0x02BA, b'"', 0), (0x02BC, 0x02BC, b'\'', 0), (0x02C4, 0x02C4, b'^', 0),
    (0x02C6, 0x02C6, b'^', 0), (0x02C8, 0x02C8, b'\'', 0), (0x02CA, 0x02CA, b'\'', 0),
    (0x02CB, 0x02CB, b'`', 0), (0x02CD, 0x02CD, b'_', 0), (0x02DC, 0x02DC, b'~', 0),
    (0x0300, 0x0300, b'`', 0), (0x0301, 0x0301, b'\'', 0), (0x0302, 0x0302, b'^', 0),
    (0x0303, 0x0303, b'~', 0), (0x0308, 0x0308, b'"', 0), (0x030E, 0x030E, b'"', 0),
    (0x0327, 0x0327, b',', 0), (0x0331, 0x0332, b'_', 0), (0x037E, 0x037E, b';', 0),
    (0x0393, 0x0393, b'G', 0), (0x0398, 0x0398, b'T', 0), (0x03A3, 0x03A3, b'S', 0),
    (0x03A6, 0x03A6, b'F', 0), (0x03A9, 0x03A9, b'O', 0), (0x03B1, 0x03B1, b'a', 0),
    (0x03B4, 0x03B5, b'd', 1), (0x03C0, 0x03C0, b'p', 0), (0x03C3, 0x03C4, b's', 1),
    (0x03C6, 0x03C6, b'f', 0), (0x04BB, 0x04BB, b'h', 0), (0x0589, 0x0589, b':', 0),
    (0x066A, 0x066A, b'%', 0), (0x2017, 0x2017, b'=', 0), (0x2018, 0x2018, b'`', 0),
    (0x2019, 0x2019, b'\'', 0), (0x201A, 0x201A, b',', 0), (0x201B, 0x201B, b'\'', 0),
    (0x201C, 0x201D, b'"', 0), (0x201E, 0x201E, b',', 0), (0x201F, 0x201F, b'"', 0),
    (0x2020, 0x2020, b'+', 0), (0x2024, 0x2024, b'.', 0), (0x2026, 0x2026, b'.', 0),
    (0x2030, 0x2030, b'%', 0), (0x2032, 0x2032, b'\'', 0), (0x2033, 0x2033, b'"', 0),
    (0x2035, 0x2035, b'`', 0), (0x2036, 0x2036, b'"', 0), (0x2039, 0x2039, b'<', 0),
    (0x203A, 0x203A, b'>', 0), (0x203C, 0x203C, b'!', 0), (0x2044, 0x2044, b'/', 0),
    (0x2070, 0x2070, b'0', 0), (0x2074, 0x2078, b'4', 1), (0x207F, 0x207F, b'n', 0),
    (0x2080, 0x2089, b'0', 1), (0x20A7, 0x20A7, b'P', 0), (0x20DD, 0x20DD, b'O', 0),
    (0x2102, 0x2102, b'C', 0), (0x2107, 0x2107, b'E', 0), (0x210A, 0x210A, b'g', 0),
    (0x210B, 0x210D, b'H', 0), (0x210E, 0x210E, b'h', 0), (0x2110, 0x2111, b'I', 0),
    (0x2112, 0x2112, b'L', 0), (0x2113, 0x2113, b'l', 0), (0x2115, 0x2115, b'N', 0),
    (0x2118, 0x2119, b'P', 0), (0x211A, 0x211B, b'Q', 1), (0x211C, 0x211D, b'R', 0),
    (0x2122, 0x2122, b'T', 0), (0x2124, 0x2124, b'Z', 0), (0x2126, 0x2126, b'O', 0),
    (0x2128, 0x2128, b'Z', 0), (0x212A, 0x212A, b'K', 0), (0x212C, 0x212D, b'B', 1),
    (0x212E, 0x212F, b'e', 0), (0x2130, 0x2131, b'E', 1), (0x2133, 0x2133, b'M', 0),
    (0x2134, 0x2134, b'o', 0), (0x2190, 0x2190, b'<', 0), (0x2191, 0x2191, b'^', 0),
    (0x2192, 0x2192, b'>', 0), (0x2193, 0x2193, b'v', 0), (0x2211, 0x2211, b'S', 0),
    (0x2215, 0x2215, b'/', 0), (0x2216, 0x2216, b'\\', 0), (0x2217, 0x2217, b'*', 0),
    (0x221A, 0x221A, b'v', 0), (0x221E, 0x221E, b'8', 0), (0x221F, 0x221F, b'L', 0),
    (0x2223, 0x2223, b'|', 0), (0x2229, 0x2229, b'n', 0), (0x2236, 0x2236, b':', 0),
    (0x223C, 0x223C, b'~', 0), (0x2248, 0x2248, b'~', 0), (0x2261, 0x2261, b'=', 0),
    (0x2264, 0x2265, b'=', 0), (0x2303, 0x2303, b'^', 0), (0x2320, 0x2321, b'(', 1),
    (0x2329, 0x2329, b'<', 0), (0x232A, 0x232A, b'>', 0), (0x250C, 0x250C, b'+', 0),
    (0x2510, 0x2510, b'+', 0), (0x2514, 0x2514, b'+', 0), (0x2518, 0x2518, b'+', 0),
    (0x251C, 0x251C, b'+', 0), (0x2524, 0x2524, b'+', 0), (0x252C, 0x252C, b'T', 0),
    (0x2534, 0x2534, b'+', 0), (0x253C, 0x253C, b'+', 0), (0x2550, 0x2550, b'=', 0),
    (0x2552, 0x255D, b'+', 0), (0x2564, 0x2566, b'T', 0), (0x256A, 0x256C, b'+', 0),
    (0x2584, 0x2584, b'_', 0), (0x25B2, 0x25B2, b'^', 0), (0x25BA, 0x25BA, b'>', 0),
    (0x25C4, 0x25C4, b'<', 0), (0x25CB, 0x25CB, b'0', 0), (0x25D9, 0x25D9, b'0', 0),
    (0x263A, 0x263B, b'O', 0), (0x263C, 0x263C, b'0', 0), (0x2640, 0x2640, b'+', 0),
    (0x2642, 0x2642, b'>', 0), (0x266A, 0x266B, b'd', 0), (0x2713, 0x2713, b'V', 0),
    (0x2758, 0x2758, b'|', 0), (0x3007, 0x3007, b'O', 0), (0x3008, 0x3008, b'<', 0),
    (0x3009, 0x3009, b'>', 0), (0x301A, 0x301A, b'[', 0), (0x301B, 0x301B, b']', 0),
    (0xFF01, 0xFF0C, b'!', 1), (0xFF0E, 0xFF1E, b'.', 1), (0xFF20, 0xFF5E, b'@', 1),
];

/// A character as Windows' best fit hands it to a program that reads its command line in an
/// ANSI code page (`BEST_FIT`), or itself.
fn best_fit(c: char) -> char {
    let u = c as u32;
    if u < 0x80 {
        return c;
    }
    match BEST_FIT.binary_search_by(|&(lo, hi, _, _)| if hi < u { std::cmp::Ordering::Less } else if lo > u { std::cmp::Ordering::Greater } else { std::cmp::Ordering::Equal }) {
        Ok(i) => {
            let (lo, _, to, step) = BEST_FIT[i];
            char::from(to + if step == 1 { (u - lo) as u8 } else { 0 })
        }
        Err(_) => c,
    }
}

/// A character as a token is JUDGED on its fold: its best fit, or nothing for a `"` the fold
/// made (that program's own parser takes it as a quote and drops it: `＂--password＂` is
/// `--password` to it). Quote runs read the original characters instead (`quote_kind`).
fn judged_char(c: char) -> Option<char> {
    // An odd character (a combining mark, a format character) stays itself: a token holding one
    // is judged as such (hidden, or a drive path's hint), whatever its fold.
    if odd(c) {
        return Some(c);
    }
    let b = best_fit(c);
    (b != '"' || c == '"').then_some(b)
}

/// A token's text as such a program reads it (`judged_char`).
fn fold(v: &str) -> String {
    v.chars().filter_map(judged_char).collect()
}

/// How many bytes of the original text the first `n` bytes of its fold stand for (a prefix shown
/// ends on a character of the original).
fn unfolded_len(v: &str, n: usize) -> usize {
    let mut f = 0;
    for (i, c) in v.char_indices() {
        if f >= n {
            return i;
        }
        f += judged_char(c).map_or(0, char::len_utf8);
    }
    v.len()
}

/// Each token judged twice, as written and on its best-fit fold (`classify` both times), and
/// shown only as far as BOTH readings show it: a look-alike (`／pass`, `--password＝`) arms and
/// hides what follows as its ASCII twin does, and nothing shows that the reading as written would
/// hide (default-deny: a look-alike option is not shown as an option). A line without such
/// characters is judged exactly as before.
fn judged(tokens: &[Token], cut: bool) -> Vec<Out> {
    let as_written = classify(tokens, cut);
    if tokens.iter().all(|t| t.text.chars().all(|c| judged_char(c) == Some(c))) {
        return as_written;
    }
    let folded: Vec<Token> = tokens.iter().map(|t| Token { text: fold(&t.text), ..t.clone() }).collect();
    let by_fold = classify(&folded, cut).into_iter().zip(tokens.iter().zip(&folded)).map(|(o, (t, f))| unfold(o, &t.text, &f.text));
    as_written
        .into_iter()
        .zip(by_fold)
        .map(|(a, b)| match (a, b) {
            (Out::Keep, o) | (o, Out::Keep) => o,
            (Out::Prefix(x), Out::Prefix(y)) => Out::Prefix(x.min(y)),
            (Out::Built(x), Out::Built(y)) if x == y => Out::Built(x),
            _ => Out::Mask,
        })
        .collect()
}

/// An outcome judged on a folded token's text, for its original text.
fn unfold(o: Out, original: &str, folded: &str) -> Out {
    if original == folded {
        return o;
    }
    match o {
        Out::Prefix(n) => Out::Prefix(unfolded_len(original, n)),
        Out::Built(_) => Out::Mask,
        o => o,
    }
}

/// The tokens as Windows reads a command line (`CommandLineToArgvW`): the program up to the next
/// quote when it starts with one, else to the first space or tab; then arguments split on spaces
/// and tabs outside quotes, `2n` backslashes before a quote are `n` and the quote toggles, `2n+1`
/// are `n` and a literal quote, `""` inside quotes is one quote. True beside them when a quote
/// was still open at the end.
fn windows_tokens(line: &str) -> (Vec<Token>, bool) {
    let c: Vec<(usize, char)> = line.char_indices().collect();
    let at = |i: usize| c.get(i).map_or(line.len(), |x| x.0);
    let blank = |ch: char| ch == ' ' || ch == '\t';
    let mut out = Vec::new();
    let mut i = 0;
    while i < c.len() && blank(c[i].1) {
        i += 1;
    }
    let mut open = false;
    if i < c.len() {
        let start = i;
        let mut text = String::new();
        if c[i].1 == '"' {
            i += 1;
            while i < c.len() && c[i].1 != '"' {
                text.push(c[i].1);
                i += 1;
            }
            if i < c.len() {
                i += 1;
            } else {
                open = true;
            }
            out.push(Token { text, start: at(start), end: at(i), quoted: true });
        } else {
            while i < c.len() && !blank(c[i].1) {
                text.push(c[i].1);
                i += 1;
            }
            out.push(Token { text, start: at(start), end: at(i), quoted: false });
        }
    }
    loop {
        while i < c.len() && blank(c[i].1) {
            i += 1;
        }
        if i >= c.len() {
            break;
        }
        let start = i;
        let mut text = String::new();
        let mut in_q = false;
        let mut quoted = false;
        while i < c.len() {
            let ch = c[i].1;
            if !in_q && blank(ch) {
                break;
            }
            if ch == '\\' {
                let mut k = 0;
                while i + k < c.len() && c[i + k].1 == '\\' {
                    k += 1;
                }
                if i + k < c.len() && c[i + k].1 == '"' {
                    text.extend(std::iter::repeat_n('\\', k / 2));
                    quoted = true;
                    if k % 2 == 1 {
                        text.push('"');
                        i += k + 1;
                    } else {
                        i += k;
                    }
                } else {
                    text.extend(std::iter::repeat_n('\\', k));
                    i += k;
                }
                continue;
            }
            if ch == '"' {
                quoted = true;
                if in_q && i + 1 < c.len() && c[i + 1].1 == '"' {
                    text.push('"');
                    i += 2;
                } else {
                    in_q = !in_q;
                    i += 1;
                }
                continue;
            }
            text.push(ch);
            i += 1;
        }
        open |= in_q;
        out.push(Token { text, start: at(start), end: at(i), quoted });
    }
    (out, open)
}

/// The tokens split on whitespace alone (any Unicode whitespace), quotes dropped from their text.
fn whitespace_tokens(line: &str) -> Vec<Token> {
    let mut out = Vec::new();
    let mut start = None;
    for (i, ch) in line.char_indices().chain(std::iter::once((line.len(), ' '))) {
        match (ch.is_whitespace(), start) {
            (false, None) => start = Some(i),
            (true, Some(s)) => {
                let raw = &line[s..i];
                out.push(Token { text: raw.replace('"', ""), start: s, end: i, quoted: raw.contains('"') });
                start = None;
            }
            _ => {}
        }
    }
    out
}

/// A character no kept value may hold: whitespace, a control, a format character or an invisible
/// filler (`FORMATS`: bidi marks and isolates, zero-width characters, the soft hyphen, the BOM,
/// the tag characters, Arabic number signs, ... every Cf code point), or a combining mark of the
/// generic blocks or a variation selector.
fn odd(c: char) -> bool {
    c.is_whitespace()
        || c.is_control()
        || in_table(FORMATS, c)
        // Combining marks of the generic blocks, and variation selectors.
        || matches!(c, '\u{0300}'..='\u{036F}' | '\u{1AB0}'..='\u{1AFF}' | '\u{1DC0}'..='\u{1DFF}' | '\u{20D0}'..='\u{20FF}' | '\u{FE20}'..='\u{FE2F}' | '\u{FE00}'..='\u{FE0F}' | '\u{E0100}'..='\u{E01EF}')
}

/// The combining marks (Unicode general categories Mn, Mc and Me), as sorted inclusive ranges:
/// Unicode 16.0.0, generated with Python 3.14.3's `unicodedata` (321 ranges).
const MARKS: &[(u32, u32)] = &[
    (0x0300, 0x036F), (0x0483, 0x0489), (0x0591, 0x05BD), (0x05BF, 0x05BF), (0x05C1, 0x05C2),
    (0x05C4, 0x05C5), (0x05C7, 0x05C7), (0x0610, 0x061A), (0x064B, 0x065F), (0x0670, 0x0670),
    (0x06D6, 0x06DC), (0x06DF, 0x06E4), (0x06E7, 0x06E8), (0x06EA, 0x06ED), (0x0711, 0x0711),
    (0x0730, 0x074A), (0x07A6, 0x07B0), (0x07EB, 0x07F3), (0x07FD, 0x07FD), (0x0816, 0x0819),
    (0x081B, 0x0823), (0x0825, 0x0827), (0x0829, 0x082D), (0x0859, 0x085B), (0x0897, 0x089F),
    (0x08CA, 0x08E1), (0x08E3, 0x0903), (0x093A, 0x093C), (0x093E, 0x094F), (0x0951, 0x0957),
    (0x0962, 0x0963), (0x0981, 0x0983), (0x09BC, 0x09BC), (0x09BE, 0x09C4), (0x09C7, 0x09C8),
    (0x09CB, 0x09CD), (0x09D7, 0x09D7), (0x09E2, 0x09E3), (0x09FE, 0x09FE), (0x0A01, 0x0A03),
    (0x0A3C, 0x0A3C), (0x0A3E, 0x0A42), (0x0A47, 0x0A48), (0x0A4B, 0x0A4D), (0x0A51, 0x0A51),
    (0x0A70, 0x0A71), (0x0A75, 0x0A75), (0x0A81, 0x0A83), (0x0ABC, 0x0ABC), (0x0ABE, 0x0AC5),
    (0x0AC7, 0x0AC9), (0x0ACB, 0x0ACD), (0x0AE2, 0x0AE3), (0x0AFA, 0x0AFF), (0x0B01, 0x0B03),
    (0x0B3C, 0x0B3C), (0x0B3E, 0x0B44), (0x0B47, 0x0B48), (0x0B4B, 0x0B4D), (0x0B55, 0x0B57),
    (0x0B62, 0x0B63), (0x0B82, 0x0B82), (0x0BBE, 0x0BC2), (0x0BC6, 0x0BC8), (0x0BCA, 0x0BCD),
    (0x0BD7, 0x0BD7), (0x0C00, 0x0C04), (0x0C3C, 0x0C3C), (0x0C3E, 0x0C44), (0x0C46, 0x0C48),
    (0x0C4A, 0x0C4D), (0x0C55, 0x0C56), (0x0C62, 0x0C63), (0x0C81, 0x0C83), (0x0CBC, 0x0CBC),
    (0x0CBE, 0x0CC4), (0x0CC6, 0x0CC8), (0x0CCA, 0x0CCD), (0x0CD5, 0x0CD6), (0x0CE2, 0x0CE3),
    (0x0CF3, 0x0CF3), (0x0D00, 0x0D03), (0x0D3B, 0x0D3C), (0x0D3E, 0x0D44), (0x0D46, 0x0D48),
    (0x0D4A, 0x0D4D), (0x0D57, 0x0D57), (0x0D62, 0x0D63), (0x0D81, 0x0D83), (0x0DCA, 0x0DCA),
    (0x0DCF, 0x0DD4), (0x0DD6, 0x0DD6), (0x0DD8, 0x0DDF), (0x0DF2, 0x0DF3), (0x0E31, 0x0E31),
    (0x0E34, 0x0E3A), (0x0E47, 0x0E4E), (0x0EB1, 0x0EB1), (0x0EB4, 0x0EBC), (0x0EC8, 0x0ECE),
    (0x0F18, 0x0F19), (0x0F35, 0x0F35), (0x0F37, 0x0F37), (0x0F39, 0x0F39), (0x0F3E, 0x0F3F),
    (0x0F71, 0x0F84), (0x0F86, 0x0F87), (0x0F8D, 0x0F97), (0x0F99, 0x0FBC), (0x0FC6, 0x0FC6),
    (0x102B, 0x103E), (0x1056, 0x1059), (0x105E, 0x1060), (0x1062, 0x1064), (0x1067, 0x106D),
    (0x1071, 0x1074), (0x1082, 0x108D), (0x108F, 0x108F), (0x109A, 0x109D), (0x135D, 0x135F),
    (0x1712, 0x1715), (0x1732, 0x1734), (0x1752, 0x1753), (0x1772, 0x1773), (0x17B4, 0x17D3),
    (0x17DD, 0x17DD), (0x180B, 0x180D), (0x180F, 0x180F), (0x1885, 0x1886), (0x18A9, 0x18A9),
    (0x1920, 0x192B), (0x1930, 0x193B), (0x1A17, 0x1A1B), (0x1A55, 0x1A5E), (0x1A60, 0x1A7C),
    (0x1A7F, 0x1A7F), (0x1AB0, 0x1ACE), (0x1B00, 0x1B04), (0x1B34, 0x1B44), (0x1B6B, 0x1B73),
    (0x1B80, 0x1B82), (0x1BA1, 0x1BAD), (0x1BE6, 0x1BF3), (0x1C24, 0x1C37), (0x1CD0, 0x1CD2),
    (0x1CD4, 0x1CE8), (0x1CED, 0x1CED), (0x1CF4, 0x1CF4), (0x1CF7, 0x1CF9), (0x1DC0, 0x1DFF),
    (0x20D0, 0x20F0), (0x2CEF, 0x2CF1), (0x2D7F, 0x2D7F), (0x2DE0, 0x2DFF), (0x302A, 0x302F),
    (0x3099, 0x309A), (0xA66F, 0xA672), (0xA674, 0xA67D), (0xA69E, 0xA69F), (0xA6F0, 0xA6F1),
    (0xA802, 0xA802), (0xA806, 0xA806), (0xA80B, 0xA80B), (0xA823, 0xA827), (0xA82C, 0xA82C),
    (0xA880, 0xA881), (0xA8B4, 0xA8C5), (0xA8E0, 0xA8F1), (0xA8FF, 0xA8FF), (0xA926, 0xA92D),
    (0xA947, 0xA953), (0xA980, 0xA983), (0xA9B3, 0xA9C0), (0xA9E5, 0xA9E5), (0xAA29, 0xAA36),
    (0xAA43, 0xAA43), (0xAA4C, 0xAA4D), (0xAA7B, 0xAA7D), (0xAAB0, 0xAAB0), (0xAAB2, 0xAAB4),
    (0xAAB7, 0xAAB8), (0xAABE, 0xAABF), (0xAAC1, 0xAAC1), (0xAAEB, 0xAAEF), (0xAAF5, 0xAAF6),
    (0xABE3, 0xABEA), (0xABEC, 0xABED), (0xFB1E, 0xFB1E), (0xFE00, 0xFE0F), (0xFE20, 0xFE2F),
    (0x101FD, 0x101FD), (0x102E0, 0x102E0), (0x10376, 0x1037A), (0x10A01, 0x10A03),
    (0x10A05, 0x10A06), (0x10A0C, 0x10A0F), (0x10A38, 0x10A3A), (0x10A3F, 0x10A3F),
    (0x10AE5, 0x10AE6), (0x10D24, 0x10D27), (0x10D69, 0x10D6D), (0x10EAB, 0x10EAC),
    (0x10EFC, 0x10EFF), (0x10F46, 0x10F50), (0x10F82, 0x10F85), (0x11000, 0x11002),
    (0x11038, 0x11046), (0x11070, 0x11070), (0x11073, 0x11074), (0x1107F, 0x11082),
    (0x110B0, 0x110BA), (0x110C2, 0x110C2), (0x11100, 0x11102), (0x11127, 0x11134),
    (0x11145, 0x11146), (0x11173, 0x11173), (0x11180, 0x11182), (0x111B3, 0x111C0),
    (0x111C9, 0x111CC), (0x111CE, 0x111CF), (0x1122C, 0x11237), (0x1123E, 0x1123E),
    (0x11241, 0x11241), (0x112DF, 0x112EA), (0x11300, 0x11303), (0x1133B, 0x1133C),
    (0x1133E, 0x11344), (0x11347, 0x11348), (0x1134B, 0x1134D), (0x11357, 0x11357),
    (0x11362, 0x11363), (0x11366, 0x1136C), (0x11370, 0x11374), (0x113B8, 0x113C0),
    (0x113C2, 0x113C2), (0x113C5, 0x113C5), (0x113C7, 0x113CA), (0x113CC, 0x113D0),
    (0x113D2, 0x113D2), (0x113E1, 0x113E2), (0x11435, 0x11446), (0x1145E, 0x1145E),
    (0x114B0, 0x114C3), (0x115AF, 0x115B5), (0x115B8, 0x115C0), (0x115DC, 0x115DD),
    (0x11630, 0x11640), (0x116AB, 0x116B7), (0x1171D, 0x1172B), (0x1182C, 0x1183A),
    (0x11930, 0x11935), (0x11937, 0x11938), (0x1193B, 0x1193E), (0x11940, 0x11940),
    (0x11942, 0x11943), (0x119D1, 0x119D7), (0x119DA, 0x119E0), (0x119E4, 0x119E4),
    (0x11A01, 0x11A0A), (0x11A33, 0x11A39), (0x11A3B, 0x11A3E), (0x11A47, 0x11A47),
    (0x11A51, 0x11A5B), (0x11A8A, 0x11A99), (0x11C2F, 0x11C36), (0x11C38, 0x11C3F),
    (0x11C92, 0x11CA7), (0x11CA9, 0x11CB6), (0x11D31, 0x11D36), (0x11D3A, 0x11D3A),
    (0x11D3C, 0x11D3D), (0x11D3F, 0x11D45), (0x11D47, 0x11D47), (0x11D8A, 0x11D8E),
    (0x11D90, 0x11D91), (0x11D93, 0x11D97), (0x11EF3, 0x11EF6), (0x11F00, 0x11F01),
    (0x11F03, 0x11F03), (0x11F34, 0x11F3A), (0x11F3E, 0x11F42), (0x11F5A, 0x11F5A),
    (0x13440, 0x13440), (0x13447, 0x13455), (0x1611E, 0x1612F), (0x16AF0, 0x16AF4),
    (0x16B30, 0x16B36), (0x16F4F, 0x16F4F), (0x16F51, 0x16F87), (0x16F8F, 0x16F92),
    (0x16FE4, 0x16FE4), (0x16FF0, 0x16FF1), (0x1BC9D, 0x1BC9E), (0x1CF00, 0x1CF2D),
    (0x1CF30, 0x1CF46), (0x1D165, 0x1D169), (0x1D16D, 0x1D172), (0x1D17B, 0x1D182),
    (0x1D185, 0x1D18B), (0x1D1AA, 0x1D1AD), (0x1D242, 0x1D244), (0x1DA00, 0x1DA36),
    (0x1DA3B, 0x1DA6C), (0x1DA75, 0x1DA75), (0x1DA84, 0x1DA84), (0x1DA9B, 0x1DA9F),
    (0x1DAA1, 0x1DAAF), (0x1E000, 0x1E006), (0x1E008, 0x1E018), (0x1E01B, 0x1E021),
    (0x1E023, 0x1E024), (0x1E026, 0x1E02A), (0x1E08F, 0x1E08F), (0x1E130, 0x1E136),
    (0x1E2AE, 0x1E2AE), (0x1E2EC, 0x1E2EF), (0x1E4EC, 0x1E4EF), (0x1E5EE, 0x1E5EF),
    (0x1E8D0, 0x1E8D6), (0x1E944, 0x1E94A), (0xE0100, 0xE01EF),
];

/// The format characters (Unicode general category Cf) and the invisible fillers (Hangul
/// U+115F, U+1160, U+3164, U+FFA0; Khmer U+17B4, U+17B5), as sorted inclusive ranges:
/// Unicode 16.0.0, generated with Python 3.14.3's `unicodedata` (25 ranges).
const FORMATS: &[(u32, u32)] = &[
    (0x00AD, 0x00AD), (0x0600, 0x0605), (0x061C, 0x061C), (0x06DD, 0x06DD), (0x070F, 0x070F),
    (0x0890, 0x0891), (0x08E2, 0x08E2), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180E, 0x180E),
    (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x2064), (0x2066, 0x206F), (0x3164, 0x3164),
    (0xFEFF, 0xFEFF), (0xFFA0, 0xFFA0), (0xFFF9, 0xFFFB), (0x110BD, 0x110BD), (0x110CD, 0x110CD),
    (0x13430, 0x1343F), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
];

/// Whether `c` lies in one of a table's sorted ranges (a binary search).
fn in_table(table: &[(u32, u32)], c: char) -> bool {
    let c = c as u32;
    table.binary_search_by(|&(lo, hi)| if hi < c { std::cmp::Ordering::Less } else if lo > c { std::cmp::Ordering::Greater } else { std::cmp::Ordering::Equal }).is_ok()
}

/// A combining mark (`MARKS`).
fn mark(c: char) -> bool {
    in_table(MARKS, c)
}

/// Combining marks in a kept path or program: none at the start of a segment (between
/// separators), where it would attach to the separator, and never more than 4 in a row (stacked
/// marks draw over the rows around them).
fn segments_start_clean(v: &str) -> bool {
    let mut run = 0;
    for c in v.chars() {
        run = if mark(c) { run + 1 } else { 0 };
        if run > 4 {
            return false;
        }
    }
    v.split(['\\', '/']).all(|seg| !seg.starts_with(mark))
}

/// A character of the path alphabet: letters and digits of any script and `\ / . _ - ~ $ ( )`.
fn path_char(c: char) -> bool {
    (c.is_alphanumeric() && !odd(c)) || matches!(c, '\\' | '/' | '.' | '_' | '-' | '~' | '$' | '(' | ')')
}

/// Whether an option's name says its value is a secret.
fn secret_name(name: &str) -> bool {
    let l = name.to_ascii_lowercase();
    SECRET_PARTS.iter().any(|p| l.contains(p)) || matches!(l.as_str(), "p" | "k")
}

/// A `--name` or single-dash name as it may be read: ASCII letters, digits, `_`, `.`, `-`, at
/// most 64, starting with a letter or digit (`?` alone as well).
fn name_ok(name: &str) -> bool {
    name == "?" || (!name.is_empty() && name.len() <= 64 && name.starts_with(|c: char| c.is_ascii_alphanumeric()) && name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')))
}

/// A `/name`: ASCII letters or `?`, at most 32.
fn slash_name_ok(name: &str) -> bool {
    !name.is_empty() && name.len() <= 32 && name.chars().all(|c| c.is_ascii_alphabetic() || c == '?')
}

/// A plain number: an optional sign, at most 5 digits, at most one decimal point inside.
fn number(v: &str) -> bool {
    let body = v.strip_prefix(['-', '+']).unwrap_or(v);
    let digits = body.chars().filter(char::is_ascii_digit).count();
    (1..=5).contains(&digits) && body.chars().filter(|c| *c == '.').count() <= 1 && body.chars().all(|c| c.is_ascii_digit() || c == '.') && !body.starts_with('.') && !body.ends_with('.')
}

/// The extension of a path's last part, when it is one of the list (`com` too for a program).
fn known_extension(v: &str, program: bool) -> Option<&str> {
    let last = v.rsplit(['\\', '/']).next().unwrap_or("");
    let (stem, ext) = last.rsplit_once('.')?;
    (!stem.is_empty() && ext.chars().all(|c| c.is_ascii_alphanumeric()) && (EXTENSIONS.iter().any(|e| e.eq_ignore_ascii_case(ext)) || (program && ext.eq_ignore_ascii_case("com")))).then_some(ext)
}

/// A drive path's start: `X:\` or `X:/`.
fn drive(v: &str) -> bool {
    let b = v.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && matches!(b[2], b'\\' | b'/')
}

/// A local path by its text: every character of the path alphabet (a drive's colon aside), as a
/// drive path, a `.\` or `..\` path, or a relative path ending in a known extension.
fn local_path(v: &str) -> bool {
    if let Some(as_drive) = var_drive(v) {
        return local_path(&as_drive);
    }
    let d = drive(v);
    if v.is_empty() || !v.char_indices().all(|(i, c)| path_char(c) || (d && i == 1)) || !segments_start_clean(v) {
        return false;
    }
    if d || v.starts_with(".\\") || v.starts_with("..\\") || v.starts_with("./") || v.starts_with("../") {
        return true;
    }
    !v.starts_with(['\\', '/']) && known_extension(v, false).is_some()
}

/// A path that starts with one of Windows' own variables and a separator and ends in a listed
/// extension (`%SystemRoot%\x.exe`, `com` counted), as the drive path it stands for (`C:\x.exe`),
/// to be judged by the drive-path rule; None for anything else (another variable, a variable
/// alone, a folder, a second `%` judged later as no path character). The extension is one step
/// stricter than a drive path: an unquoted `%SystemRoot%\Hunter2 pw\x.exe` is the program
/// `%SystemRoot%\Hunter2` to Windows, and stays hidden.
fn var_drive(v: &str) -> Option<String> {
    let rest = v.strip_prefix('%')?;
    let (name, after) = rest.split_once('%')?;
    (PATH_VARS.iter().any(|p| p.eq_ignore_ascii_case(name)) && after.starts_with(['\\', '/']) && known_extension(after, true).is_some()).then(|| format!("C:{after}"))
}

/// A program on a share (`\\host\share\...\name.ext`, a listed extension, `com` counted; ordinary
/// spaces only in a quoted one's folder names), shown as `\\•••\•••.ext`: that it runs from a
/// share is what a reader needs, the host, share and names never show. None for anything else
/// (`\\?\`, `\\.\`, no extension).
fn share_hint(t: &Token) -> Option<String> {
    let v = t.text.as_str();
    let host = v.strip_prefix("\\\\")?;
    let file = v.rsplit(['\\', '/']).next().unwrap_or("");
    if !host.starts_with(|c: char| c.is_ascii_alphanumeric()) || host.split(['\\', '/']).count() < 3 || file.contains(' ') || !segments_start_clean(v) || !v.chars().all(|c| path_char(c) || (t.quoted && c == ' ')) {
        return None;
    }
    let ext = known_extension(v, true)?;
    Some(format!("\\\\{MASK}\\{MASK}.{ext}"))
}

/// A drive path hidden only because it holds whitespace or a format character, shown as its drive
/// letter and its known extension (`C:\•••.json`); None for anything else.
fn drive_hint(v: &str) -> Option<String> {
    if !drive(v) || !v.char_indices().all(|(i, c)| path_char(c) || odd(c) || i == 1) || !v.chars().any(odd) {
        return None;
    }
    let ext = known_extension(v, false)?;
    Some(format!("{}:\\{MASK}.{ext}", &v[..1]))
}

/// The program (the first token): a bare name in the path alphabet (no separator), a drive path
/// (ordinary spaces allowed in a quoted one's folder names), or a relative path by the path rule
/// (`.\`, `..\`, or a known extension, `com` counted). Never a share (`\\server\...`) or a
/// rooted path.
fn program_ok(t: &Token) -> bool {
    if let Some(as_drive) = var_drive(&t.text) {
        return program_ok(&Token { text: as_drive, ..t.clone() });
    }
    let v = t.text.as_str();
    let d = drive(v);
    if v.is_empty() || v.starts_with(['-', '/', '\\']) || !segments_start_clean(v) {
        return false;
    }
    if !d {
        let plain = v.chars().all(path_char);
        let separated = v.contains(['\\', '/']);
        let dotted = v.starts_with(".\\") || v.starts_with("..\\") || v.starts_with("./") || v.starts_with("../");
        return plain && (!separated || dotted || known_extension(v, true).is_some());
    }
    let file = v.rsplit(['\\', '/']).next().unwrap_or("");
    // Spaces (in a quoted drive path's folder names only): each followed by a letter or a digit
    // (not a combining mark) or `(`; no ` -` or ` /` anywhere; no word with a dot before a space
    // (`x.exe `, `x.zip `, `x.exe. `).
    let spaces_ok = !v.contains(' ')
        || (v.char_indices().all(|(i, c)| c != ' ' || v[i + 1..].starts_with(|n: char| (n.is_alphanumeric() && !mark(n)) || n == '('))
            && !v.contains(" -")
            && !v.contains(" /")
            && v.split(['\\', '/']).all(|seg| {
                let words: Vec<&str> = seg.split(' ').collect();
                words[..words.len() - 1].iter().all(|w| !w.contains('.'))
            }));
    v.char_indices().all(|(i, c)| path_char(c) || i == 1 || (t.quoted && c == ' ')) && !file.contains(' ') && spaces_ok
}

/// A URL with only its scheme and host (and port) kept; `scheme://•••` when an `@` follows its
/// `://`; None when it is no URL this reads.
fn url(v: &str) -> Option<String> {
    let (scheme, rest) = v.split_once("://")?;
    if scheme.is_empty() || scheme.len() > 32 || !scheme.starts_with(|c: char| c.is_ascii_alphabetic()) || !scheme.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '.' | '-')) {
        return None;
    }
    if rest.contains('@') {
        return Some(format!("{scheme}://{MASK}"));
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let (host, port) = if let Some(inner) = authority.strip_prefix('[') {
        let close = inner.find(']')?;
        let (h, after) = (&inner[..close], &inner[close + 1..]);
        // The real shape only: at least two colons, groups of at most 4 hex digits, at most 8.
        let groups: Vec<&str> = h.split(':').collect();
        if h.matches(':').count() < 2 || groups.len() > 8 || !groups.iter().all(|g| g.len() <= 4 && g.chars().all(|c| c.is_ascii_hexdigit())) || h.contains(":::") || h.matches("::").count() > 1 {
            return None;
        }
        (format!("[{h}]"), after.strip_prefix(':').map(str::to_string).or_else(|| (!after.is_empty()).then(String::new)))
    } else {
        match authority.split_once(':') {
            Some((h, p)) => (h.to_string(), Some(p.to_string())),
            None => (authority.to_string(), None),
        }
    };
    let host_ok = host.starts_with('[') || (!host.is_empty() && host.len() <= 253 && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'));
    if !host_ok || port.as_ref().is_some_and(|p| p.is_empty() || p.len() > 5 || !p.chars().all(|c| c.is_ascii_digit())) {
        return None;
    }
    let mut s = format!("{scheme}://{host}");
    if let Some(p) = port {
        s.push(':');
        s.push_str(&p);
    }
    if !tail.is_empty() {
        s.push('/');
        s.push_str(MASK);
    }
    Some(s)
}

/// A value made only of `name=value` parts with the names kept and every value one mark: two or
/// more parts, one separator kind (`;` or `&`), every non-empty part a pair with a name of ASCII
/// letters, digits (at most 2), spaces (at most 2), `_ . -` (at most 32, starting with a letter)
/// and a value that is not empty or only `=`, and none of `{ } ' "` anywhere. A part holding a
/// secret name part anywhere (its name or its value) hides everything after it too. None (the
/// whole value one mark) otherwise.
fn pairs(v: &str) -> Option<String> {
    if !v.contains('=') || v.contains(['{', '}', '\'', '"']) || v.chars().any(odd_not_space) {
        return None;
    }
    let sep = match (v.contains(';'), v.contains('&')) {
        (true, false) => ';',
        (false, true) => '&',
        _ => return None,
    };
    let pair_name = |n: &str| -> bool {
        !n.is_empty()
            && n.len() <= 32
            && n.starts_with(|c: char| c.is_ascii_alphabetic())
            && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '_' | '.' | '-'))
            && n.chars().filter(char::is_ascii_digit).count() <= 2
            && n.matches(' ').count() <= 2
    };
    let parts: Vec<&str> = v.split(sep).map(str::trim).filter(|p| !p.is_empty()).collect();
    if parts.len() < 2 {
        return None;
    }
    let mut names = Vec::new();
    for p in &parts {
        let (n, val) = p.split_once('=')?;
        let n = n.trim();
        if !pair_name(n) || val.trim().trim_start_matches('=').is_empty() {
            return None;
        }
        // A secret name part anywhere in the part (its name or a name nested in its value).
        names.push((n, secret_name(p)));
    }
    let mut out = String::new();
    for (k, (n, secret)) in names.iter().enumerate() {
        if k > 0 {
            out.push(sep);
        }
        out.push_str(n);
        out.push('=');
        out.push_str(MASK);
        if *secret {
            if k + 1 < names.len() {
                out.push(sep);
                out.push_str(MASK);
            }
            break;
        }
    }
    Some(out)
}

/// An odd character other than an ordinary space (a pair's name may hold spaces).
fn odd_not_space(c: char) -> bool {
    c != ' ' && odd(c)
}

/// What came right before a value: nothing that vouches for it (positional, or after a hidden
/// token), or a read option (and whether its name holds a secret part).
#[derive(Clone, Copy, PartialEq)]
enum Before {
    Nothing,
    /// `dash`: a `--name` or `-x` option (after which a `/Letters` token is a value).
    Option { secret: bool, dash: bool },
    /// A token hidden as a POSSIBLE option (a `-x` right after another option, a forced or
    /// unreadable option, a token led by another dash, a `/` word after one of those): it may take
    /// the next token as its value, so it vouches for nothing. The invariant (tested as a
    /// property): after such a token, nothing of the next token shows unless that token is safe
    /// by its OWN shape (a `--name`, a path by the path rule, a URL's scheme and host, pair
    /// names, a listed switch word whole, `-u -silent -quiet`): never a `/Letters` word as an
    /// option, never a `-X` first letter, never a number. A listed word shown here (round 6)
    /// leaves this state too, without arming the token after it.
    MaybeOption,
}

impl Before {
    fn secret(self) -> Option<bool> {
        match self {
            Before::Nothing | Before::MaybeOption => None,
            Before::Option { secret, .. } => Some(secret),
        }
    }
}

/// A value on its own, given what came right before it.
fn value(v: &str, before: Before) -> Out {
    if before.secret() == Some(true) {
        return Out::Mask;
    }
    if number(v) {
        return if before.secret() == Some(false) { Out::Keep } else { Out::Mask };
    }
    if local_path(v) {
        return Out::Keep;
    }
    if let Some(h) = drive_hint(v) {
        return Out::Built(h);
    }
    if let Some(u) = url(v) {
        return Out::Built(u);
    }
    match pairs(v) {
        Some(p) => Out::Built(p),
        None => Out::Mask,
    }
}

/// Whether a token arms the mask for the next one: a secret-suggesting option (any form), a name
/// that cannot be read, or the words `Bearer`, `Basic`, `Authorization:`.
fn arms(v: &str) -> bool {
    let low = v.to_ascii_lowercase();
    if matches!(low.as_str(), "bearer" | "basic") || low.ends_with("authorization:") {
        return true;
    }
    // PowerShell, and a program reading its line in an ANSI code page, take these as `-` too.
    let dashed;
    let v = match v.strip_prefix(OTHER_DASHES) {
        Some(r) => {
            dashed = format!("-{r}");
            dashed.as_str()
        }
        None => v,
    };
    // A dash name is judged by the branches' own rule (`name_ok`); a `/` name by its alphabet. A
    // name that cannot be read arms, an empty one too (`-:`, `–:x`).
    if let Some(r) = v.strip_prefix('/') {
        let name = r.split([':', '=']).next().unwrap_or("");
        return name.is_empty() || secret_name(name) || !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '?'));
    }
    let name = if let Some(r) = v.strip_prefix("--") {
        r.split('=').next().unwrap_or("")
    } else if let Some(r) = v.strip_prefix('-') {
        r.split([':', '=']).next().unwrap_or("")
    } else {
        return false;
    };
    name.is_empty() || secret_name(name) || !name_ok(name)
}

/// A single-dash name that is one of the listed switch words (`WORDS`), any case.
fn word(name: &str) -> bool {
    WORDS.iter().any(|w| w.eq_ignore_ascii_case(name))
}

/// Whether `v` is one of the listed values of the option `opt` (`VALUE_WORDS`), any case.
fn value_word(opt: &str, v: &str) -> bool {
    VALUE_WORDS.iter().any(|(o, vals)| o.eq_ignore_ascii_case(opt) && vals.iter().any(|w| w.eq_ignore_ascii_case(v)))
}

/// Whether a program token names Windows' service host (`svchost.exe` or `svchost`, any folder).
fn svchost(program: &str) -> bool {
    let file = program.rsplit(['\\', '/']).next().unwrap_or("");
    file.eq_ignore_ascii_case("svchost.exe") || file.eq_ignore_ascii_case("svchost")
}

/// A token led by `-` or one of the other dashes (`DASHES`): when such a token is HIDDEN, it arms
/// the next one, whatever its name (it may be an option taking the next as its value).
fn dash_led(v: &str) -> bool {
    v.starts_with(DASHES)
}

/// Each token's fate, in order.
fn classify(tokens: &[Token], cut: bool) -> Vec<Out> {
    let mut outs = Vec::with_capacity(tokens.len());
    let mut secret_next = false;
    let mut before = Before::Nothing;
    for (i, t) in tokens.iter().enumerate() {
        let v = t.text.as_str();
        let prev = std::mem::replace(&mut before, Before::Nothing);
        let o = if i == 0 {
            if program_ok(t) {
                Out::Keep
            } else if let Some(h) = share_hint(t) {
                Out::Built(h)
            } else {
                Out::Mask
            }
        } else if std::mem::take(&mut secret_next) {
            // Hidden whatever it looks like; still arming when it is itself such a word.
            secret_next = arms(v);
            if v.starts_with(DASHES) || v.starts_with('/') {
                before = Before::MaybeOption;
            }
            // One exception, by a closed list: a group Windows' service host names, right after
            // the `-k` of a shown `svchost.exe` (`-k netsvcs`). Whatever the program really is,
            // nothing but one of those public names can show here.
            if i == 2 && outs[0] == Out::Keep && svchost(&tokens[0].text) && tokens[1].text == "-k" && prev == (Before::Option { secret: true, dash: true }) && SVCHOST_GROUPS.iter().any(|g| g.eq_ignore_ascii_case(v)) {
                Out::Keep
            } else {
                Out::Mask
            }
        } else if let Some(rest) = v.strip_prefix("--").filter(|r| !r.is_empty()) {
            match rest.split_once('=') {
                None if name_ok(rest) => {
                    secret_next = secret_name(rest);
                    before = Before::Option { secret: secret_name(rest), dash: true };
                    Out::Keep
                }
                Some((name, val)) if name_ok(name) => {
                    // A secret name with an empty value (`--password= x`; only odd characters
                    // count as empty): its value is the next token.
                    secret_next = val.chars().all(odd) && secret_name(name);
                    attached(v, 2 + name.len() + 1, val, secret_name(name))
                }
                _ => {
                    secret_next = true;
                    before = Before::MaybeOption;
                    Out::Mask
                }
            }
        } else if let Some(rest) = v.strip_prefix('/').filter(|r| slash_name_ok(r.split([':', '=']).next().unwrap_or(""))).filter(|_| !matches!(prev, Before::Option { dash: true, .. } | Before::MaybeOption)) {
            let name_len = rest.find([':', '=']).unwrap_or(rest.len());
            let name = &rest[..name_len];
            if name_len == rest.len() {
                secret_next = secret_name(name);
                before = Before::Option { secret: secret_name(name), dash: false };
                Out::Keep
            } else if rest.len() == name_len + 1 {
                // `/name=` with nothing after it: hidden whole (a possible option); a secret name's
                // value is the next token.
                secret_next = secret_name(name);
                before = Before::MaybeOption;
                Out::Mask
            } else {
                // A value of only odd characters counts as empty: the secret is the next token.
                secret_next = rest[name_len + 1..].chars().all(odd) && secret_name(name);
                attached(v, 1 + name_len + 1, &rest[name_len + 1..], secret_name(name))
            }
        } else if let Some(rest) = v.strip_prefix('-').filter(|r| !r.is_empty() && !r.starts_with('-') && !r.starts_with(|c: char| c.is_ascii_digit())) {
            let name = rest.split([':', '=']).next().unwrap_or("");
            if !name_ok(name) {
                // A name that cannot be read: hidden whole, and it arms.
                secret_next = true;
                before = Before::MaybeOption;
                Out::Mask
            } else {
                secret_next = secret_name(name);
                // Shown (and so read) as an option only when nothing before could take it as a
                // value; a hidden `-v` vouches for nothing after it.
                if name.len() == rest.len() && prev == Before::Nothing {
                    before = Before::Option { secret: secret_name(name), dash: true };
                }
                let whole_word = name.len() == rest.len() && word(name);
                if whole_word && prev != Before::Nothing {
                    // A listed switch word right after an option: shown, as it may be that
                    // option's value only if the value is that public word. It vouches for
                    // nothing after it (a possible value), but it is no unknown option that may
                    // take the next token as its value, so it does not arm: the next token shows
                    // only by its own shape, as after any hidden possible option.
                    before = Before::MaybeOption;
                    Out::Keep
                } else if whole_word {
                    Out::Keep
                } else if prev != Before::Nothing {
                    // Right after an option it may be that option's value: nothing of it shows.
                    before = Before::MaybeOption;
                    Out::Mask
                } else if rest.len() == 1 {
                    Out::Keep
                } else {
                    Out::Prefix(2)
                }
            }
        } else {
            secret_next = arms(v);
            // A token led by one of the other dashes, and any `/word` hidden as a value: possible
            // options.
            if v.starts_with(OTHER_DASHES) || v.starts_with('/') {
                before = Before::MaybeOption;
            }
            // A listed value right after its shown option (`-WindowStyle Hidden`): one public
            // word of a closed list, nothing else.
            if outs[i - 1] == Out::Keep && value_word(&tokens[i - 1].text, v) { Out::Keep } else { value(v, prev) }
        };
        // The rule: ANY hidden token led by a dash of any kind arms the next one.
        if i > 0 && o == Out::Mask && dash_led(v) {
            secret_next = true;
        }
        outs.push(o);
    }
    if cut && let Some(last) = outs.last_mut() {
        *last = Out::Mask;
    }
    outs
}

/// An option with its value attached (`--name=value`, `/name:value`): its first `head` bytes (the
/// name and the separator) shown, the value judged as that name's.
fn attached(v: &str, head: usize, val: &str, secret: bool) -> Out {
    match value(val, Before::Option { secret, dash: false }) {
        Out::Keep => Out::Keep,
        Out::Built(b) => Out::Built(format!("{}{b}", &v[..head])),
        _ => Out::Prefix(head),
    }
}

/// The tokens shown: joined by single spaces, a kept token with a space in it in double quotes;
/// with `groups`, hidden pieces of one group (one Windows token) are one mark.
fn render(tokens: &[Token], outs: &[Out], groups: Option<&[usize]>) -> Masked {
    let mut line = String::new();
    let (mut masked, mut kept) = (0, 0);
    let mut last_hidden_group: Option<usize> = None;
    for (k, (t, o)) in tokens.iter().zip(outs).enumerate() {
        let group = groups.map(|g| g[k]);
        if *o == Out::Gone || (*o == Out::Mask && group.is_some() && group == last_hidden_group) {
            continue;
        }
        // A token whose tail is hidden (a shown option name) holds the group's mark already.
        last_hidden_group = if matches!(o, Out::Mask | Out::Prefix(_)) { group } else { None };
        if !line.is_empty() {
            line.push(' ');
        }
        let shown = match o {
            Out::Keep => {
                kept += 1;
                t.text.clone()
            }
            Out::Prefix(n) => {
                kept += 1;
                masked += 1;
                format!("{}{MASK}", t.text.get(..*n).unwrap_or_default())
            }
            Out::Mask | Out::Gone => {
                masked += 1;
                MASK.to_string()
            }
            Out::Built(b) => {
                kept += 1;
                masked += b.matches(MASK).count();
                b.clone()
            }
            Out::Raw(r) => {
                kept += 1;
                masked += r.matches(MASK).count();
                line.push_str(r);
                continue;
            }
        };
        if shown.contains(char::is_whitespace) || shown.is_empty() {
            line.push('"');
            line.push_str(&shown);
            line.push('"');
        } else {
            line.push_str(&shown);
        }
    }
    Masked { line, masked, kept }
}

// ---------- the secret-only mode ----------

/// How many folds deep a token holding a command line of its own (`cmd /c "..."`) is read again;
/// a deeper one is hidden whole.
const FOLDS: usize = 3;

/// The quote kind (`'` or `"`) a character is to a reader of a quoted value: the ASCII quotes,
/// PowerShell's curly ones, and every character Windows' best fit turns into one (`＂`, `″`).
fn quote_kind(c: char) -> Option<char> {
    match c {
        '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' => Some('\''),
        '"' | '\u{201C}' | '\u{201D}' | '\u{201E}' => Some('"'),
        _ => Some(best_fit(c)).filter(|b| matches!(b, '"' | '\'')),
    }
}

/// The quote left open at the end of a text, read from `open` (None: nothing open at its start):
/// a quote opens, one of the same kind closes, and a doubled one inside is one literal quote
/// (PowerShell's `'Hunter''s'`), never a close; a quote of the other kind inside is text.
fn quote_state(v: &str, mut open: Option<char>) -> Option<char> {
    let mut it = v.chars().peekable();
    while let Some(c) = it.next() {
        let Some(k) = quote_kind(c) else { continue };
        match open {
            None => open = Some(k),
            Some(o) if o == k => {
                if it.peek().and_then(|n| quote_kind(*n)) == Some(k) {
                    it.next();
                } else {
                    open = None;
                }
            }
            Some(_) => {}
        }
    }
    open
}

/// The quote a value opens and leaves open in its own token (`'Hunter`, `a'Zq`, `-p'a`,
/// `'Hunter''s`): the tokens after it are hidden up to the one that closes it.
fn opens(v: &str) -> Option<char> {
    quote_state(v, None)
}

/// The line as written with ONLY its secrets hidden (an app's `--private`; the header's
/// "SECRET-ONLY MODE" says what is hidden and what this cannot promise); `cut`: it may have been
/// shortened by the caller.
pub fn mask_secrets(line: &str, cut: bool) -> Masked {
    let (tokens, unbalanced) = windows_tokens(line);
    let (mut outs, groups) = secret_outs(line, &tokens, 0, false);
    // An open quote runs to the end of the line inside the last token, where another reader may
    // split it anywhere: nothing of it shows. (The rest of a line handed to `cmd /c` was read as
    // a line of its own, its open quote with it; cut, it is hidden whole.)
    if let Some(last) = outs.iter().rposition(|o| *o != Out::Gone) {
        let tail_read = last + 1 < outs.len();
        if cut || (unbalanced && !tail_read) {
            outs[last] = Out::Mask;
        }
    }
    render(&tokens, &outs, Some(&groups))
}

/// Each token's fate in the secret-only mode, and its mark group (a hidden value's open quote
/// and the digit groups after a hidden number run on in the group of the token they follow).
/// `text`: what the tokens were read from; `depth`: how many folds deep (`scrub`, `cmd_rest`);
/// `arg`: the text is ONE argument folded (a quoted value with spaces), where a secret key's
/// value or an `Authorization:` header hides everything after it (not so in the rest of a line
/// given to `cmd /c`, which is a whole command line).
fn secret_outs(text: &str, tokens: &[Token], depth: usize, arg: bool) -> (Vec<Out>, Vec<usize>) {
    let mut outs = Vec::with_capacity(tokens.len());
    let mut groups = Vec::with_capacity(tokens.len());
    // Judged on its best-fit fold (`fold`), shown as written (`unfold`).
    let folded: Vec<String> = tokens.iter().map(|t| fold(&t.text)).collect();
    // `'PW' | ConvertTo-SecureString`: the quoted string piped into it is its plain text.
    let piped: Vec<bool> = (0..tokens.len())
        .map(|k| folded.get(k + 1).is_some_and(|p| p == "|") && folded.get(k + 2).is_some_and(|n| n.to_ascii_lowercase().contains(SECURE_STRING)) && tokens[k].text.starts_with(|c| quote_kind(c).is_some()))
        .collect();
    let (mut secret_next, mut user_next, mut key_next, mut rest) = (false, false, false, false);
    let (mut set_verb, mut set_value, mut auth, mut reg_name, mut reg_secret, mut login) = (false, false, false, false, false, false);
    let mut quote: Option<(char, usize)> = None;
    let mut digits: Option<usize> = None;
    let mut rule = Rule::Other;
    let mut prog = String::new();
    let (mut pw, mut pw_login) = (Pw::Unknown, false);
    let mut program_next = true;
    // A wrapper's positionals still to pass before the one that names the program it runs; an
    // interpreter, whose first script names it.
    let (mut launch, mut script): (Option<u8>, bool) = (None, false);
    // `cmd /c REST`: REST read as a line of its own, shown from the token after `/c`.
    let mut tail: Option<(usize, String)> = None;
    for (k, t) in tokens.iter().enumerate() {
        let v = folded[k].as_str();
        let low = v.to_ascii_lowercase();
        if let Some((from, r)) = &tail {
            outs.push(if k == *from { Out::Raw(r.clone()) } else { Out::Gone });
            groups.push(k);
            continue;
        }
        let armed = std::mem::take(&mut secret_next);
        let user = std::mem::take(&mut user_next);
        let key = std::mem::take(&mut key_next);
        let scheme = std::mem::take(&mut auth);
        let named = std::mem::take(&mut reg_name);
        let run_digits = digits.take();
        let mut group = k;
        // A program is named in program position (the line's or a fold's first token, after `&`,
        // `|`, `;`, `{`, `(`, also inside a token: `dir&&net`, `Get-X;net`), by the token a
        // wrapper or an interpreter runs (`wsl mysql`, `start mysql`, `call net`, `ssh host mysql`,
        // `docker exec db mysql`, `cargo run -- x`, `python deploy.py`), and by any token that
        // names a known password program (`... sqlcmd -P X`): from there on its rules apply.
        let separator = matches!(v, "&" | "&&" | "|" | "||" | ";" | "{" | "(");
        let positional = !separator && !is_option(v);
        let joined = v.rfind(['&', '|', ';']).map(|i| &v[i + 1..]).filter(|r| !r.is_empty() && !r.contains(['=', ':']));
        let name = joined.unwrap_or(v);
        let by_launch = positional && launch == Some(0);
        let by_script = positional && script && has_script_extension(v);
        let by_known = positional && known_pw_program(name);
        let names_program = (std::mem::take(&mut program_next) && !separator) || by_launch || by_script || by_known || joined.is_some();
        if positional && !names_program {
            launch = launch.map(|n| n.saturating_sub(1));
        }
        if names_program {
            prog = program_name(name);
            rule = if matches!(prog.as_str(), "net" | "net1") { Rule::Net } else { Rule::Other };
            (set_verb, set_value, reg_secret, login) = (prog == "setx", false, false, false);
            launch = match prog.as_str() {
                "start" | "call" | "env" | "winpty" | "busybox" | "sudo" | "nohup" | "wsl" | "time" => Some(0),
                "ssh" => Some(1),
                _ => None,
            };
            script = INTERPRETERS.contains(&prog.as_str());
        }
        if matches!(prog.as_str(), "docker" | "podman") && matches!(low.as_str(), "exec" | "run") {
            launch = Some(1);
        }
        program_next = separator || v.ends_with([';', '&', '|', '{', '(']) || (v == "--" && matches!(prog.as_str(), "cargo" | "kubectl" | "npm" | "npx" | "yarn" | "pnpm" | "dotnet"));
        if names_program || pw_login != login {
            (pw, pw_login) = (Pw::of(&prog, login), login);
        }
        let o = if rest {
            Out::Mask
        } else if let Some((kind, g)) = quote {
            // Inside a hidden value's open quote: hidden up to the token that closes it.
            group = g;
            quote = quote_state(&t.text, Some(kind)).map(|k| (k, g));
            Out::Mask
        } else if let Some(g) = run_digits.filter(|_| digit_group(v)) {
            group = g;
            digits = Some(g);
            Out::Mask
        } else if t.text.chars().any(|c| c != ' ' && c != '\t' && odd(c)) {
            // Such a character can make one argument look like several: hidden whole, and what
            // follows may be its value.
            secret_next = true;
            Out::Mask
        } else if let Some(eq) = v.find('=').filter(|_| set_value && is_option(v)) {
            // `gh secret set API_TOKEN --body=X`: the value set, attached to the next option.
            set_value = false;
            quote = opens(&t.text).map(|q| (q, k));
            Out::Prefix(eq + 1)
        } else if bare(v) != v && short_secret(bare(v), &prog, pw).is_some() {
            // A quoted attached password (`& mysql '-pX'`, `'-uroot','-pX'` split by spaces).
            Out::Mask
        } else if let Some(l) = list_secrets(v, &prog, pw).filter(|_| !v.contains([' ', '\t'])) {
            // `-ArgumentList '-p','X'`, `@('-p','X')`, `'-uroot','-pX'`.
            Out::Built(l)
        } else if armed || piped[k] || (set_value && !is_option(v)) {
            // A secret's value, whatever it looks like; it arms the next when it is itself such a
            // word (after `Authorization:`, a scheme word arms its credentials).
            set_value = false;
            secret_next = opt_arms(v, pw) || head_arms(&prog, v) || (scheme && v.len() <= 20 && v.bytes().all(|b| b.is_ascii_alphabetic()));
            user_next = user_option(v);
            quote = opens(&t.text).map(|q| (q, k));
            if digit_group(v) {
                digits = Some(k);
            }
            Out::Mask
        } else if key && matches!(v, "=" | ":" | "=>" | ":=") {
            // `Password = x`, `password => x`, `Password := x`: a secret key, its separator alone,
            // then its value (inside a folded argument, everything after it, as for an attached
            // value).
            secret_next = true;
            rest = arg;
            Out::Keep
        } else if let Some(sep) = ["=>", ":=", "=", ":"].iter().find(|s| key && v.len() > s.len() && v.starts_with(**s)) {
            // `Password =x`.
            rest = arg;
            quote = opens(&t.text).map(|q| (q, k));
            Out::Prefix(sep.len())
        } else if !names_program && rule.positional(v) == Some(true) {
            // `net use \\srv\share PW`, `net user bob PW`, `ConvertTo-SecureString PW`.
            quote = opens(&t.text).map(|q| (q, k));
            Out::Mask
        } else if prog == "cmd" && matches!(low.as_str(), "/c" | "/k" | "/r") && k + 1 < tokens.len() {
            tail = Some((k + 1, cmd_rest(&text[tokens[k + 1].start..], depth)));
            Out::Keep
        } else if let Some(at) = user_colon(v, user) {
            quote = opens(&t.text).map(|q| (q, k));
            Out::Prefix(at)
        } else if let Some(n) = short_secret(v, &prog, pw) {
            secret_next = opt_arms(v, pw);
            quote = opens(&t.text).map(|q| (q, k));
            Out::Prefix(n)
        } else if let Some(at) = rule.attached(v).filter(|_| !v.contains([' ', '\t'])) {
            // `-String:PW`, `ConvertTo-SecureString('PW')`.
            quote = opens(&t.text).map(|q| (q, k));
            Out::Prefix(at)
        } else {
            let s = scrub(v, depth);
            let authorization = low.ends_with("authorization:") || s.auth;
            secret_next = s.arms || opt_arms(v, pw) || opt_arms(bare(v), pw) || head_arms(&prog, v) || rule.arms(v) || (prog == "reg" && reg_secret && low == "/d");
            auth = authorization;
            // Inside a folded argument, everything after a secret key's value or an
            // `Authorization:` header.
            rest = arg && (s.hit || authorization);
            user_next = user_option(v);
            quote = if s.hit { opens(&t.text).map(|q| (q, k)) } else { None };
            key_next = !s.hit && s.out == Out::Keep && trailing_key(v);
            if low.contains(SECURE_STRING) {
                rule = Rule::SecureString;
            }
            if low == "login" {
                login = true;
            }
            // `... set NAME VALUE`, `config NAME VALUE`, `setx NAME VALUE`, `nuget setapikey
            // VALUE`, `redis-cli AUTH VALUE`, `reg add ... /v DefaultPassword /d VALUE`.
            if matches!(low.as_str(), "set" | "config") {
                set_verb = true;
            } else if low == "setapikey" || (prog == "redis-cli" && low == "auth") || (set_verb && !is_option(v) && !v.contains('=') && trailing_key(v)) {
                set_value = true;
            }
            if prog == "reg" {
                if named {
                    reg_secret = trailing_key(v);
                }
                reg_name = low == "/v";
            }
            s.out
        };
        outs.push(unfold(o, &t.text, v));
        groups.push(group);
    }
    (outs, groups)
}

/// The rest of a line handed to `cmd /c` (or `/k`, `/r`) read as a command line of its own, as cmd
/// reads it: a quote at its start and the last quote in it dropped, then the rules over again (one
/// fold deeper); shown with those quotes as written.
fn cmd_rest(rest: &str, depth: usize) -> String {
    let rest = rest.trim_end();
    if depth + 1 > FOLDS {
        return MASK.to_string();
    }
    let (inner, quoted) = match rest.strip_prefix('"') {
        Some(r) => match r.rfind('"') {
            Some(i) => (format!("{}{}", &r[..i], &r[i + 1..]), true),
            None => (r.to_string(), true),
        },
        None => (rest.to_string(), false),
    };
    let (tokens, open) = windows_tokens(&inner);
    let shown = folded(&inner, &tokens, open, depth + 1, false).unwrap_or(inner);
    if quoted { format!("\"{shown}\"") } else { shown }
}

/// A token with PowerShell's array brackets, its quotes and a trailing comma taken off (`'-p',`
/// in `-ArgumentList '-p','X'`, `@('-p',` in `@('-p', 'X')`).
fn bare(v: &str) -> &str {
    v.trim_start_matches('@').trim_start_matches('(').trim_end_matches(')').trim_end_matches(',').trim_matches(['\'', '"'])
}

/// Whether a token is an option (led by a dash or a `/`; `//srv/share` and `//host/:key` are
/// paths).
fn is_option(v: &str) -> bool {
    v.starts_with(DASHES) || (v.starts_with('/') && !v.starts_with("//"))
}

/// The lower-case name of the program a token names (its last path part, `.exe` dropped).
fn program_name(v: &str) -> String {
    // cmd's `@` (echo off) and PowerShell's quoted command name (`& 'net'`) are no part of it.
    let v = v.trim_matches(['\'', '"']).trim_start_matches('@');
    let file = v.rsplit(['\\', '/']).next().unwrap_or(v).to_ascii_lowercase();
    file.strip_suffix(".exe").unwrap_or(&file).to_string()
}

/// Whether a token names a known password program (`PW_SEPARATED`, `PW_ATTACHED`), as
/// `program_name` reads it, without building the name (it is asked of every positional token).
fn known_pw_program(v: &str) -> bool {
    let v = v.trim_matches(['\'', '"']).trim_start_matches('@');
    let file = v.rsplit(['\\', '/']).next().unwrap_or(v);
    let name = file.len().checked_sub(4).filter(|&i| file.get(i..).is_some_and(|e| e.eq_ignore_ascii_case(".exe"))).map_or(file, |i| &file[..i]);
    PW_SEPARATED.iter().chain(PW_ATTACHED).any(|p| p.eq_ignore_ascii_case(name))
}

/// Interpreters and launchers: the first script they are given names the program that runs (an
/// unknown one, so its `-p X` hides), never the interpreter's own rule.
const INTERPRETERS: &[&str] = &["python", "python3", "py", "pythonw", "node", "java", "javaw", "ruby", "perl", "php", "deno", "bun", "cscript", "wscript", "rscript", "dotnet"];

/// Whether a token names a script or a program an interpreter runs (`deploy.py`, `cli.js`,
/// `app.jar`, `app.dll`).
fn has_script_extension(v: &str) -> bool {
    let low = v.to_ascii_lowercase();
    let low = low.trim_matches(['\'', '"']);
    ["py", "pyw", "js", "mjs", "cjs", "ts", "jar", "rb", "pl", "php", "vbs", "wsf", "r", "dll"].iter().any(|e| low.len() > e.len() + 1 && low.ends_with(e) && low.as_bytes()[low.len() - e.len() - 1] == b'.')
}

/// `ConvertTo-SecureString`, as a token holds it (in lower case).
const SECURE_STRING: &str = "convertto-securestring";

/// Programs known to take a password in a SEPARATED `-p`, `-P`, `-k` or `-K` (`sshpass -p PW`,
/// `sqlcmd -P PW`, `openssl enc -k PW`, `mysql -p` as the reviews planted it); `docker`,
/// `podman` and `az` after `login` too.
const PW_SEPARATED: &[&str] = &[
    "mysql", "mysqldump", "mysqladmin", "mysqlsh", "mysqlpump", "mysqlimport", "mysqlcheck", "mysqlbinlog", "mysqlslap", "mariadb", "mariadb-dump", "sshpass", "psexec", "psexec64", "paexec", "sqlcmd", "bcp", "osql", "isql", "zip", "unzip", "openssl", "mongo", "mongosh", "mongodump",
    "mongorestore", "mongoexport", "mongoimport",
];

/// Programs known to take a password ATTACHED (`-pPW`, `-PPW`, `-hpPW`).
const PW_ATTACHED: &[&str] = &["mysql", "mysqldump", "mysqladmin", "mysqlsh", "mysqlpump", "mysqlimport", "mysqlcheck", "mysqlbinlog", "mysqlslap", "mariadb", "mariadb-dump", "7z", "7za", "7zr", "7zz", "7zg", "rar", "unrar", "winrar", "zip", "unzip", "sshpass", "sqlcmd", "bcp", "osql"];

/// Programs whose `-p`, `-P`, `-k`, `-K` take no secret (a port, a package, a profile, a sort
/// key, a service group, `-pthread`, `-preset`): those options show as written.
const NOT_PW: &[&str] = &[
    "svchost", "mkdir", "curl", "wget", "ssh", "scp", "sftp", "docker", "podman", "az", "cargo", "rustc", "pytest", "py.test", "sort", "java", "javaw", "javac", "gcc", "g++", "cc", "c++", "clang",
    "clang++", "ld", "netstat", "git", "npm", "npx", "yarn", "pnpm", "pip", "pip3", "python", "python3", "py", "node", "ffmpeg", "ffprobe", "tar", "wsl", "ping", "make", "cmake", "msbuild",
    "dotnet", "cl", "link", "psql", "pg_dump", "kubectl", "helm", "go",
];

/// What the program in hand does with `-p`, `-P`, `-k`, `-K`.
#[derive(Clone, Copy, PartialEq)]
enum Pw {
    /// A known password taker (`PW_SEPARATED`, `PW_ATTACHED`): `separated`, `attached`.
    Known { separated: bool, attached: bool },
    /// Known to take none (`NOT_PW`).
    None,
    /// Not known: a separated value is hidden; an attached one unless it reads as a lower-case
    /// word option (`-pthread`, `-preset`, `-pedantic`, `-path`).
    Unknown,
}

impl Pw {
    fn of(prog: &str, login: bool) -> Pw {
        let separated = PW_SEPARATED.contains(&prog) || (login && matches!(prog, "docker" | "podman" | "az"));
        let attached = PW_ATTACHED.contains(&prog);
        if separated || attached {
            Pw::Known { separated, attached }
        } else if NOT_PW.contains(&prog) {
            Pw::None
        } else {
            Pw::Unknown
        }
    }
}

/// Whether a shown option takes a secret by its program's own rule: the LDAP tools' `-w` (and
/// ldappasswd's `-s`, its new password), `redis-cli -a`, `ssh-keygen -N`, PowerShell's `-e`,
/// `-ec`, `-ea` and any prefix of `-EncodedCommand` / `-EncodedArguments` (a whole command, in
/// base64; PowerShell takes `/` as an option lead too).
fn head_arms(prog: &str, v: &str) -> bool {
    let lead = v.strip_prefix(DASHES).map(|r| r.strip_prefix(DASHES).unwrap_or(r));
    let ps = matches!(prog, "powershell" | "pwsh");
    let Some(name) = lead.or_else(|| v.strip_prefix('/').filter(|_| ps)) else { return false };
    let ldap = prog.len() > 4 && prog.starts_with("ldap") && prog[4..].bytes().all(|b| b.is_ascii_lowercase());
    match prog {
        _ if ldap => name == "w" || (prog == "ldappasswd" && name == "s"),
        "redis-cli" => name == "a",
        "ssh-keygen" => name == "N",
        _ if ps => {
            let n = name.to_ascii_lowercase();
            !n.is_empty() && (n == "ec" || n == "ea" || "encodedcommand".starts_with(&n) || "encodedarguments".starts_with(&n))
        }
        _ => false,
    }
}

/// A command whose secret goes by position: where it is in reading it.
#[derive(Clone, Copy, PartialEq)]
enum Rule {
    Other,
    /// `net` (named in program position), its verb next.
    Net,
    /// `net use`: 0 before its device or share, 1 after a device (`Z:`, `*`, `LPT1:`), 2 after
    /// its share (the first other positional, of any shape: `\\srv\share`, `//srv/share`, a URL);
    /// the positional after the share is the password.
    NetUse(u8),
    /// `net user`: the positional after the user name is the password.
    NetUser { name: bool },
    /// `ConvertTo-SecureString`: its first positional (or `-String`'s value) is the plain text.
    SecureString,
}

impl Rule {
    /// What the rule makes of a token: Some(true) to hide it (the secret), Some(false) when the
    /// rule read it but has nothing against it (it then goes through every other check as any
    /// token does), None when the rule has nothing to say (an option, another command). `*`
    /// (asking for the password) and a password left out hide nothing; `/user:` shows.
    fn positional(&mut self, v: &str) -> Option<bool> {
        let option = is_option(v);
        match *self {
            Rule::Net => {
                *self = match v.to_ascii_lowercase().as_str() {
                    "use" => Rule::NetUse(0),
                    "user" | "users" => Rule::NetUser { name: false },
                    _ => Rule::Other,
                };
                Some(false)
            }
            Rule::NetUse(stage) if !option => {
                let device = v == "*" || (v.len() <= 5 && v.ends_with(':') && v[..v.len() - 1].bytes().all(|b| b.is_ascii_alphanumeric()));
                *self = match stage {
                    0 if device => Rule::NetUse(1),
                    0 | 1 => Rule::NetUse(2),
                    _ => Rule::Other,
                };
                Some(stage == 2 && v != "*")
            }
            Rule::NetUser { name } if !option => {
                *self = if name { Rule::Other } else { Rule::NetUser { name: true } };
                Some(name && v != "*")
            }
            Rule::SecureString if !option => {
                *self = Rule::Other;
                Some(true)
            }
            _ => None,
        }
    }

    /// Whether a shown option of the rule's command takes the secret (`-String`, any prefix of it
    /// past `-s`).
    fn arms(&self, v: &str) -> bool {
        let name = v.strip_prefix(DASHES).unwrap_or("").to_ascii_lowercase();
        *self == Rule::SecureString && name.len() >= 2 && "string".starts_with(&name)
    }

    /// Where the plain text starts in a token that carries it attached: `-String:PW` (any prefix
    /// of `-String` past `-s`), or `ConvertTo-SecureString('PW')` / `(ConvertTo-SecureString'PW'`
    /// (anything after the name that is more than closing brackets).
    fn attached(&self, v: &str) -> Option<usize> {
        let low = v.to_ascii_lowercase();
        if let Some(i) = low.find(SECURE_STRING) {
            let end = i + SECURE_STRING.len();
            return (!low[end..].trim_end_matches([')', ';']).is_empty()).then_some(end);
        }
        let d = v.chars().next().filter(|c| DASHES.contains(c))?;
        let (name, _) = v[d.len_utf8()..].split_once(':')?;
        (*self == Rule::SecureString && name.len() >= 2 && "string".starts_with(&name.to_ascii_lowercase()) && v.len() > d.len_utf8() + name.len() + 1).then_some(d.len_utf8() + name.len() + 1)
    }
}

/// Whether a token ends with a secret key and nothing after it (`Password`, `{"password"`,
/// `$pass`, `PASS^WORD`): the separator and its value may come as tokens of their own.
fn trailing_key(v: &str) -> bool {
    let v = v.trim_end_matches(['"', '\'', '`']);
    let start = v.char_indices().rev().find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-' | '^'))).map_or(0, |(i, c)| i + c.len_utf8());
    let word = v[start..].replace('^', "");
    !word.is_empty() && key_name(&word)
}

/// Whether a name holds a secret part as this mode reads names (`secret_name`), with the words
/// that only look like one taken out first, so the most common lines stay readable: `encod`,
/// `decod` (`--encoding`, `-Dfile.encoding`), `codegen` (`-C codegen-units=16`), `author`
/// (`--author`; `authorization` stays), `keyboard`, `seed-version`
/// (browser switches), `key-file` and `keyfile` (a key's file name is no key). Not for the single
/// letters `p` and `k`, which only options carry (`opt_arms`).
fn key_name(n: &str) -> bool {
    let l = n.to_ascii_lowercase();
    if matches!(l.trim_start_matches(DASHES), "p" | "k") {
        return false;
    }
    // `authorization` stays a secret name; `author` alone is none.
    if !secret_name(&l) {
        return false;
    }
    let mut cut = l.replace("authoriz", "authz").replace("authoris", "authz");
    for w in ["encod", "decod", "codegen", "author", "keyboard", "seed-version", "key-file", "keyfile"] {
        if cut.contains(w) {
            cut = cut.replace(w, "");
        }
    }
    secret_name(&cut)
}

/// What `scrub` made of one token: its fate, whether the next token is a secret's value (a key
/// with nothing after its `=` or `:`, or `Authorization:` before a bare scheme word), whether a
/// secret key's value was hidden in it, and whether that key was an `Authorization` header.
struct Scrubbed {
    out: Out,
    arms: bool,
    hit: bool,
    auth: bool,
}

/// One token's secrets hidden by its text: a URL's (`url_secrets`) or a `user:password@host`
/// one's (`dsn_secrets`); then a token with spaces is a folded command line, read again
/// (`folded`); a list of quoted items (`'-p','PW'`) by its items (`list_secrets`); else the
/// value of the first secret key in it.
fn scrub(v: &str, depth: usize) -> Scrubbed {
    let text = dsn_secrets(&url_secrets(v));
    let changed = text != v;
    let plain = |out| Scrubbed { out, arms: false, hit: false, auth: false };
    if text.contains([' ', '\t']) {
        if depth >= FOLDS {
            return plain(Out::Mask);
        }
        let (inner, open) = windows_tokens(&text);
        return plain(match folded(&text, &inner, open, depth + 1, true) {
            Some(line) => Out::Built(line),
            None if changed => Out::Built(text),
            None => Out::Keep,
        });
    }
    match secret_key(&text) {
        Some((_, true, auth)) => Scrubbed { arms: true, auth, ..plain(if changed { Out::Built(text) } else { Out::Keep }) },
        Some((at, false, auth)) => Scrubbed {
            out: if changed { Out::Built(format!("{}{MASK}", &text[..at])) } else { Out::Prefix(at) },
            // `Authorization:Bearer X`: the scheme was the attached value, its credentials next.
            arms: auth && text[at..].bytes().all(|b| b.is_ascii_alphabetic()),
            hit: true,
            auth,
        },
        None => plain(if changed { Out::Built(text) } else { Out::Keep }),
    }
}

/// A comma list of quoted items (`'-p','PW'`, PowerShell's `-ArgumentList`): each item judged
/// as the token it will be, the item after one that arms hidden; None when it is no such list or
/// nothing in it is hidden.
/// PowerShell's array brackets around an item (`@(`, `(` before it, `)` after it) are taken off
/// before it is judged (`@('-p','X')`, `'-u','x',@('-p','X')`), and an item that is itself an
/// attached password (`'-pX'`) is hidden too.
fn list_secrets(v: &str, prog: &str, pw: Pw) -> Option<String> {
    let items: Vec<&str> = v.split(',').collect();
    let quoted = |s: &str| s.len() >= 2 && s.starts_with(['\'', '"']) && s.ends_with(['\'', '"']);
    fn inner_of(s: &str) -> &str {
        let t = s.trim_start_matches('@').trim_start_matches('(');
        t.strip_suffix(')').unwrap_or(t)
    }
    if items.len() < 2 || !items.iter().all(|s| quoted(inner_of(s))) {
        return None;
    }
    let mut out: Vec<String> = Vec::with_capacity(items.len());
    let mut armed = false;
    let mut hid = false;
    for s in items {
        let q = inner_of(s);
        let inner = &q[1..q.len() - 1];
        if std::mem::take(&mut armed) || short_secret(inner, prog, pw).is_some() || user_colon(inner, false).is_some() {
            out.push(MASK.to_string());
            hid = true;
        } else {
            armed = opt_arms(inner, Pw::Unknown);
            out.push(s.to_string());
        }
    }
    hid.then(|| out.join(","))
}

/// `user:password@host` without a scheme (a DSN: `root:PW@tcp(h:3306)/db`, also after `name=`):
/// the password, between the first `:` and the last `@`, hidden; the text as it is otherwise (an
/// e-mail address has no `:`; a drive letter's colon is none).
fn dsn_secrets(v: &str) -> String {
    let Some(at) = v.rfind('@').filter(|_| !v.contains("://")) else { return v.to_string() };
    let from = v[..at].rfind('=').map_or(0, |i| i + 1);
    let Some(c) = v[from..at].find(':').map(|c| from + c) else { return v.to_string() };
    let user = &v[from..c];
    let drive = user.len() == 1 && v[c + 1..].starts_with(['\\', '/']);
    if user.is_empty() || drive || user.contains(['/', '\\', ' ']) {
        return v.to_string();
    }
    format!("{}{MASK}{}", &v[..c + 1], &v[at..])
}

/// A folded command line (`text`, read into `tokens`) with only its secrets hidden, the hidden
/// pieces in a row one mark, a piece with a space in it in quotes; None when nothing of it is
/// hidden (the token is shown exactly as written).
fn folded(text: &str, tokens: &[Token], open: bool, depth: usize, arg: bool) -> Option<String> {
    let (mut outs, _) = secret_outs(text, tokens, depth, arg);
    if open && let Some(last) = outs.iter_mut().rev().find(|o| **o != Out::Gone) {
        *last = Out::Mask;
    }
    if outs.iter().all(|o| *o == Out::Keep) {
        return None;
    }
    let mut s = String::new();
    for (t, o) in tokens.iter().zip(&outs) {
        let piece = match o {
            Out::Keep => t.text.clone(),
            Out::Prefix(n) => format!("{}{MASK}", t.text.get(..*n).unwrap_or_default()),
            Out::Mask => MASK.to_string(),
            Out::Built(b) => b.clone(),
            Out::Raw(r) => r.clone(),
            Out::Gone => continue,
        };
        if piece == MASK && s.ends_with(MASK) {
            continue;
        }
        if !s.is_empty() {
            s.push(' ');
        }
        if !matches!(o, Out::Raw(_)) && piece.contains([' ', '\t']) {
            s.push('"');
            s.push_str(&piece);
            s.push('"');
        } else {
            s.push_str(&piece);
        }
    }
    Some(s)
}

/// A URL's secrets hidden, the rest as written: everything from `://` to the last `@` after it
/// (a password may hold `/`, `#` and `@`), else a port that is not 1 to 5 digits
/// (`https://admin:Hunter2`). The first `://` of the text decides.
fn url_secrets(v: &str) -> String {
    let Some(i) = v.find("://") else { return v.to_string() };
    let (head, rest) = v.split_at(i + 3);
    if let Some(j) = rest.rfind('@') {
        return format!("{head}{MASK}{}", &rest[j..]);
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    // An IPv6 literal's colons are its own: its port comes after the `]`.
    let from = if authority.starts_with('[') { authority.find(']').map_or(authority.len(), |c| c + 1) } else { 0 };
    if let Some(c) = authority[from..].find(':').map(|c| from + c) {
        let port = &authority[c + 1..];
        if !(1..=5).contains(&port.len()) || !port.bytes().all(|b| b.is_ascii_digit()) {
            return format!("{head}{}:{MASK}{}", &authority[..c], &rest[end..]);
        }
    }
    v.to_string()
}

/// The first secret key in a token with a value attached (`--db-password=x`, `/pass:x`,
/// `Password=x;...`, `"token":"x"`, `?sig=x`, `Authorization:`): where its value starts (after the
/// `=` or `:`), and whether nothing follows (then the value is the next token). A key is a run of
/// ASCII letters, digits, `_ . -` and cmd's escape `^` (dropped before it is judged: `PASS^WORD`)
/// holding a secret name part (`key_name`), then any quotes, spaces or tabs, then `=` or `:` (a
/// drive letter's colon before `\` or `/` is none). Third: whether the key is an
/// `Authorization` / `Proxy-Authorization` header.
fn secret_key(v: &str) -> Option<(usize, bool, bool)> {
    let b = v.as_bytes();
    let word = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'.' | b'-' | b'^');
    let mut i = 0;
    while i < b.len() {
        if !word(b[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < b.len() && word(b[i]) {
            i += 1;
        }
        let mut j = i;
        while j < b.len() && matches!(b[j], b'"' | b'\'' | b' ' | b'\t') {
            j += 1;
        }
        let drive = i - start == 1 && j == i && b.get(j) == Some(&b':') && matches!(b.get(j + 1), Some(b'\\' | b'/'));
        let name = v[start..i].replace('^', "");
        if j < b.len() && matches!(b[j], b'=' | b':') && !drive && key_name(&name) {
            let at = j + 1;
            return Some((at, v[at..].chars().all(|c| matches!(c, '"' | '\'' | ' ' | '\t')), name.to_ascii_lowercase().ends_with("authorization")));
        }
        i = j;
    }
    None
}

/// Whether a shown token makes the next one a secret's value: an option with nothing attached
/// whose name holds a secret part (`key_name`), cannot be read or is empty (`--password`,
/// `/pass`, `--token=`, `-:`; not a bare `-` or `--`; a `/` name with a letter beyond ASCII,
/// `/paſſ`, cannot be read), or `Bearer`, `Basic`, `Authorization:`. A bare `-p`, `-P`, `-k` or
/// `-K` by its program (`Pw`): never for one known to take no secret there (`ssh -p 22`).
fn opt_arms(v: &str, pw: Pw) -> bool {
    let low = v.to_ascii_lowercase();
    if matches!(low.as_str(), "bearer" | "basic") || low.ends_with("authorization:") {
        return true;
    }
    if v == "-" || v == "--" {
        return false;
    }
    let dashed;
    let v = match v.strip_prefix(OTHER_DASHES) {
        Some(r) => {
            dashed = format!("-{r}");
            dashed.as_str()
        }
        None => v,
    };
    let (slash, rest) = match (v.strip_prefix("--"), v.strip_prefix('-'), v.strip_prefix('/')) {
        (Some(r), _, _) | (None, Some(r), _) => (false, r),
        (None, None, Some(r)) => (true, r),
        _ => return false,
    };
    let (name, value) = rest.split_once([':', '=']).unwrap_or((rest, ""));
    if !value.is_empty() {
        return false;
    }
    if !slash && matches!(name, "p" | "P" | "k" | "K") {
        return !matches!(pw, Pw::None | Pw::Known { separated: false, .. });
    }
    // `/k` is cmd's keep-open switch, which takes no value; schtasks' `/rp` and `/p` are
    // passwords. A `/` name that holds a separator or a dot is a path, never an option.
    let path = name.contains(['/', '\\', '.']);
    let unreadable = if slash { !path && !name.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '?' | '_' | '-')) } else { !name_ok(name) };
    let secret = if slash { !name.eq_ignore_ascii_case("k") && (secret_name(name) || name.eq_ignore_ascii_case("rp")) } else { key_name(name) || matches!(name, "p" | "P" | "k" | "K") };
    name.is_empty() || secret || unreadable
}

/// A single-dash option written with its value attached, as 7-Zip's, mysql's and sqlcmd's
/// passwords are (`-pS3cret`): `-p`, `-P`, `-k` or `-K` after any dash, with more after it, rar's
/// `-hp` (`-hpS3cret`) and the LDAP tools' `-w` (`-wS3cret`); the length of what is shown (the
/// dash and the letters). By the program (`Pw`): always for a known attached-password taker,
/// never for one known to take none there (`gcc -pthread`), and for any other program unless
/// the rest reads as an option word (lower-case letters: `-pthread`, `-path`, `-preset`; after a
/// capital, letters starting lower-case: `-Password`, `-Port`, `-PassThru`) or an MSBuild
/// property (`-p:Name=value`).
fn short_secret(v: &str, prog: &str, pw: Pw) -> Option<usize> {
    let d = v.chars().next().filter(|c| DASHES.contains(c))?;
    let rest = &v[d.len_utf8()..];
    let ldap = prog.len() > 4 && prog.starts_with("ldap") && prog[4..].bytes().all(|b| b.is_ascii_lowercase());
    if ldap && rest.len() > 1 && rest.starts_with('w') {
        return Some(d.len_utf8() + 1);
    }
    let n = if rest.get(..2).is_some_and(|h| h.eq_ignore_ascii_case("hp")) && rest.len() > 2 {
        2
    } else if rest.len() > 1 && rest.starts_with(['p', 'P', 'k', 'K']) {
        1
    } else {
        return None;
    };
    let after = &rest[n..];
    let word = after.bytes().all(|b| b.is_ascii_lowercase()) || (rest.starts_with(['P', 'K']) && n == 1 && after.starts_with(|c: char| c.is_ascii_lowercase()) && after.bytes().all(|b| b.is_ascii_alphabetic()));
    let property = after.strip_prefix(':').and_then(|p| p.split_once('=')).is_some_and(|(k, _)| !k.is_empty() && k.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.')));
    let hide = match pw {
        // A known password taker's attached value is hidden whatever it looks like
        // (`docker login -pzqlower`).
        Pw::Known { .. } => true,
        Pw::None => false,
        Pw::Unknown => !word && !property,
    };
    hide.then_some(d.len_utf8() + n)
}

/// An option's lead: one or two dashes of any kind (`DASHES`), or a `/`; its length in bytes and
/// whether it was two dashes.
fn lead(v: &str) -> Option<(usize, bool)> {
    let mut it = v.chars();
    let first = it.next()?;
    if first == '/' {
        return Some((1, false));
    }
    if !DASHES.contains(&first) {
        return None;
    }
    match it.next().filter(|c| DASHES.contains(c)) {
        Some(second) => Some((first.len_utf8() + second.len_utf8(), true)),
        None => Some((first.len_utf8(), false)),
    }
}

/// The names of an option whose value may be `user:password`: `u`, and any name ending in `user`
/// or `username` (`--db-user`, `--proxy-username`; `--user-data-dir` is none).
fn user_name(n: &str) -> bool {
    let l = n.to_ascii_lowercase();
    l == "u" || l.ends_with("user") || l.ends_with("username")
}

/// An option whose value may be `user:password` (`-u`, `-U`, `--user`, `--proxy-user`,
/// `--username`, `-User`, `/user`, after any dash), with nothing attached.
fn user_option(v: &str) -> bool {
    lead(v).is_some_and(|(n, _)| user_name(&v[n..]))
}

/// Where a `user:password` value's password starts (after its first `:`, or smbclient's `%`;
/// a drive letter's colon is none): in the token after a user option (`after`), or attached to
/// one (`--user=bob:pw`, `--proxy-user=bob:pw`, `-ubob:pw`, `-Ubob%pw`, after any dash). None for
/// a URL (`url_secrets` has it) or with neither separator.
fn user_colon(v: &str, after: bool) -> Option<usize> {
    let from = if after {
        0
    } else {
        let (n, double) = lead(v).filter(|(_, d)| !v.starts_with('/') || !d)?;
        let r = &v[n..];
        if double {
            let eq = r.find('=')?;
            if !user_name(&r[..eq]) {
                return None;
            }
            n + eq + 1
        } else if v.starts_with('/') || !r.starts_with(['u', 'U']) || r.len() < 2 {
            return None;
        } else {
            n + 1
        }
    };
    let value = &v[from..];
    if value.contains("://") {
        return None;
    }
    let skip = if value.len() > 2 && value.as_bytes()[0].is_ascii_alphabetic() && value.as_bytes()[1] == b':' && matches!(value.as_bytes()[2], b'\\' | b'/') { 2 } else { 0 };
    value[skip..].find([':', '%']).map(|c| from + skip + c + 1)
}

/// A group of a number written in groups (`4111 1111 1111 1111`, `123 456`): 1 to 6 digits.
fn digit_group(v: &str) -> bool {
    (1..=6).contains(&v.len()) && v.bytes().all(|b| b.is_ascii_digit())
}
