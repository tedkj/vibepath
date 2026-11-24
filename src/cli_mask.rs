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
//!   the file name); never a share or a rooted path;
//! - option names: `--name` (ASCII letters, digits, `_ . -`); `/name` (ASCII letters or `?`, at
//!   most 32), except right after a `--name` or `-x` option or a token hidden as a possible
//!   option, where it is a value (hidden); of a single-dash option only the dash and its first
//!   letter (`-pS3cret` and `-Password` show as `-p•••`, `-P•••`; a long `-Name` is still read
//!   whole to judge it), and nothing of it right after an option or a token hidden as a possible
//!   option; a dash followed by a digit is a value;
//! - a local path: letters and digits of any script and `\ / . _ - ~ $ ( )`, nothing else (no
//!   whitespace, no format character (any Cf), no invisible filler, no combining mark of the generic
//!   blocks; no combining mark at the start of a segment and never more than 4 in a row), as
//!   `X:\...`, `.\...`, `..\...`, or a relative path ending in a known file extension; never right
//!   after an option whose name holds a secret part;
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
//! cookie, jwt, salt, hmac, card, acct, account, iban; and the names `p` and `k`. The next token is
//! hidden whatever it looks like after: such an option (also with an empty attached value,
//! `--password=` or `/pass:`), `Bearer`, `Basic`, `Authorization:`, an option name that cannot be
//! read (by the same rule the option branches use) or is empty (`-:`), and such a name after one
//! of PowerShell's dashes (U+2013, U+2014, U+2015; U+2010 and U+2212 are treated the same, for
//! safety); a hidden token that is itself such a word arms the same for the token after it. And
//! the rule over all of these: ANY hidden token led by a dash of any kind arms the next one.
//!
//! The caller MUST pass `cut = true` whenever it shortened the line: the last token is then hidden
//! (with `cut = false`, `--port 482913` cut to `--port 48291` would show five digits, and
//! `https://Hunter2pw@db` cut before its `@` would show `https://Hunter2pw`).
//!
//! Every other value is hidden: one mark, `MASK`, whatever its length, and nothing in the output
//! is derived from a hidden value (no length, no prefix, no hash). Hidden tokens stay separate
//! marks (the count of arguments is shape); when the quotes do not balance the line is also read
//! by whitespace alone, a part is kept only when BOTH readings keep it, and the hidden pieces of
//! one Windows token are one mark (a shown option name's hidden rest included). The masker cleans for itself: it never relies on its caller
//! having removed odd characters. Linear in the line's length.
//!
//! What it does not promise (accepted leftovers), each shown by the rules above: a secret used as
//! a file or folder name in a kept path; a number of up to 5 digits given to an option with a
//! harmless or shortened name (`--pas 4829`); a secret given as an option's name; the program
//! token; the names in a `name=value` value; a URL's scheme and host. The rest of the line is never
//! shown.
//!
//! Builds with edition 2024 and Rust 1.88 or newer, std only.

/// What a hidden value reads as: the same three dots whatever it hid.
pub const MASK: &str = "•••";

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
    "hmac", "card", "acct", "account", "iban",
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
}

/// The line made safe to show; `cut`: it may have been shortened by the caller.
pub fn mask(line: &str, cut: bool) -> Masked {
    let (tokens, unbalanced) = windows_tokens(line);
    let outs = classify(&tokens, cut);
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
    let strict: Vec<Out> = classify(&plain, cut)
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
    let d = drive(v);
    if v.is_empty() || !v.char_indices().all(|(i, c)| path_char(c) || (d && i == 1)) || !segments_start_clean(v) {
        return false;
    }
    if d || v.starts_with(".\\") || v.starts_with("..\\") || v.starts_with("./") || v.starts_with("../") {
        return true;
    }
    !v.starts_with(['\\', '/']) && known_extension(v, false).is_some()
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
/// secret name part anywhere (its name or its value) hides everything after it too. None (the whole value one mark) otherwise.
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
    /// unreadable option, a PowerShell-dash token, a `/` word after one of those): it may take
    /// the next token as its value, so it vouches for nothing. The invariant (tested as a
    /// property): after such a token, nothing of the next token shows unless that token is safe
    /// by its OWN shape (a `--name`, a path by the path rule, a URL's scheme and host, pair
    /// names): never a `/Letters` word as an option, never a `-X` first letter, never a number.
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
    // PowerShell takes U+2010, U+2013, U+2014, U+2015 and U+2212 as a dash too.
    let dashed;
    let v = match v.strip_prefix(['\u{2010}', '\u{2013}', '\u{2014}', '\u{2015}', '\u{2212}']) {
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

/// A token led by a dash of any kind (`-`, or one of PowerShell's): when such a token is HIDDEN,
/// it arms the next one, whatever its name (it may be an option taking the next as its value).
fn dash_led(v: &str) -> bool {
    v.starts_with(['-', '\u{2010}', '\u{2013}', '\u{2014}', '\u{2015}', '\u{2212}'])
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
            if program_ok(t) { Out::Keep } else { Out::Mask }
        } else if std::mem::take(&mut secret_next) {
            // Hidden whatever it looks like; still arming when it is itself such a word.
            secret_next = arms(v);
            if v.starts_with(['-', '/', '\u{2010}', '\u{2013}', '\u{2014}', '\u{2015}', '\u{2212}']) {
                before = Before::MaybeOption;
            }
            Out::Mask
        } else if let Some(rest) = v.strip_prefix("--").filter(|r| !r.is_empty()) {
            match rest.split_once('=') {
                None if name_ok(rest) => {
                    secret_next = secret_name(rest);
                    before = Before::Option { secret: secret_name(rest), dash: true };
                    Out::Keep
                }
                Some((name, val)) if name_ok(name) => {
                    // A secret name with an empty value (`--password= x`; only odd characters count as
                    // empty): its value is the next token.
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
                if prev != Before::Nothing {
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
            // A PowerShell-dash token, and any `/word` hidden as a value: possible options.
            if v.starts_with(['\u{2010}', '\u{2013}', '\u{2014}', '\u{2015}', '\u{2212}', '/']) {
                before = Before::MaybeOption;
            }
            value(v, prev)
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
        if *o == Out::Mask && group.is_some() && group == last_hidden_group {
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
                format!("{}{MASK}", &t.text[..*n])
            }
            Out::Mask => {
                masked += 1;
                MASK.to_string()
            }
            Out::Built(b) => {
                kept += 1;
                masked += b.matches(MASK).count();
                b.clone()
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
