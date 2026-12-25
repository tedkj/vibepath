use std::collections::HashMap;
use std::path::PathBuf;

fn main() {
    let ui = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("ui");
    // Element debug info lets the UI tests find controls by accessible label; release builds skip it.
    let debug = std::env::var("PROFILE").as_deref() == Ok("debug");
    let config = slint_build::CompilerConfiguration::new()
        .with_library_paths(HashMap::from([("vibeware".to_string(), ui.join("vibeware").join("lib.slint"))]))
        .with_debug_info(debug);
    slint_build::compile_with_config(ui.join("all.slint"), config).unwrap();
    powershell_tables();
    windows_resources();
}

// Intern the two lists together. Keep the original order for callers that want a whole
// table, and a second order for lookups, with ties in PowerShell's resolution order.
fn powershell_tables() {
    let dir = PathBuf::from(std::env::var_os("OUT_DIR").unwrap());
    let mut text = String::new();
    let mut ends = vec![0u16];
    let mut ids = HashMap::new();
    for (table, file) in [("PS7", "assets/ps7.txt"), ("PS51", "assets/ps51.txt")] {
        let raw = std::fs::read_to_string(file).unwrap();
        let mut rows = Vec::new();
        let mut keys = Vec::new();
        for line in raw.lines().filter(|l| !l.trim().is_empty()) {
            let mut fields = line.split('\t').map(str::trim);
            let name = fields.next().unwrap();
            let kind = fields.next().unwrap();
            let target = fields.next().unwrap_or("");
            let priority = match kind {
                "Alias" => 0,
                "Function" => 1,
                "Cmdlet" => 2,
                _ => panic!("unrecognized command kind in {file}: {line}"),
            };
            assert!(!name.is_empty() && fields.next().is_none(), "{file}: {line}");
            // Preserve the original order within each command kind. A short range
            // of candidates costs less than comparing long common prefixes repeatedly.
            let bucket = name.bytes().fold(0u32, |h, b| h.wrapping_mul(31).wrapping_add(u32::from(b.to_ascii_lowercase()))) % 512;
            keys.push((bucket, priority));
            let [a, b] = [name, target].map(|field| {
                *ids.entry(field.to_owned()).or_insert_with(|| {
                    let id = u16::try_from(ends.len() - 1).expect("too many PowerShell fields");
                    text.push_str(field);
                    ends.push(u16::try_from(text.len()).expect("PowerShell text grew past 64 KiB"));
                    id
                })
            });
            let [n0, n1] = a.to_le_bytes();
            let [t0, t1] = b.to_le_bytes();
            rows.push([n0, n1, t0, t1, priority]);
        }
        let mut order: Vec<_> = (0..u16::try_from(rows.len()).unwrap()).collect();
        order.sort_by_key(|&i| keys[i as usize]);
        let starts: Vec<_> = (0..=512).flat_map(|bucket| {
            let at = order.partition_point(|&i| keys[i as usize].0 < bucket);
            u16::try_from(at).unwrap().to_le_bytes()
        }).collect();
        std::fs::write(dir.join(format!("{table}.starts")), starts).unwrap();
        std::fs::write(dir.join(format!("{table}.rows")), rows.as_flattened()).unwrap();
        let indexes: Vec<_> = order.into_iter().flat_map(u16::to_le_bytes).collect();
        std::fs::write(dir.join(format!("{table}.order")), indexes).unwrap();
    }
    std::fs::write(dir.join("commands.txt"), text).unwrap();
    let offsets: Vec<_> = ends.into_iter().flat_map(u16::to_le_bytes).collect();
    std::fs::write(dir.join("offsets.bin"), offsets).unwrap();
}

/// Delay-loaded (the install check's network, signature and certificate DLLs).
const DELAYED: [&str; 3] = ["winhttp.dll", "wintrust.dll", "crypt32.dll"];

/// The exes' icon, version information and manifest: the window's exe and the command line's
/// (VibePath-cli.exe, src/bin/vibepath-cli.rs), each with its own name and description, the same
/// icon, manifest (asInvoker), company and copyright.
fn windows_resources() {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap()).join("assets");
    let version = std::env::var("CARGO_PKG_VERSION").unwrap();
    let mut n: Vec<u16> = version.split(['.', '-', '+']).take(3).map(|p| p.parse().unwrap_or(0)).collect();
    n.resize(4, 0);
    let numeric = format!("{},{},{},{}", n[0], n[1], n[2], n[3]);
    let path = |f: &str| dir.join(f).display().to_string().replace('\\', "\\\\");
    let rc = |description: &str, internal: &str, original: &str| format!(
        r#"#pragma code_page(65001)
#include <winver.h>
1 ICON "{icon}"
1 24 "{manifest}"
1 VERSIONINFO
FILEVERSION {numeric}
PRODUCTVERSION {numeric}
FILEOS VOS_NT_WINDOWS32
FILETYPE VFT_APP
BEGIN
  BLOCK "StringFileInfo"
  BEGIN
    BLOCK "040904B0"
    BEGIN
      VALUE "CompanyName", "Ted K. Johansen"
      VALUE "FileDescription", "{description}"
      VALUE "FileVersion", "{version}"
      VALUE "InternalName", "{internal}"
      VALUE "LegalCopyright", "Ted K. Johansen"
      VALUE "OriginalFilename", "{original}"
      VALUE "ProductName", "VibePath"
      VALUE "ProductVersion", "{version}"
    END
  END
  BLOCK "VarFileInfo"
  BEGIN
    VALUE "Translation", 0x409, 1200
  END
END
"#,
        icon = path("app.ico"),
        manifest = path("app.manifest"),
    );
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let out = out_dir.join("app.rc");
    std::fs::write(&out, rc("VibePath", "VibePath", "VibePath.exe")).unwrap();
    let out_cli = out_dir.join("cli.rc");
    std::fs::write(&out_cli, rc("VibePath command line", "VibePath-cli", "VibePath-cli.exe")).unwrap();
    println!("cargo:rerun-if-changed=assets");
    // DLL hardening: the loader takes the exe's static imports from System32
    // only, never from the exe's own (per-user, writable, or a USB stick's) folder, which the
    // elevated helper also starts from. LOAD_LIBRARY_SEARCH_SYSTEM32; tests/pe.rs checks the
    // load config carries it.
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg=/DEPENDENTLOADFLAG:0x800");
        // The DLLs only About's install check uses load when it first runs, not at every start:
        // after `main`'s SetDefaultDllDirectories, so from System32 only (tests/pe.rs checks
        // they are delay-loaded). The exes only (the command line's `which --details` checks a
        // match's signature through the same delay-loaded DLLs); their unit-test builds call none
        // of them, so the linker's "nothing to delay-load" (LNK4199) is not a warning there.
        for dll in DELAYED {
            println!("cargo:rustc-link-arg-bins=/DELAYLOAD:{dll}");
        }
        println!("cargo:rustc-link-arg-bins=delayimp.lib");
        println!("cargo:rustc-link-arg-bins=/IGNORE:4199");
    }
    embed_resource::compile_for(&out, ["vibepath"], embed_resource::NONE).manifest_required().unwrap();
    embed_resource::compile_for(&out_cli, ["vibepath-cli"], embed_resource::NONE).manifest_required().unwrap();
}
