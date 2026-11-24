// VibePath-cli.exe: VibePath's command line for scripts and AI agents, a console program beside the
// window's exe. It says what a command name resolves to and why, and what is on PATH, and prints
// one JSON document (src/companion.rs). It never opens a window and never runs what it finds.

fn main() {
    // DLL hardening, first of all, as in the window's exe (VibeLink LINK-1): every DLL loaded from
    // here on comes from System32, never from the exe's own folder. The static imports are covered
    // by the link flag /DEPENDENTLOADFLAG:0x800 (build.rs). tests/pe.rs checks this block comes
    // first.
    // SAFETY: a process-wide setting with a valid flag; nothing has been loaded by name yet.
    unsafe {
        use windows_sys::Win32::System::LibraryLoader::{LOAD_LIBRARY_SEARCH_SYSTEM32, SetDefaultDllDirectories};
        SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);
    }
    // No Windows "No Disk" box: a PATH entry on an empty card reader gets its error back instead of
    // a modal box (review fix-popup, RX1); and no "has stopped working" box either
    // (SEM_NOGPFAULTERRORBOX): a script waiting on this exe must never wait on a dialog nobody
    // sees. The command line only; the window's exe keeps its own block. tests/pe.rs checks this
    // block comes next.
    // SAFETY: a process-wide setting with valid flags, the bits already set kept.
    unsafe {
        use windows_sys::Win32::System::Diagnostics::Debug::{GetErrorMode, SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode};
        SetErrorMode(GetErrorMode() | SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    }
    let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    std::process::exit(vibepath::companion::run(&args, vibepath::companion::Services::real));
}
