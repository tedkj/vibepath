//! Portable mode, for the field kit's USB stick. Decided at start, before any
//! prefs are read: VibePath is portable when a file named `portable` (exactly, any case, no
//! extension; a folder does not count) sits next to the exe, or the exe's volume is removable
//! (`GetDriveTypeW` DRIVE_REMOVABLE, or its disk reports a USB, SD or MMC bus through
//! `IOCTL_STORAGE_QUERY_PROPERTY` on the volume opened with no access rights). The PC's own
//! disk is never a stick: the volume that holds the Windows folder, or this user's Local AppData
//! folder, is not removable whatever its drive type or bus says (a laptop's built-in eMMC
//! storage, Windows started from a USB disk), so a copy there is portable only with the
//! `portable` file. The window and the command line ask the same function. Then its
//! settings live in `<exe folder>\VibePath-data\config`, the journal and the original .reg
//! copies in `<exe folder>\VibePath-data\local` (per PC and user inside them), created on the
//! first write; nothing goes to the PC's profile, only the PATH changes the user applies. A
//! folder it cannot write to keeps the settings and the journal in memory.

use std::path::{Path, PathBuf};

/// This exe's final path (a subst letter or junction it was started through resolved), else the
/// path Windows started it from.
pub fn own_final_path() -> PathBuf {
    match crate::helper::launch_path_of_own() {
        Some(units) => crate::wide::path(&units),
        None => std::env::current_exe().unwrap_or_default(),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mode {
    /// Installed (or run from a fixed disk): the profile's folders.
    Installed,
    /// Portable, settings beside the exe.
    Portable { dir: PathBuf },
    /// Portable, but the exe's folder cannot be written: settings in memory only.
    ReadOnly { dir: PathBuf },
}

impl Mode {
    pub fn portable(&self) -> bool {
        !matches!(self, Mode::Installed)
    }
}

/// The marker's name: `portable`, any case, nothing more.
pub fn is_marker(name: &std::ffi::OsStr) -> bool {
    name.to_str().is_some_and(|n| n.eq_ignore_ascii_case("portable"))
}

/// A file (not a folder) named `portable` in `dir`.
pub fn has_marker(dir: &Path) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else { return false };
    rd.flatten().take(10_000).any(|e| is_marker(&e.file_name()) && e.file_type().is_ok_and(|t| t.is_file()))
}

/// The bus types that make a disk a stick or a card.
pub fn removable_bus(bus: i32) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{BusTypeMmc, BusTypeSd, BusTypeUsb};
    bus == BusTypeUsb || bus == BusTypeSd || bus == BusTypeMmc
}

/// The volume root (`C:\`, or a folder a volume is mounted in) a path is on, NUL-terminated.
fn volume_root(path: &Path) -> Option<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    let mut p: Vec<u16> = path.as_os_str().encode_wide().collect();
    p.push(0);
    let mut root = vec![0u16; 1024];
    // SAFETY: NUL-terminated in, a buffer and its length out.
    if unsafe { windows_sys::Win32::Storage::FileSystem::GetVolumePathNameW(p.as_ptr(), root.as_mut_ptr(), root.len() as u32) } == 0 {
        return None;
    }
    Some(root)
}

/// The volume's own name (`\\?\Volume{...}\`, without the NUL) for a root from `volume_root`:
/// the same volume has the same name by whatever letter or folder it is reached.
fn volume_name(root: &[u16]) -> Option<Vec<u16>> {
    let mut name = vec![0u16; 64];
    // SAFETY: the root (NUL-terminated), a buffer of 50+ units.
    if unsafe { windows_sys::Win32::Storage::FileSystem::GetVolumeNameForVolumeMountPointW(root.as_ptr(), name.as_mut_ptr(), name.len() as u32) } == 0 {
        return None;
    }
    let n = name.iter().position(|&c| c == 0)?;
    name.truncate(n);
    (n > 0).then_some(name)
}

/// The names of the PC's own volumes: the one with the Windows folder and the one with this
/// user's Local AppData folder, read once. A name that cannot be read is None. A Local AppData
/// kept on a server (a share, or a mapped network drive) is not asked about: nothing here
/// contacts a server.
fn pc_volumes() -> &'static [Option<Vec<u16>>] {
    static OWN: std::sync::OnceLock<Vec<Option<Vec<u16>>>> = std::sync::OnceLock::new();
    OWN.get_or_init(|| {
        let local = crate::cli_guard::known_folder_unverified(&windows_sys::Win32::UI::Shell::FOLDERID_LocalAppData).filter(|p| on_a_local_letter(p));
        [crate::host::windows_dir(false), local].iter().map(|p| p.as_deref().and_then(volume_root).and_then(|r| volume_name(&r))).collect()
    })
}

/// A path that starts with a drive letter Windows does not call a network drive.
fn on_a_local_letter(p: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    let u: Vec<u16> = p.as_os_str().encode_wide().take(3).collect();
    if u.len() < 3 || !(u[0] < 128 && (u[0] as u8).is_ascii_alphabetic()) || u[1] != b':' as u16 || u[2] != b'\\' as u16 {
        return false;
    }
    let root = [u[0], u[1], u[2], 0];
    // SAFETY: a NUL-terminated drive root. DRIVE_REMOTE is told from this PC's own table.
    unsafe { windows_sys::Win32::Storage::FileSystem::GetDriveTypeW(root.as_ptr()) != 4 }
}

/// Whether a volume is one of the PC's own, by name. The PC's own disk is never a stick, whatever
/// its drive type or bus says: a laptop's built-in eMMC storage reports the bus of a card, and
/// Windows started from a USB disk reports USB. A name that could not be read matches nothing.
pub fn is_pc_volume(volume: Option<&[u16]>, pc: &[Option<Vec<u16>>]) -> bool {
    let same = |a: &[u16], b: &[u16]| a.len() == b.len() && a.iter().zip(b).all(|(x, y)| x == y || (*x < 128 && *y < 128 && (*x as u8).eq_ignore_ascii_case(&(*y as u8))));
    volume.is_some_and(|v| !v.is_empty() && pc.iter().flatten().any(|own| same(v, own)))
}

/// Whether `path` is on one of the PC's own volumes (`is_pc_volume`).
pub fn on_pc_volume(path: &Path) -> bool {
    let name = volume_root(path).and_then(|r| volume_name(&r));
    is_pc_volume(name.as_deref(), pc_volumes())
}

/// The exe's volume is removable: by drive type, or by its disk's bus. Never the PC's own volume
/// (`is_pc_volume`), which is asked first.
pub fn on_removable(exe: &Path) -> bool {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::*;
    use windows_sys::Win32::System::IO::DeviceIoControl;
    use windows_sys::Win32::System::Ioctl::{IOCTL_STORAGE_QUERY_PROPERTY, PropertyStandardQuery, STORAGE_DEVICE_DESCRIPTOR, STORAGE_PROPERTY_QUERY, StorageDeviceProperty};
    let Some(root) = volume_root(exe) else { return false };
    let name = volume_name(&root);
    if is_pc_volume(name.as_deref(), pc_volumes()) {
        return false;
    }
    // SAFETY: the root just read.
    if unsafe { GetDriveTypeW(root.as_ptr()) } == 2 {
        return true; // DRIVE_REMOVABLE
    }
    let Some(name) = name else { return false };
    // `\\?\Volume{...}\` without its last backslash opens the volume itself.
    let mut dev = name[..name.len() - 1].to_vec();
    dev.push(0);
    // SAFETY: no access rights asked: a query of the device only; closed below.
    let h = unsafe { CreateFileW(dev.as_ptr(), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut()) };
    if h == INVALID_HANDLE_VALUE {
        return false;
    }
    let q = STORAGE_PROPERTY_QUERY { PropertyId: StorageDeviceProperty, QueryType: PropertyStandardQuery, AdditionalParameters: [0] };
    let mut out = [0u64; 128];
    let mut got = 0u32;
    // SAFETY: the query in, a 1 KiB aligned buffer out; the handle closed below.
    let ok = unsafe { DeviceIoControl(h, IOCTL_STORAGE_QUERY_PROPERTY, (&q as *const STORAGE_PROPERTY_QUERY).cast(), size_of::<STORAGE_PROPERTY_QUERY>() as u32, out.as_mut_ptr().cast(), 1024, &mut got, std::ptr::null_mut()) } != 0;
    unsafe { CloseHandle(h) };
    if !ok || (got as usize) < size_of::<STORAGE_DEVICE_DESCRIPTOR>() {
        return false;
    }
    // SAFETY: the buffer holds a descriptor of at least its own size, 8-aligned.
    let d = unsafe { &*(out.as_ptr() as *const STORAGE_DEVICE_DESCRIPTOR) };
    removable_bus(d.BusType)
}

/// The folder can be written: a probe file of this process's own, made create-new and removed.
pub fn writable(dir: &Path) -> bool {
    let probe = dir.join(format!("VibePath-write-test.{}.tmp", std::process::id()));
    match std::fs::OpenOptions::new().write(true).create_new(true).open(&probe) {
        Ok(f) => {
            drop(f);
            let _ = std::fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// The mode for an exe at `exe`. A `VibePath-data` beside it that is a link, or that has a link
/// as its `config` or `local`, makes the copy read-only, so nothing is read or written through
/// it: the settings and the journal are then kept in memory only.
pub fn detect(exe: &Path) -> Mode {
    let Some(dir) = exe.parent().map(Path::to_path_buf) else { return Mode::Installed };
    if !(has_marker(&dir) || on_removable(exe)) {
        return Mode::Installed;
    }
    if writable(&dir) && !data_root_is_link(&dir) { Mode::Portable { dir } } else { Mode::ReadOnly { dir } }
}

/// The data folder's name beside the exe.
pub const DATA: &str = "VibePath-data";

/// The settings folders of a portable copy.
pub fn paths(dir: &Path) -> crate::host::Paths {
    let data = dir.join(DATA);
    crate::host::Paths { config: data.join("config"), local_data: data.join("local") }
}

/// Makes `<dir>\VibePath-data`, the one folder above the data folders, right before the command
/// line's first write: the shared library makes the data folder and the parts below it, but not
/// a missing folder above it. Only that one folder, never the exe's folder; one already there is
/// fine (`data_root_is_link` then says whether it may be used).
pub fn make_data_root(dir: &Path) -> std::io::Result<()> {
    match std::fs::create_dir(dir.join(DATA)) {
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
        r => r,
    }
}

/// Whether `<dir>\VibePath-data`, or `config` or `local` right under it, is a link (a junction
/// or a symbolic link). The shared library takes no link from the data folder down, but
/// `VibePath-data` sits above it, where the library goes through a junction to a local disk, and
/// the window writes its settings and journal by plain paths: so the window and the command line
/// refuse such a link themselves, or anyone holding the stick could send their writes into
/// another folder.
pub fn data_root_is_link(dir: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let data = dir.join(DATA);
    [data.clone(), data.join("config"), data.join("local")].iter().any(|p| std::fs::symlink_metadata(p).is_ok_and(|m| m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0))
}
