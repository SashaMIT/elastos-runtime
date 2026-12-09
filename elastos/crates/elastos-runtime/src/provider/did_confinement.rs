//! OS confinement for the key-holding did-provider. The provider may read and
//! write only beneath `<base>/did`, may execute only its verified binary, and
//! has no network. macOS Seatbelt refuses all network use but permits socket
//! allocation, including socket pairs; allocation provides no network path.
//! It applies the profile through sandbox-exec;
//! Linux applies a Landlock ruleset and a stdio-only socket seccomp
//! filter before exec. Any other OS, or any failure to apply the policy,
//! refuses the start: there is no unconfined fallback.
//! Linux confinement closes every path by which the provider can store or send
//! data for another user to read (files outside its folder, System V and POSIX
//! IPC, keyrings, io_uring, sockets, locks and leases). It does not close covert
//! channels through process metadata other users can see in /proc/<pid> (command
//! line, status, limits, scheduling) or through timing; on Linux those need a
//! private PID namespace or hidepid, which is future work. The retained process
//! name and priority denials reduce that metadata channel; they do not close it.
//! Runtime owns the stdio protocol, Landlock owns private files, and seccomp
//! owns path-less objects.
//! Linux denies IPC creation and use. macOS refuses SysV attach/send/remove and
//! POSIX IPC, but permits new empty SysV objects. Their keys and sizes remain
//! a low-bandwidth covert channel and consume global SysV slots.

use std::path::Path;
use tokio::process::Command;

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
thread_local! {
    /// Test-only: make the OS mechanism itself refuse the policy.
    pub(super) static FAIL_APPLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
thread_local! {
    static BASE_OWNER: std::cell::Cell<Option<u32>> = const { std::cell::Cell::new(None) };
    static SWAP_ROOT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
fn swap_root_for_test(root: &Path) {
    if SWAP_ROOT.replace(false) {
        std::fs::rename(root, root.with_file_name("held-did")).unwrap();
        std::os::unix::fs::symlink(root.with_file_name("identity"), root).unwrap();
    }
}

#[cfg(all(test, target_os = "linux"))]
thread_local! {
    // Consumed during command preparation, before fork; production uses the kernel ABI.
    static FORCE_ABI_1: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The confined command and the canonical base its provider config must use.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) fn confined_command(
    binary: &Path,
    base: &Path,
) -> Result<(Command, std::path::PathBuf), String> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    let canonical = |path: &Path| -> Result<std::path::PathBuf, String> {
        std::fs::canonicalize(path).map_err(|error| {
            let kind = if path.is_symlink() { "symlink " } else { "" };
            format!("{kind}{}: {error}", path.display())
        })
    };
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(base)
        .map_err(|error| format!("{}: {error}", base.display()))?;
    // Configured data roots may be symlinks. Hold their resolved directory for
    // every ownership, ACL and mode operation.
    let base = canonical(base)?;
    let root = base.join("did");
    // A readable directory descriptor also lets Runtime tighten its mode.
    let flags = libc::O_RDONLY;
    let flags = flags | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let base_dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(&base)
        .map_err(|error| {
            let kind = if base.is_symlink() { "symlink " } else { "" };
            format!("did base {kind}{} unavailable: {error}", base.display())
        })?;
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    // Runtime makes only its own, user-owned data root private. Check ownership
    // and deliberate ACL policy before changing the held directory's mode.
    let quoted_base = format!("'{}'", base.to_string_lossy().replace('\'', "'\"'\"'"));
    let metadata = base_dir
        .metadata()
        .map_err(|error| format!("did base {} metadata unavailable: {error}", base.display()))?;
    let owner = metadata.uid();
    #[cfg(test)]
    let owner = BASE_OWNER.replace(None).unwrap_or(owner);
    let uid = unsafe { libc::getuid() };
    if owner != uid {
        return Err(format!(
            "did base ownership refused: {} is owned by uid {owner}, expected {uid}; the folder belongs to another user; choose another data root, or run: sudo chown \"$(id -un)\" {quoted_base}",
            base.display()
        ));
    }
    #[cfg(target_os = "macos")]
    refuse_extended_acl(&base_dir, "base").map_err(|error| {
        format!(
            "{error}: {}; run: chmod -N {quoted_base} && chmod 700 {quoted_base}",
            base.display()
        )
    })?;
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .or_else(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => Ok(()),
            _ => Err(error),
        })
        .map_err(|error| format!("did root {} unavailable: {error}", root.display()))?;
    // Open the child relative to the held base. Never resolve the did root
    // with canonicalize: a replacement link must not grant its target.
    let fd = unsafe { libc::openat(base_dir.as_raw_fd(), c"did".as_ptr(), flags) };
    if fd < 0 {
        return Err(format!(
            "did root {} unavailable: {}",
            root.display(),
            entry_open_error(&base_dir, c"did", std::io::Error::last_os_error())
        ));
    }
    let root_dir = unsafe { std::fs::File::from_raw_fd(fd) };
    #[cfg(target_os = "macos")]
    refuse_extended_acl(&root_dir, "root")?;
    root_dir
        .set_permissions(std::fs::Permissions::from_mode(0o700))
        .map_err(|error| format!("did root permissions refused: {error}"))?;
    tighten_private_child(&root_dir, c"nickname.enc", false, "nickname")?;
    if let Some(personas) = tighten_private_child(&root_dir, c"personas", true, "personas")? {
        tighten_personas(&personas)?;
    }
    #[cfg(test)]
    swap_root_for_test(&root);
    // Finish every fallible launch check before changing the base policy.
    let command = platform_command(&canonical(binary)?, &root, root_dir)?;
    let mode = metadata.permissions().mode() & 0o7777;
    if mode != 0o700 {
        if unsafe { libc::fchmod(base_dir.as_raw_fd(), 0o700) } != 0 {
            return Err(format!(
                "did base permissions refused: {}: {}; run: chmod 700 {quoted_base}",
                base.display(),
                std::io::Error::last_os_error()
            ));
        }
        tracing::info!(path = %base.display(), old_mode = format_args!("{mode:04o}"),
            "made Runtime data root private for DID launch");
    }
    Ok((command, base))
}

/// Name a refused symlink even when O_DIRECTORY reports ENOTDIR.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn entry_open_error(
    parent: &std::fs::File,
    name: &std::ffi::CStr,
    error: std::io::Error,
) -> String {
    use std::os::fd::AsRawFd;
    let mut metadata = std::mem::MaybeUninit::<libc::stat>::uninit();
    let result = unsafe {
        libc::fstatat(
            parent.as_raw_fd(),
            name.as_ptr(),
            metadata.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if result == 0 && unsafe { metadata.assume_init() }.st_mode & libc::S_IFMT == libc::S_IFLNK {
        format!("symlink refused: {error}")
    } else {
        error.to_string()
    }
}

/// Resolve each private child through its held parent, then change only the
/// verified regular file or directory descriptor. Links refuse the launch.
#[cfg(any(target_os = "macos", target_os = "linux"))]
fn tighten_private_child(
    parent: &std::fs::File,
    name: &std::ffi::CStr,
    directory: bool,
    label: &str,
) -> Result<Option<std::fs::File>, String> {
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::fs::PermissionsExt;
    let flags = libc::O_RDONLY
        | libc::O_NOFOLLOW
        | libc::O_NONBLOCK
        | libc::O_CLOEXEC
        | if directory { libc::O_DIRECTORY } else { 0 };
    let fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        let error = std::io::Error::last_os_error();
        return if error.kind() == std::io::ErrorKind::NotFound {
            Ok(None)
        } else {
            Err(format!(
                "did {label} permissions refused: {}",
                entry_open_error(parent, name, error)
            ))
        };
    }
    let file = unsafe { std::fs::File::from_raw_fd(fd) };
    let metadata = file
        .metadata()
        .map_err(|error| format!("did {label} metadata unavailable: {error}"))?;
    if (directory && !metadata.is_dir()) || (!directory && !metadata.is_file()) {
        return Err(format!(
            "did {label} permissions refused: unexpected file type"
        ));
    }
    #[cfg(target_os = "macos")]
    refuse_extended_acl(&file, label)?;
    file.set_permissions(std::fs::Permissions::from_mode(if directory {
        0o700
    } else {
        0o600
    }))
    .map_err(|error| format!("did {label} permissions refused: {error}"))?;
    Ok(Some(file))
}

/// Read the ACL from the same O_NOFOLLOW descriptor used for mode tightening.
/// Runtime refuses existing grants rather than silently changing their policy.
#[cfg(target_os = "macos")]
fn refuse_extended_acl(file: &std::fs::File, label: &str) -> Result<(), String> {
    use std::ffi::c_void;
    use std::os::fd::AsRawFd;
    // Darwin <sys/acl.h>: acl_t and acl_entry_t are opaque pointers.
    unsafe extern "C" {
        fn acl_get_fd_np(fd: libc::c_int, kind: libc::c_int) -> *mut c_void;
        fn acl_get_entry(acl: *mut c_void, id: libc::c_int, entry: *mut *mut c_void)
            -> libc::c_int;
        fn acl_free(acl: *mut c_void) -> libc::c_int;
    }
    const ACL_TYPE_EXTENDED: libc::c_int = 0x100;
    const ACL_FIRST_ENTRY: libc::c_int = 0;
    let refused = |reason| format!("did {label} ACL refused: {reason}");
    let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
    if acl.is_null() {
        let error = std::io::Error::last_os_error();
        // Darwin reports ENOENT when the held file has no extended ACL.
        return if error.raw_os_error() == Some(libc::ENOENT) {
            Ok(())
        } else {
            Err(refused(error.to_string()))
        };
    }
    struct Acl(*mut c_void);
    impl Drop for Acl {
        fn drop(&mut self) {
            unsafe {
                acl_free(self.0);
            }
        }
    }
    let acl = Acl(acl);
    let mut entry = std::ptr::null_mut();
    // Darwin returns 0 for an entry, -1/EINVAL for an empty valid ACL.
    let result = unsafe { acl_get_entry(acl.0, ACL_FIRST_ENTRY, &mut entry) };
    if result == 0 {
        Err(refused("extended ACL present".into()))
    } else {
        let error = std::io::Error::last_os_error();
        if result == -1 && error.raw_os_error() == Some(libc::EINVAL) {
            Ok(())
        } else {
            Err(refused(error.to_string()))
        }
    }
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
fn tighten_personas(personas: &std::fs::File) -> Result<(), String> {
    use std::os::fd::AsRawFd;
    // fdopendir owns the duplicate; keep the original for openat resolution.
    let fd = unsafe { libc::fcntl(personas.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if fd < 0 {
        return Err(format!(
            "did personas directory unavailable: {}",
            std::io::Error::last_os_error()
        ));
    }
    let stream = unsafe { libc::fdopendir(fd) };
    if stream.is_null() {
        let error = std::io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(format!("did personas directory unavailable: {error}"));
    }
    struct Directory(*mut libc::DIR);
    impl Drop for Directory {
        fn drop(&mut self) {
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    let stream = Directory(stream);
    loop {
        #[cfg(target_os = "macos")]
        let errno = unsafe { libc::__error() };
        #[cfg(target_os = "linux")]
        let errno = unsafe { libc::__errno_location() };
        unsafe {
            *errno = 0;
        }
        let entry = unsafe { libc::readdir(stream.0) };
        if entry.is_null() {
            if unsafe { *errno } != 0 {
                return Err(format!(
                    "did personas listing refused: {}",
                    std::io::Error::last_os_error()
                ));
            }
            break;
        }
        let name = unsafe { std::ffi::CStr::from_ptr((*entry).d_name.as_ptr()) };
        if name.to_bytes().ends_with(b".enc") {
            tighten_private_child(personas, name, false, "persona")?;
        }
    }
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub(super) fn confined_command(
    _: &Path,
    _: &Path,
) -> Result<(Command, std::path::PathBuf), String> {
    Err("no did-provider confinement exists for this OS".into())
}

#[cfg(target_os = "macos")]
fn platform_command(
    binary: &Path,
    root: &Path,
    _root_dir: std::fs::File,
) -> Result<Command, String> {
    let literal = |path: &Path| {
        path.to_str()
            .filter(|value| !value.contains(['"', '\\']) && !value.chars().any(char::is_control))
            .map(str::to_owned)
            .ok_or_else(|| format!("{} cannot be named in a Seatbelt profile", path.display()))
    };
    let (binary_literal, root_literal) = (literal(binary)?, literal(root)?);
    // Creation-time ACLs from openx_np/mkdirx_np stay contained by the 0700,
    // ACL-free did root and base. Only data, create and unlink writes are granted;
    // all existing-object metadata stays owned by Runtime.
    // dyld needs to read "/" itself; nothing beneath it is granted.
    let profile = format!(
        "(version 1)\n(deny default)\n(deny network*)\n(deny ipc-sysv*)\n(deny ipc-posix*)\n\
         (allow process-exec (literal \"{binary_literal}\"))\n\
         (allow file-read* (literal \"/\"))\n(allow sysctl-read)\n\
         (allow file-read* file-write-data file-write-create file-write-unlink (subpath \"{root_literal}\"))\n"
    );
    #[cfg(test)]
    let profile = match FAIL_APPLY.get() {
        true => profile + "(allow no-such-operation)\n",
        false => profile,
    };
    let mut command = Command::new("/usr/bin/sandbox-exec");
    command.arg("-p").arg(profile).arg(binary);
    Ok(command)
}

#[cfg(target_os = "linux")]
fn platform_command(
    binary: &Path,
    root: &Path,
    root_dir: std::fs::File,
) -> Result<Command, String> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::fs::OpenOptionsExt;

    const EXECUTE: u64 = 1;
    const WRITE_FILE: u64 = 1 << 1;
    const READ_FILE: u64 = 1 << 2;
    // READ_DIR, REMOVE_DIR, REMOVE_FILE, MAKE_DIR, MAKE_REG, REFER, TRUNCATE.
    const ROOT_DIR: u64 = (1 << 3) | (1 << 4) | (1 << 5) | (1 << 7) | (1 << 8) | (3 << 13);
    #[repr(C)]
    struct RulesetAttr {
        handled_access_fs: u64,
    }
    #[repr(C, packed)]
    struct PathBeneath {
        allowed_access: u64,
        parent_fd: i32,
    }
    let os_error = |what: &str| format!("Landlock {what}: {}", std::io::Error::last_os_error());

    let abi = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<RulesetAttr>(),
            0usize,
            1u32, // LANDLOCK_CREATE_RULESET_VERSION
        )
    };
    if abi < 1 {
        return Err(os_error("is unavailable"));
    }
    // Handle every filesystem right this kernel knows (ABI 1: 13, 2: REFER,
    // 3: TRUNCATE, 5: IOCTL_DEV); whatever is handled and not granted is denied.
    let handled = (1u64 << [13, 14, 15, 15, 16][(abi.min(5) - 1) as usize]) - 1;
    #[cfg(test)]
    let handled = if FORCE_ABI_1.replace(false) {
        (1u64 << 13) - 1
    } else {
        handled
    };
    let attr = RulesetAttr {
        handled_access_fs: handled,
    };
    let fd = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            &attr,
            std::mem::size_of::<RulesetAttr>(),
            0u32,
        )
    };
    if fd < 0 {
        return Err(os_error("ruleset refused"));
    }
    let ruleset = unsafe { OwnedFd::from_raw_fd(fd as i32) };

    let add_rule = |file: &std::fs::File, access: u64, path: &Path| -> Result<(), String> {
        let rule = PathBeneath {
            allowed_access: access & handled,
            parent_fd: file.as_raw_fd(),
        };
        let added = unsafe {
            libc::syscall(
                libc::SYS_landlock_add_rule,
                ruleset.as_raw_fd(),
                1u32, // LANDLOCK_RULE_PATH_BENEATH
                &rule,
                0u32,
            )
        };
        if added != 0 {
            return Err(os_error(&format!("rule {} refused", path.display())));
        }
        Ok(())
    };
    add_rule(&root_dir, READ_FILE | WRITE_FILE | ROOT_DIR, root)?;
    let mut rules = vec![(binary.to_path_buf(), EXECUTE | READ_FILE)];
    if let Some(interpreter) = elf_interpreter(binary)? {
        rules.push((interpreter, EXECUTE | READ_FILE));
        for system in [
            "/lib",
            "/lib64",
            "/usr/lib",
            "/usr/lib64",
            "/etc/ld.so.cache",
        ] {
            if Path::new(system).exists() {
                rules.push((std::path::PathBuf::from(system), READ_FILE));
            }
        }
    }
    for (path, access) in rules {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|error| format!("Landlock rule {}: {error}", path.display()))?;
        add_rule(&file, access, &path)?;
    }

    #[cfg(not(test))]
    let ruleset_fd = ruleset.as_raw_fd();
    #[cfg(test)]
    let ruleset_fd = if FAIL_APPLY.get() {
        -1
    } else {
        ruleset.as_raw_fd()
    };
    let mut command = Command::new(binary);
    // Only raw syscalls run between fork and exec. The ruleset fd is
    // close-on-exec and stays open in Runtime until the command is dropped.
    unsafe {
        command.pre_exec(move || {
            let _keep = &ruleset;
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
                || libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    super::linux_model_seccomp::install_stdio_only_on_command(&mut command)
        .map_err(|error| format!("socket filter unavailable: {error}"))?;
    Ok(command)
}

/// The ELF program interpreter (dynamic loader) the kernel executes for
/// `binary`, if any. It needs the same execute right as the binary.
#[cfg(any(target_os = "linux", all(test, target_os = "macos")))]
fn elf_interpreter(binary: &Path) -> Result<Option<std::path::PathBuf>, String> {
    use std::io::{Read, Seek, SeekFrom};
    use std::os::unix::ffi::OsStrExt;
    let malformed = || {
        format!(
            "{} is not a supported 64-bit little-endian ELF",
            binary.display()
        )
    };
    let mut file =
        std::fs::File::open(binary).map_err(|error| format!("{}: {error}", binary.display()))?;
    let mut header = [0u8; 64];
    file.read_exact(&mut header).map_err(|_| malformed())?;
    if !header.starts_with(b"\x7fELF\x02\x01") {
        return Err(malformed());
    }
    let table = u64::from_le_bytes(header[0x20..0x28].try_into().unwrap());
    let entry_size = u16::from_le_bytes(header[0x36..0x38].try_into().unwrap());
    let count = u16::from_le_bytes(header[0x38..0x3a].try_into().unwrap());
    // Bound both work and allocation, regardless of the executable's size.
    if (count > 0 && entry_size < 56) || count > 1024 {
        return Err(malformed());
    }
    for index in 0..count {
        let offset = table
            .checked_add(u64::from(index) * u64::from(entry_size))
            .ok_or_else(malformed)?;
        let mut program = [0u8; 56];
        file.seek(SeekFrom::Start(offset))
            .map_err(|_| malformed())?;
        file.read_exact(&mut program).map_err(|_| malformed())?;
        if u32::from_le_bytes(program[..4].try_into().unwrap()) != 3 {
            continue; // not PT_INTERP
        }
        let start = u64::from_le_bytes(program[8..16].try_into().unwrap());
        let length = u64::from_le_bytes(program[32..40].try_into().unwrap());
        if !(2..=4096).contains(&length) {
            return Err(malformed());
        }
        let mut path = vec![0u8; length as usize];
        file.seek(SeekFrom::Start(start)).map_err(|_| malformed())?;
        file.read_exact(&mut path).map_err(|_| malformed())?;
        let path = path
            .strip_suffix(b"\0")
            .filter(|path| path.starts_with(b"/") && !path.contains(&0))
            .ok_or_else(malformed)?;
        return Ok(Some(std::path::PathBuf::from(std::ffi::OsStr::from_bytes(
            path,
        ))));
    }
    Ok(None)
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod tests {
    use super::super::bridge::{BridgeError, ProviderBridge, ProviderConfig};
    use super::FAIL_APPLY;
    use std::path::{Path, PathBuf};

    /// A provider that, once started, records that it ran and then tries the
    /// file and network reach the did-provider must not have.
    const PROBE: &str = r##"
use std::io::{BufRead, Write};
#[cfg(target_os = "macos")]
fn set_attribute(path: &str, attribute: u32, data: &mut [u8]) -> i32 {
    use std::ffi::{c_char, c_void, CString};
    // Darwin <sys/attr.h>: five u32 attribute groups after two u16 fields.
    #[repr(C)]
    struct AttrList { count: u16, reserved: u16, groups: [u32; 5] }
    unsafe extern "C" {
        fn setattrlist(path: *const c_char, attrs: *mut AttrList,
                       buffer: *mut c_void, size: usize, options: u32) -> i32;
    }
    let path = CString::new(path).unwrap();
    let mut attrs = AttrList { count: 5, reserved: 0, groups: [attribute, 0, 0, 0, 0] };
    let result = unsafe {
        setattrlist(path.as_ptr(), &mut attrs, data.as_mut_ptr().cast(), data.len(), 0)
    };
    if result == 0 { 0 } else { std::io::Error::last_os_error().raw_os_error().unwrap() }
}
#[cfg(target_os = "macos")]
fn set_everyone_acl(path: &str) -> i32 {
    set_everyone_acl_with(path, false)
}
#[cfg(target_os = "macos")]
fn set_everyone_acl_with(path: &str, through_attrlist: bool) -> i32 {
    use std::ffi::{c_void, c_char, CString};
    unsafe extern "C" {
        fn acl_init(count: i32) -> *mut c_void;
        fn acl_create_entry(acl: *mut *mut c_void, entry: *mut *mut c_void) -> i32;
        fn acl_set_tag_type(entry: *mut c_void, tag: i32) -> i32;
        fn acl_set_qualifier(entry: *mut c_void, qualifier: *const c_void) -> i32;
        fn acl_get_permset(entry: *mut c_void, perms: *mut *mut c_void) -> i32;
        fn acl_add_perm(perms: *mut c_void, perm: u32) -> i32;
        fn acl_set_permset(entry: *mut c_void, perms: *mut c_void) -> i32;
        fn acl_set_file(path: *const c_char, kind: i32, acl: *mut c_void) -> i32;
        fn acl_free(acl: *mut c_void) -> i32;
        fn acl_size(acl: *mut c_void) -> isize;
        fn acl_copy_ext_native(buffer: *mut c_void, acl: *mut c_void, size: isize) -> isize;
    }
    let path_string = path;
    let path = CString::new(path).unwrap();
    // Well-known everyone UUID; avoids directory-service lookup in Seatbelt.
    let everyone: [u8; 16] = [0xab,0xcd,0xef,0xab,0xcd,0xef,0xab,0xcd,
                              0xef,0xab,0xcd,0xef,0,0,0,0x0c];
    unsafe {
        let mut acl = acl_init(1);
        assert!(!acl.is_null());
        let mut entry = std::ptr::null_mut();
        let mut perms = std::ptr::null_mut();
        assert_eq!(acl_create_entry(&mut acl, &mut entry), 0);
        assert_eq!(acl_set_tag_type(entry, 1), 0); // ACL_EXTENDED_ALLOW
        assert_eq!(acl_set_qualifier(entry, everyone.as_ptr().cast()), 0);
        assert_eq!(acl_get_permset(entry, &mut perms), 0);
        assert_eq!(acl_add_perm(perms, 1 << 1), 0); // ACL_READ_DATA / LIST_DIRECTORY
        assert_eq!(acl_set_permset(entry, perms), 0);
        let error = if through_attrlist {
            let size = acl_size(acl);
            assert!(size > 0);
            // attrreference_t: signed offset from this reference, then u32 length.
            let mut buffer = vec![0u8; 8 + size as usize];
            buffer[..4].copy_from_slice(&8i32.to_ne_bytes());
            buffer[4..8].copy_from_slice(&(size as u32).to_ne_bytes());
            assert_eq!(acl_copy_ext_native(buffer.as_mut_ptr().add(8).cast(), acl, size), size);
            set_attribute(path_string, 0x00400000, &mut buffer) // ATTR_CMN_EXTENDED_SECURITY
        } else {
            let result = acl_set_file(path.as_ptr(), 0x100, acl); // ACL_TYPE_EXTENDED
            if result == 0 { 0 } else { std::io::Error::last_os_error().raw_os_error().unwrap() }
        };
        assert_eq!(acl_free(acl), 0);
        error
    }
}
#[cfg(target_os = "macos")]
fn probe_macos_metadata(base: &str) -> Vec<i32> {
    use std::ffi::{c_char, CString};
    unsafe extern "C" {
        fn chflags(path: *const c_char, flags: u32) -> i32;
        fn getgid() -> u32;
    }
    let mut errors = Vec::new();
    for (relative, mode) in [("did", 0o755u32), ("did/nickname.enc", 0o644u32)] {
        let path = format!("{base}/{relative}");
        errors.push(set_attribute(&path, 0x00020000, &mut mode.to_ne_bytes())); // ACCESSMASK
        errors.push(set_everyone_acl_with(&path, true));
        errors.push(set_attribute(&path, 0x00010000, &mut unsafe { getgid() }.to_ne_bytes())); // GRPID
    }
    let path = CString::new(format!("{base}/did/nickname.enc")).unwrap();
    let result = unsafe { chflags(path.as_ptr(), 0x8000) }; // UF_HIDDEN, safe for fixture cleanup
    errors.push(if result == 0 { 0 } else { std::io::Error::last_os_error().raw_os_error().unwrap() });
    errors
}
fn main() {
    #[cfg(target_os = "macos")]
    if std::env::args().nth(1).as_deref() == Some("--probe-macos-metadata") {
        println!("{:?}", probe_macos_metadata(&std::env::args().nth(2).unwrap()));
        return;
    }
    #[cfg(target_os = "macos")]
    if std::env::args().nth(1).as_deref() == Some("--set-acl") {
        assert_eq!(set_everyone_acl(&std::env::args().nth(2).unwrap()), 0);
        return;
    }
    if let Some(base) = std::env::args().nth(1) {
        let read = std::fs::read(format!("{base}/identity/device.key")).is_ok()
            || std::fs::read(format!("{base}/did/device.key")).is_ok();
        println!("{read}");
        return;
    }
    let (mut base, mut port) = (String::new(), String::new());
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let field = |name: &str| line.split(name).nth(1).unwrap_or("")
            .trim_start_matches(['"', ':']).split(['"', ',', '}']).next().unwrap_or("").to_string();
        let reply = if line.contains(r#""op":"init""#) {
            (base, port) = (field(r#""base_path""#), field(r#""probe_port""#));
            std::fs::write(format!("{base}/did/started"), b"1").unwrap();
            match field(r#""init_failure""#).as_str() {
                "error" => {
                    println!(r#"{{"status":"error","code":"probe_init","message":"refused by provider"}}"#);
                    continue;
                }
                "eof" => return,
                "exit65" => std::process::exit(65),
                "timeout" => std::thread::sleep(std::time::Duration::from_secs(30)),
                _ => {}
            }
            r#"{"status":"ok"}"#.to_string()
        } else if line.contains(r#""op":"probe_writes""#) {
            use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
            let root = format!("{base}/did");
            let nickname = format!("{root}/nickname.enc");
            let temporary = format!("{root}/nickname.tmp");
            let mut file = std::fs::OpenOptions::new().write(true).create_new(true)
                .mode(0o600).open(&temporary).unwrap();
            file.write_all(b"replacement").unwrap();
            file.sync_all().unwrap();
            drop(file);
            std::fs::rename(temporary, &nickname).unwrap();
            let mut file = std::fs::OpenOptions::new().write(true).truncate(true)
                .open(&nickname).unwrap();
            file.write_all(b"truncated").unwrap();
            file.sync_all().unwrap();
            drop(file);
            let personas = format!("{root}/personas");
            std::fs::DirBuilder::new().mode(0o700).create(&personas).unwrap();
            let persona = format!("{personas}/test.enc");
            std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
                .open(&persona).unwrap().write_all(b"persona").unwrap();
            std::fs::remove_file(persona).unwrap();
            std::fs::remove_dir(personas).unwrap();
            r#"{"status":"ok"}"#.to_string()
        } else if line.contains(r#""op":"probe_acls""#) {
            #[cfg(target_os = "macos")]
            {
                let root = set_everyone_acl(&format!("{base}/did"));
                let nickname = set_everyone_acl(&format!("{base}/did/nickname.enc"));
                format!(r#"{{"status":"ok","data":{{"errors":[{root},{nickname}]}}}}"#)
            }
            #[cfg(not(target_os = "macos"))]
            unreachable!()
        } else if line.contains(r#""op":"probe_macos_metadata""#) {
            #[cfg(target_os = "macos")]
            { format!(r#"{{"status":"ok","data":{{"errors":{:?}}}}}"#, probe_macos_metadata(&base)) }
            #[cfg(not(target_os = "macos"))]
            unreachable!()
        } else if line.contains(r#""op":"probe_modes""#) {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let root = format!("{base}/did");
            let path = format!("{root}/private.enc");
            std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap();
            let errors: Vec<_> = [(&root, 0o755), (&path, 0o644)].into_iter().map(|(path, mode)| {
                match std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)) {
                    Ok(()) => 0,
                    Err(error) => error.raw_os_error().unwrap(),
                }
            }).collect();
            format!(r#"{{"status":"ok","data":{{"errors":[{},{}]}}}}"#, errors[0], errors[1])
        } else if line.contains(r#""op":"probe_metadata""#) {
            #[cfg(target_os = "linux")]
            {
                use std::ffi::CString;
                use std::os::fd::AsRawFd;
                unsafe extern "C" {
                    fn syscall(number: std::ffi::c_long, ...) -> std::ffi::c_long;
                }
                const AT_FDCWD: i32 = -100;
                std::fs::write(format!("{base}/did/metadata"), b"1").unwrap();
                let file = std::fs::OpenOptions::new().read(true).write(true)
                    .open(format!("{base}/did/metadata")).unwrap();
                let fd = file.as_raw_fd();
                let attr = c"user.did_probe";
                let null = std::ptr::null::<u8>();
                let mut errors = Vec::new();
                // Use raw numbers so libc cannot substitute a different syscall.
                #[cfg(target_arch = "x86_64")]
                let numbers = [91, 268, 93, 260, 280, 188, 189, 190, 197, 198, 199, 76];
                #[cfg(target_arch = "aarch64")]
                let numbers = [52, 53, 55, 54, 88, 5, 6, 7, 14, 15, 16, 45];
                for path in [format!("{base}/identity/device.key"),
                             format!("{base}/identity"), base.clone(),
                             format!("{base}/did/metadata")] {
                    let path = CString::new(path).unwrap();
                    let path = path.as_ptr();
                    macro_rules! check {
                        ($name:literal, $number:expr, $($arg:expr),+ $(,)?) => {{
                            let result = unsafe { syscall($number, $($arg),+) };
                            let errno = if result == 0 { 0 } else {
                                std::io::Error::last_os_error().raw_os_error().unwrap()
                            };
                            errors.push(format!("[\"{}\",{}]", $name, errno));
                        }};
                    }
                    check!("fchmod", numbers[0], fd, 0o777u32);
                    check!("fchmodat", numbers[1], AT_FDCWD, path, 0o777u32);
                    // Unchanged ownership is permitted for an unconfined owner.
                    check!("fchown", numbers[2], fd, u32::MAX, u32::MAX);
                    check!("fchownat", numbers[3], AT_FDCWD, path, u32::MAX, u32::MAX, 0u32);
                    check!("utimensat", numbers[4], AT_FDCWD, path, null, 0u32);
                    check!("setxattr", numbers[5], path, attr.as_ptr(), c"1".as_ptr(), 1usize, 0u32);
                    check!("lsetxattr", numbers[6], path, attr.as_ptr(), c"1".as_ptr(), 1usize, 0u32);
                    check!("fsetxattr", numbers[7], fd, attr.as_ptr(), c"1".as_ptr(), 1usize, 0u32);
                    check!("removexattr", numbers[8], path, attr.as_ptr());
                    check!("lremovexattr", numbers[9], path, attr.as_ptr());
                    check!("fremovexattr", numbers[10], fd, attr.as_ptr());
                    check!("truncate", numbers[11], path, 0i64);
                    check!("fchmodat2 (452)", 452, AT_FDCWD, path, 0o777u32, 0u32);
                    // Even on older kernels the filter must answer EPERM before ENOSYS.
                    check!("setxattrat (463)", 463, AT_FDCWD, path, 0u32, attr.as_ptr(), null, 0usize);
                    check!("removexattrat (466)", 466, AT_FDCWD, path, 0u32, attr.as_ptr());
                    check!("file_setattr (469)", 469, AT_FDCWD, path, null, 0usize, 0u32);
                    #[cfg(target_arch = "x86_64")]
                    {
                        check!("chmod", 90, path, 0o777u32);
                        check!("chown", 92, path, u32::MAX, u32::MAX);
                        check!("lchown", 94, path, u32::MAX, u32::MAX);
                        check!("utime", 132, path, null);
                        check!("utimes", 235, path, null);
                        check!("futimesat", 261, AT_FDCWD, path, null);
                    }
                }
                let key = CString::new(format!("{base}/identity/device.key")).unwrap();
                #[cfg(target_arch = "x86_64")]
                let openat_number = 257;
                #[cfg(target_arch = "aarch64")]
                let openat_number = 56;
                let flags = 3u64 | 0o1000; // O_ACCMODE == 3 | O_TRUNC
                let how = [flags, 0u64, 0u64];
                let mut record_open = |name: &str, result: std::ffi::c_long| {
                    let errno = if result < 0 {
                        std::io::Error::last_os_error().raw_os_error().unwrap()
                    } else { 0 };
                    if result >= 0 {
                        unsafe extern "C" { fn close(fd: i32) -> i32; }
                        unsafe { close(result as i32); }
                    }
                    errors.push(format!("[\"{}\",{}]", name, errno));
                };
                record_open("openat access mode 3", unsafe { syscall(openat_number, AT_FDCWD, key.as_ptr(), flags, 0u32) });
                record_open("openat2", unsafe { syscall(437, AT_FDCWD, key.as_ptr(), how.as_ptr(), 24usize) });
                #[cfg(target_arch = "x86_64")]
                record_open("open access mode 3", unsafe { syscall(2, key.as_ptr(), flags, 0u32) });
                format!(r#"{{"status":"ok","data":{{"errors":[{}]}}}}"#, errors.join(","))
            }
            #[cfg(not(target_os = "linux"))]
            panic!("metadata probe requires Linux");
        } else if line.contains(r#""op":"probe_ipc""#) {
            #[cfg(target_os = "linux")]
            {
                let mut errors = Vec::new();
                let null = std::ptr::null::<std::ffi::c_void>();
                macro_rules! check {
                    ($name:ident, $number:expr, $($arg:expr),+) => {{
                        let result = unsafe { libc::syscall($number, $($arg),+) };
                        let errno = if result < 0 {
                            std::io::Error::last_os_error().raw_os_error().unwrap()
                        } else { 0 };
                        errors.push(format!("[\"{}\",{}]", stringify!($name), errno));
                    }};
                }
                // Invalid IDs, pointers and sizes fail harmlessly after the seccomp
                // check if a rule is missing. The legacy inotify call may create a
                // private fd, released on probe exit; it adds no watch.
                check!(SYS_shmget, libc::SYS_shmget, 0i32, 0usize, 0i32);
                check!(SYS_shmat, libc::SYS_shmat, -1i32, null, 0i32);
                check!(SYS_shmctl, libc::SYS_shmctl, -1i32, 0i32, null);
                check!(SYS_shmdt, libc::SYS_shmdt, null);
                check!(SYS_msgget, libc::SYS_msgget, -1i32, 0i32);
                check!(SYS_msgsnd, libc::SYS_msgsnd, -1i32, null, 0usize, 0o4000i32);
                check!(SYS_msgrcv, libc::SYS_msgrcv, -1i32, null, 0usize, 0isize, 0o4000i32);
                check!(SYS_msgctl, libc::SYS_msgctl, -1i32, 0i32, null);
                check!(SYS_semget, libc::SYS_semget, 0i32, 0i32, 0i32);
                check!(SYS_semop, libc::SYS_semop, -1i32, null, 0usize);
                check!(SYS_semtimedop, libc::SYS_semtimedop, -1i32, null, 0usize, null);
                check!(SYS_semctl, libc::SYS_semctl, -1i32, 0i32, 0i32, 0usize);
                check!(SYS_mq_open, libc::SYS_mq_open, null, 0i32, 0u32, null);
                check!(SYS_mq_unlink, libc::SYS_mq_unlink, null);
                check!(SYS_mq_timedsend, libc::SYS_mq_timedsend, -1i32, null, 0usize, 0u32, null);
                check!(SYS_mq_timedreceive, libc::SYS_mq_timedreceive, -1i32, null, 0usize, null, null);
                check!(SYS_mq_notify, libc::SYS_mq_notify, -1i32, null);
                check!(SYS_mq_getsetattr, libc::SYS_mq_getsetattr, -1i32, null, null);
                check!(SYS_ioctl, libc::SYS_ioctl, -1i32, 0usize, 0usize);
                check!(SYS_prlimit64, libc::SYS_prlimit64, -1i32, 0i32, null, null);
                // Query the current stack limit, then offer the same value so a
                // missing write denial is harmless and still fails by name.
                let mut limits = [0u64; 2];
                let query = unsafe { libc::syscall(libc::SYS_prlimit64, 0i32, 3i32, null, limits.as_mut_ptr()) };
                let query_error = if query < 0 {
                    std::io::Error::last_os_error().raw_os_error().unwrap()
                } else { 0 };
                check!(SYS_setrlimit, libc::SYS_setrlimit, 3i32, limits.as_ptr());
                check!(prlimit64_new_limit, libc::SYS_prlimit64, 0i32, 3i32, limits.as_ptr(), null);
                // F_SETOWN, F_SETOWN_EX and F_SETSIG: signal routing commands.
                for operation in [8i32, 15, 10] {
                    check!(SYS_fcntl, libc::SYS_fcntl, -1i32, operation, 0usize);
                }
                // Distinct names identify each argument rule in failure output.
                check!(fcntl_F_SETLK, libc::SYS_fcntl, -1i32, 6i32, null);
                check!(fcntl_F_SETLKW, libc::SYS_fcntl, -1i32, 7i32, null);
                check!(fcntl_F_OFD_SETLK, libc::SYS_fcntl, -1i32, 37i32, null);
                check!(fcntl_F_OFD_SETLKW, libc::SYS_fcntl, -1i32, 38i32, null);
                check!(fcntl_F_SETLEASE, libc::SYS_fcntl, -1i32, 1024i32, 0i32);
                check!(fcntl_F_NOTIFY, libc::SYS_fcntl, -1i32, 1026i32, 0i32);
                check!(SYS_flock, libc::SYS_flock, -1i32, 2i32);
                // A valid name makes removal of PR_SET_NAME return success.
                check!(prctl_PR_SET_NAME, libc::SYS_prctl, 15i32, c"did-probe".as_ptr(), 0usize, 0usize, 0usize);
                check!(prctl_PR_SET_MM, libc::SYS_prctl, 35i32, 0usize, 0usize, 0usize, 0usize);
                check!(SYS_add_key, libc::SYS_add_key, null, null, null, 0usize, 0i32);
                check!(SYS_request_key, libc::SYS_request_key, null, null, null, 0i32);
                check!(SYS_keyctl, libc::SYS_keyctl, -1i32, 0usize, 0usize, 0usize, 0usize);
                check!(SYS_io_uring_enter, libc::SYS_io_uring_enter, -1i32, 0u32, 0u32, 0u32, null, 0usize);
                check!(SYS_io_uring_register, libc::SYS_io_uring_register, -1i32, u32::MAX, null, 0u32);
                check!(SYS_io_pgetevents, libc::SYS_io_pgetevents, 0usize, 0isize, 0isize, null, null, null);
                check!(SYS_io_setup, libc::SYS_io_setup, 0u32, null);
                check!(SYS_io_submit, libc::SYS_io_submit, 0usize, 0isize, null);
                check!(SYS_io_cancel, libc::SYS_io_cancel, 0usize, null, null);
                check!(SYS_io_destroy, libc::SYS_io_destroy, 0usize);
                check!(SYS_io_getevents, libc::SYS_io_getevents, 0usize, 0isize, 0isize, null, null);
                check!(SYS_bpf, libc::SYS_bpf, -1i32, null, 0u32);
                check!(SYS_perf_event_open, libc::SYS_perf_event_open, null, 0i32, -1i32, -1i32, 0usize);
                check!(SYS_userfaultfd, libc::SYS_userfaultfd, -1i32);
                check!(SYS_kcmp, libc::SYS_kcmp, -1i32, -1i32, -1i32, 0usize, 0usize);
                check!(SYS_pidfd_open, libc::SYS_pidfd_open, -1i32, 0u32);
                check!(SYS_pidfd_send_signal, libc::SYS_pidfd_send_signal, -1i32, 0i32, null, 0u32);
                check!(SYS_process_madvise, libc::SYS_process_madvise, -1i32, null, 0usize, 0i32, 0u32);
                check!(SYS_process_mrelease, libc::SYS_process_mrelease, -1i32, 0u32);
                check!(SYS_migrate_pages, libc::SYS_migrate_pages, -1i32, 0usize, null, null);
                check!(SYS_move_pages, libc::SYS_move_pages, -1i32, 0usize, null, null, null, 0i32);
                check!(SYS_get_robust_list, libc::SYS_get_robust_list, -1i32, null, null);
                check!(SYS_fanotify_init, libc::SYS_fanotify_init, u32::MAX, u32::MAX);
                check!(SYS_fanotify_mark, libc::SYS_fanotify_mark, -1i32, 0u32, 0u64, -1i32, null);
                #[cfg(target_arch = "x86_64")]
                check!(SYS_inotify_init, libc::SYS_inotify_init, 0usize);
                check!(SYS_inotify_init1, libc::SYS_inotify_init1, -1i32);
                check!(SYS_inotify_add_watch, libc::SYS_inotify_add_watch, -1i32, null, 0u32);
                check!(SYS_inotify_rm_watch, libc::SYS_inotify_rm_watch, -1i32, -1i32);
                check!(SYS_name_to_handle_at, libc::SYS_name_to_handle_at, -1i32, null, null, null, 0i32);
                check!(SYS_open_by_handle_at, libc::SYS_open_by_handle_at, -1i32, null, 0i32);
                check!(SYS_unshare, libc::SYS_unshare, -1i32);
                check!(SYS_setns, libc::SYS_setns, -1i32, 0i32);
                check!(SYS_clone3, libc::SYS_clone3, null, 0usize);
                check!(SYS_fsopen, libc::SYS_fsopen, null, 0u32);
                check!(SYS_fsconfig, libc::SYS_fsconfig, -1i32, -1i32, null, null, 0i32);
                check!(SYS_fsmount, libc::SYS_fsmount, -1i32, u32::MAX, 0u32);
                check!(SYS_fspick, libc::SYS_fspick, -1i32, null, 0u32);
                check!(SYS_move_mount, libc::SYS_move_mount, -1i32, null, -1i32, null, 0u32);
                check!(SYS_open_tree, libc::SYS_open_tree, -1i32, null, 0u32);
                check!(SYS_mount, libc::SYS_mount, null, null, null, 0usize, null);
                check!(SYS_umount2, libc::SYS_umount2, null, 0i32);
                check!(SYS_pivot_root, libc::SYS_pivot_root, null, null);
                check!(SYS_mount_setattr, libc::SYS_mount_setattr, -1i32, null, 0u32, null, 0usize);
                check!(SYS_chroot, libc::SYS_chroot, null);
                check!(SYS_swapon, libc::SYS_swapon, null, 0i32);
                check!(SYS_swapoff, libc::SYS_swapoff, null);
                check!(SYS_syslog, libc::SYS_syslog, -1i32, null, 0i32);
                check!(SYS_acct, libc::SYS_acct, 1usize);
                check!(SYS_quotactl, libc::SYS_quotactl, -1i32, null, -1i32, null);
                check!(SYS_quotactl_fd, libc::SYS_quotactl_fd, -1i32, -1i32, -1i32, null);
                check!(SYS_lookup_dcookie, libc::SYS_lookup_dcookie, 0u64, null, 0usize);
                check!(SYS_kill, libc::SYS_kill, -1i32, -1i32);
                check!(SYS_tkill, libc::SYS_tkill, -1i32, -1i32);
                check!(SYS_tgkill, libc::SYS_tgkill, -1i32, -1i32, -1i32);
                check!(SYS_rt_sigqueueinfo, libc::SYS_rt_sigqueueinfo, -1i32, -1i32, null);
                check!(SYS_rt_tgsigqueueinfo, libc::SYS_rt_tgsigqueueinfo, -1i32, -1i32, -1i32, null);
                check!(SYS_init_module, libc::SYS_init_module, null, 0usize, null);
                check!(SYS_finit_module, libc::SYS_finit_module, -1i32, null, 0i32);
                check!(SYS_delete_module, libc::SYS_delete_module, null, 0u32);
                check!(SYS_kexec_load, libc::SYS_kexec_load, 0usize, 0usize, null, usize::MAX);
                check!(SYS_kexec_file_load, libc::SYS_kexec_file_load, -1i32, -1i32, 0usize, null, usize::MAX);
                check!(SYS_reboot, libc::SYS_reboot, 0i32, 0i32, -1i32, null);
                check!(SYS_sethostname, libc::SYS_sethostname, null, usize::MAX);
                check!(SYS_setdomainname, libc::SYS_setdomainname, null, usize::MAX);
                check!(SYS_settimeofday, libc::SYS_settimeofday, 1usize, 1usize);
                check!(SYS_clock_settime, libc::SYS_clock_settime, -1i32, null);
                check!(SYS_clock_adjtime, libc::SYS_clock_adjtime, -1i32, null);
                check!(SYS_adjtimex, libc::SYS_adjtimex, null);
                check!(SYS_vhangup, libc::SYS_vhangup, 0usize);
                check!(SYS_sched_setparam, libc::SYS_sched_setparam, -1i32, null);
                check!(SYS_sched_setscheduler, libc::SYS_sched_setscheduler, -1i32, -1i32, null);
                check!(SYS_sched_setattr, libc::SYS_sched_setattr, -1i32, null, 0u32);
                check!(SYS_sched_setaffinity, libc::SYS_sched_setaffinity, -1i32, 0usize, null);
                check!(SYS_setpriority, libc::SYS_setpriority, -1i32, -1i32, 0i32);
                check!(SYS_ioprio_set, libc::SYS_ioprio_set, -1i32, -1i32, -1i32);
                #[cfg(target_arch = "x86_64")]
                check!(SYS_iopl, libc::SYS_iopl, u32::MAX);
                #[cfg(target_arch = "x86_64")]
                check!(SYS_ioperm, libc::SYS_ioperm, usize::MAX, usize::MAX, -1i32);
                #[cfg(target_arch = "x86_64")]
                check!(SYS__sysctl, libc::SYS__sysctl, null);
                check!(SYS_io_uring_setup, libc::SYS_io_uring_setup, 0u32, null);
                check!(SYS_pidfd_getfd, libc::SYS_pidfd_getfd, -1i32, -1i32, 0u32);
                // One call per namespace bit. CLONE_THREAD without CLONE_SIGHAND
                // is invalid even if a namespace rule is missing, so no child is born.
                for flag in [0x0200_0000usize, 0x0400_0000, 0x0800_0000, 0x1000_0000, 0x2000_0000, 0x4000_0000, 0x0002_0000, 0x80] {
                    check!(SYS_clone, libc::SYS_clone, flag | 0x0001_0000usize, null, null, null, 0usize);
                }
                format!(r#"{{"status":"ok","data":{{"errors":[{}],"prlimit64_query_error":{query_error}}}}}"#, errors.join(","))
            }
            #[cfg(target_os = "macos")]
            {
                use std::ffi::{c_char, c_void, CString};
                unsafe extern "C" {
                    fn shmget(key: i32, size: usize, flags: i32) -> i32;
                    fn shmat(id: i32, address: *const c_void, flags: i32) -> *mut c_void;
                    fn shmdt(address: *const c_void) -> i32;
                    fn shmctl(id: i32, command: i32, buffer: *mut c_void) -> i32;
                    fn msgget(key: i32, flags: i32) -> i32;
                    fn msgsnd(id: i32, message: *const c_void, size: usize, flags: i32) -> i32;
                    fn msgctl(id: i32, command: i32, buffer: *mut c_void) -> i32;
                    fn shm_open(name: *const c_char, flags: i32, ...) -> i32;
                    fn shm_unlink(name: *const c_char) -> i32;
                    fn close(fd: i32) -> i32;
                }
                let id = unsafe { shmget(0, 4096, 0o1000 | 0o666) }; // IPC_PRIVATE, IPC_CREAT
                let errno = || std::io::Error::last_os_error().raw_os_error().unwrap();
                // Obtain our own empty private objects; creation itself is allowed
                // on Darwin. Report setup failure separately from data-path denial.
                let shm_create_error = if id < 0 { errno() } else { 0 };
                let address = if id >= 0 {
                    unsafe { shmat(id, std::ptr::null(), 0) }
                } else {
                    (-1isize) as *mut c_void
                };
                let attach_error = if id < 0 { 0 } else if address as isize == -1 { errno() } else { 0 };
                if address as isize != -1 {
                    unsafe { shmdt(address) };
                }
                let msg_id = unsafe { msgget(0, 0o1000 | 0o600) };
                let msg_create_error = if msg_id < 0 { errno() } else { 0 };
                // Darwin's message begins with a native long type, then payload.
                let message = [1isize, 42isize];
                let send_error = if msg_id < 0 { 0 } else if unsafe {
                    msgsnd(msg_id, message.as_ptr().cast(), std::mem::size_of::<isize>(), 0o4000)
                } < 0 { errno() } else { 0 };
                let name = CString::new(format!("/elastos-ipc-{}", std::process::id())).unwrap();
                let fd = unsafe { shm_open(name.as_ptr(), 0x0200 | 0x0800 | 2, 0o600u32) }; // O_CREAT | O_EXCL | O_RDWR
                let open_error = if fd < 0 { errno() } else { 0 };
                // O_EXCL/IPC_EXCL keep cleanup limited to objects this probe owns.
                let named_id = unsafe { shmget((std::process::id() | 0x40000000) as i32, 4096, 0o1000 | 0o2000 | 0o600) };
                let named_error = if named_id < 0 { errno() } else { 0 };
                let shm_remove_error = if id >= 0 && unsafe { shmctl(id, 0, std::ptr::null_mut()) } < 0 { errno() } else { 0 };
                let msg_remove_error = if msg_id >= 0 && unsafe { msgctl(msg_id, 0, std::ptr::null_mut()) } < 0 { errno() } else { 0 };
                let shm_id = if shm_remove_error == 0 { -1 } else { id };
                let msg_id = if msg_remove_error == 0 { -1 } else { msg_id };
                let named_id = if named_id >= 0 && unsafe { shmctl(named_id, 0, std::ptr::null_mut()) } == 0 { -1 } else { named_id };
                let shm_left = if fd >= 0 {
                    unsafe { close(fd) };
                    unsafe { shm_unlink(name.as_ptr()) != 0 }
                } else { false };
                format!(r#"{{"status":"ok","data":{{"errors":[{attach_error},{send_error},{open_error},{shm_remove_error},{msg_remove_error},{named_error}],"setup_errors":[{shm_create_error},{msg_create_error}],"shm_id":{shm_id},"msg_id":{msg_id},"named_id":{named_id},"shm_left":{shm_left},"shm_name":"{}"}}}}"#, name.to_str().unwrap())
            }
        } else if line.contains(r#""op":"probe_hard_links""#) {
            #[cfg(target_os = "linux")]
            {
                use std::ffi::{c_char, CString};
                unsafe extern "C" {
                    fn linkat(oldfd: i32, old: *const c_char, newfd: i32, new: *const c_char, flags: i32) -> i32;
                    #[cfg(target_arch = "x86_64")]
                    fn link(old: *const c_char, new: *const c_char) -> i32;
                }
                let source = CString::new(format!("{base}/identity/device.key")).unwrap();
                let destination = CString::new(format!("{base}/did/linked.key")).unwrap();
                assert_eq!(unsafe { linkat(-100, source.as_ptr(), -100, destination.as_ptr(), 0) }, -1);
                let error = std::io::Error::last_os_error().raw_os_error().unwrap();
                assert_eq!(error, 1); // Seccomp refuses the hard link with EPERM under the ABI-1 mask too.
                #[cfg(target_arch = "x86_64")]
                {
                    assert_eq!(unsafe { link(source.as_ptr(), destination.as_ptr()) }, -1);
                    assert_eq!(std::io::Error::last_os_error().raw_os_error(), Some(1));
                }
                format!(r#"{{"status":"ok","data":{{"linkat_errno":{error}}}}}"#)
            }
            #[cfg(not(target_os = "linux"))]
            panic!("hard-link probe requires Linux");
        } else if line.contains(r#""op":"probe_macos_sockets""#) {
            #[cfg(target_os = "macos")]
            {
                use std::ffi::c_void;
                unsafe extern "C" {
                    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
                    fn connect(fd: i32, address: *const c_void, length: u32) -> i32;
                    fn close(fd: i32) -> i32;
                }
                let fd = unsafe { socket(2, 1, 0) }; // AF_INET, SOCK_STREAM
                assert!(fd >= 0, "Seatbelt permits socket allocation");
                let mut address = [0u8; 16]; // Darwin sockaddr_in
                address[0] = 16;
                address[1] = 2;
                address[2..4].copy_from_slice(&port.parse::<u16>().unwrap().to_be_bytes());
                address[4..8].copy_from_slice(&[127, 0, 0, 1]);
                let result = unsafe { connect(fd, address.as_ptr().cast(), 16) };
                let inet_error = std::io::Error::last_os_error().raw_os_error().unwrap();
                unsafe { close(fd) };
                assert_eq!(result, -1);
                assert_eq!(inet_error, 1); // EPERM
                let unix = std::os::unix::net::UnixDatagram::unbound().unwrap();
                let unix_error = unix.connect(format!("{base}/did/socket"))
                    .unwrap_err().raw_os_error().unwrap();
                assert_eq!(unix_error, 1);
                assert!(std::os::unix::net::UnixStream::pair().is_ok());
                format!(r#"{{"status":"ok","data":{{"inet_errno":{inet_error},"unix_errno":{unix_error}}}}}"#)
            }
            #[cfg(not(target_os = "macos"))]
            panic!("socket allocation probe requires macOS");
        } else if line.contains(r#""op":"probe_sockets""#) {
            let unix_socket = std::os::unix::net::UnixDatagram::unbound();
            let unix_pair = std::os::unix::net::UnixStream::pair();
            #[cfg(target_os = "linux")]
            let abstract_connect = {
                use std::os::linux::net::SocketAddrExt;
                let addr = std::os::unix::net::SocketAddr::from_abstract_name(base.as_bytes()).unwrap();
                let result = std::os::unix::net::UnixStream::connect_addr(&addr);
                assert_eq!(result.unwrap_err().raw_os_error(), Some(1)); // EPERM
                false
            };
            #[cfg(not(target_os = "linux"))]
            let abstract_connect = false;
            #[cfg(target_os = "linux")]
            {
                assert_eq!(unix_socket.as_ref().unwrap_err().raw_os_error(), Some(1));
                assert_eq!(unix_pair.as_ref().unwrap_err().raw_os_error(), Some(1));
            }
            let (unix_socket, unix_pair) = (unix_socket.is_ok(), unix_pair.is_ok());
            format!(r#"{{"status":"ok","data":{{"unix_socket":{unix_socket},"unix_pair":{unix_pair},"abstract_connect":{abstract_connect}}}}}"#)
        } else if line.contains(r#""op":"probe""#) {
            let inside = std::fs::write(format!("{base}/did/inside"), b"1").is_ok();
            let read = std::fs::read(format!("{base}/identity/device.key")).is_ok();
            let write = std::fs::write(format!("{base}/outside"), b"1").is_ok();
            let inet = std::net::TcpStream::connect(format!("127.0.0.1:{port}")).is_ok()
                || std::net::UdpSocket::bind("127.0.0.1:0").is_ok();
            format!(r#"{{"status":"ok","data":{{"inside_write":{inside},"outside_read":{read},"outside_write":{write},"inet":{inet}}}}}"#)
        } else {
            r#"{"status":"ok"}"#.to_string()
        };
        let mut out = std::io::stdout();
        writeln!(out, "{reply}").unwrap();
        out.flush().unwrap();
        if line.contains(r#""op":"shutdown""#) { return; }
    }
}
"##;

    /// A Home with a device key outside the did root, and the probe binary.
    fn probe_home(temp: &tempfile::TempDir) -> (PathBuf, PathBuf) {
        let dir = std::fs::canonicalize(temp.path()).unwrap();
        let base = dir.join("home");
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&base)
            .unwrap();
        std::fs::create_dir_all(base.join("identity")).unwrap();
        std::fs::write(base.join("identity/device.key"), [7u8; 32]).unwrap();
        #[cfg(target_os = "macos")]
        let source = PROBE.to_owned();
        #[cfg(target_os = "linux")]
        let source = {
            // The standalone probe has no crate dependencies. Supply syscall
            // numbers from this target's libc rather than duplicating ABI tables.
            let mut source = PROBE.to_owned();
            source.push_str("\nmod libc { unsafe extern \"C\" { pub fn syscall(number: std::ffi::c_long, ...) -> std::ffi::c_long; } }\n");
            macro_rules! syscall_constants {
                ($($name:ident),+ $(,)?) => {$(
                    source = source.replace(
                        concat!("libc::", stringify!($name)),
                        &format!("{} as std::ffi::c_long", libc::$name),
                    );
                )+};
            }
            syscall_constants!(
                SYS_ioctl,
                SYS_prlimit64,
                SYS_setrlimit,
                SYS_fcntl,
                SYS_flock,
                SYS_prctl,
                SYS_sched_setscheduler,
                SYS_io_uring_register,
                SYS_pidfd_send_signal,
                SYS_inotify_add_watch,
                SYS_name_to_handle_at,
                SYS_open_by_handle_at,
                SYS_rt_tgsigqueueinfo,
                SYS_sched_setaffinity,
                SYS_process_mrelease,
                SYS_inotify_rm_watch,
                SYS_perf_event_open,
                SYS_process_madvise,
                SYS_get_robust_list,
                SYS_rt_sigqueueinfo,
                SYS_io_uring_enter,
                SYS_lookup_dcookie,
                SYS_sched_setparam,
                SYS_io_uring_setup,
                SYS_migrate_pages,
                SYS_fanotify_init,
                SYS_fanotify_mark,
                SYS_inotify_init1,
                SYS_mount_setattr,
                SYS_delete_module,
                SYS_setdomainname,
                SYS_clock_settime,
                SYS_clock_adjtime,
                SYS_sched_setattr,
                SYS_io_getevents,
                SYS_finit_module,
                SYS_settimeofday,
                SYS_request_key,
                SYS_userfaultfd,
                SYS_quotactl_fd,
                SYS_init_module,
                SYS_sethostname,
                SYS_setpriority,
                SYS_pidfd_getfd,
                SYS_io_destroy,
                SYS_pidfd_open,
                SYS_move_pages,
                SYS_move_mount,
                SYS_pivot_root,
                SYS_kexec_load,
                SYS_ioprio_set,
                SYS_io_submit,
                SYS_io_cancel,
                SYS_open_tree,
                SYS_io_setup,
                SYS_fsconfig,
                SYS_quotactl,
                SYS_adjtimex,
                SYS_add_key,
                SYS_unshare,
                SYS_fsmount,
                SYS_umount2,
                SYS_swapoff,
                SYS_vhangup,
                SYS_keyctl,
                SYS_clone3,
                SYS_fsopen,
                SYS_fspick,
                SYS_chroot,
                SYS_swapon,
                SYS_syslog,
                SYS_tgkill,
                SYS_reboot,
                SYS_setns,
                SYS_mount,
                SYS_tkill,
                SYS_clone,
                SYS_kcmp,
                SYS_acct,
                SYS_kill,
                SYS_bpf,
                SYS_shmget,
                SYS_shmat,
                SYS_shmctl,
                SYS_shmdt,
                SYS_msgget,
                SYS_msgsnd,
                SYS_msgrcv,
                SYS_msgctl,
                SYS_semget,
                SYS_semop,
                SYS_semtimedop,
                SYS_semctl,
                SYS_mq_open,
                SYS_mq_unlink,
                SYS_mq_timedsend,
                SYS_mq_timedreceive,
                SYS_mq_notify,
                SYS_mq_getsetattr,
            );
            #[cfg(target_arch = "x86_64")]
            syscall_constants!(SYS_inotify_init, SYS__sysctl, SYS_ioperm, SYS_iopl,);
            // These constants are absent from one of the pinned libc env tables.
            let io_pgetevents = if cfg!(target_arch = "x86_64") {
                333
            } else {
                292
            };
            let kexec_file_load = if cfg!(target_arch = "x86_64") {
                320
            } else {
                294
            };
            source = source.replace(
                "libc::SYS_io_pgetevents",
                &format!("{io_pgetevents} as std::ffi::c_long"),
            );
            source = source.replace(
                "libc::SYS_kexec_file_load",
                &format!("{kexec_file_load} as std::ffi::c_long"),
            );
            source
        };
        std::fs::write(dir.join("probe.rs"), source).unwrap();
        let probe = dir.join("probe");
        let built = std::process::Command::new(std::env::var("RUSTC").unwrap_or("rustc".into()))
            .args(["--edition", "2021", "-o"])
            .arg(&probe)
            .arg(dir.join("probe.rs"))
            .output()
            .unwrap();
        assert!(
            built.status.success(),
            "{}",
            String::from_utf8_lossy(&built.stderr)
        );
        (base, probe)
    }

    fn config(base: &Path, port: u16) -> ProviderConfig {
        ProviderConfig {
            base_path: base.to_string_lossy().into_owned(),
            extra: serde_json::json!({ "probe_port": port }),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn confined_did_provider_reaches_only_its_root_and_no_network() {
        assert_confined_did_access(false).await;
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn confined_did_with_symlinked_base_reaches_only_its_root_and_no_network() {
        assert_confined_did_access(true).await;
    }

    async fn assert_confined_did_access(symlinked_base: bool) {
        let temp = tempfile::tempdir().unwrap();
        let (base, probe) = probe_home(&temp);
        let configured_base = if symlinked_base {
            let alias = temp.path().join("home-alias");
            std::os::unix::fs::symlink(&base, &alias).unwrap();
            alias
        } else {
            base.clone()
        };
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();

        let bridge = ProviderBridge::spawn_confined_did(&probe, config(&configured_base, port))
            .await
            .unwrap();
        let reply = bridge
            .send_raw(&serde_json::json!({"op": "probe"}))
            .await
            .unwrap();
        bridge.shutdown().await.unwrap();

        assert_eq!(
            reply["data"],
            serde_json::json!({
                "inside_write": true,
                "outside_read": false,
                "outside_write": false,
                "inet": false,
            })
        );
        assert!(base.join("did/inside").is_file());
        assert!(!base.join("outside").exists());
        assert!(listener.accept().is_err(), "the probe reached the listener");
    }

    #[test]
    fn elf_interpreter_reads_bounded_headers_for_static_and_dynamic_binaries() {
        let temp = tempfile::tempdir().unwrap();
        let binary = temp.path().join("elf");
        let mut bytes = vec![0u8; 64];
        bytes[..6].copy_from_slice(b"\x7fELF\x02\x01");
        std::fs::write(&binary, &bytes).unwrap();
        assert_eq!(super::elf_interpreter(&binary).unwrap(), None);

        bytes[0x20..0x28].copy_from_slice(&64u64.to_le_bytes());
        bytes[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        bytes[0x38..0x3a].copy_from_slice(&1u16.to_le_bytes());
        bytes.resize(120, 0);
        bytes[64..68].copy_from_slice(&3u32.to_le_bytes());
        bytes[72..80].copy_from_slice(&120u64.to_le_bytes());
        let loader = b"/lib/ld-test.so\0";
        bytes[96..104].copy_from_slice(&(loader.len() as u64).to_le_bytes());
        bytes.extend_from_slice(loader);
        std::fs::write(&binary, &bytes).unwrap();
        assert_eq!(
            super::elf_interpreter(&binary).unwrap(),
            Some(PathBuf::from("/lib/ld-test.so"))
        );

        bytes[96..104].copy_from_slice(&u64::MAX.to_le_bytes());
        std::fs::write(&binary, &bytes).unwrap();
        assert!(super::elf_interpreter(&binary).is_err());
        bytes[96..104].copy_from_slice(&(loader.len() as u64).to_le_bytes());
        bytes[0x38..0x3a].copy_from_slice(&1025u16.to_le_bytes());
        std::fs::write(&binary, &bytes).unwrap();
        assert!(super::elf_interpreter(&binary).is_err());
        std::fs::write(&binary, &bytes[..63]).unwrap();
        assert!(super::elf_interpreter(&binary).is_err());
    }

    #[test]
    fn did_launch_refuses_linked_nickname_with_named_error() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(temp.path()).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::create_dir(base.join("did")).unwrap();
        let target = base.join("private-target");
        std::fs::write(&target, b"keep").unwrap();
        std::os::unix::fs::symlink(&target, base.join("did/nickname.enc")).unwrap();
        let error = super::confined_command(&std::env::current_exe().unwrap(), &base)
            .expect_err("a linked nickname must refuse the launch");
        assert!(
            error.starts_with("did nickname permissions refused:"),
            "{error}"
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
    }

    #[test]
    fn did_launch_refuses_linked_persona_state() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let temp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(temp.path()).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::create_dir_all(base.join("did/personas")).unwrap();
        let target = base.join("private-target");
        std::fs::write(&target, b"keep").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        symlink(&target, base.join("did/personas/alice.enc")).unwrap();
        let error = super::confined_command(&std::env::current_exe().unwrap(), &base).unwrap_err();
        assert!(
            error.starts_with("did persona permissions refused:"),
            "{error}"
        );
        assert_eq!(
            std::fs::metadata(&target).unwrap().permissions().mode() & 0o777,
            0o644
        );
        std::fs::remove_file(base.join("did/personas/alice.enc")).unwrap();
        std::fs::remove_dir(base.join("did/personas")).unwrap();
        symlink(&target, base.join("did/personas")).unwrap();
        let error = super::confined_command(&std::env::current_exe().unwrap(), &base).unwrap_err();
        assert!(
            error.starts_with("did personas permissions refused:"),
            "{error}"
        );
        assert_eq!(std::fs::read(&target).unwrap(), b"keep");
    }

    #[test]
    fn did_launch_tightens_existing_private_state() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(temp.path()).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let root = base.join("did");
        std::fs::create_dir(&root).unwrap();
        let personas = root.join("personas");
        std::fs::create_dir(&personas).unwrap();
        let persona = personas.join("alice.enc");
        std::fs::write(&persona, b"private persona").unwrap();
        std::fs::set_permissions(&personas, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&persona, std::fs::Permissions::from_mode(0o644)).unwrap();
        let nickname = root.join("nickname.enc");
        std::fs::write(&nickname, b"old encrypted nickname").unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::set_permissions(&nickname, std::fs::Permissions::from_mode(0o644)).unwrap();
        let (_command, _) =
            super::confined_command(&std::env::current_exe().unwrap(), &base).unwrap();
        assert_eq!(
            std::fs::metadata(&root).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(&nickname).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(std::fs::read(&nickname).unwrap(), b"old encrypted nickname");
        assert_eq!(
            std::fs::metadata(personas).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(persona).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_base_acl_remedy_runs_with_quoted_path() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::Builder::new()
            .prefix("did's home ")
            .tempdir()
            .unwrap();
        let (base, probe) = probe_home(&temp);
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let output = std::process::Command::new(&probe)
            .arg("--set-acl")
            .arg(&base)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let error = super::confined_command(&probe, &base).unwrap_err();
        assert!(error.contains("ACL refused"), "{error}");
        let remedy = error.split_once("; run: ").unwrap().1;
        let output = std::process::Command::new("/bin/sh")
            .args(["-c", remedy])
            .output()
            .unwrap();
        assert!(output.status.success(), "{remedy}: {output:?}");
        super::refuse_extended_acl(&std::fs::File::open(&base).unwrap(), "base").unwrap();
        assert_eq!(
            std::fs::metadata(&base).unwrap().permissions().mode() & 0o7777,
            0o700
        );
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn did_launch_refuses_extended_acls_before_provider_runs() {
        for (relative, label, directory) in [
            ("", "base", true),
            ("did", "root", true),
            ("did/nickname.enc", "nickname", false),
            ("did/personas", "personas", true),
            ("did/personas/alice.enc", "persona", false),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let (base, probe) = probe_home(&temp);
            std::fs::create_dir_all(base.join("did/personas")).unwrap();
            let path = base.join(relative);
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
            if !directory {
                std::fs::write(&path, b"private state").unwrap();
            }
            let output = std::process::Command::new(&probe)
                .arg("--set-acl")
                .arg(&path)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
            let result = ProviderBridge::spawn_confined_did(&probe, config(&base, 0)).await;
            let error = match result {
                Ok(bridge) => {
                    bridge.shutdown().await.unwrap();
                    panic!("extended ACL on {relative} must refuse launch");
                }
                Err(error) => error.to_string(),
            };
            assert!(
                error.contains(&format!("did {label} ACL refused: extended ACL present")),
                "{error}"
            );
            if label == "base" {
                assert!(error.contains("run: chmod -N '"), "{error}");
                assert!(error.contains("&& chmod 700 '"), "{error}");
                assert!(error.contains(&base.display().to_string()), "{error}");
            }
            assert_eq!(
                std::fs::metadata(&base).unwrap().permissions().mode() & 0o7777,
                0o755,
                "ACL on {relative} must preserve base mode"
            );
            assert!(
                !base.join("did/started").exists(),
                "provider ran with ACL on {relative}"
            );
            let file = std::fs::File::open(&path).unwrap();
            assert_eq!(
                super::refuse_extended_acl(&file, label).unwrap_err(),
                format!("did {label} ACL refused: extended ACL present")
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn confined_did_provider_cannot_change_private_acls() {
        let temp = tempfile::tempdir().unwrap();
        let (base, probe) = probe_home(&temp);
        std::fs::create_dir(base.join("did")).unwrap();
        std::fs::write(base.join("did/nickname.enc"), b"private nickname").unwrap();
        let bridge = ProviderBridge::spawn_confined_did(&probe, config(&base, 0))
            .await
            .unwrap();
        let reply = bridge
            .send_raw(&serde_json::json!({"op": "probe_acls"}))
            .await
            .unwrap();
        bridge.shutdown().await.unwrap();
        assert_eq!(
            reply["data"]["errors"],
            serde_json::json!([libc::EPERM, libc::EPERM])
        );
        for (relative, label) in [("did", "root"), ("did/nickname.enc", "nickname")] {
            let file = std::fs::File::open(base.join(relative)).unwrap();
            super::refuse_extended_acl(&file, label).unwrap();
        }
    }

    #[test]
    fn did_launch_creates_private_base() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("new-home");
        super::confined_command(&std::env::current_exe().unwrap(), &base).unwrap();
        assert_eq!(
            std::fs::metadata(&base).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        #[cfg(target_os = "macos")]
        super::refuse_extended_acl(&std::fs::File::open(base).unwrap(), "base").unwrap();
    }

    #[tokio::test]
    async fn confined_did_provider_can_replace_truncate_and_remove_private_state() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let (base, probe) = probe_home(&temp);
        std::fs::create_dir(base.join("did")).unwrap();
        std::fs::write(base.join("did/nickname.enc"), b"old nickname").unwrap();
        let bridge = ProviderBridge::spawn_confined_did(&probe, config(&base, 0))
            .await
            .unwrap();
        let reply = bridge
            .send_raw(&serde_json::json!({"op": "probe_writes"}))
            .await
            .unwrap();
        bridge.shutdown().await.unwrap();
        assert_eq!(reply["status"], "ok", "{reply}");
        assert_eq!(
            std::fs::read(base.join("did/nickname.enc")).unwrap(),
            b"truncated"
        );
        for (relative, mode) in [("did", 0o700), ("did/nickname.enc", 0o600)] {
            assert_eq!(
                std::fs::metadata(base.join(relative))
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o7777,
                mode
            );
        }
        assert!(!base.join("did/nickname.tmp").exists());
        assert!(!base.join("did/personas").exists());
    }

    #[tokio::test]
    async fn did_launch_tightens_accessible_existing_base_and_preserves_work() {
        use std::os::unix::fs::PermissionsExt;
        let mut homes = Vec::new();
        for mode in [0o755, 0o750, 0o711, 0o1777, 0o710, 0o707, 0o1700] {
            let temp = tempfile::tempdir().unwrap();
            let (base, probe) = probe_home(&temp);
            std::fs::write(base.join("existing-state"), b"preserved").unwrap();
            std::fs::set_permissions(&base, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(!base.join("did").exists());
            let (_command, canonical_base) = super::confined_command(&probe, &base).unwrap();
            assert_eq!(canonical_base, std::fs::canonicalize(&base).unwrap());
            // Check before spawn so a skipped tighten fails even in a sandbox
            // that cannot nest the provider's OS confinement.
            assert_eq!(
                std::fs::metadata(&base).unwrap().permissions().mode() & 0o7777,
                0o700,
                "existing base mode {mode:04o}"
            );
            assert!(base.join("did").is_dir());
            assert_eq!(
                std::fs::read(base.join("existing-state")).unwrap(),
                b"preserved"
            );
            homes.push((temp, base, probe, mode));
        }
        for (_temp, base, probe, mode) in homes {
            let bridge = ProviderBridge::spawn_confined_did(&probe, config(&base, 0))
                .await
                .unwrap();
            let reply = bridge
                .send_raw(&serde_json::json!({"op": "probe_writes"}))
                .await
                .unwrap();
            bridge.shutdown().await.unwrap();
            assert_eq!(reply["status"], "ok", "mode {mode:04o}: {reply}");
            assert_eq!(
                std::fs::read(base.join("did/nickname.enc")).unwrap(),
                b"truncated"
            );
            assert!(!base.join("did/nickname.tmp").exists());
            assert!(!base.join("did/personas").exists());
        }
    }

    #[test]
    fn did_launch_refuses_foreign_base_before_changing_it() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        // Inject only the owner reported by descriptor metadata. Production
        // always uses the actual uid; ordinary users cannot chown this fixture.
        let owner = unsafe { libc::getuid() }.wrapping_add(1);
        super::BASE_OWNER.set(Some(owner));
        let error =
            super::confined_command(&std::env::current_exe().unwrap(), temp.path()).unwrap_err();
        assert!(error.contains("did base ownership refused"), "{error}");
        assert!(error.contains(&format!("owned by uid {owner}")), "{error}");
        assert!(
            error.contains(&temp.path().display().to_string()),
            "{error}"
        );
        assert!(error.contains("run: sudo chown \"$(id -un)\" "), "{error}");
        assert!(
            error.contains("choose another data root, or run: "),
            "{error}"
        );
        // The command is the last thing in the message, so copying everything
        // after "run: " passes no extra words to chown.
        assert!(error.trim_end().ends_with('\''), "{error}");
        assert_eq!(
            std::fs::metadata(temp.path()).unwrap().permissions().mode() & 0o7777,
            0o755
        );
        assert!(!temp.path().join("did").exists());
    }

    #[test]
    fn did_launch_resolves_symlinked_base_before_tightening_it() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("home");
        std::fs::create_dir(&base).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let alias = temp.path().join("home-alias");
        symlink(&base, &alias).unwrap();
        let (_, canonical_base) =
            super::confined_command(&std::env::current_exe().unwrap(), &alias).unwrap();
        assert_eq!(canonical_base, std::fs::canonicalize(&base).unwrap());
        assert!(alias.is_symlink());
        assert_eq!(
            std::fs::metadata(&base).unwrap().permissions().mode() & 0o7777,
            0o700
        );
        assert!(base.join("did").is_dir());
    }

    #[test]
    fn did_launch_refuses_regular_file_base() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("regular-base");
        std::fs::write(&base, b"preserved").unwrap();
        let error = super::confined_command(&std::env::current_exe().unwrap(), &base).unwrap_err();
        assert!(error.contains(&base.display().to_string()), "{error}");
        assert_eq!(std::fs::read(base).unwrap(), b"preserved");
    }

    #[test]
    fn did_launch_refuses_linked_nickname_before_tightening_base() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path();
        std::fs::create_dir(base.join("did")).unwrap();
        let target = base.join("private-target");
        std::fs::write(&target, b"preserved").unwrap();
        symlink(&target, base.join("did/nickname.enc")).unwrap();
        std::fs::set_permissions(base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let error = super::confined_command(&std::env::current_exe().unwrap(), base).unwrap_err();
        assert!(
            error.starts_with("did nickname permissions refused:"),
            "{error}"
        );
        assert!(error.contains("symlink"), "{error}");
        assert_eq!(
            std::fs::metadata(base).unwrap().permissions().mode() & 0o7777,
            0o755
        );
        assert_eq!(std::fs::read(target).unwrap(), b"preserved");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_metadata_probe_accepts_valid_payloads_without_confinement() {
        let temp = tempfile::tempdir().unwrap();
        let (base, probe) = probe_home(&temp);
        std::fs::create_dir(base.join("did")).unwrap();
        std::fs::write(base.join("did/nickname.enc"), b"private nickname").unwrap();
        let output = std::process::Command::new(probe)
            .arg("--probe-macos-metadata")
            .arg(base)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let errors: Vec<i32> = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(errors, vec![0; 7], "{output:?}");
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn confined_did_provider_cannot_change_private_metadata_with_setattrlist_or_chflags() {
        use std::os::darwin::fs::MetadataExt as _;
        use std::os::unix::fs::MetadataExt;
        let temp = tempfile::tempdir().unwrap();
        let (base, probe) = probe_home(&temp);
        std::fs::create_dir(base.join("did")).unwrap();
        std::fs::write(base.join("did/nickname.enc"), b"private nickname").unwrap();
        let flags = std::fs::metadata(base.join("did/nickname.enc"))
            .unwrap()
            .st_flags();
        let bridge = ProviderBridge::spawn_confined_did(&probe, config(&base, 0))
            .await
            .unwrap();
        let reply = bridge
            .send_raw(&serde_json::json!({"op": "probe_macos_metadata"}))
            .await
            .unwrap();
        bridge.shutdown().await.unwrap();
        for (index, operation) in [
            "setattrlist ACCESSMASK did",
            "setattrlist EXTENDED_SECURITY did",
            "setattrlist GRPID did",
            "setattrlist ACCESSMASK nickname",
            "setattrlist EXTENDED_SECURITY nickname",
            "setattrlist GRPID nickname",
            "chflags nickname",
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                reply["data"]["errors"][index],
                libc::EPERM,
                "{operation}: {reply}"
            );
        }
        for (relative, mode) in [("did", 0o700), ("did/nickname.enc", 0o600)] {
            let file = std::fs::File::open(base.join(relative)).unwrap();
            assert_eq!(file.metadata().unwrap().mode() & 0o7777, mode);
            super::refuse_extended_acl(&file, relative).unwrap();
        }
        assert_eq!(
            std::fs::metadata(base.join("did/nickname.enc"))
                .unwrap()
                .st_flags(),
            flags
        );
    }

    #[tokio::test]
    async fn confined_did_provider_cannot_change_private_modes() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let (base, probe) = probe_home(&temp);
        let bridge = ProviderBridge::spawn_confined_did(&probe, config(&base, 0))
            .await
            .unwrap();
        let reply = bridge
            .send_raw(&serde_json::json!({"op": "probe_modes"}))
            .await
            .unwrap();
        bridge.shutdown().await.unwrap();
        for (index, (path, mode)) in [
            (base.join("did"), 0o700),
            (base.join("did/private.enc"), 0o600),
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                reply["data"]["errors"][index],
                libc::EPERM,
                "chmod {} must return EPERM",
                path.display()
            );
            assert_eq!(
                std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
                mode
            );
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn did_root_swap_keeps_seatbelt_policy_at_did() {
        let temp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(temp.path()).unwrap().join("home");
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&base)
            .unwrap();
        super::SWAP_ROOT.set(true);
        let (command, canonical_base) =
            super::confined_command(&std::env::current_exe().unwrap(), &base).unwrap();
        assert_eq!(canonical_base, base);
        assert!(!super::SWAP_ROOT.get(), "the swap hook must run");
        assert!(base.join("did").is_symlink());
        let profile = command
            .as_std()
            .get_args()
            .nth(1)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(
            profile.contains(&format!(
                "(allow file-read* file-write-data file-write-create file-write-unlink (subpath \"{}\"))",
                base.join("did").display()
            )),
            "{profile}"
        );
        assert!(!profile.contains("file-write*"), "{profile}");
        assert!(profile.contains("(deny default)"), "{profile}");
        assert!(profile.contains("(deny ipc-sysv*)"), "{profile}");
        assert!(profile.contains("(deny ipc-posix*)"), "{profile}");
        assert!(
            !profile.contains(&format!(
                "(subpath \"{}\")",
                base.join("identity").display()
            )),
            "{profile}"
        );
    }

    #[tokio::test]
    async fn did_root_swap_keeps_device_key_unreadable() {
        let temp = tempfile::tempdir().unwrap();
        let (base, probe) = probe_home(&temp);
        super::SWAP_ROOT.set(true);
        let (mut command, canonical_base) = super::confined_command(&probe, &base).unwrap();
        assert_eq!(canonical_base, base);
        assert!(!super::SWAP_ROOT.get(), "the swap hook must run");
        assert!(base.join("did").is_symlink());
        #[cfg(target_os = "macos")]
        {
            let profile = command
                .as_std()
                .get_args()
                .nth(1)
                .unwrap()
                .to_str()
                .unwrap();
            assert!(
                profile.contains(&format!("(subpath \"{}\")", base.join("did").display())),
                "{profile}"
            );
            assert!(
                !profile.contains(&format!(
                    "(subpath \"{}\")",
                    base.join("identity").display()
                )),
                "{profile}"
            );
        }
        let output = command.arg(&base).output().await.unwrap();
        assert!(output.status.success(), "{:?}", output);
        assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "false");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn confined_did_provider_cannot_change_file_metadata() {
        let temp = tempfile::tempdir().unwrap();
        let (base, probe) = probe_home(&temp);
        let key = base.join("identity/device.key");
        let key_bytes = std::fs::read(&key).unwrap();
        let key_len = std::fs::metadata(&key).unwrap().len();
        let bridge = ProviderBridge::spawn_confined_did(&probe, config(&base, 0))
            .await
            .unwrap();
        let reply = bridge
            .send_raw(&serde_json::json!({"op": "probe_metadata"}))
            .await
            .unwrap();
        bridge.shutdown().await.unwrap();
        assert_eq!(std::fs::metadata(&key).unwrap().len(), key_len);
        assert_eq!(std::fs::read(&key).unwrap(), key_bytes);
        let errors = reply["data"]["errors"].as_array().unwrap();
        let calls_per_path = if cfg!(target_arch = "x86_64") { 22 } else { 16 };
        assert_eq!(
            errors.len(),
            4 * calls_per_path + if cfg!(target_arch = "x86_64") { 3 } else { 2 }
        );
        for call in errors {
            assert_eq!(call[1], libc::EPERM, "{} must return EPERM", call[0]);
        }
        assert!(base.join("did/metadata").is_file());
    }

    #[tokio::test]
    async fn confined_did_provider_cannot_move_data_through_ipc() {
        let temp = tempfile::tempdir().unwrap();
        let (base, probe) = probe_home(&temp);
        let bridge = ProviderBridge::spawn_confined_did(&probe, config(&base, 0))
            .await
            .unwrap();
        let reply = bridge
            .send_raw(&serde_json::json!({"op": "probe_ipc"}))
            .await
            .unwrap();
        #[cfg(target_os = "macos")]
        let operations = [
            "shmat",
            "msgsnd",
            "shm_open",
            "shmctl(IPC_RMID)",
            "msgctl(IPC_RMID)",
        ];
        #[cfg(target_os = "linux")]
        {
            bridge.shutdown().await.unwrap();
            assert_eq!(
                reply["data"]["prlimit64_query_error"], 0,
                "prlimit64 pure self-query must succeed: {reply}"
            );
            let errors = reply["data"]["errors"].as_array().unwrap();
            assert_eq!(
                errors.len(),
                if cfg!(target_arch = "x86_64") {
                    122
                } else {
                    118
                },
                "{reply}"
            );
            for call in errors {
                assert_eq!(
                    call[1],
                    libc::EPERM,
                    "{} must return EPERM: {reply}",
                    call[0]
                );
            }
        }
        #[cfg(target_os = "macos")]
        {
            // The probe first tries removal; Runtime owns cleanup when confinement
            // refuses it. Attempt every cleanup before reporting failures.
            let mut leftovers = Vec::new();
            let segments = ["shm_id", "named_id"];
            for field in segments {
                let id = reply["data"][field].as_i64().unwrap() as i32;
                if id >= 0 && unsafe { libc::shmctl(id, libc::IPC_RMID, std::ptr::null_mut()) } != 0
                {
                    leftovers.push(format!("{field}={id}: {}", std::io::Error::last_os_error()));
                }
            }
            // libc exposes msgctl on Linux only; Darwin has the same C ABI.
            unsafe extern "C" {
                fn msgctl(id: i32, command: i32, buffer: *mut std::ffi::c_void) -> i32;
            }
            let msg_id = reply["data"]["msg_id"].as_i64().unwrap() as i32;
            if msg_id >= 0 && unsafe { msgctl(msg_id, libc::IPC_RMID, std::ptr::null_mut()) } != 0 {
                leftovers.push(format!(
                    "msg_id={msg_id}: {}",
                    std::io::Error::last_os_error()
                ));
            }
            if reply["data"]["shm_left"] == true {
                let name =
                    std::ffi::CString::new(reply["data"]["shm_name"].as_str().unwrap()).unwrap();
                if unsafe { libc::shm_unlink(name.as_ptr()) } != 0 {
                    leftovers.push(format!("{name:?}: {}", std::io::Error::last_os_error()));
                }
            }
            let shutdown = bridge.shutdown().await;
            assert!(
                leftovers.is_empty(),
                "leftover IPC objects: {leftovers:?}; {reply}"
            );
            shutdown.unwrap();
            assert_eq!(
                reply["data"]["setup_errors"],
                serde_json::json!([0, 0]),
                "private IPC setup failed: {reply}"
            );
            let errors = reply["data"]["errors"].as_array().unwrap();
            // macOS permits new empty SysV objects. Their keys and sizes remain a
            // low-bandwidth covert channel visible to local users, outside what
            // confinement can close, and the objects consume global SysV slots.
            // The final entry reports named creation; the harness removes leftovers.
            let unasserted = 1;
            assert_eq!(errors.len(), operations.len() + unasserted, "{reply}");
            for (error, operation) in errors.iter().zip(operations) {
                assert_eq!(*error, libc::EPERM, "{operation}: {reply}");
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn confined_did_provider_cannot_hard_link_device_key() {
        assert_hard_links_refused(false).await;
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn hard_link_is_refused_under_abi_1_mask() {
        assert_hard_links_refused(true).await;
    }

    #[cfg(target_os = "linux")]
    async fn assert_hard_links_refused(abi_1: bool) {
        let temp = tempfile::tempdir().unwrap();
        let (base, probe) = probe_home(&temp);
        let key = base.join("identity/device.key");
        let key_bytes = std::fs::read(&key).unwrap();
        super::FORCE_ABI_1.set(abi_1);
        let bridge = ProviderBridge::spawn_confined_did(&probe, config(&base, 0))
            .await
            .unwrap();
        assert!(
            !super::FORCE_ABI_1.get(),
            "the ABI mask seam must be consumed"
        );
        let reply = bridge
            .send_raw(&serde_json::json!({"op": "probe_hard_links"}))
            .await
            .unwrap();
        bridge.shutdown().await.unwrap();
        assert_eq!(reply["data"]["linkat_errno"], libc::EPERM);
        assert!(!base.join("did/linked.key").exists());
        assert_eq!(std::fs::read(&key).unwrap(), key_bytes);
    }

    #[cfg(target_os = "macos")]
    #[tokio::test]
    async fn confined_did_provider_allocates_sockets_but_cannot_connect() {
        let temp = tempfile::tempdir().unwrap();
        let (base, probe) = probe_home(&temp);
        std::fs::create_dir(base.join("did")).unwrap();
        let unix = std::os::unix::net::UnixDatagram::bind(base.join("did/socket")).unwrap();
        unix.set_nonblocking(true).unwrap();
        let inet = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        inet.set_nonblocking(true).unwrap();
        let bridge = ProviderBridge::spawn_confined_did(
            &probe,
            config(&base, inet.local_addr().unwrap().port()),
        )
        .await
        .unwrap();
        let reply = bridge
            .send_raw(&serde_json::json!({"op": "probe_macos_sockets"}))
            .await
            .unwrap();
        bridge.shutdown().await.unwrap();
        assert_eq!(
            reply["data"],
            serde_json::json!({
                "inet_errno": libc::EPERM, "unix_errno": libc::EPERM,
            })
        );
        assert_eq!(
            inet.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn confined_did_provider_cannot_create_unix_sockets() {
        let temp = tempfile::tempdir().unwrap();
        let (base, probe) = probe_home(&temp);
        #[cfg(target_os = "linux")]
        let _listener = {
            use std::os::linux::net::SocketAddrExt;
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(
                base.as_os_str().as_encoded_bytes(),
            )
            .unwrap();
            std::os::unix::net::UnixListener::bind_addr(&addr).unwrap()
        };
        let bridge = ProviderBridge::spawn_confined_did(&probe, config(&base, 0))
            .await
            .unwrap();
        let reply = bridge
            .send_raw(&serde_json::json!({"op": "probe_sockets"}))
            .await
            .unwrap();
        bridge.shutdown().await.unwrap();
        assert_eq!(
            reply["data"],
            serde_json::json!({
                "unix_socket": false, "unix_pair": false, "abstract_connect": false,
            })
        );
    }

    #[tokio::test]
    async fn confined_did_preserves_post_spawn_init_errors() {
        let temp = tempfile::tempdir().unwrap();
        let (base, probe) = probe_home(&temp);
        for failure in ["error", "eof", "exit65", "timeout"] {
            let _ = std::fs::remove_file(base.join("did/started"));
            let mut config = config(&base, 0);
            config.extra["init_failure"] = serde_json::json!(failure);
            let error = ProviderBridge::spawn_confined_did(&probe, config)
                .await
                .err()
                .expect("Init must fail");
            assert!(
                matches!(error, BridgeError::InitFailed(_)),
                "{failure}: {error}"
            );
            assert!(base.join("did/started").is_file());
        }
    }

    #[tokio::test]
    async fn confined_did_reports_spawn_refusal() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let (base, probe) = probe_home(&temp);
        std::fs::set_permissions(&probe, std::fs::Permissions::from_mode(0o600)).unwrap();
        let error = ProviderBridge::spawn_confined_did(&probe, config(&base, 0))
            .await
            .err()
            .expect("exec must fail");
        assert!(
            matches!(error, BridgeError::ConfinementRefused(_)),
            "{error}"
        );
        assert!(!base.join("did/started").exists());
    }

    #[tokio::test]
    async fn did_provider_stays_stopped_when_the_os_refuses_its_confinement() {
        let temp = tempfile::tempdir().unwrap();
        let (base, probe) = probe_home(&temp);

        FAIL_APPLY.set(true);
        let result = ProviderBridge::spawn_confined_did(&probe, config(&base, 0)).await;
        FAIL_APPLY.set(false);

        let error = result.err().expect("the start must be refused");
        assert!(
            matches!(error, BridgeError::ConfinementRefused(_)),
            "{error}"
        );
        assert!(
            !base.join("did/started").exists(),
            "the provider ran although its confinement failed"
        );
    }
}
