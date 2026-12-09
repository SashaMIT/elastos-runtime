//! OS confinement for the key-holding did-provider. The provider may read and
//! write only beneath `<base>/did`, may execute only its verified binary, and
//! has no network. macOS Seatbelt refuses all network use but permits socket
//! allocation. It applies the profile through sandbox-exec;
//! Linux applies a Landlock ruleset and a stdio-only socket seccomp
//! filter before exec. Any other OS, or any failure to apply the policy,
//! refuses the start: there is no unconfined fallback.

use std::path::Path;
use tokio::process::Command;

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
thread_local! {
    /// Test-only: make the OS mechanism itself refuse the policy.
    pub(super) static FAIL_APPLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
thread_local! {
    static SWAP_ROOT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
fn swap_root_for_test(root: &Path) {
    if SWAP_ROOT.replace(false) {
        std::fs::rename(root, root.with_file_name("held-did")).unwrap();
        std::os::unix::fs::symlink(root.with_file_name("identity"), root).unwrap();
    }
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
        std::fs::canonicalize(path).map_err(|error| format!("{}: {error}", path.display()))
    };
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(base)
        .map_err(|error| format!("{}: {error}", base.display()))?;
    let base = canonical(base)?;
    let root = base.join("did");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .or_else(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => Ok(()),
            _ => Err(error),
        })
        .map_err(|error| format!("did root {} unavailable: {error}", root.display()))?;
    // A readable directory descriptor also lets Runtime tighten its mode.
    let flags = libc::O_RDONLY;
    let flags = flags | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let base_dir = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(&base)
        .map_err(|error| format!("did base {} unavailable: {error}", base.display()))?;
    // Open the child relative to the held base. Never resolve the did root
    // with canonicalize: a replacement link must not grant its target.
    let fd = unsafe { libc::openat(base_dir.as_raw_fd(), c"did".as_ptr(), flags) };
    if fd < 0 {
        return Err(format!(
            "did root {} unavailable: {}",
            root.display(),
            std::io::Error::last_os_error()
        ));
    }
    let root_dir = unsafe { std::fs::File::from_raw_fd(fd) };
    use std::os::unix::fs::PermissionsExt;
    root_dir
        .set_permissions(std::fs::Permissions::from_mode(0o700))
        .map_err(|error| format!("did root permissions refused: {error}"))?;
    tighten_private_child(&root_dir, c"nickname.enc", false, "nickname")?;
    if let Some(personas) = tighten_private_child(&root_dir, c"personas", true, "personas")? {
        tighten_personas(&personas)?;
    }
    #[cfg(test)]
    swap_root_for_test(&root);
    Ok((
        platform_command(&canonical(binary)?, &root, root_dir)?,
        base,
    ))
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
            Err(format!("did {label} permissions refused: {error}"))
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
    file.set_permissions(std::fs::Permissions::from_mode(if directory {
        0o700
    } else {
        0o600
    }))
    .map_err(|error| format!("did {label} permissions refused: {error}"))?;
    Ok(Some(file))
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
    // dyld needs to read "/" itself; nothing beneath it is granted.
    let profile = format!(
        "(version 1)\n(deny default)\n(deny network*)\n\
         (allow process-exec (literal \"{binary_literal}\"))\n\
         (allow file-read* (literal \"/\"))\n(allow sysctl-read)\n\
         (allow file-read* file-write* (subpath \"{root_literal}\"))\n\
         (deny file-write-mode)\n"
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
fn main() {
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
        std::fs::create_dir_all(base.join("identity")).unwrap();
        std::fs::write(base.join("identity/device.key"), [7u8; 32]).unwrap();
        std::fs::write(dir.join("probe.rs"), PROBE).unwrap();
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
        let temp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(temp.path()).unwrap();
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
        std::fs::create_dir(&base).unwrap();
        let alias = temp.path().join("home-alias");
        std::os::unix::fs::symlink(&base, &alias).unwrap();
        super::SWAP_ROOT.set(true);
        let (command, canonical_base) =
            super::confined_command(&std::env::current_exe().unwrap(), &alias).unwrap();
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
        let write_allow = profile.find("(allow file-read* file-write*").unwrap();
        let mode_deny = profile.find("(deny file-write-mode)").unwrap();
        assert!(
            mode_deny > write_allow,
            "mode denial must follow the write grant: {profile}"
        );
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
