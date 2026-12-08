//! OS confinement for the key-holding did-provider. The provider may read and
//! write only beneath `<base>/did`, may execute only its verified binary, and
//! has no network. macOS applies a Seatbelt profile through sandbox-exec;
//! Linux applies a Landlock ruleset and the provider Internet-socket seccomp
//! filter before exec. Any other OS, or any failure to apply the policy,
//! refuses the start: there is no unconfined fallback.

use std::path::Path;
use tokio::process::Command;

#[cfg(test)]
thread_local! {
    /// Test-only: make the OS mechanism itself refuse the policy.
    pub(super) static FAIL_APPLY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The command that starts `binary` confined to `<base>/did`.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub(super) fn confined_command(binary: &Path, base: &Path) -> Result<Command, String> {
    use std::os::unix::fs::DirBuilderExt;
    let root = base.join("did");
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&root)
        .map_err(|error| format!("did root {} unavailable: {error}", root.display()))?;
    // A linked root would grant its target, which may hold the device key.
    if !std::fs::symlink_metadata(&root).is_ok_and(|metadata| metadata.is_dir()) {
        return Err(format!("did root {} is not a directory", root.display()));
    }
    let canonical = |path: &Path| -> Result<std::path::PathBuf, String> {
        std::fs::canonicalize(path).map_err(|error| format!("{}: {error}", path.display()))
    };
    platform_command(&canonical(binary)?, &canonical(&root)?)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
pub(super) fn confined_command(_: &Path, _: &Path) -> Result<Command, String> {
    Err("no did-provider confinement exists for this OS".into())
}

#[cfg(target_os = "macos")]
fn platform_command(binary: &Path, root: &Path) -> Result<Command, String> {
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
         (allow file-read* file-write* (subpath \"{root_literal}\"))\n"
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
fn platform_command(binary: &Path, root: &Path) -> Result<Command, String> {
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

    let mut rules = vec![
        (root.to_path_buf(), READ_FILE | WRITE_FILE | ROOT_DIR),
        (binary.to_path_buf(), EXECUTE | READ_FILE),
    ];
    if let Some(interpreter) = elf_interpreter(binary)? {
        rules.push((interpreter, EXECUTE | READ_FILE));
    }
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
    for (path, access) in rules {
        let file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_PATH | libc::O_CLOEXEC)
            .open(&path)
            .map_err(|error| format!("Landlock rule {}: {error}", path.display()))?;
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
    super::linux_model_seccomp::install_on_command(&mut command)
        .map_err(|error| format!("socket filter unavailable: {error}"))?;
    Ok(command)
}

/// The ELF program interpreter (dynamic loader) the kernel executes for
/// `binary`, if any. It needs the same execute right as the binary.
#[cfg(target_os = "linux")]
fn elf_interpreter(binary: &Path) -> Result<Option<std::path::PathBuf>, String> {
    use std::os::unix::ffi::OsStrExt;
    let bytes = std::fs::read(binary).map_err(|error| format!("{}: {error}", binary.display()))?;
    let field = |offset: usize, width: usize| -> Option<usize> {
        let mut value = [0u8; 8];
        value[..width].copy_from_slice(bytes.get(offset..offset.checked_add(width)?)?);
        usize::try_from(u64::from_le_bytes(value)).ok()
    };
    let malformed = || format!("{} is not a 64-bit little-endian ELF", binary.display());
    if !bytes.starts_with(b"\x7fELF\x02\x01") {
        return Err(malformed());
    }
    let ((table, entry_size), count) = field(0x20, 8)
        .zip(field(0x36, 2))
        .zip(field(0x38, 2))
        .ok_or_else(malformed)?;
    for index in 0..count {
        let header = index
            .checked_mul(entry_size)
            .and_then(|offset| offset.checked_add(table))
            .ok_or_else(malformed)?;
        if field(header, 4).ok_or_else(malformed)? != 3 {
            continue; // not PT_INTERP
        }
        let start = field(header + 8, 8).ok_or_else(malformed)?;
        let length = field(header + 32, 8).ok_or_else(malformed)?;
        let path = start
            .checked_add(length)
            .and_then(|end| bytes.get(start..end))
            .ok_or_else(malformed)?;
        let path = path.strip_suffix(b"\0").unwrap_or(path);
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
    let (mut base, mut port) = (String::new(), String::new());
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let field = |name: &str| line.split(name).nth(1).unwrap_or("")
            .trim_start_matches(['"', ':']).split(['"', ',', '}']).next().unwrap_or("").to_string();
        let reply = if line.contains(r#""op":"init""#) {
            (base, port) = (field(r#""base_path""#), field(r#""probe_port""#));
            std::fs::write(format!("{base}/did/started"), b"1").unwrap();
            r#"{"status":"ok"}"#.to_string()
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
        let temp = tempfile::tempdir().unwrap();
        let (base, probe) = probe_home(&temp);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();

        let bridge = ProviderBridge::spawn_confined_did(&probe, config(&base, port))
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
