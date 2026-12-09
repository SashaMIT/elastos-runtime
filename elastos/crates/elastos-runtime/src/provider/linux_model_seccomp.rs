//! Linux provider socket boundaries. Model-provider and its descendants may
//! create Unix sockets for the private local engine path. The stdio-only
//! did-provider policy refuses all socket creation. Both policies refuse
//! Internet sockets. Runtime closes all other inherited descriptors on exec.

use std::io;
use tokio::process::Command;

const LD_W_ABS: u16 = 0x20;
const JEQ_K: u16 = 0x15;
const JGE_K: u16 = 0x35;
const RET_K: u16 = 0x06;
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const AND_K: u16 = 0x54;
const RET_ALLOW: u32 = 0x7fff_0000;
const RET_KILL_PROCESS: u32 = 0x8000_0000;
const RET_ERRNO: u32 = 0x0005_0000 | libc::EPERM as u32;
const CLOSE_RANGE_CLOEXEC: u32 = 4;
// libc 0.2.189 exposes io_pgetevents only on musl, and omits
// kexec_file_load on aarch64 musl. Use its other LP64 table for each ABI.
#[cfg(target_arch = "x86_64")]
const SYS_IO_PGETEVENTS: libc::c_long = 333;
#[cfg(target_arch = "aarch64")]
const SYS_IO_PGETEVENTS: libc::c_long = 292;
#[cfg(target_arch = "x86_64")]
const SYS_KEXEC_FILE_LOAD: libc::c_long = libc::SYS_kexec_file_load;
#[cfg(target_arch = "aarch64")]
const SYS_KEXEC_FILE_LOAD: libc::c_long = 294;
// Linux 6.5 added fchmodat2; these syscall numbers match on x86-64 and aarch64.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SYS_FCHMODAT2: libc::c_long = 452;
// Linux 6.13 added setxattrat.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SYS_SETXATTRAT: libc::c_long = 463;
// Linux 6.13 added removexattrat.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SYS_REMOVEXATTRAT: libc::c_long = 466;
// Linux 6.17 added file_setattr.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
const SYS_FILE_SETATTR: libc::c_long = 469;

#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7;

fn stmt(code: u16, k: u32) -> libc::sock_filter {
    libc::sock_filter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn jump(code: u16, k: u32, jt: u8, jf: u8) -> libc::sock_filter {
    libc::sock_filter { code, jt, jf, k }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(super) fn install_on_command(command: &mut Command) -> io::Result<()> {
    install_socket_policy(command, true)
}

/// did-provider communicates only over inherited stdin/stdout and needs no
/// filesystem metadata changes, which Landlock cannot restrict.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub(super) fn install_stdio_only_on_command(command: &mut Command) -> io::Result<()> {
    install_socket_policy(command, false)
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn install_socket_policy(command: &mut Command, allow_unix: bool) -> io::Result<()> {
    let mut code = vec![
        stmt(LD_W_ABS, 4), // seccomp_data.arch
        jump(JEQ_K, AUDIT_ARCH, 1, 0),
        stmt(RET_K, RET_KILL_PROCESS),
        stmt(LD_W_ABS, 0), // seccomp_data.nr
        jump(JGE_K, 0x4000_0000, 0, 1),
        stmt(RET_K, RET_KILL_PROCESS),
    ];
    for syscall in [libc::SYS_socket, libc::SYS_socketpair] {
        if !allow_unix {
            code.extend([jump(JEQ_K, syscall as u32, 0, 1), stmt(RET_K, RET_ERRNO)]);
            continue;
        }
        code.extend([
            jump(JEQ_K, syscall as u32, 0, 4),
            stmt(LD_W_ABS, 16), // seccomp_data.args[0], low 32 bits
            jump(JEQ_K, libc::AF_UNIX as u32, 1, 0),
            stmt(RET_K, RET_ERRNO),
            stmt(RET_K, RET_ALLOW),
        ]);
    }
    // These syscalls could create sockets or receive an external descriptor
    // without the socket() gate. Ordinary local HTTP uses read/write instead.
    for syscall in [
        libc::SYS_io_uring_setup,
        libc::SYS_pidfd_getfd,
        libc::SYS_recvmsg,
        libc::SYS_recvmmsg,
        libc::SYS_sendmsg,
        libc::SYS_sendmmsg,
        libc::SYS_ptrace,
        libc::SYS_process_vm_readv,
        libc::SYS_process_vm_writev,
    ] {
        code.extend([jump(JEQ_K, syscall as u32, 0, 1), stmt(RET_K, RET_ERRNO)]);
    }
    if !allow_unix {
        // Keep libc's self-limit queries and ordinary fd operations. External
        // limits and async signal ownership provide cross-process controls.
        code.extend([
            jump(JEQ_K, libc::SYS_prlimit64 as u32, 0, 9),
            stmt(LD_W_ABS, 16), // args[0]: pid; zero means this process
            jump(JEQ_K, 0, 1, 0),
            stmt(RET_K, RET_ERRNO),
            stmt(LD_W_ABS, 32), // args[2]: new limit must be NULL (both halves)
            jump(JEQ_K, 0, 1, 0),
            stmt(RET_K, RET_ERRNO),
            stmt(LD_W_ABS, 36),
            jump(JEQ_K, 0, 1, 0),
            stmt(RET_K, RET_ERRNO),
            stmt(LD_W_ABS, 0),
        ]);
        // Linux fcntl commands F_SETOWN_EX=15 and F_SETSIG=10 are absent
        // from libc 0.2.189 on these targets.
        // The DID store uses atomic create/sync/rename, without file locks or leases.
        // Refuse locks and leases published in /proc/locks and directory
        // notifications; keep fd flags/duplication and harmless F_GETLEASE.
        for operation in [
            libc::F_SETOWN,
            15,
            10,
            libc::F_SETLK,
            libc::F_SETLKW,
            libc::F_OFD_SETLK,
            libc::F_OFD_SETLKW,
            1024, // F_SETLEASE
            1026, // F_NOTIFY (dnotify, like inotify/fanotify)
        ] {
            code.extend([
                jump(JEQ_K, libc::SYS_fcntl as u32, 0, 3),
                stmt(LD_W_ABS, 24), // args[1]: command
                jump(JEQ_K, operation as u32, 0, 1),
                stmt(RET_K, RET_ERRNO),
                stmt(LD_W_ABS, 0),
            ]);
        }
        // Preserve other prctl operations used by libc/startup. These two
        // options reduce process-metadata writes; other /proc/<pid>
        // metadata remains observable and writable by the process.
        for option in [libc::PR_SET_NAME, libc::PR_SET_MM] {
            code.extend([
                jump(JEQ_K, libc::SYS_prctl as u32, 0, 3),
                stmt(LD_W_ABS, 16), // args[0]: option
                jump(JEQ_K, option as u32, 0, 1),
                stmt(RET_K, RET_ERRNO),
                stmt(LD_W_ABS, 0),
            ]);
        }
        // Retain ordinary clone for libc threads; refuse all namespace flags.
        // clone3 hides its flags behind a pointer and is refused below. The DID
        // executable and the stdio probe run synchronously and do not use it.
        let namespaces = libc::CLONE_NEWCGROUP
            | libc::CLONE_NEWIPC
            | libc::CLONE_NEWNET
            | libc::CLONE_NEWNS
            | libc::CLONE_NEWPID
            | libc::CLONE_NEWUSER
            | libc::CLONE_NEWUTS
            | 0x0000_0080; // CLONE_NEWTIME (not exposed by the pinned libc)
        code.extend([
            jump(JEQ_K, libc::SYS_clone as u32, 0, 4),
            stmt(LD_W_ABS, 16), // args[0]: clone flags on both supported ABIs
            stmt(AND_K, namespaces as u32),
            jump(JEQ_K, 0, 1, 0),
            stmt(RET_K, RET_ERRNO),
            stmt(LD_W_ABS, 0),
        ]);
        // Access mode 3 has no read/write right on Landlock ABI 1/2, even
        // with O_TRUNC. Inspect the low flags word on every supported ABI.
        let mut deny_access_mode_three = |syscall: libc::c_long, offset| {
            code.extend([
                jump(JEQ_K, syscall as u32, 0, 4),
                stmt(LD_W_ABS, offset),
                stmt(AND_K, libc::O_ACCMODE as u32),
                jump(JEQ_K, 3, 0, 1),
                stmt(RET_K, RET_ERRNO),
                stmt(LD_W_ABS, 0), // restore syscall number for later rules
            ]);
        };
        // openat args[2]; x86-64 open args[1].
        deny_access_mode_three(libc::SYS_openat, 32);
        #[cfg(target_arch = "x86_64")]
        deny_access_mode_three(libc::SYS_open, 24);
        // Landlock owns file access; seccomp also protects metadata, including
        // the device key and its ancestors outside the provider's writable root.
        // truncate is denied because Landlock ABI below 3 cannot restrict it.
        // Rename stays allowed for atomic writes within did/; Landlock owns
        // cross-directory renames through REFER or ABI 1's no-reparent rule.
        for syscall in [
            libc::SYS_truncate,
            libc::SYS_flock,
            // SysV IPC and POSIX queues have no path for Landlock to check.
            libc::SYS_shmget,
            libc::SYS_shmat,
            libc::SYS_shmctl,
            libc::SYS_shmdt,
            libc::SYS_msgget,
            libc::SYS_msgsnd,
            libc::SYS_msgrcv,
            libc::SYS_msgctl,
            libc::SYS_semget,
            libc::SYS_semop,
            libc::SYS_semtimedop,
            libc::SYS_semctl,
            libc::SYS_mq_open,
            libc::SYS_mq_unlink,
            libc::SYS_mq_timedsend,
            libc::SYS_mq_timedreceive,
            libc::SYS_mq_notify,
            libc::SYS_mq_getsetattr,
            // Path-less objects and host controls are outside Landlock ownership.
            libc::SYS_ioctl,
            libc::SYS_add_key,
            libc::SYS_request_key,
            libc::SYS_keyctl,
            libc::SYS_io_uring_enter,
            libc::SYS_io_uring_register,
            libc::SYS_io_setup,
            libc::SYS_io_submit,
            libc::SYS_io_cancel,
            libc::SYS_io_destroy,
            libc::SYS_io_getevents,
            SYS_IO_PGETEVENTS,
            libc::SYS_bpf,
            libc::SYS_perf_event_open,
            libc::SYS_userfaultfd,
            libc::SYS_kcmp,
            libc::SYS_pidfd_open,
            libc::SYS_pidfd_send_signal,
            libc::SYS_process_madvise,
            libc::SYS_process_mrelease,
            libc::SYS_migrate_pages,
            libc::SYS_move_pages,
            libc::SYS_get_robust_list,
            libc::SYS_fanotify_init,
            libc::SYS_fanotify_mark,
            #[cfg(target_arch = "x86_64")]
            libc::SYS_inotify_init,
            libc::SYS_inotify_init1,
            libc::SYS_inotify_add_watch,
            libc::SYS_inotify_rm_watch,
            libc::SYS_name_to_handle_at,
            libc::SYS_open_by_handle_at,
            libc::SYS_unshare,
            libc::SYS_setns,
            libc::SYS_clone3,
            libc::SYS_fsopen,
            libc::SYS_fsconfig,
            libc::SYS_fsmount,
            libc::SYS_fspick,
            libc::SYS_move_mount,
            libc::SYS_open_tree,
            libc::SYS_mount,
            libc::SYS_umount2,
            libc::SYS_pivot_root,
            libc::SYS_mount_setattr,
            libc::SYS_chroot,
            libc::SYS_swapon,
            libc::SYS_swapoff,
            libc::SYS_syslog,
            libc::SYS_acct,
            libc::SYS_quotactl,
            libc::SYS_quotactl_fd,
            libc::SYS_lookup_dcookie,
            libc::SYS_kill,
            libc::SYS_tkill,
            libc::SYS_tgkill,
            libc::SYS_rt_sigqueueinfo,
            libc::SYS_rt_tgsigqueueinfo,
            libc::SYS_init_module,
            libc::SYS_finit_module,
            libc::SYS_delete_module,
            libc::SYS_kexec_load,
            SYS_KEXEC_FILE_LOAD,
            libc::SYS_reboot,
            libc::SYS_sethostname,
            libc::SYS_setdomainname,
            libc::SYS_settimeofday,
            libc::SYS_clock_settime,
            libc::SYS_clock_adjtime,
            libc::SYS_adjtimex,
            libc::SYS_vhangup,
            libc::SYS_sched_setparam,
            libc::SYS_sched_setscheduler,
            libc::SYS_sched_setattr,
            libc::SYS_sched_setaffinity,
            libc::SYS_setpriority,
            libc::SYS_setrlimit,
            libc::SYS_ioprio_set,
            #[cfg(target_arch = "x86_64")]
            libc::SYS_iopl,
            #[cfg(target_arch = "x86_64")]
            libc::SYS_ioperm,
            #[cfg(target_arch = "x86_64")]
            libc::SYS__sysctl,
            // The DID provider never creates hard links.
            libc::SYS_linkat,
            #[cfg(target_arch = "x86_64")]
            libc::SYS_link,
            // openat2 hides flags behind a pointer; did-provider uses openat.
            libc::SYS_openat2,
            libc::SYS_fchmod,
            libc::SYS_fchmodat,
            libc::SYS_fchown,
            libc::SYS_fchownat,
            libc::SYS_utimensat,
            libc::SYS_setxattr,
            libc::SYS_lsetxattr,
            libc::SYS_fsetxattr,
            libc::SYS_removexattr,
            libc::SYS_lremovexattr,
            libc::SYS_fremovexattr,
            SYS_FCHMODAT2,
            SYS_SETXATTRAT,
            SYS_REMOVEXATTRAT,
            SYS_FILE_SETATTR,
            // These legacy calls are defined by the pinned libc
            // on x86-64, but have no constants on aarch64.
            #[cfg(target_arch = "x86_64")]
            libc::SYS_chmod,
            #[cfg(target_arch = "x86_64")]
            libc::SYS_chown,
            #[cfg(target_arch = "x86_64")]
            libc::SYS_lchown,
            #[cfg(target_arch = "x86_64")]
            libc::SYS_utime,
            #[cfg(target_arch = "x86_64")]
            libc::SYS_utimes,
            #[cfg(target_arch = "x86_64")]
            libc::SYS_futimesat,
        ] {
            code.extend([jump(JEQ_K, syscall as u32, 0, 1), stmt(RET_K, RET_ERRNO)]);
        }
    }
    code.push(stmt(RET_K, RET_ALLOW));
    let length =
        u16::try_from(code.len()).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
    // All allocation occurs in Runtime before fork. The pre-exec closure only
    // makes raw syscalls and returns an errno if confinement cannot attach.
    unsafe {
        use std::os::unix::process::CommandExt as _;
        command.as_std_mut().pre_exec(move || {
            if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, CLOSE_RANGE_CLOEXEC) != 0 {
                return Err(io::Error::last_os_error());
            }
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            let program = libc::sock_fprog {
                len: length,
                filter: code.as_mut_ptr(),
            };
            if libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(super) fn install_on_command(_: &mut Command) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Linux model socket confinement is unavailable on this architecture",
    ))
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(super) fn install_stdio_only_on_command(_: &mut Command) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "Linux stdio-only socket confinement is unavailable on this architecture",
    ))
}

#[cfg(all(test, any(target_arch = "x86_64", target_arch = "aarch64")))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn child_and_descendant_have_no_inet_sockets() {
        let name =
            "provider::linux_model_seccomp::tests::child_and_descendant_have_no_inet_sockets";
        let executable = std::env::current_exe().unwrap();
        if let Ok(stage) = std::env::var("ELASTOS_LINUX_MODEL_SECCOMP_PROBE") {
            assert_eq!(
                unsafe { libc::prctl(libc::PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) },
                1
            );
            assert_eq!(unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) }, 2);
            for domain in [libc::AF_INET, libc::AF_INET6] {
                let fd = unsafe { libc::socket(domain, libc::SOCK_STREAM, 0) };
                assert_eq!(fd, -1);
                assert_eq!(io::Error::last_os_error().raw_os_error(), Some(libc::EPERM));
            }
            let unix = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
            assert!(unix >= 0);
            unsafe { libc::close(unix) };
            if stage == "child" {
                let output = std::process::Command::new(&executable)
                    .arg("--exact")
                    .arg(name)
                    .arg("--nocapture")
                    .env("ELASTOS_LINUX_MODEL_SECCOMP_PROBE", "descendant")
                    .output()
                    .unwrap();
                assert!(
                    output.status.success(),
                    "{}",
                    String::from_utf8_lossy(&output.stderr)
                );
                assert!(
                    String::from_utf8_lossy(&output.stdout).contains("descendant-probe-ok"),
                    "{}",
                    String::from_utf8_lossy(&output.stdout)
                );
            }
            println!("{stage}-probe-ok");
            return;
        }
        let mut command = Command::new(executable);
        command
            .arg("--exact")
            .arg(name)
            .arg("--nocapture")
            .env("ELASTOS_LINUX_MODEL_SECCOMP_PROBE", "child")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        install_on_command(&mut command).unwrap();
        let output = command.output().await.unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("child-probe-ok"),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
    }
}
