use std::fs::{self, OpenOptions};
use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context as _};
use serde::{Deserialize, Serialize};

/// An exclusive flock held for this guard's scope.
#[derive(Debug)]
pub struct FileLock(Option<fs::File>);

impl FileLock {
    /// Waits until this open file holds the exclusive lock.
    pub(crate) fn exclusive(file: fs::File) -> std::io::Result<Self> {
        file.lock()?;
        Ok(Self(Some(file)))
    }

    /// Takes the exclusive lock now or fails with `WouldBlock`.
    pub(crate) fn try_exclusive(file: fs::File) -> std::io::Result<Self> {
        Self::exclusive_within(file, Duration::ZERO)
    }

    /// Retries a busy lock until `wait` passes, then fails with `WouldBlock`.
    pub(crate) fn exclusive_within(file: fs::File, wait: Duration) -> std::io::Result<Self> {
        let deadline = Instant::now() + wait;
        loop {
            match file.try_lock() {
                Ok(()) => return Ok(Self(Some(file))),
                Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                    let remaining = deadline.saturating_duration_since(Instant::now());
                    std::thread::sleep(remaining.min(Duration::from_millis(5)));
                }
                Err(error) => return Err(error.into()),
            }
        }
    }

    /// Unlocks now and reports the result; dropping instead discards it.
    pub(crate) fn release(mut self) -> std::io::Result<()> {
        self.0.take().map_or(Ok(()), |file| file.unlock())
    }
}

impl std::ops::Deref for FileLock {
    type Target = fs::File;

    fn deref(&self) -> &fs::File {
        self.0.as_ref().expect("only release takes the file")
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // A command spawned meanwhile by another thread can retain this
        // description until its CLOEXEC fd closes at exec. The guard's scope
        // owns the lock, so release it before closing our fd.
        if let Some(file) = &self.0 {
            let _ = file.unlock();
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostProcessInfo {
    pub pid: u32,
    pub role: String,
    pub addr: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostAddrHealth {
    NotApplicable,
    Reachable,
    Unreachable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostPidState {
    SameProcessAlive,
    NotRunning,
    RecycledOrUnverified,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostLockHolderStatus {
    pub pid: u32,
    pub role: String,
    pub addr: String,
    pub pid_state: HostPidState,
    pub addr_health: HostAddrHealth,
}

#[derive(Debug, Serialize, Deserialize)]
struct HostProcessMeta {
    pid: u32,
    role: String,
    addr: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    generation: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    process_birth: String,
}

pub fn acquire_host_process_lock(
    data_dir: &Path,
    role: &str,
    addr: &str,
) -> anyhow::Result<FileLock> {
    if !matches!(role, "update" | "update-recovery") {
        authorize_host_process_start(data_dir)?;
    }
    acquire_host_process_lock_inner(data_dir, role, addr)
}

pub(crate) fn acquire_principal_root_update_lock(
    data_dir: &Path,
    activation: &crate::install_transaction::SupportActivation<'_>,
) -> anyhow::Result<FileLock> {
    activation.authorize_principal_root_migration(data_dir)?;
    acquire_host_process_lock_inner(data_dir, "principal-root-upgrade", "offline")
}

fn try_lock_preserving_file(file: fs::File) -> Result<FileLock, (std::io::Error, fs::File)> {
    match file.try_lock() {
        Ok(()) => Ok(FileLock(Some(file))),
        Err(err) => Err((err.into(), file)),
    }
}

#[cfg(unix)]
fn lock_matches_path_inode(lock: &fs::File, lock_path: &Path) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt as _;

    let fd_meta = lock.metadata()?;
    let path_meta = match fs::metadata(lock_path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    Ok(fd_meta.dev() == path_meta.dev() && fd_meta.ino() == path_meta.ino())
}

#[cfg(not(unix))]
fn lock_matches_path_inode(_lock: &fs::File, _lock_path: &Path) -> std::io::Result<bool> {
    Ok(true)
}

fn current_process_birth() -> String {
    #[cfg(unix)]
    {
        elastos_common::process_identity::process_identity(std::process::id())
            .ok()
            .flatten()
            .unwrap_or_default()
    }
    #[cfg(not(unix))]
    {
        String::new()
    }
}

fn write_lock_metadata(file: &mut &fs::File, meta: &HostProcessMeta) -> anyhow::Result<()> {
    let mut payload = serde_json::to_vec_pretty(meta)?;
    payload.push(b'\n');
    // Write complete JSON first, then shrink the file to payload length so a
    // concurrent contender reading our locked descriptor never sees a 0-byte window.
    file.seek(SeekFrom::Start(0))?;
    file.write_all(&payload)?;
    file.set_len(payload.len() as u64)?;
    file.sync_data()?;
    Ok(())
}

fn acquire_host_process_lock_inner(
    data_dir: &Path,
    role: &str,
    addr: &str,
) -> anyhow::Result<FileLock> {
    fs::create_dir_all(data_dir)?;
    let lock_path = host_lock_path(data_dir);
    for attempt in 0..4 {
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
            .with_context(|| format!("open host lock {}", lock_path.display()))?;

        let lock = match try_lock_preserving_file(file) {
            Ok(lock) => lock,
            Err((err, mut file)) if err.kind() == std::io::ErrorKind::WouldBlock => {
                let holder = read_lock_metadata_from_file(&mut file);
                let message = holder
                    .map(|meta| host_lock_conflict_message(&lock_path, &meta))
                    .unwrap_or_else(|| {
                        format!(
                            "another ElastOS host already owns {} (another ElastOS host process). Stop it before starting a second live host with the same runtime identity.",
                            lock_path.display()
                        )
                    });
                return Err(anyhow!("{message}"));
            }
            Err((err, _)) => {
                return Err(err)
                    .with_context(|| format!("lock host process file {}", lock_path.display()));
            }
        };

        if !lock_matches_path_inode(&lock, &lock_path)
            .with_context(|| format!("verify host lock inode {}", lock_path.display()))?
        {
            drop(lock);
            if attempt == 3 {
                return Err(anyhow!(
                    "host lock {} kept changing inode during acquisition; retry host startup cleanly",
                    lock_path.display()
                ));
            }
            continue;
        }

        let meta = HostProcessMeta {
            pid: std::process::id(),
            role: role.to_string(),
            addr: addr.to_string(),
            generation: std::env::var("ELASTOS_UPDATE_GENERATION").unwrap_or_default(),
            process_birth: current_process_birth(),
        };
        let mut locked_file: &fs::File = &lock;
        write_lock_metadata(&mut locked_file, &meta)?;

        return Ok(lock);
    }

    Err(anyhow!(
        "failed to acquire stable host lock inode at {}",
        lock_path.display()
    ))
}

pub fn authorize_host_process_start(data_dir: &Path) -> anyhow::Result<()> {
    crate::install_transaction::authorize_host_start(data_dir, &std::env::current_exe()?)
}

pub fn active_host_process(data_dir: &Path) -> anyhow::Result<Option<HostProcessInfo>> {
    let lock_path = host_lock_path(data_dir);
    if !lock_path.exists() {
        return Ok(None);
    }

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lock_path)
        .with_context(|| format!("open host lock {}", lock_path.display()))?;

    match try_lock_preserving_file(file) {
        Ok(free) => {
            free.release()?;
            Ok(None)
        }
        Err((err, mut file)) if err.kind() == std::io::ErrorKind::WouldBlock => {
            Ok(read_lock_metadata_from_file(&mut file).map(Into::into))
        }
        Err((err, _)) => {
            Err(err).with_context(|| format!("inspect host lock {}", lock_path.display()))
        }
    }
}

fn host_lock_path(data_dir: &Path) -> PathBuf {
    data_dir.join("host-process.lock")
}

fn read_lock_metadata_from_file(file: &mut fs::File) -> Option<HostProcessMeta> {
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).ok()?;
    serde_json::from_slice(&bytes).ok()
}

fn host_pid_state(pid: u32, process_birth: &str) -> HostPidState {
    if pid == 0 {
        return HostPidState::NotRunning;
    }
    #[cfg(unix)]
    {
        if !process_birth.is_empty() {
            match elastos_common::process_identity::process_identity(pid) {
                Ok(Some(current)) if current == process_birth => {
                    return HostPidState::SameProcessAlive;
                }
                Ok(Some(_)) => return HostPidState::RecycledOrUnverified,
                Ok(None) => return HostPidState::NotRunning,
                Err(_) => return legacy_pid_state_platform(pid),
            }
        }
        legacy_pid_state_platform(pid)
    }
    #[cfg(not(unix))]
    {
        let _ = process_birth;
        HostPidState::RecycledOrUnverified
    }
}

#[cfg(unix)]
fn legacy_pid_state_platform(pid: u32) -> HostPidState {
    let ret = unsafe { libc::kill(pid as i32, 0) };
    if ret == 0 {
        return HostPidState::RecycledOrUnverified;
    }
    match std::io::Error::last_os_error().raw_os_error() {
        // EPERM proves a live process owns this PID under another user/sandbox.
        Some(libc::EPERM) => HostPidState::RecycledOrUnverified,
        Some(libc::ESRCH) => HostPidState::NotRunning,
        _ => HostPidState::RecycledOrUnverified,
    }
}

fn probe_host_addr(addr: &str) -> HostAddrHealth {
    if matches!(addr, "offline" | "fixture" | "online") || addr.trim().is_empty() {
        return HostAddrHealth::NotApplicable;
    }
    let Some(target) = parse_loopback_probe_addr(addr) else {
        return HostAddrHealth::NotApplicable;
    };
    if TcpStream::connect_timeout(&target, Duration::from_millis(250)).is_ok() {
        HostAddrHealth::Reachable
    } else {
        HostAddrHealth::Unreachable
    }
}

fn parse_loopback_probe_addr(addr: &str) -> Option<SocketAddr> {
    let normalized = if let Some(port) = addr.strip_prefix("0.0.0.0:") {
        format!("127.0.0.1:{port}")
    } else {
        addr.to_string()
    };
    normalized.to_socket_addrs().ok()?.find(SocketAddr::is_ipv4)
}

fn probe_lock_holder(meta: &HostProcessMeta) -> HostLockHolderStatus {
    HostLockHolderStatus {
        pid: meta.pid,
        role: meta.role.clone(),
        addr: meta.addr.clone(),
        pid_state: host_pid_state(meta.pid, &meta.process_birth),
        addr_health: probe_host_addr(&meta.addr),
    }
}

fn host_lock_conflict_message(lock_path: &Path, meta: &HostProcessMeta) -> String {
    let status = probe_lock_holder(meta);
    let liveness = match status.pid_state {
        HostPidState::SameProcessAlive => "running, birth verified",
        HostPidState::NotRunning => "not running",
        HostPidState::RecycledOrUnverified => "pid generation unverified",
    };
    let addr_note = match status.addr_health {
        HostAddrHealth::NotApplicable => String::new(),
        HostAddrHealth::Reachable => "; addr accepts TCP on loopback".to_string(),
        HostAddrHealth::Unreachable => {
            "; addr does not currently accept TCP on loopback".to_string()
        }
    };
    let detail = format!(
        "pid {} ({liveness}), role '{}', addr {}{addr_note}",
        status.pid, status.role, status.addr
    );
    let recovery = match (status.pid_state, status.addr_health) {
        (HostPidState::NotRunning, _) => {
            "The recorded pid is not running, but another process still holds host-process.lock for this data root. Stop any stray elastos host for this home before starting another.".to_string()
        }
        (HostPidState::RecycledOrUnverified, _) => {
            "The recorded pid could not be verified as the same process generation holding host-process.lock (the pid may have been recycled or belong to another user). Do not kill that pid blindly; check `ps` or your service manager and use `elastos stop` for this home.".to_string()
        }
        (HostPidState::SameProcessAlive, HostAddrHealth::Unreachable) => {
            format!(
                "Pid {} still holds host-process.lock while addr {} is not currently accepting TCP on loopback (it may still be starting up or be unresponsive). Wait briefly if it just started, or run `elastos stop` for this home (stop pid {} only after confirming it is hung).",
                status.pid, status.addr, status.pid
            )
        }
        (HostPidState::SameProcessAlive, _) => {
            "Stop it before starting a second live host with the same runtime identity. Use exactly one live host for this home, typically `elastos serve` or `elastos gateway`.".to_string()
        }
    };
    format!(
        "another ElastOS host already owns {} ({detail}). {recovery}",
        lock_path.display()
    )
}

impl From<HostProcessMeta> for HostProcessInfo {
    fn from(value: HostProcessMeta) -> Self {
        Self {
            pid: value.pid,
            role: value.role,
            addr: value.addr,
        }
    }
}

#[derive(Debug, Clone)]
struct BinarySupersessionWatch {
    current_exe_path: PathBuf,
    current_exe_stamp: BinaryFileStamp,
    current_binary_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct BinaryFileStamp {
    len: u64,
    modified: std::time::SystemTime,
    #[cfg(unix)]
    device_id: u64,
    #[cfg(unix)]
    inode: u64,
}

trait BinarySnapshotReader {
    fn current_exe_path_raw(&self) -> anyhow::Result<PathBuf>;
    fn metadata_stamp(&self, path: &Path) -> anyhow::Result<BinaryFileStamp>;
    fn digest_snapshot(&self, path: &Path) -> anyhow::Result<BinarySnapshot>;
}

#[derive(Debug, Clone, Copy)]
struct RealBinarySnapshotReader;

#[derive(Debug, Clone, PartialEq, Eq)]
struct BinarySnapshot {
    stamp: BinaryFileStamp,
    sha256: String,
}

pub fn spawn_installed_binary_supersession_watch(data_dir: &Path, role: &str) {
    let Some(mut watch) = BinarySupersessionWatch::from_data_dir(data_dir) else {
        return;
    };
    let role = role.to_string();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(1));
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            interval.tick().await;
            if let Some(reason) = watch.superseded_reason() {
                eprintln!("[{}] {}", role, reason);
                std::process::exit(75);
            }
        }
    });
}

impl BinarySupersessionWatch {
    fn from_data_dir(data_dir: &Path) -> Option<Self> {
        Self::from_reader(data_dir, &RealBinarySnapshotReader).ok()
    }

    fn from_reader(data_dir: &Path, reader: &impl BinarySnapshotReader) -> anyhow::Result<Self> {
        let current_exe = normalize_deleted_exe_path(&reader.current_exe_path_raw()?);
        let snapshot = reader.digest_snapshot(&current_exe)?;
        let _ = data_dir;
        Ok(Self {
            current_exe_path: current_exe,
            current_exe_stamp: snapshot.stamp,
            current_binary_sha256: snapshot.sha256,
        })
    }

    fn superseded_reason(&mut self) -> Option<String> {
        self.superseded_reason_with(&RealBinarySnapshotReader)
    }

    fn superseded_reason_with(&mut self, reader: &impl BinarySnapshotReader) -> Option<String> {
        let current_exe_raw = match reader.current_exe_path_raw() {
            Ok(path) => path,
            Err(err) => {
                return Some(format!(
                    "host executable path could not be read for {}: {err:#}. Exiting stale host.",
                    self.current_exe_path.display()
                ));
            }
        };
        let raw_text = current_exe_raw.to_string_lossy();
        let current_exe = normalize_deleted_exe_path(&current_exe_raw);

        if raw_text.ends_with(" (deleted)") {
            return Some(format!(
                "host executable {} was replaced on disk. Exiting stale host.",
                self.current_exe_path.display()
            ));
        }

        if current_exe != self.current_exe_path {
            return Some(format!(
                "host executable moved from {} to {}. Exiting stale host.",
                self.current_exe_path.display(),
                current_exe.display()
            ));
        }

        let current_stamp = match reader.metadata_stamp(&self.current_exe_path) {
            Ok(stamp) => stamp,
            Err(err) => {
                return Some(format!(
                    "host executable {} could not be verified on disk: {err:#}. Exiting stale host.",
                    self.current_exe_path.display()
                ));
            }
        };

        if current_stamp == self.current_exe_stamp {
            return None;
        }

        let current_snapshot = match reader.digest_snapshot(&self.current_exe_path) {
            Ok(snapshot) => snapshot,
            Err(err) => {
                return Some(format!(
                    "host executable {} changed on disk and could not be re-verified: {err:#}. Exiting stale host.",
                    self.current_exe_path.display()
                ));
            }
        };
        if current_snapshot.sha256 != self.current_binary_sha256 {
            return Some(format!(
                "host binary {} changed on disk. Exiting stale host so the newer binary can take over.",
                self.current_exe_path.display()
            ));
        }

        self.current_exe_stamp = current_snapshot.stamp;
        None
    }
}

fn current_exe_path_raw() -> anyhow::Result<PathBuf> {
    #[cfg(unix)]
    {
        fs::read_link("/proc/self/exe")
            .or_else(|_| std::env::current_exe())
            .map_err(Into::into)
    }

    #[cfg(not(unix))]
    {
        std::env::current_exe().map_err(Into::into)
    }
}

fn normalize_deleted_exe_path(path: &Path) -> PathBuf {
    let text = path.to_string_lossy();
    if let Some(stripped) = text.strip_suffix(" (deleted)") {
        return PathBuf::from(stripped);
    }
    path.to_path_buf()
}

fn metadata_stamp(path: &Path) -> anyhow::Result<BinaryFileStamp> {
    let metadata = fs::metadata(path)?;
    binary_file_stamp_from_metadata(&metadata)
}

fn sha256_file_streaming(path: &Path) -> anyhow::Result<BinarySnapshot> {
    use sha2::Digest as _;

    let mut file = fs::File::open(path)?;
    let stamp = metadata_stamp_from_file(&file)?;
    let mut sha = sha2::Sha256::new();
    let mut buf = [0_u8; 16 * 1024];
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        sha.update(&buf[..read]);
    }
    Ok(BinarySnapshot {
        stamp,
        sha256: hex::encode(sha.finalize()),
    })
}

fn metadata_stamp_from_file(file: &fs::File) -> anyhow::Result<BinaryFileStamp> {
    let metadata = file.metadata()?;
    binary_file_stamp_from_metadata(&metadata)
}

fn binary_file_stamp_from_metadata(metadata: &fs::Metadata) -> anyhow::Result<BinaryFileStamp> {
    Ok(BinaryFileStamp {
        len: metadata.len(),
        modified: metadata.modified()?,
        #[cfg(unix)]
        device_id: {
            use std::os::unix::fs::MetadataExt as _;
            metadata.dev()
        },
        #[cfg(unix)]
        inode: {
            use std::os::unix::fs::MetadataExt as _;
            metadata.ino()
        },
    })
}

impl BinarySnapshotReader for RealBinarySnapshotReader {
    fn current_exe_path_raw(&self) -> anyhow::Result<PathBuf> {
        current_exe_path_raw()
    }

    fn metadata_stamp(&self, path: &Path) -> anyhow::Result<BinaryFileStamp> {
        metadata_stamp(path)
    }

    fn digest_snapshot(&self, path: &Path) -> anyhow::Result<BinarySnapshot> {
        sha256_file_streaming(path)
    }
}

#[cfg(test)]
pub(crate) mod test_support {
    use std::os::fd::{FromRawFd as _, RawFd};
    use std::os::unix::fs::MetadataExt as _;
    use std::os::unix::process::CommandExt as _;
    use std::path::Path;
    use std::process::{Child, Command, Stdio};

    /// A command another thread spawns while this process has `path` open
    /// shares each open description of it until exec closes its CLOEXEC
    /// copies. This command keeps its copies across exec to hold that window
    /// open until the value drops.
    pub(crate) struct SpawnedWhileOpen(Child);

    impl SpawnedWhileOpen {
        pub(crate) fn new(path: &Path) -> Self {
            let target = std::fs::metadata(path).unwrap();
            let open: Vec<RawFd> = std::fs::read_dir("/dev/fd")
                .unwrap()
                .filter_map(|entry| {
                    let fd: RawFd = entry.ok()?.file_name().to_str()?.parse().ok()?;
                    // Inspect without owning: the descriptor is never closed here.
                    let open =
                        std::mem::ManuallyDrop::new(unsafe { std::fs::File::from_raw_fd(fd) });
                    let open = open.metadata().ok()?;
                    (open.dev() == target.dev() && open.ino() == target.ino()).then_some(fd)
                })
                .collect();
            assert!(!open.is_empty(), "{} is not open", path.display());
            let mut command = Command::new("/bin/sleep");
            command
                .arg("30")
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
            unsafe {
                command.pre_exec(move || {
                    for &fd in &open {
                        if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                            return Err(std::io::Error::last_os_error());
                        }
                    }
                    Ok(())
                });
            }
            Self(command.spawn().unwrap())
        }
    }

    impl Drop for SpawnedWhileOpen {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Whether another open description can take the exclusive lock on `path` now.
    pub(crate) fn lock_is_free(path: &Path) -> bool {
        super::FileLock::try_exclusive(std::fs::File::open(path).unwrap()).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::rc::Rc;

    #[derive(Debug, Clone)]
    struct TestBinarySnapshotReader {
        state: Rc<TestBinarySnapshotReaderState>,
    }

    #[derive(Debug)]
    struct TestBinarySnapshotReaderState {
        current_exe_raw: RefCell<PathBuf>,
        digest_reads: Cell<usize>,
    }

    impl TestBinarySnapshotReader {
        fn new(path: PathBuf) -> Self {
            Self {
                state: Rc::new(TestBinarySnapshotReaderState {
                    current_exe_raw: RefCell::new(path),
                    digest_reads: Cell::new(0),
                }),
            }
        }

        fn set_current_exe_raw(&self, path: PathBuf) {
            *self.state.current_exe_raw.borrow_mut() = path;
        }

        fn digest_reads(&self) -> usize {
            self.state.digest_reads.get()
        }
    }

    impl BinarySnapshotReader for TestBinarySnapshotReader {
        fn current_exe_path_raw(&self) -> anyhow::Result<PathBuf> {
            Ok(self.state.current_exe_raw.borrow().clone())
        }

        fn metadata_stamp(&self, path: &Path) -> anyhow::Result<BinaryFileStamp> {
            metadata_stamp(path)
        }

        fn digest_snapshot(&self, path: &Path) -> anyhow::Result<BinarySnapshot> {
            self.state
                .digest_reads
                .set(self.state.digest_reads.get().saturating_add(1));
            sha256_file_streaming(path)
        }
    }

    fn write_file(path: &Path, bytes: &[u8]) {
        fs::write(path, bytes).expect("write file");
    }

    fn test_watch(path: &Path) -> (BinarySupersessionWatch, TestBinarySnapshotReader) {
        let reader = TestBinarySnapshotReader::new(path.to_path_buf());
        let watch =
            BinarySupersessionWatch::from_reader(Path::new("/unused"), &reader).expect("watch");
        (watch, reader)
    }

    #[test]
    fn second_host_lock_for_same_data_dir_is_rejected() {
        let temp = tempfile::tempdir().expect("tempdir");
        let _first = acquire_host_process_lock(temp.path(), "gateway", "127.0.0.1:8090")
            .expect("first lock");
        let err = acquire_host_process_lock(temp.path(), "serve", "0.0.0.0:3000")
            .expect_err("second lock should fail");
        assert!(
            err.to_string()
                .contains("another ElastOS host already owns"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn model_host_lock_is_data_root_scoped() {
        let temp = tempfile::tempdir().expect("tempdir");
        let first_root = temp.path().join("first-home");
        let second_root = temp.path().join("second-home");
        let first = acquire_host_process_lock(&first_root, "serve", "127.0.0.1:3100")
            .expect("first Home owns its data root");
        let second = acquire_host_process_lock(&second_root, "serve", "127.0.0.1:3101")
            .expect("a distinct Home in the same process owns a separate data root");
        for root in [&first_root, &second_root] {
            assert!(acquire_host_process_lock(root, "serve", "127.0.0.1:3102").is_err());
        }
        drop(first);
        let first = acquire_host_process_lock(&first_root, "serve", "127.0.0.1:3100")
            .expect("release affects only the first data root");
        assert!(acquire_host_process_lock(&second_root, "serve", "127.0.0.1:3102").is_err());
        drop(second);
        let _second = acquire_host_process_lock(&second_root, "serve", "127.0.0.1:3101")
            .expect("the second data root can take its own released lock");
        assert!(acquire_host_process_lock(&first_root, "serve", "127.0.0.1:3102").is_err());
        drop(first);
    }

    #[test]
    fn ended_host_lock_is_free_while_a_command_spawned_under_it_runs() {
        let temp = tempfile::tempdir().expect("tempdir");
        let host = acquire_host_process_lock(temp.path(), "update-recovery", "offline")
            .expect("first lock");
        let _command = test_support::SpawnedWhileOpen::new(&host_lock_path(temp.path()));
        drop(host);
        acquire_host_process_lock(temp.path(), "update-recovery", "offline")
            .expect("the next host must not wait for a command spawned under the last");
    }

    #[test]
    fn released_lock_reports_ok_and_is_free_while_a_command_spawned_under_it_runs() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("released.lock");
        let lock = FileLock::try_exclusive(fs::File::create(&path).expect("lock file"))
            .expect("first lock");
        let _command = test_support::SpawnedWhileOpen::new(&path);
        lock.release().expect("release reports its unlock");
        assert!(test_support::lock_is_free(&path));
    }

    #[test]
    fn active_host_process_reports_live_owner() {
        let temp = tempfile::tempdir().expect("tempdir");
        let _first = acquire_host_process_lock(temp.path(), "gateway", "127.0.0.1:8090")
            .expect("first lock");
        let owner = active_host_process(temp.path())
            .expect("inspect owner")
            .expect("owner present");
        assert_eq!(owner.role, "gateway");
        assert_eq!(owner.addr, "127.0.0.1:8090");
    }

    #[test]
    fn normalize_deleted_exe_path_strips_linux_deleted_suffix() {
        let raw = PathBuf::from("/home/test/.local/bin/elastos (deleted)");
        assert_eq!(
            normalize_deleted_exe_path(&raw),
            PathBuf::from("/home/test/.local/bin/elastos")
        );
    }

    #[test]
    fn supersession_watch_startup_reads_one_digest() {
        let temp = tempfile::tempdir().expect("tempdir");
        let exe = temp.path().join("elastos");
        write_file(&exe, b"original");

        let (_watch, reader) = test_watch(&exe);
        assert_eq!(reader.digest_reads(), 1);
    }

    #[test]
    fn supersession_watch_skips_digest_when_stamp_is_unchanged() {
        let temp = tempfile::tempdir().expect("tempdir");
        let exe = temp.path().join("elastos");
        write_file(&exe, b"original");

        let (mut watch, reader) = test_watch(&exe);
        for _ in 0..100 {
            assert_eq!(watch.superseded_reason_with(&reader), None);
        }
        assert_eq!(reader.digest_reads(), 1);
    }

    #[test]
    fn supersession_watch_updates_stamp_after_identical_bytes_rewrite() {
        let temp = tempfile::tempdir().expect("tempdir");
        let exe = temp.path().join("elastos");
        write_file(&exe, b"same bytes");

        let (mut watch, reader) = test_watch(&exe);
        let initial_reads = reader.digest_reads();

        let replacement = temp.path().join("replacement");
        write_file(&replacement, b"same bytes");
        fs::rename(&replacement, &exe).expect("replace file");

        assert_eq!(watch.superseded_reason_with(&reader), None);
        assert_eq!(reader.digest_reads(), initial_reads + 1);

        for _ in 0..100 {
            assert_eq!(watch.superseded_reason_with(&reader), None);
        }
        assert_eq!(reader.digest_reads(), initial_reads + 1);
    }

    #[test]
    fn supersession_watch_detects_same_path_content_replacement() {
        let temp = tempfile::tempdir().expect("tempdir");
        let exe = temp.path().join("elastos");
        write_file(&exe, b"original");

        let (mut watch, reader) = test_watch(&exe);
        let initial_reads = reader.digest_reads();
        write_file(&exe, b"changed content with a different length");

        let reason = watch.superseded_reason_with(&reader).expect("superseded");
        assert!(reason.contains("changed on disk"), "{reason}");
        assert_eq!(reader.digest_reads(), initial_reads + 1);
    }

    #[test]
    fn supersession_watch_detects_atomic_inode_replacement() {
        let temp = tempfile::tempdir().expect("tempdir");
        let exe = temp.path().join("elastos");
        write_file(&exe, b"original");

        let (mut watch, reader) = test_watch(&exe);
        let initial_reads = reader.digest_reads();
        let replacement = temp.path().join("replacement");
        write_file(&replacement, b"modified");
        fs::rename(&replacement, &exe).expect("replace file");

        let reason = watch.superseded_reason_with(&reader).expect("superseded");
        assert!(reason.contains("changed on disk"), "{reason}");
        assert_eq!(reader.digest_reads(), initial_reads + 1);
    }

    #[test]
    fn supersession_watch_detects_moved_executable_path() {
        let temp = tempfile::tempdir().expect("tempdir");
        let exe = temp.path().join("elastos");
        write_file(&exe, b"original");

        let (mut watch, reader) = test_watch(&exe);
        let moved = temp.path().join("elastos-new");
        reader.set_current_exe_raw(moved.clone());

        let reason = watch.superseded_reason_with(&reader).expect("superseded");
        assert!(reason.contains("moved"), "{reason}");
        assert!(reason.contains(&moved.display().to_string()), "{reason}");
    }

    #[test]
    fn supersession_watch_detects_deleted_executable() {
        let temp = tempfile::tempdir().expect("tempdir");
        let exe = temp.path().join("elastos");
        write_file(&exe, b"original");

        let (mut watch, reader) = test_watch(&exe);
        fs::remove_file(&exe).expect("remove file");

        let reason = watch.superseded_reason_with(&reader).expect("superseded");
        assert!(reason.contains("could not be verified on disk"), "{reason}");
    }

    #[test]
    fn supersession_watch_detects_linux_deleted_suffix() {
        let temp = tempfile::tempdir().expect("tempdir");
        let exe = temp.path().join("elastos");
        write_file(&exe, b"original");

        let (mut watch, reader) = test_watch(&exe);
        reader.set_current_exe_raw(PathBuf::from(format!("{} (deleted)", exe.display())));

        let reason = watch.superseded_reason_with(&reader).expect("superseded");
        assert!(reason.contains("replaced on disk"), "{reason}");
    }

    #[test]
    fn host_pid_state_reports_dead_verified_and_mismatched_birth() {
        assert_eq!(host_pid_state(0, ""), HostPidState::NotRunning);
        assert_eq!(host_pid_state(9_999_999, ""), HostPidState::NotRunning);
        assert_eq!(
            host_pid_state(std::process::id(), ""),
            HostPidState::RecycledOrUnverified
        );
        let birth = current_process_birth();
        if !birth.is_empty() {
            assert_eq!(
                host_pid_state(std::process::id(), &birth),
                HostPidState::SameProcessAlive
            );
            assert_eq!(
                host_pid_state(std::process::id(), "mismatched-birth"),
                HostPidState::RecycledOrUnverified
            );
        }
    }

    #[test]
    fn probe_host_addr_reports_unreachable_when_nothing_listens() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        assert_eq!(probe_host_addr("127.0.0.1:1"), HostAddrHealth::Unreachable);
        let reachable = listener.local_addr().expect("addr").to_string();
        assert_eq!(probe_host_addr(&reachable), HostAddrHealth::Reachable);
    }

    #[test]
    fn host_lock_conflict_reports_non_listening_verified_holder_without_false_orphan() {
        let temp = tempfile::tempdir().expect("tempdir");
        let _first =
            acquire_host_process_lock(temp.path(), "serve", "127.0.0.1:9").expect("first lock");
        let err = acquire_host_process_lock(temp.path(), "gateway", "127.0.0.1:10")
            .expect_err("second lock should fail");
        let text = err.to_string();
        assert!(
            text.contains("not currently accepting TCP on loopback"),
            "unexpected error: {text}"
        );
        assert!(text.contains("elastos stop"), "{text}");
        assert!(text.contains("pid"), "{text}");
    }

    #[test]
    fn probe_lock_holder_surfaces_structured_owner_metadata() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr").to_string();
        let meta = HostProcessMeta {
            pid: std::process::id(),
            role: "gateway".to_string(),
            addr,
            generation: String::new(),
            process_birth: current_process_birth(),
        };
        let status = probe_lock_holder(&meta);
        if !meta.process_birth.is_empty() {
            assert_eq!(status.pid_state, HostPidState::SameProcessAlive);
        } else {
            assert_eq!(status.pid_state, HostPidState::RecycledOrUnverified);
        }
        assert_eq!(status.role, "gateway");
        assert_eq!(status.addr_health, HostAddrHealth::Reachable);
    }

    #[test]
    fn recycled_or_unverified_pid_refuses_blind_kill_advice() {
        let meta = HostProcessMeta {
            pid: std::process::id(),
            role: "serve".to_string(),
            addr: "127.0.0.1:8090".to_string(),
            generation: String::new(),
            process_birth: "stale-generation".to_string(),
        };
        let message = host_lock_conflict_message(Path::new("/tmp/host-process.lock"), &meta);
        assert!(message.contains("pid generation unverified"), "{message}");
        assert!(
            message.contains("Do not kill that pid blindly"),
            "{message}"
        );
        assert!(!message.contains("orphaned"), "{message}");
    }

    #[test]
    fn host_lock_conflict_reports_dead_recorded_pid() {
        let meta = HostProcessMeta {
            pid: 9_999_999,
            role: "serve".to_string(),
            addr: "127.0.0.1:8090".to_string(),
            generation: String::new(),
            process_birth: String::new(),
        };
        let message = host_lock_conflict_message(Path::new("/tmp/host-process.lock"), &meta);
        assert!(message.contains("not running"), "{message}");
        assert!(message.contains("pid 9999999"), "{message}");
    }

    #[test]
    fn write_lock_metadata_truncates_cleanly_on_shorter_payload() {
        let temp = tempfile::tempdir().expect("tempdir");
        let path = temp.path().join("host-process.lock");
        let file = OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&path)
            .expect("open");
        let long_meta = HostProcessMeta {
            pid: 123,
            role: "very-long-role-name-for-padding-test".to_string(),
            addr: "127.0.0.1:8090".to_string(),
            generation: "gen-longer-string".to_string(),
            process_birth: "birth-longer-string".to_string(),
        };
        let short_meta = HostProcessMeta {
            pid: 45,
            role: "s".to_string(),
            addr: "127.0.0.1:9".to_string(),
            generation: String::new(),
            process_birth: String::new(),
        };
        write_lock_metadata(&mut &file, &long_meta).expect("write long");
        write_lock_metadata(&mut &file, &short_meta).expect("write short");
        let mut reader = OpenOptions::new().read(true).open(&path).expect("reopen");
        let read_back = read_lock_metadata_from_file(&mut reader).expect("valid short json");
        assert_eq!(read_back.pid, 45);
        assert_eq!(read_back.role, "s");
    }
}
