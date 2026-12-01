//! Shared host storage charges for a remote seal's spool and private import.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use crate::protected_content_runtime::{
    host_storage_refusal, lock_host_share_writes, protected_content_root,
    validate_owner_only_directory, write_owner_only_bytes,
};

const STORAGE_DIR: &str = "remote-seal-storage";
const STAGING_CHARGE: &str = "staging-bytes";
const IMPORT_CHARGE: &str = "import-bytes";
const IMPORT_SETTLED: &str = "import-settled";
const CREATOR: &str = "creator";
const EXPIRES_AT: &str = "expires-at";
const SPOOL: &str = "publish-payload";
const STORAGE_UNAVAILABLE: &str = "host_storage_unavailable";
const CREATOR_QUOTA_EXCEEDED: &str = "creator_quota_exceeded";
// Two maximum-size uploads can each hold a staging charge and a durable import
// charge during settlement. Keep that worst-case transition inside one bound.
const CREATOR_STORAGE_QUOTA_BYTES: u64 = 8 * 1024 * 1024 * 1024;
const MAX_CREATOR_BYTES: u64 = 256;
#[cfg(test)]
const LOCAL_STORAGE_OWNER: &str = "local-runtime";

/// The last user removes the staging charge only after the spool is gone.
/// The import charge is durable because Kubo can write blocks before an
/// error or a lost reply. It remains part of the host's storage total.
pub(crate) struct RemoteSealStorage {
    root: PathBuf,
    spool: PathBuf,
    staging_bytes: u64,
}

impl RemoteSealStorage {
    #[cfg(test)]
    pub(crate) async fn reserve(
        data_dir: &Path,
        staging_bytes: u64,
    ) -> Result<Arc<Self>, &'static str> {
        Self::reserve_for_creator(data_dir, LOCAL_STORAGE_OWNER, staging_bytes, u64::MAX).await
    }

    pub(crate) async fn reserve_for_creator(
        data_dir: &Path,
        creator: &str,
        staging_bytes: u64,
        expires_at: u64,
    ) -> Result<Arc<Self>, &'static str> {
        Self::reserve_with_quota(
            data_dir,
            creator,
            staging_bytes,
            expires_at,
            CREATOR_STORAGE_QUOTA_BYTES,
        )
        .await
    }

    async fn reserve_with_quota(
        data_dir: &Path,
        creator: &str,
        staging_bytes: u64,
        expires_at: u64,
        creator_quota: u64,
    ) -> Result<Arc<Self>, &'static str> {
        if creator.is_empty()
            || creator.len() as u64 > MAX_CREATOR_BYTES
            || !creator.bytes().all(|byte| byte.is_ascii_graphic())
            || expires_at == 0
        {
            return Err(STORAGE_UNAVAILABLE);
        }
        let _guard = lock_host_share_writes().await;
        admit(data_dir, staging_bytes)?;
        admit_creator(data_dir, creator, staging_bytes, creator_quota)?;
        let parent = storage_root(data_dir);
        let protected = protected_content_root(data_dir);
        crate::protected_content_config::ensure_owner_only_dir(
            &protected,
            "protected content root",
        )
        .map_err(|_| STORAGE_UNAVAILABLE)?;
        crate::protected_content_config::ensure_owner_only_dir(&parent, "remote seal storage")
            .map_err(|_| STORAGE_UNAVAILABLE)?;
        let mut builder = tempfile::Builder::new();
        builder.prefix("seal-");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            builder.permissions(fs::Permissions::from_mode(0o700));
        }
        let directory = builder.tempdir_in(&parent).map_err(storage_unavailable)?;
        crate::protected_content_config::ensure_owner_only_dir(
            &directory.path().join(SPOOL),
            "remote seal spool",
        )
        .map_err(storage_unavailable)?;
        write_owner_only_bytes(
            &directory.path().join(STAGING_CHARGE),
            staging_bytes.to_string().as_bytes(),
        )
        .map_err(storage_unavailable)?;
        write_owner_only_bytes(&directory.path().join(CREATOR), creator.as_bytes())
            .map_err(storage_unavailable)?;
        write_owner_only_bytes(
            &directory.path().join(EXPIRES_AT),
            expires_at.to_string().as_bytes(),
        )
        .map_err(storage_unavailable)?;
        #[cfg(unix)]
        for dir in [&parent, &protected, data_dir] {
            File::open(dir)
                .and_then(|file| file.sync_all())
                .map_err(storage_unavailable)?;
        }
        let root = directory.keep();
        let spool = root.join(SPOOL);
        Ok(Arc::new(Self {
            root,
            spool,
            staging_bytes,
        }))
    }

    pub(crate) fn directory(&self) -> &Path {
        &self.spool
    }

    pub(super) fn charge_root(&self) -> &Path {
        &self.root
    }

    pub(super) fn staging_bytes(&self) -> u64 {
        self.staging_bytes
    }
}

fn storage_unavailable(error: impl std::fmt::Display) -> &'static str {
    tracing::warn!(%error, "remote seal storage reservation failed");
    STORAGE_UNAVAILABLE
}

/// Charge the exact package bytes before Content sends the immutable spool to
/// private IPFS. A retry of the same package uses the existing charge.
pub(crate) async fn reserve_spool_import(
    data_dir: &Path,
    spool: &Path,
    bytes: u64,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        is_remote_seal_spool(data_dir, spool),
        "invalid remote seal spool"
    );
    let root = spool
        .parent()
        .expect("remote seal spool has a charge directory");
    let _guard = lock_host_share_writes().await;
    let staging = read_charge(&root.join(STAGING_CHARGE))?
        .ok_or_else(|| anyhow::anyhow!("remote seal staging charge unavailable"))?;
    anyhow::ensure!(
        bytes <= staging,
        "remote seal staging exceeds its reservation"
    );
    let path = root.join(IMPORT_CHARGE);
    if let Some(held) = read_charge(&path)? {
        anyhow::ensure!(held == bytes, "remote seal import charge changed");
        // Content is about to issue the exact import again. A reply from the
        // earlier attempt does not settle this new use of the spool.
        match fs::remove_file(root.join(IMPORT_SETTLED)) {
            Ok(()) => {
                #[cfg(unix)]
                File::open(root)?.sync_all()?;
            }
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        return Ok(());
    }
    admit(data_dir, bytes).map_err(anyhow::Error::msg)?;
    let creator = read_text(&root.join(CREATOR), MAX_CREATOR_BYTES)?
        .ok_or_else(|| anyhow::anyhow!("remote seal creator unavailable"))?;
    admit_creator(data_dir, &creator, bytes, CREATOR_STORAGE_QUOTA_BYTES)
        .map_err(anyhow::Error::msg)?;
    write_owner_only_bytes(&path, bytes.to_string().as_bytes())
}

/// Record that the backend returned from the exact import. An uncertain
/// import can still have the spool open, so a lost response retains both
/// charges until the effect can be reconciled.
pub(crate) fn settle_spool_import(data_dir: &Path, spool: &Path) -> anyhow::Result<()> {
    anyhow::ensure!(
        is_remote_seal_spool(data_dir, spool),
        "invalid remote seal spool"
    );
    let root = spool
        .parent()
        .expect("remote seal spool has a charge directory");
    write_owner_only_bytes(&root.join(IMPORT_SETTLED), b"1")
}

impl Drop for RemoteSealStorage {
    fn drop(&mut self) {
        let import = read_charge(&self.root.join(IMPORT_CHARGE));
        let settled = read_charge(&self.root.join(IMPORT_SETTLED));
        match (&import, &settled) {
            (Ok(None), Ok(None)) | (Ok(Some(_)), Ok(Some(1))) => {}
            _ => return,
        }
        match fs::remove_dir_all(self.directory()) {
            Ok(()) => {}
            Err(error) if error.kind() == ErrorKind::NotFound => {}
            Err(error) => {
                tracing::warn!(%error, "remote seal staging remains charged after cleanup failed");
                return;
            }
        }
        // Keep the parent even on successful cleanup when an import was
        // dispatched. Never unlink a durable charge for uncertain effects.
        if fs::remove_file(self.root.join(STAGING_CHARGE)).is_ok()
            && import.is_ok_and(|charge| charge.is_none())
        {
            let _ = fs::remove_file(self.root.join(CREATOR));
            let _ = fs::remove_file(self.root.join(EXPIRES_AT));
            let _ = fs::remove_dir(&self.root);
        }
    }
}

pub(super) fn staging_reservation(
    layout: &elastos_protected_content_contracts::ClearLayoutV1,
) -> anyhow::Result<u64> {
    use elastos_protected_content_contracts::ClearLayoutV1;
    use elastos_protected_content_provider_contracts::{
        MAX_OBJECT_FRAMED_CHUNK_BYTES_V1, MAX_OBJECT_FRAMED_HEADER_BYTES_V1,
        MAX_OBJECT_PLAINTEXT_CHUNK_BYTES_V1, MAX_PROTECT_MEDIA_PART_BYTES_V1,
    };

    let encrypted = match layout {
        ClearLayoutV1::Object { length, .. } => {
            let overhead = MAX_OBJECT_FRAMED_CHUNK_BYTES_V1 - MAX_OBJECT_PLAINTEXT_CHUNK_BYTES_V1;
            length
                + length.div_ceil(MAX_OBJECT_PLAINTEXT_CHUNK_BYTES_V1 as u64) * overhead as u64
                + MAX_OBJECT_FRAMED_HEADER_BYTES_V1 as u64
        }
        ClearLayoutV1::DashV2 { .. } => {
            // The two extra files are the rebuilt MPD and the identity.
            (layout.parts()?.len() as u64 + 2) * MAX_PROTECT_MEDIA_PART_BYTES_V1 as u64
        }
    };
    Ok(encrypted + crate::content::MAX_LOCAL_OBJECT_MANIFEST_BYTES)
}

fn admit(data_dir: &Path, bytes: u64) -> Result<(), &'static str> {
    match host_storage_refusal(data_dir, bytes) {
        None => Ok(()),
        Some(refusal) => Err(match refusal["code"].as_str() {
            Some(crate::host_trust::HOST_STORAGE_MAX_UNSET) => {
                crate::host_trust::HOST_STORAGE_MAX_UNSET
            }
            Some(crate::host_trust::HOST_STORAGE_FULL) => crate::host_trust::HOST_STORAGE_FULL,
            _ => STORAGE_UNAVAILABLE,
        }),
    }
}

fn admit_creator(
    data_dir: &Path,
    creator: &str,
    bytes: u64,
    quota: u64,
) -> Result<(), &'static str> {
    let used = creator_storage_bytes(data_dir, creator).map_err(storage_unavailable)?;
    if bytes > quota || used > quota - bytes {
        return Err(CREATOR_QUOTA_EXCEEDED);
    }
    Ok(())
}

fn storage_root(data_dir: &Path) -> PathBuf {
    protected_content_root(data_dir).join(STORAGE_DIR)
}

pub(crate) fn is_remote_seal_spool(data_dir: &Path, path: &Path) -> bool {
    path.file_name().is_some_and(|name| name == SPOOL)
        && path.parent().is_some_and(|parent| {
            parent.parent() == Some(storage_root(data_dir).as_path())
                && parent
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with("seal-"))
        })
}

pub(crate) fn host_remote_seal_storage_bytes(data_dir: &Path) -> anyhow::Result<u64> {
    let root = storage_root(data_dir);
    match fs::symlink_metadata(&root) {
        Ok(_) => validate_owner_only_directory(&root, "remote seal storage")?,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error.into()),
    }
    let mut total = 0_u64;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        anyhow::ensure!(
            entry.file_type()?.is_dir(),
            "invalid remote seal storage entry"
        );
        for charge in [STAGING_CHARGE, IMPORT_CHARGE] {
            total = total.saturating_add(read_charge(&entry.path().join(charge))?.unwrap_or(0));
        }
    }
    Ok(total)
}

fn creator_storage_bytes(data_dir: &Path, creator: &str) -> anyhow::Result<u64> {
    let root = storage_root(data_dir);
    match fs::symlink_metadata(&root) {
        Ok(_) => validate_owner_only_directory(&root, "remote seal storage")?,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error.into()),
    }
    let mut total = 0_u64;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        anyhow::ensure!(
            entry.file_type()?.is_dir(),
            "invalid remote seal storage entry"
        );
        let path = entry.path();
        if read_text(&path.join(CREATOR), MAX_CREATOR_BYTES)?.as_deref() == Some(creator) {
            for charge in [STAGING_CHARGE, IMPORT_CHARGE] {
                total = total.saturating_add(read_charge(&path.join(charge))?.unwrap_or(0));
            }
        }
    }
    Ok(total)
}

pub(super) fn garbage_collect_expired_unsealed(
    data_dir: &Path,
    now: u64,
    active_roots: &BTreeSet<PathBuf>,
) -> anyhow::Result<usize> {
    let root = storage_root(data_dir);
    match fs::symlink_metadata(&root) {
        Ok(_) => validate_owner_only_directory(&root, "remote seal storage")?,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error.into()),
    }
    let active_roots = ActiveRoots::new(active_roots)?;
    let mut removed = 0;
    for entry in fs::read_dir(&root)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name();
        let name = name
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("invalid remote seal storage entry"))?;
        anyhow::ensure!(
            entry.file_type()?.is_dir() && name.starts_with("seal-"),
            "invalid remote seal storage entry"
        );
        let metadata = fs::symlink_metadata(&path)?;
        anyhow::ensure!(metadata.is_dir(), "invalid remote seal storage entry");
        if active_roots.contains(&path, &metadata)?
            || read_charge(&path.join(IMPORT_CHARGE))?.is_some()
        {
            continue;
        }
        let Some(expires_at) = read_charge(&path.join(EXPIRES_AT))? else {
            // A pre-quota directory has no expiry metadata. Retain it for the
            // existing uncertain-effect reconciliation rather than guessing.
            continue;
        };
        if now < expires_at {
            continue;
        }
        remove_tree_no_follow(&path, &metadata)?;
        removed += 1;
    }
    #[cfg(unix)]
    if removed > 0 {
        File::open(&root)?.sync_all()?;
    }
    Ok(removed)
}

struct ActiveRoots {
    paths: BTreeSet<PathBuf>,
    canonical: BTreeSet<PathBuf>,
    #[cfg(unix)]
    identities: BTreeSet<(u64, u64)>,
}

impl ActiveRoots {
    fn new(paths: &BTreeSet<PathBuf>) -> anyhow::Result<Self> {
        let mut canonical = BTreeSet::new();
        #[cfg(unix)]
        let mut identities = BTreeSet::new();
        for path in paths {
            let metadata = fs::symlink_metadata(path)?;
            anyhow::ensure!(
                metadata.is_dir() && !metadata.file_type().is_symlink(),
                "invalid active remote seal storage root"
            );
            canonical.insert(fs::canonicalize(path)?);
            #[cfg(unix)]
            identities.insert(file_identity(&metadata));
        }
        Ok(Self {
            paths: paths.clone(),
            canonical,
            #[cfg(unix)]
            identities,
        })
    }

    fn contains(&self, path: &Path, metadata: &fs::Metadata) -> anyhow::Result<bool> {
        if self.paths.contains(path) || self.canonical.contains(&fs::canonicalize(path)?) {
            return Ok(true);
        }
        #[cfg(unix)]
        if self.identities.contains(&file_identity(metadata)) {
            return Ok(true);
        }
        Ok(false)
    }
}

#[cfg(unix)]
fn file_identity(metadata: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt as _;
    (metadata.dev(), metadata.ino())
}

#[cfg(unix)]
fn remove_tree_no_follow(path: &Path, expected: &fs::Metadata) -> anyhow::Result<()> {
    use elastos_common::owned_removal::{remove_owned, FileIdentity};

    let parent = path
        .parent()
        .ok_or_else(|| anyhow::anyhow!("remote seal storage entry has no parent"))?;
    let name = path
        .file_name()
        .ok_or_else(|| anyhow::anyhow!("remote seal storage entry has no name"))?;
    let parent = fs::canonicalize(parent)?;
    let removed = remove_owned(&parent, Path::new(name), Some(FileIdentity::of(expected)))?;
    anyhow::ensure!(removed, "remote seal storage entry changed");
    Ok(())
}

#[cfg(not(unix))]
fn remove_tree_no_follow(path: &Path, expected: &fs::Metadata) -> anyhow::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    anyhow::ensure!(
        same_non_unix_file(expected, &metadata),
        "remote seal storage entry changed"
    );
    if metadata.file_type().is_symlink() || metadata.is_file() {
        fs::remove_file(path)?;
        return Ok(());
    }
    anyhow::ensure!(metadata.is_dir(), "invalid remote seal storage entry");
    for entry in fs::read_dir(path)? {
        let path = entry?.path();
        let metadata = fs::symlink_metadata(&path)?;
        remove_tree_no_follow(&path, &metadata)?;
    }
    let metadata = fs::symlink_metadata(path)?;
    anyhow::ensure!(
        same_non_unix_file(expected, &metadata),
        "remote seal storage entry changed"
    );
    fs::remove_dir(path)?;
    Ok(())
}

#[cfg(not(unix))]
fn same_non_unix_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    left.is_dir() == right.is_dir()
        && left.is_file() == right.is_file()
        && left.file_type().is_symlink() == right.file_type().is_symlink()
        && left.len() == right.len()
}

fn read_text(path: &Path, max_bytes: u64) -> anyhow::Result<Option<String>> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let metadata = file.metadata()?;
    anyhow::ensure!(
        metadata.is_file() && metadata.len() <= max_bytes,
        "invalid remote seal storage metadata"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        anyhow::ensure!(
            metadata.mode() & 0o777 == 0o600 && metadata.nlink() == 1,
            "unsafe remote seal storage metadata"
        );
    }
    let mut bytes = String::new();
    file.take(max_bytes + 1).read_to_string(&mut bytes)?;
    anyhow::ensure!(
        !bytes.is_empty() && bytes.len() as u64 <= max_bytes,
        "invalid remote seal storage metadata"
    );
    Ok(Some(bytes))
}

pub(crate) fn read_charge(path: &Path) -> anyhow::Result<Option<u64>> {
    let mut options = fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    let file = match options.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    anyhow::ensure!(
        file.metadata()?.is_file(),
        "invalid remote seal storage charge"
    );
    let mut bytes = String::new();
    file.take(21).read_to_string(&mut bytes)?;
    anyhow::ensure!(
        !bytes.is_empty() && bytes.len() <= 20 && bytes.bytes().all(|byte| byte.is_ascii_digit()),
        "invalid remote seal storage charge"
    );
    Ok(Some(bytes.parse()?))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::protected_content_runtime::{guarded_host_share_write, host_custody_storage_bytes};
    use serde_json::json;
    use tokio::sync::oneshot;

    #[tokio::test]
    async fn an_inflight_spool_stays_charged_after_the_session_handle_is_released() {
        let home = tempfile::tempdir().unwrap();
        let data_dir = home.path().to_path_buf();
        crate::host_trust::write_host_trust(
            &data_dir,
            crate::host_trust::HostTrustModeV1::WciOperated,
            Some(100),
        )
        .unwrap();
        let storage = RemoteSealStorage::reserve(&data_dir, 100).await.unwrap();
        let path = storage.directory().to_path_buf();
        let inflight = Arc::clone(&storage);
        let (resume, wait) = oneshot::channel();
        let writing = tokio::spawn(async move {
            wait.await.unwrap();
            fs::write(inflight.directory().join("part"), [0; 100]).unwrap();
        });

        // The service map releases an expired session, but the pending part
        // owns the same spool while it can still write.
        drop(storage);
        assert!(path.is_dir());
        let denied = guarded_host_share_write(
            data_dir.clone(),
            1,
            || false,
            || async { Ok(json!({"status": "ok"})) },
        )
        .await
        .unwrap();
        assert_eq!(denied["code"], crate::host_trust::HOST_STORAGE_FULL);
        assert_eq!(host_custody_storage_bytes(&data_dir).unwrap(), 100);

        resume.send(()).unwrap();
        writing.await.unwrap();
        assert!(!path.exists());
        assert_eq!(host_custody_storage_bytes(&data_dir).unwrap(), 0);
    }

    #[tokio::test]
    async fn an_uncertain_import_remains_charged_without_double_charging_a_retry() {
        let home = tempfile::tempdir().unwrap();
        let data_dir = home.path();
        crate::host_trust::write_host_trust(
            data_dir,
            crate::host_trust::HostTrustModeV1::WciOperated,
            Some(100),
        )
        .unwrap();
        let storage = RemoteSealStorage::reserve(data_dir, 60).await.unwrap();
        let spool = storage.directory().to_path_buf();
        assert!(reserve_spool_import(data_dir, &spool, 41).await.is_err());
        reserve_spool_import(data_dir, &spool, 40).await.unwrap();
        settle_spool_import(data_dir, &spool).unwrap();
        reserve_spool_import(data_dir, &spool, 40).await.unwrap();
        assert!(reserve_spool_import(data_dir, &spool, 39).await.is_err());
        assert_eq!(host_custody_storage_bytes(data_dir).unwrap(), 100);
        drop(storage);
        assert!(spool.exists());
        assert_eq!(host_custody_storage_bytes(data_dir).unwrap(), 100);
        assert!(host_storage_refusal(data_dir, 1).is_some());
    }

    #[tokio::test]
    async fn per_creator_storage_quota_refuses_only_the_over_limit_creator() {
        let home = tempfile::tempdir().unwrap();
        let data_dir = home.path();
        crate::host_trust::write_host_trust(
            data_dir,
            crate::host_trust::HostTrustModeV1::WciOperated,
            Some(1_000),
        )
        .unwrap();

        let first =
            RemoteSealStorage::reserve_with_quota(data_dir, "did:key:creator-a", 60, 200, 100)
                .await
                .unwrap();
        assert!(matches!(
            RemoteSealStorage::reserve_with_quota(data_dir, "did:key:creator-a", 41, 200, 100,)
                .await,
            Err(CREATOR_QUOTA_EXCEEDED)
        ));
        let other =
            RemoteSealStorage::reserve_with_quota(data_dir, "did:key:creator-b", 41, 200, 100)
                .await
                .unwrap();
        assert_eq!(
            creator_storage_bytes(data_dir, "did:key:creator-a").unwrap(),
            60
        );
        assert_eq!(
            creator_storage_bytes(data_dir, "did:key:creator-b").unwrap(),
            41
        );
        drop((first, other));
    }

    #[tokio::test]
    async fn production_creator_storage_quota_accepts_the_boundary_only() {
        let home = tempfile::tempdir().unwrap();
        let data_dir = home.path();
        crate::host_trust::write_host_trust(
            data_dir,
            crate::host_trust::HostTrustModeV1::WciOperated,
            Some(CREATOR_STORAGE_QUOTA_BYTES * 3),
        )
        .unwrap();

        let boundary = RemoteSealStorage::reserve_for_creator(
            data_dir,
            "did:key:creator-at-boundary",
            CREATOR_STORAGE_QUOTA_BYTES,
            100,
        )
        .await
        .unwrap();
        assert!(matches!(
            RemoteSealStorage::reserve_for_creator(
                data_dir,
                "did:key:creator-over-boundary",
                CREATOR_STORAGE_QUOTA_BYTES + 1,
                100,
            )
            .await,
            Err(CREATOR_QUOTA_EXCEEDED)
        ));
        drop(boundary);
    }

    #[tokio::test]
    async fn orphan_gc_removes_only_expired_unsealed_staging() {
        let home = tempfile::tempdir().unwrap();
        let data_dir = home.path();
        crate::host_trust::write_host_trust(
            data_dir,
            crate::host_trust::HostTrustModeV1::WciOperated,
            Some(1_000),
        )
        .unwrap();
        let expired =
            RemoteSealStorage::reserve_with_quota(data_dir, "did:key:expired", 10, 100, 1_000)
                .await
                .unwrap();
        let active =
            RemoteSealStorage::reserve_with_quota(data_dir, "did:key:active", 10, 100, 1_000)
                .await
                .unwrap();
        let sealed =
            RemoteSealStorage::reserve_with_quota(data_dir, "did:key:sealed", 10, 100, 1_000)
                .await
                .unwrap();
        write_owner_only_bytes(&sealed.root.join(IMPORT_CHARGE), b"10").unwrap();
        let expired_root = expired.root.clone();
        let active_root = active.root.clone();
        let sealed_root = sealed.root.clone();
        let outside = data_dir.join("outside-orphan-gc");
        fs::write(&outside, b"keep").unwrap();
        std::os::unix::fs::symlink(&outside, expired_root.join("outside-link")).unwrap();
        std::mem::forget((expired, active, sealed));

        let storage_alias = data_dir.join("remote-seal-storage-alias");
        std::os::unix::fs::symlink(active_root.parent().unwrap(), &storage_alias).unwrap();
        let alternate_active_root = storage_alias.join(active_root.file_name().unwrap());
        assert_ne!(alternate_active_root, active_root);
        let active_roots = std::collections::BTreeSet::from([alternate_active_root]);
        assert_eq!(
            garbage_collect_expired_unsealed(data_dir, 100, &active_roots).unwrap(),
            1
        );
        assert!(!expired_root.exists());
        assert_eq!(fs::read(outside).unwrap(), b"keep");
        assert!(active_root.exists());
        assert!(sealed_root.exists());
    }

    #[tokio::test]
    async fn orphan_gc_rejects_link_and_non_directory_active_roots() {
        let home = tempfile::tempdir().unwrap();
        let data_dir = home.path();
        crate::host_trust::write_host_trust(
            data_dir,
            crate::host_trust::HostTrustModeV1::WciOperated,
            Some(1_000),
        )
        .unwrap();
        let active =
            RemoteSealStorage::reserve_with_quota(data_dir, "did:key:active", 10, 100, 1_000)
                .await
                .unwrap();
        let link = data_dir.join("active-link");
        std::os::unix::fs::symlink(&active.root, &link).unwrap();
        assert!(garbage_collect_expired_unsealed(
            data_dir,
            100,
            &std::collections::BTreeSet::from([link])
        )
        .is_err());

        let file = data_dir.join("active-file");
        fs::write(&file, b"not a directory").unwrap();
        assert!(garbage_collect_expired_unsealed(
            data_dir,
            100,
            &std::collections::BTreeSet::from([file])
        )
        .is_err());
        assert!(active.root.is_dir());
    }

    #[test]
    fn active_roots_match_a_renamed_directory_by_file_identity() {
        let home = tempfile::tempdir().unwrap();
        let original = home.path().join("original");
        let moved = home.path().join("moved");
        fs::create_dir(&original).unwrap();
        let active_roots = ActiveRoots::new(&BTreeSet::from([original.clone()])).unwrap();
        fs::rename(&original, &moved).unwrap();
        let metadata = fs::symlink_metadata(&moved).unwrap();

        assert!(!active_roots.paths.contains(&moved));
        assert!(!active_roots
            .canonical
            .contains(&fs::canonicalize(&moved).unwrap()));
        assert!(active_roots.contains(&moved, &metadata).unwrap());
    }
}
