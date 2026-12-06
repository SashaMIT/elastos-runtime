use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

const FILE: &str = ".elastos-engine.json";
const SCHEMA: &str = "elastos.local-model-engine/v2";

#[derive(Default)]
struct Inventory {
    entries: Vec<serde_json::Value>,
    directories: Vec<PathBuf>,
    files: Vec<(PathBuf, bool)>,
}

fn scan(bundle: &Path, directory: &Path, inventory: &mut Inventory) -> anyhow::Result<()> {
    inventory.directories.push(directory.to_path_buf());
    for child in fs::read_dir(directory)? {
        let path = child?.path();
        let relative_path = path.strip_prefix(bundle)?;
        if relative_path == Path::new(FILE) {
            continue;
        }
        let relative = relative_path
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("bundle path is not UTF-8"))?
            .replace(std::path::MAIN_SEPARATOR, "/");
        let metadata = fs::symlink_metadata(&path)?;
        if metadata.file_type().is_dir() {
            scan(bundle, &path, inventory)?;
        } else if metadata.file_type().is_file() {
            inventory.entries.push(serde_json::json!({
                "path": relative,
                "sha256": super::compute_sha256_checksum(&path)?,
                "type": "file"
            }));
            inventory
                .files
                .push((path, metadata.permissions().mode() & 0o111 != 0));
        } else if metadata.file_type().is_symlink() {
            let target = fs::read_link(&path)?;
            if target.as_os_str().is_empty() || unsafe_path(&target) {
                anyhow::bail!("bundle symlink target is unsafe");
            }
            inventory.entries.push(serde_json::json!({
                "path": relative,
                "target": target
                    .to_str()
                    .ok_or_else(|| anyhow::anyhow!("bundle symlink target is not UTF-8"))?,
                "type": "symlink"
            }));
        } else {
            anyhow::bail!("bundle contains a special file");
        }
    }
    Ok(())
}

fn unsafe_path(path: &Path) -> bool {
    path.is_absolute()
        || path.components().any(|part| {
            matches!(
                part,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
}

fn protected(path: &Path, modes: &[u32], one_link: bool) -> bool {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return false;
    };
    metadata.uid() == unsafe { libc::getuid() }
        && (!one_link || metadata.nlink() == 1)
        && (modes.is_empty() || modes.contains(&(metadata.permissions().mode() & 0o7777)))
}

fn expected(
    bundle: &Path,
    version: &str,
    platform: &str,
    archive_sha256: &str,
    binary_path: &str,
) -> anyhow::Result<(serde_json::Value, Inventory)> {
    let binary_path = Path::new(binary_path);
    if unsafe_path(binary_path) {
        anyhow::bail!("bundle executable path is unsafe");
    }
    let binary = fs::symlink_metadata(bundle.join(binary_path))?;
    if !binary.file_type().is_file() || binary.permissions().mode() & 0o111 == 0 {
        anyhow::bail!("bundle executable is not a regular executable file");
    }
    let mut inventory = Inventory::default();
    scan(bundle, bundle, &mut inventory)?;
    inventory
        .entries
        .sort_by(|left, right| left["path"].as_str().cmp(&right["path"].as_str()));
    Ok((
        serde_json::json!({
            "archive_sha256": archive_sha256,
            "entries": inventory.entries,
            "platform": platform,
            "schema": SCHEMA,
            "version": version
        }),
        inventory,
    ))
}

fn validate_protection(bundle: &Path, inventory: &Inventory) -> anyhow::Result<()> {
    if inventory
        .directories
        .iter()
        .any(|path| !protected(path, &[0o500], false))
        || inventory
            .files
            .iter()
            .any(|(path, _)| !protected(path, &[0o400, 0o500], true))
    {
        anyhow::bail!("bundle protection is invalid");
    }
    let receipt = fs::symlink_metadata(bundle.join(FILE))?;
    if !receipt.file_type().is_file() || !protected(&bundle.join(FILE), &[0o400], true) {
        anyhow::bail!("bundle receipt protection is invalid");
    }
    Ok(())
}

pub(super) fn verify(
    bundle: &Path,
    version: &str,
    platform: &str,
    archive_sha256: &str,
    binary_path: &str,
) -> anyhow::Result<()> {
    let receipt = bundle.join(FILE);
    if !fs::symlink_metadata(&receipt)?.file_type().is_file() {
        anyhow::bail!("bundle receipt is not a regular file");
    }
    let (expected, inventory) = expected(bundle, version, platform, archive_sha256, binary_path)?;
    if serde_json::from_slice::<serde_json::Value>(&fs::read(receipt)?)? != expected {
        anyhow::bail!("bundle receipt does not match its inventory");
    }
    validate_protection(bundle, &inventory)
}

/// Read bounded identity facts for dispatch projection. Full payload verification
/// remains required for Init and new engine starts, not for catalog polling.
pub(super) fn identity(
    bundle: &Path,
    version: &str,
    platform: &str,
    archive_sha256: &str,
    binary_path: &str,
) -> anyhow::Result<(String, String)> {
    use sha2::{Digest as _, Sha256};
    use std::io::Read as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    anyhow::ensure!(
        !binary_path.is_empty()
            && binary_path.len() <= 4096
            && Path::new(binary_path)
                .components()
                .all(|part| matches!(part, Component::Normal(_))),
        "invalid engine path"
    );
    let binary = bundle.join(binary_path);
    let mut parent = binary.parent();
    while let Some(directory) = parent {
        anyhow::ensure!(
            directory.starts_with(bundle)
                && fs::symlink_metadata(directory)?.is_dir()
                && protected(directory, &[0o500], false),
            "engine parent protection is invalid"
        );
        if directory == bundle {
            break;
        }
        parent = directory.parent();
    }
    anyhow::ensure!(
        binary.canonicalize()? == binary
            && fs::symlink_metadata(&binary)?.is_file()
            && protected(bundle, &[0o500], false)
            && protected(&binary, &[0o500], true),
        "engine identity protection is invalid"
    );
    let receipt = bundle.join(FILE);
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(&receipt)?;
    let before = file.metadata()?;
    anyhow::ensure!(
        before.is_file()
            && before.len() <= 256 * 1024
            && before.uid() == unsafe { libc::geteuid() }
            && before.nlink() == 1
            && before.mode() & 0o7777 == 0o400,
        "engine receipt is unavailable"
    );
    let mut bytes = Vec::new();
    (&file).take(256 * 1024 + 1).read_to_end(&mut bytes)?;
    let after = file.metadata()?;
    anyhow::ensure!(
        bytes.len() <= 256 * 1024
            && before.len() == after.len()
            && before.mtime() == after.mtime()
            && before.mtime_nsec() == after.mtime_nsec()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec()
            && fs::symlink_metadata(&receipt)?.ino() == after.ino(),
        "engine receipt changed"
    );
    let value: serde_json::Value = serde_json::from_slice(&bytes)?;
    anyhow::ensure!(
        value.as_object().is_some_and(|o| o.len() == 5)
            && value["schema"] == SCHEMA
            && value["version"] == version
            && value["platform"] == platform
            && value["archive_sha256"] == archive_sha256,
        "engine receipt identity mismatch"
    );
    let entries = value["entries"]
        .as_array()
        .ok_or_else(|| anyhow::anyhow!("engine inventory unavailable"))?;
    anyhow::ensure!(entries.len() <= 1024, "engine inventory exceeds bound");
    let matching: Vec<_> = entries
        .iter()
        .filter(|e| e["path"] == binary_path)
        .collect();
    anyhow::ensure!(
        matching.len() == 1
            && matching[0]["type"] == "file"
            && matching[0].as_object().is_some_and(|o| o.len() == 3),
        "engine receipt entry unavailable"
    );
    let digest = matching[0]["sha256"].as_str().unwrap_or("");
    anyhow::ensure!(
        digest.len() == 71
            && digest.starts_with("sha256:")
            && digest[7..]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "engine receipt digest invalid"
    );
    Ok((
        digest.into(),
        format!("sha256:{:x}", Sha256::digest(&bytes)),
    ))
}

pub(super) fn write(
    bundle: &Path,
    version: &str,
    platform: &str,
    archive_sha256: &str,
    binary_path: &str,
) -> anyhow::Result<()> {
    let receipt = bundle.join(FILE);
    if fs::symlink_metadata(&receipt).is_ok() {
        anyhow::bail!("bundle contains the reserved receipt path");
    }
    let (payload, mut inventory) =
        expected(bundle, version, platform, archive_sha256, binary_path)?;
    if inventory
        .directories
        .iter()
        .any(|path| !protected(path, &[], false))
        || inventory
            .files
            .iter()
            .any(|(path, _)| !protected(path, &[], true))
    {
        anyhow::bail!("bundle ownership or link count is invalid");
    }
    let mut output = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&receipt)?;
    serde_json::to_writer(&mut output, &payload)?;
    output.write_all(b"\n")?;
    fs::set_permissions(&receipt, fs::Permissions::from_mode(0o400))?;
    for (path, executable) in &inventory.files {
        fs::set_permissions(
            path,
            fs::Permissions::from_mode(if *executable { 0o500 } else { 0o400 }),
        )?;
    }
    inventory
        .directories
        .sort_by_key(|path| std::cmp::Reverse(path.components().count()));
    for path in &inventory.directories {
        fs::set_permissions(path, fs::Permissions::from_mode(0o500))?;
    }
    validate_protection(bundle, &inventory)
}

/// Removes a protected engine tree. A tombstone rename needs only parent write
/// permission; the sealed bundle can stay read-only until the tombstone is removed.
#[cfg(unix)]
pub(crate) fn remove_protected_tree(path: &Path) -> anyhow::Result<()> {
    let tombstone = removal_tombstone(path)?;
    // The installation writer serializes changes to these two exact names.
    clear_tombstone(&tombstone)?;
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    anyhow::ensure!(
        metadata.uid() == unsafe { libc::geteuid() },
        "refusing to remove a bundle owned by another user"
    );
    if metadata.is_dir() {
        fs::rename(path, &tombstone)?;
        clear_tombstone(&tombstone)?;
    } else {
        fs::remove_file(path)?;
    }
    Ok(())
}

pub(super) const REMOVAL_PREFIX: &str = ".elastos.removing.";

#[cfg(unix)]
pub(super) fn removal_tombstone(path: &Path) -> anyhow::Result<PathBuf> {
    let mut name = std::ffi::OsString::from(REMOVAL_PREFIX);
    name.push(
        path.file_name()
            .ok_or_else(|| anyhow::anyhow!("bundle has no leaf name"))?,
    );
    Ok(path.with_file_name(name))
}

#[cfg(unix)]
pub(super) fn clear_tombstone(path: &Path) -> anyhow::Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error.into()),
    };
    anyhow::ensure!(
        metadata.is_dir() && metadata.uid() == unsafe { libc::geteuid() },
        "refusing to remove unrecognized bundle tombstone {}",
        path.display()
    );
    if let Err(error) = fs::remove_dir_all(path) {
        if error.kind() != std::io::ErrorKind::PermissionDenied {
            return Err(error.into());
        }
        grant_user_write_tree(path)?;
        fs::remove_dir_all(path)?;
    }
    Ok(())
}

#[cfg(not(unix))]
pub(crate) fn remove_protected_tree(path: &Path) -> anyhow::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_dir() => fs::remove_dir_all(path)?,
        Ok(_) => fs::remove_file(path)?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[cfg(unix)]
fn grant_user_write_tree(root: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;

    let mut pending = vec![root.to_path_buf()];
    while let Some(path) = pending.pop() {
        let directory = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(&path)?;
        let meta = directory.metadata()?;
        anyhow::ensure!(
            meta.uid() == unsafe { libc::geteuid() },
            "refusing to change a directory owned by another user"
        );
        if meta.mode() & 0o200 == 0 {
            directory.set_permissions(fs::Permissions::from_mode(meta.mode() | 0o200))?;
        }
        for child in fs::read_dir(path)? {
            let child = child?;
            if child.file_type()?.is_dir() {
                pending.push(child.path());
            }
        }
    }
    Ok(())
}
