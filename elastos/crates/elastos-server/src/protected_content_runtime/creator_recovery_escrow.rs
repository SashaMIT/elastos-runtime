//! Creator recovery sidecars bound to the Home Recovery Kit.

use super::*;

#[cfg(test)]
use crate::api::auth_gateway::MAX_RECOVERY_KIT_FILE_BYTES;
use crate::api::auth_gateway::RECOVERY_KIT_FILE_LIMIT_NOTICE;
use base64::Engine as _;
use elastos_protected_content_contracts::{CreatorRecoveryWrapV1, PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES};
use elastos_runtime::auth::{PrincipalRootProtectorKind, RecoveryKitV1};
use hmac::{Hmac, Mac as _};
use sha2::Sha256;
use std::collections::BTreeMap;
use std::io::Read as _;
use subtle::ConstantTimeEq as _;

const CREATOR_RECOVERY_WRAP_ROOT: &str = "protected-content/creator-recovery-wraps";
const CREATOR_RECOVERY_WRAP_LOCK_FILE: &str = ".lock";
const CREATOR_RECOVERY_WRAP_BINDING_SUFFIX: &str = ".binding";
const CREATOR_RECOVERY_WRAP_BINDING_DOMAIN: &[u8] =
    b"elastos:creator-recovery-wrap-mint-binding:v1";
const MAX_CREATOR_RECOVERY_WRAP_BYTES: usize = 16 * 1024;

struct PreparedCreatorRecoveryWrap {
    canonical_wrap: Vec<u8>,
    mint_binding: [u8; 32],
}

pub(crate) struct PreparedCreatorRecoveryWraps {
    entries: BTreeMap<Digest32, PreparedCreatorRecoveryWrap>,
}

pub(crate) struct CreatorRecoveryWrapReservation {
    root: Option<PathBuf>,
    installed: Vec<(PathBuf, Vec<u8>)>,
    _lock: Option<ExclusiveFileLock>,
}

impl CreatorRecoveryWrapReservation {
    pub(crate) fn keep(self) {}

    pub(crate) fn rollback(self) -> anyhow::Result<()> {
        if self.root.is_none() {
            return Ok(());
        }
        #[cfg(unix)]
        let root = self.root.as_ref().expect("reservation root was checked");
        #[cfg(unix)]
        let mut removed = false;
        let mut failures = Vec::new();
        for (path, expected) in self.installed.iter().rev() {
            match read_creator_recovery_wrap_bytes(path) {
                Ok(Some(existing)) if existing.as_slice() == expected.as_slice() => {
                    match fs::remove_file(path) {
                        Ok(()) => {
                            #[cfg(unix)]
                            {
                                removed = true;
                            }
                        }
                        Err(error) => failures.push(error.to_string()),
                    }
                }
                Ok(Some(_)) => {
                    failures.push(
                        "creator recovery wrap reservation changed before rollback".to_string(),
                    );
                }
                Ok(None) => {}
                Err(error) => failures.push(error.to_string()),
            }
        }
        #[cfg(unix)]
        if removed {
            if let Err(error) = sync_runtime_storage_parent(root) {
                failures.push(error.to_string());
            }
        }
        if !failures.is_empty() {
            anyhow::bail!(
                "creator recovery wrap rollback was incomplete: {}",
                failures.join("; ")
            );
        }
        Ok(())
    }
}

/// One principal's Recovery Kit-derived creator recovery authority. Its data
/// key stays in a zeroizing guard so this module can prove that a provider wrap
/// decrypts; only the derived public key crosses the provider boundary.
pub(super) struct CreatorRecoveryAuthority {
    public_key: [u8; PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES],
    data_key: zeroize::Zeroizing<[u8; 32]>,
    principal_id: String,
    localhost_root: String,
}

impl std::fmt::Debug for CreatorRecoveryAuthority {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CreatorRecoveryAuthority([redacted])")
    }
}

impl CreatorRecoveryAuthority {
    pub(super) const fn public_key(&self) -> &[u8; PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES] {
        &self.public_key
    }
}

/// A provider wrap whose public key and envelope commitment were checked at
/// the Runtime boundary. Only this type can reach the sidecar writer.
pub(super) struct ValidatedCreatorRecoveryWrap {
    wrap: CreatorRecoveryWrapV1,
}

impl std::fmt::Debug for ValidatedCreatorRecoveryWrap {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ValidatedCreatorRecoveryWrap([redacted])")
    }
}

/// Returns `None` for a legacy principal that has no Recovery Kit archive.
/// Once an archive exists, unreadable or mismatched material is an error: a
/// mint must not silently lose recovery because protected auth state changed.
pub(super) fn creator_recovery_authority(
    data_dir: &Path,
    principal_id: &str,
) -> anyhow::Result<Option<CreatorRecoveryAuthority>> {
    let localhost_root = crate::auth::principal_localhost_root(principal_id);
    let auth_data_dir = crate::api::gateway::home_launch_auth_data_dir(data_dir);
    let Some(protection) =
        crate::auth::load_principal_root_protection(&auth_data_dir, principal_id, &localhost_root)?
    else {
        return Ok(None);
    };
    let Some(archive) = protection
        .protectors
        .iter()
        .filter(|protector| protector.kind == PrincipalRootProtectorKind::RecoveryKit)
        .find_map(|protector| protector.archive.as_ref())
    else {
        return Ok(None);
    };
    let kit = crate::auth::recovery_kit_from_archive(&auth_data_dir, archive)?;
    crate::auth::verify_recovery_kit_material(&kit)?;
    if kit.principal_id != principal_id
        || kit.localhost_root != localhost_root
        || kit.data_key_id != protection.data_key_id
    {
        anyhow::bail!("Creator recovery key is not bound to this principal root");
    }
    let data_key = zeroize::Zeroizing::new(crate::auth::recovery_kit_data_key(&kit)?);
    let public_key = elastos_protected_content_custody::derive_creator_recovery_public_key(
        &data_key,
        principal_id,
        &localhost_root,
    )
    .map_err(|_| anyhow::anyhow!("Creator recovery key derivation failed"))?;
    Ok(Some(CreatorRecoveryAuthority {
        public_key,
        data_key,
        principal_id: principal_id.to_string(),
        localhost_root,
    }))
}

/// Validates the optional recovery result from a finalized provider response.
/// A request with a recovery key requires one wrap; a legacy request without a
/// key requires no wrap. This prevents a provider from dropping or injecting
/// recovery material at finalization.
pub(super) fn validate_finalized_creator_recovery_wrap(
    authority: Option<&CreatorRecoveryAuthority>,
    envelope: &CustodyEnvelopeV1,
    wrap: Option<CreatorRecoveryWrapV1>,
) -> anyhow::Result<Option<ValidatedCreatorRecoveryWrap>> {
    let envelope_commitment = envelope.manifest().content_key_commitment();
    validate_creator_recovery_wrap_binding(authority, envelope_commitment, wrap)
}

fn validate_creator_recovery_wrap_binding(
    authority: Option<&CreatorRecoveryAuthority>,
    envelope_commitment: Digest32,
    wrap: Option<CreatorRecoveryWrapV1>,
) -> anyhow::Result<Option<ValidatedCreatorRecoveryWrap>> {
    let (authority, wrap) = match (authority, wrap) {
        (None, None) => return Ok(None),
        (Some(authority), Some(wrap)) => (authority, wrap),
        _ => {
            return Err(anyhow::anyhow!(
                "Runtime custody creator recovery output is invalid"
            ))
        }
    };
    if wrap.creator_recovery_public_key() != authority.public_key()
        || wrap.envelope_commitment() != envelope_commitment
    {
        anyhow::bail!("Runtime custody creator recovery output is invalid");
    }
    elastos_protected_content_custody::verify_creator_backup_cek(
        &wrap,
        envelope_commitment,
        &authority.data_key,
        &authority.principal_id,
        &authority.localhost_root,
    )
    .map_err(|_| anyhow::anyhow!("Runtime custody creator recovery output is invalid"))?;
    Ok(Some(ValidatedCreatorRecoveryWrap { wrap }))
}

/// Persists one immutable canonical sidecar before the mint's custody effect.
/// `mint_id` and the manifest's content-key commitment come from the exact
/// draft that will be provisioned, so the pathname cannot be rebound to
/// another escrowed key.
pub(super) fn persist_creator_recovery_wrap(
    data_dir: &Path,
    mint_id: Digest32,
    envelope_commitment: Digest32,
    validated: &ValidatedCreatorRecoveryWrap,
) -> anyhow::Result<()> {
    if validated.wrap.envelope_commitment() != envelope_commitment {
        anyhow::bail!("Runtime custody creator recovery mint binding is invalid");
    }
    persist_creator_recovery_wrap_file(data_dir, mint_id, &validated.wrap)
}

fn creator_recovery_wrap_root(data_dir: &Path) -> PathBuf {
    data_dir.join(CREATOR_RECOVERY_WRAP_ROOT)
}

fn creator_recovery_wrap_path(data_dir: &Path, mint_id: Digest32) -> PathBuf {
    creator_recovery_wrap_root(data_dir).join(format!("{}.bin", hex::encode(mint_id.as_bytes())))
}

fn creator_recovery_wrap_binding_path(data_dir: &Path, mint_id: Digest32) -> PathBuf {
    creator_recovery_wrap_root(data_dir).join(format!(
        "{}{}",
        hex::encode(mint_id.as_bytes()),
        CREATOR_RECOVERY_WRAP_BINDING_SUFFIX
    ))
}

fn creator_recovery_wrap_mint_binding(
    data_key: &[u8; 32],
    principal_id: &str,
    localhost_root: &str,
    mint_id: Digest32,
    canonical_wrap: &[u8],
) -> [u8; 32] {
    let mut mac = <Hmac<Sha256> as hmac::Mac>::new_from_slice(data_key)
        .expect("HMAC accepts a 32-byte recovery data key");
    mac.update(CREATOR_RECOVERY_WRAP_BINDING_DOMAIN);
    for value in [
        principal_id.as_bytes(),
        localhost_root.as_bytes(),
        mint_id.as_bytes(),
        canonical_wrap,
    ] {
        mac.update(&(value.len() as u64).to_be_bytes());
        mac.update(value);
    }
    mac.finalize().into_bytes().into()
}

fn read_creator_recovery_wrap_mint_binding(
    data_dir: &Path,
    mint_id: Digest32,
) -> anyhow::Result<Option<[u8; 32]>> {
    read_creator_recovery_wrap_bytes(&creator_recovery_wrap_binding_path(data_dir, mint_id))?
        .map(|bytes| {
            bytes.try_into().map_err(|_| {
                anyhow::anyhow!("Runtime custody creator recovery mint binding is invalid")
            })
        })
        .transpose()
}

fn persist_creator_recovery_wrap_file(
    data_dir: &Path,
    mint_id: Digest32,
    wrap: &CreatorRecoveryWrapV1,
) -> anyhow::Result<()> {
    let bytes = wrap
        .canonical_bytes()
        .map_err(|_| anyhow::anyhow!("Runtime custody creator recovery output is invalid"))?;
    if bytes.len() > MAX_CREATOR_RECOVERY_WRAP_BYTES
        || CreatorRecoveryWrapV1::from_canonical_bytes(&bytes)
            .map_err(|_| anyhow::anyhow!("Runtime custody creator recovery output is invalid"))?
            != *wrap
    {
        anyhow::bail!("Runtime custody creator recovery output is invalid");
    }
    let root = creator_recovery_wrap_root(data_dir);
    #[cfg(unix)]
    ensure_owner_only_runtime_storage_parent(&root)?;
    #[cfg(not(unix))]
    fs::create_dir_all(&root)?;
    let _lock = ExclusiveFileLock::acquire(&root.join(CREATOR_RECOVERY_WRAP_LOCK_FILE))?;
    let path = creator_recovery_wrap_path(data_dir, mint_id);
    if let Some(existing) = read_creator_recovery_wrap_bytes(&path)? {
        if existing == bytes {
            return Ok(());
        }
        anyhow::bail!("Runtime custody creator recovery sidecar conflicts with this mint");
    }
    write_owner_only_bytes(&path, &bytes)?;
    if read_creator_recovery_wrap_bytes(&path)?.as_deref() != Some(bytes.as_slice()) {
        anyhow::bail!("Runtime custody creator recovery sidecar is unavailable");
    }
    Ok(())
}

fn read_creator_recovery_wrap_bytes(path: &Path) -> anyhow::Result<Option<Vec<u8>>> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    }
    let file = open_owner_only_runtime_record_file(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};

        let metadata = file.metadata()?;
        if metadata.uid() != unsafe { libc::geteuid() }
            || metadata.permissions().mode() & 0o777 != 0o600
        {
            anyhow::bail!("Runtime custody creator recovery sidecar is not owner-only");
        }
    }
    let mut bytes = Vec::new();
    file.take((MAX_CREATOR_RECOVERY_WRAP_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_CREATOR_RECOVERY_WRAP_BYTES {
        anyhow::bail!("Runtime custody creator recovery sidecar is too large");
    }
    Ok(Some(bytes))
}

fn decode_creator_recovery_wrap(bytes: &[u8]) -> anyhow::Result<CreatorRecoveryWrapV1> {
    let wrap = CreatorRecoveryWrapV1::from_canonical_bytes(bytes)
        .map_err(|_| anyhow::anyhow!("Runtime custody creator recovery sidecar is invalid"))?;
    if wrap
        .canonical_bytes()
        .map_err(|_| anyhow::anyhow!("Runtime custody creator recovery sidecar is invalid"))?
        != bytes
    {
        anyhow::bail!("Runtime custody creator recovery sidecar is not canonical");
    }
    Ok(wrap)
}

pub(crate) fn load_creator_recovery_wrap(
    data_dir: &Path,
    mint_id: Digest32,
) -> anyhow::Result<Option<CreatorRecoveryWrapV1>> {
    read_creator_recovery_wrap_bytes(&creator_recovery_wrap_path(data_dir, mint_id))?
        .map(|bytes| decode_creator_recovery_wrap(&bytes))
        .transpose()
}

fn mint_id_from_sidecar_name(name: &std::ffi::OsStr) -> anyhow::Result<Option<Digest32>> {
    let Some(name) = name.to_str() else {
        anyhow::bail!("Runtime custody creator recovery sidecar name is invalid");
    };
    if name.starts_with('.') || !name.ends_with(".bin") {
        return Ok(None);
    }
    let encoded = name
        .strip_suffix(".bin")
        .expect("the sidecar suffix was checked");
    if encoded.len() != 64
        || encoded
            .bytes()
            .any(|byte| !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte))
    {
        anyhow::bail!("Runtime custody creator recovery sidecar name is invalid");
    }
    let bytes: [u8; 32] = hex::decode(encoded)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Runtime custody creator recovery sidecar name is invalid"))?;
    Ok(Some(Digest32::new(bytes)))
}

// Reserve the opening bracket once. Each compact entry accounts for its comma
// or the closing bracket. The fixed entry schema and per-wrap size check bound
// this temporary serialization to one record on both import and export.
fn charge_creator_recovery_entry(
    remaining: &mut usize,
    entry: &serde_json::Value,
) -> anyhow::Result<()> {
    let bytes = serde_json::to_vec(entry)?.len() + 1;
    *remaining = remaining
        .checked_sub(bytes)
        .ok_or_else(|| anyhow::anyhow!(RECOVERY_KIT_FILE_LIMIT_NOTICE))?;
    Ok(())
}

fn creator_recovery_bundle_entry(mint_id: Digest32, canonical_wrap: &[u8]) -> serde_json::Value {
    json!({
        "mint_id": hex::encode(mint_id.as_bytes()),
        "canonical_creator_recovery_wrap":
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(canonical_wrap),
    })
}

#[cfg(test)]
pub(crate) fn prepare_creator_recovery_wraps_from_bundle(
    bundle: &serde_json::Value,
    kit: &RecoveryKitV1,
) -> anyhow::Result<PreparedCreatorRecoveryWraps> {
    prepare_creator_recovery_wraps_with_budget(bundle, kit, MAX_RECOVERY_KIT_FILE_BYTES)
}

pub(crate) fn prepare_creator_recovery_wraps_with_budget(
    bundle: &serde_json::Value,
    kit: &RecoveryKitV1,
    file_budget: usize,
) -> anyhow::Result<PreparedCreatorRecoveryWraps> {
    let Some(value) = bundle.get("creator_recovery_wraps") else {
        return Ok(PreparedCreatorRecoveryWraps {
            entries: BTreeMap::new(),
        });
    };
    let entries = value.as_array().ok_or_else(|| {
        anyhow::anyhow!("full recovery bundle creator_recovery_wraps must be an array")
    })?;

    crate::auth::verify_recovery_kit_material(kit)?;
    let data_key = zeroize::Zeroizing::new(crate::auth::recovery_kit_data_key(kit)?);
    let expected_public_key =
        elastos_protected_content_custody::derive_creator_recovery_public_key(
            &data_key,
            &kit.principal_id,
            &kit.localhost_root,
        )
        .map_err(|_| anyhow::anyhow!("full recovery bundle creator recovery key is invalid"))?;
    let mut prepared = BTreeMap::new();
    let mut remaining = file_budget.saturating_sub(1);
    for entry in entries {
        let object = entry.as_object().ok_or_else(|| {
            anyhow::anyhow!("full recovery bundle creator recovery wrap entry is invalid")
        })?;
        if object.len() != 2
            || !object.contains_key("mint_id")
            || !object.contains_key("canonical_creator_recovery_wrap")
        {
            anyhow::bail!("full recovery bundle creator recovery wrap entry is invalid");
        }
        let mint_id = object
            .get("mint_id")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                anyhow::anyhow!("full recovery bundle creator recovery mint id is invalid")
            })?;
        if mint_id.len() != 64
            || mint_id
                .bytes()
                .any(|byte| !byte.is_ascii_digit() && !(b'a'..=b'f').contains(&byte))
        {
            anyhow::bail!("full recovery bundle creator recovery mint id is invalid");
        }
        let mint_id = Digest32::new(hex::decode(mint_id)?.try_into().map_err(|_| {
            anyhow::anyhow!("full recovery bundle creator recovery mint id is invalid")
        })?);
        let encoded = object
            .get("canonical_creator_recovery_wrap")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| {
                anyhow::anyhow!("full recovery bundle creator recovery wrap is invalid")
            })?;
        if encoded.len() > MAX_CREATOR_RECOVERY_WRAP_BYTES.div_ceil(3) * 4 {
            anyhow::bail!("full recovery bundle creator recovery wrap is too large");
        }
        charge_creator_recovery_entry(&mut remaining, entry)?;
        let canonical = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(encoded)
            .map_err(|_| {
                anyhow::anyhow!("full recovery bundle creator recovery wrap is invalid")
            })?;
        if canonical.len() > MAX_CREATOR_RECOVERY_WRAP_BYTES {
            anyhow::bail!("full recovery bundle creator recovery wrap is too large");
        }
        let wrap = decode_creator_recovery_wrap(&canonical).map_err(|_| {
            anyhow::anyhow!("full recovery bundle creator recovery wrap is invalid")
        })?;
        if wrap.creator_recovery_public_key() != &expected_public_key {
            anyhow::bail!("full recovery bundle creator recovery wrap key is invalid");
        }
        elastos_protected_content_custody::verify_creator_backup_cek(
            &wrap,
            wrap.envelope_commitment(),
            &data_key,
            &kit.principal_id,
            &kit.localhost_root,
        )
        .map_err(|_| anyhow::anyhow!("full recovery bundle creator recovery wrap is invalid"))?;
        let mint_binding = creator_recovery_wrap_mint_binding(
            &data_key,
            &kit.principal_id,
            &kit.localhost_root,
            mint_id,
            &canonical,
        );
        if prepared
            .insert(
                mint_id,
                PreparedCreatorRecoveryWrap {
                    canonical_wrap: canonical,
                    mint_binding,
                },
            )
            .is_some()
        {
            anyhow::bail!("full recovery bundle repeats a creator recovery mint id");
        }
    }
    Ok(PreparedCreatorRecoveryWraps { entries: prepared })
}

#[cfg(test)]
pub(crate) fn restore_prepared_creator_recovery_wraps(
    data_dir: &Path,
    prepared: PreparedCreatorRecoveryWraps,
) -> anyhow::Result<()> {
    reserve_prepared_creator_recovery_wraps(data_dir, prepared)?.keep();
    Ok(())
}

#[cfg(test)]
static CREATOR_SPACE_FOR_TEST: StdMutex<BTreeMap<PathBuf, u128>> = StdMutex::new(BTreeMap::new());

#[cfg(test)]
pub(crate) fn creator_recovery_space_for_test(data_dir: &Path, available: u128) -> impl Drop {
    struct Reset(PathBuf);
    impl Drop for Reset {
        fn drop(&mut self) {
            CREATOR_SPACE_FOR_TEST.lock().unwrap().remove(&self.0);
        }
    }
    let path = data_dir.to_owned();
    assert!(CREATOR_SPACE_FOR_TEST
        .lock()
        .unwrap()
        .insert(path.clone(), available)
        .is_none());
    Reset(path)
}

/// Check the inventory against current storage without installing any member.
pub(crate) fn preflight_creator_recovery_wraps(
    data_dir: &Path,
    prepared: &PreparedCreatorRecoveryWraps,
) -> anyhow::Result<()> {
    if prepared.entries.is_empty() {
        return Ok(());
    }
    let root = creator_recovery_wrap_root(data_dir);
    let _lock = match fs::symlink_metadata(&root) {
        Ok(_) => {
            validate_owner_only_directory(&root, "creator recovery sidecar directory")?;
            Some(ExclusiveFileLock::acquire(
                &root.join(CREATOR_RECOVERY_WRAP_LOCK_FILE),
            )?)
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => None,
        Err(err) => return Err(err.into()),
    };
    check_creator_recovery_destination(data_dir, prepared)
}

fn check_creator_recovery_destination(
    data_dir: &Path,
    prepared: &PreparedCreatorRecoveryWraps,
) -> anyhow::Result<()> {
    let root = creator_recovery_wrap_root(data_dir);
    // The sidecar directory may not yet exist on a fresh Home. Its nearest
    // existing parent is the volume where the restore will create it.
    let volume = root
        .ancestors()
        .find(|path| path.is_dir())
        .ok_or_else(|| anyhow::anyhow!("creator recovery storage is unavailable"))?;
    let (_, available, unit) = crate::install_transaction::disk_space_with_unit(volume)?;
    #[cfg(test)]
    let available = CREATOR_SPACE_FOR_TEST
        .lock()
        .unwrap()
        .get(data_dir)
        .copied()
        .unwrap_or(available);
    let mut required = 0u128;
    // Round each new file up separately, plus a block for its directory
    // entry/inode. Already verified files do not consume another allocation.
    let file_allocation = |len: usize| ((len as u128).div_ceil(unit) + 1) * unit;
    let journal = runtime_mint_journal(data_dir);

    for (mint_id, prepared) in &prepared.entries {
        let wrap = decode_creator_recovery_wrap(&prepared.canonical_wrap)?;
        match journal.load(*mint_id) {
            Ok(recorded)
                if recorded.draft().content_key_commitment() != wrap.envelope_commitment() =>
            {
                anyhow::bail!(
                    "creator recovery wrap conflicts with an existing mint journal record"
                );
            }
            Ok(_) | Err(elastos_protected_content_runtime::RuntimeMintJournalError::NotFound) => {}
            Err(_) => {
                anyhow::bail!("creator recovery mint record is unavailable");
            }
        }
        if let Some(existing) =
            read_creator_recovery_wrap_bytes(&creator_recovery_wrap_path(data_dir, *mint_id))?
        {
            if existing != prepared.canonical_wrap {
                anyhow::bail!("creator recovery wrap conflicts with an existing mint");
            }
        } else {
            required += file_allocation(prepared.canonical_wrap.len());
        }
        if let Some(existing) = read_creator_recovery_wrap_bytes(
            &creator_recovery_wrap_binding_path(data_dir, *mint_id),
        )? {
            if existing.as_slice() != prepared.mint_binding.as_slice() {
                anyhow::bail!("creator recovery mint binding conflicts with an existing mint");
            }
        } else {
            required += file_allocation(prepared.mint_binding.len());
        }
    }
    if required > 0 {
        // Directory creation, lock and the temporary name used for atomic writes.
        elastos_common::require_free_space(available, required + 3 * unit)?;
    }
    Ok(())
}

pub(crate) fn reserve_prepared_creator_recovery_wraps(
    data_dir: &Path,
    prepared: PreparedCreatorRecoveryWraps,
) -> anyhow::Result<CreatorRecoveryWrapReservation> {
    if prepared.entries.is_empty() {
        return Ok(CreatorRecoveryWrapReservation {
            root: None,
            installed: Vec::new(),
            _lock: None,
        });
    }
    let root = creator_recovery_wrap_root(data_dir);
    #[cfg(unix)]
    ensure_owner_only_runtime_storage_parent(&root)?;
    #[cfg(not(unix))]
    fs::create_dir_all(&root)?;
    let lock = ExclusiveFileLock::acquire(&root.join(CREATOR_RECOVERY_WRAP_LOCK_FILE))?;
    check_creator_recovery_destination(data_dir, &prepared)?;
    let mut reservation = CreatorRecoveryWrapReservation {
        root: Some(root),
        installed: Vec::new(),
        _lock: Some(lock),
    };
    let install_result = (|| -> anyhow::Result<()> {
        for (mint_id, prepared) in prepared.entries {
            let wrap_path = creator_recovery_wrap_path(data_dir, mint_id);
            if read_creator_recovery_wrap_bytes(&wrap_path)?.is_none() {
                // Record the path before writing. The atomic writer can publish
                // the rename and then report a parent-directory sync failure.
                // That file still belongs to this reservation and must roll back.
                reservation
                    .installed
                    .push((wrap_path.clone(), prepared.canonical_wrap.clone()));
                write_owner_only_bytes(&wrap_path, &prepared.canonical_wrap)?;
            }
            let binding_path = creator_recovery_wrap_binding_path(data_dir, mint_id);
            if read_creator_recovery_wrap_bytes(&binding_path)?.is_none() {
                reservation
                    .installed
                    .push((binding_path.clone(), prepared.mint_binding.to_vec()));
                write_owner_only_bytes(&binding_path, &prepared.mint_binding)?;
            }
            let expected = decode_creator_recovery_wrap(&prepared.canonical_wrap)?;
            if load_creator_recovery_wrap(data_dir, mint_id)?.as_ref() != Some(&expected)
                || read_creator_recovery_wrap_mint_binding(data_dir, mint_id)?
                    != Some(prepared.mint_binding)
            {
                anyhow::bail!("creator recovery wrap restore is unavailable");
            }
        }
        Ok(())
    })();
    if let Err(error) = install_result {
        return match reservation.rollback() {
            Ok(()) => Err(error),
            Err(rollback_error) => Err(anyhow::anyhow!(
                "{error}; creator recovery wrap rollback failed: {rollback_error}"
            )),
        };
    }
    Ok(reservation)
}

#[cfg(test)]
fn export_creator_recovery_wraps_for_principal(
    data_dir: &Path,
    principal_id: &str,
) -> anyhow::Result<Vec<serde_json::Value>> {
    export_creator_recovery_wraps_with_budget(data_dir, principal_id, MAX_RECOVERY_KIT_FILE_BYTES)
}

/// Returns the encrypted creator sidecars owned by `principal_id` for the
/// existing Full Recovery Bundle. The canonical wrap's recovery public key is
/// the principal index. An original mint journal remains authoritative; an
/// imported wrap uses the exact mint/wrap association pinned by its accepted
/// import.
pub(crate) fn export_creator_recovery_wraps_with_budget(
    data_dir: &Path,
    principal_id: &str,
    file_budget: usize,
) -> anyhow::Result<Vec<serde_json::Value>> {
    let Some(authority) = creator_recovery_authority(data_dir, principal_id)? else {
        return Ok(Vec::new());
    };
    let root = creator_recovery_wrap_root(data_dir);
    match fs::symlink_metadata(&root) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    }
    validate_owner_only_directory(&root, "creator recovery sidecar directory")?;
    let _lock = ExclusiveFileLock::acquire(&root.join(CREATOR_RECOVERY_WRAP_LOCK_FILE))?;
    let entries = fs::read_dir(&root)?;
    let journal = runtime_mint_journal(data_dir);
    let mut exported = Vec::new();
    let mut remaining = file_budget.saturating_sub(1);
    for entry in entries {
        let entry = entry?;
        let Some(mint_id) = mint_id_from_sidecar_name(&entry.file_name())? else {
            continue;
        };
        let Some(bytes) = read_creator_recovery_wrap_bytes(&entry.path())? else {
            continue;
        };
        let wrap = decode_creator_recovery_wrap(&bytes)?;
        if wrap.creator_recovery_public_key() != authority.public_key() {
            continue;
        }
        let envelope_commitment = match journal.load(mint_id) {
            Ok(recorded) => {
                if wrap.envelope_commitment() != recorded.draft().content_key_commitment() {
                    anyhow::bail!(
                        "Runtime custody creator recovery sidecar mint binding is invalid"
                    );
                }
                recorded.draft().content_key_commitment()
            }
            Err(elastos_protected_content_runtime::RuntimeMintJournalError::NotFound) => {
                let Some(binding) = read_creator_recovery_wrap_mint_binding(data_dir, mint_id)?
                else {
                    continue;
                };
                let expected = creator_recovery_wrap_mint_binding(
                    &authority.data_key,
                    &authority.principal_id,
                    &authority.localhost_root,
                    mint_id,
                    &bytes,
                );
                if !bool::from(binding.ct_eq(&expected)) {
                    anyhow::bail!(
                        "Runtime custody creator recovery sidecar mint binding is invalid"
                    );
                }
                wrap.envelope_commitment()
            }
            Err(_) => {
                anyhow::bail!("Runtime custody creator recovery mint record is unavailable")
            }
        };
        // Recheck the AEAD and recovered CEK commitment at export time. Owner-
        // only storage protects the boundary, but disk corruption or same-user
        // modification must fail now instead of producing a bundle that fails
        // only during disaster recovery.
        elastos_protected_content_custody::verify_creator_backup_cek(
            &wrap,
            envelope_commitment,
            &authority.data_key,
            &authority.principal_id,
            &authority.localhost_root,
        )
        .map_err(|_| {
            anyhow::anyhow!("Runtime custody creator recovery sidecar is not recoverable")
        })?;
        let entry = creator_recovery_bundle_entry(mint_id, &bytes);
        charge_creator_recovery_entry(&mut remaining, &entry)?;
        exported.push(entry);
    }
    exported.sort_by(|left, right| left["mint_id"].as_str().cmp(&right["mint_id"].as_str()));
    Ok(exported)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configured_authority(data_dir: &Path, principal_id: &str) -> CreatorRecoveryAuthority {
        configured_authority_and_kit(data_dir, principal_id).0
    }

    fn configured_authority_and_kit(
        data_dir: &Path,
        principal_id: &str,
    ) -> (CreatorRecoveryAuthority, RecoveryKitV1) {
        let protection = crate::auth::store_test_principal_root_protection(data_dir, principal_id);
        let kit = crate::auth::recovery_kit_from_archive(
            data_dir,
            protection.protectors[0].archive.as_ref().unwrap(),
        )
        .unwrap();
        let authority = creator_recovery_authority(data_dir, principal_id)
            .unwrap()
            .unwrap();
        (authority, kit)
    }

    fn valid_wrap(authority: &CreatorRecoveryAuthority) -> (Digest32, CreatorRecoveryWrapV1) {
        let (mut sealer, framed_prefix) =
            elastos_protected_content_custody::PayloadSealerV1::open("text/plain", 1).unwrap();
        sealer.seal_chunk(0, b"x").unwrap();
        let sealed = sealer.finish_unprovisioned().unwrap();
        let commitment = Digest32::new(
            framed_prefix[framed_prefix.len() - 32..]
                .try_into()
                .unwrap(),
        );
        let wrap = elastos_protected_content_custody::wrap_creator_backup_cek_with_os_rng(
            sealed.content_key(),
            commitment,
            authority.public_key(),
        )
        .unwrap();
        (commitment, wrap)
    }

    #[test]
    fn creator_recovery_entries_charge_the_exact_compact_array_bytes() {
        let entry = creator_recovery_bundle_entry(Digest32::new([1; 32]), b"encrypted wrap");
        let array_bytes = serde_json::to_vec(&[&entry, &entry]).unwrap().len();
        let mut exact = array_bytes - 1;
        charge_creator_recovery_entry(&mut exact, &entry).unwrap();
        charge_creator_recovery_entry(&mut exact, &entry).unwrap();
        assert_eq!(exact, 0);

        let mut short = array_bytes - 2;
        charge_creator_recovery_entry(&mut short, &entry).unwrap();
        let before = short;
        assert!(charge_creator_recovery_entry(&mut short, &entry).is_err());
        assert_eq!(short, before);
    }

    #[test]
    fn legacy_principal_without_recovery_kit_has_no_creator_key() {
        let data_dir = tempfile::tempdir().unwrap();
        assert!(
            creator_recovery_authority(data_dir.path(), "person:local:legacy")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn creator_key_is_derived_from_the_principals_recovery_kit_data_key() {
        let data_dir = tempfile::tempdir().unwrap();
        let principal_id = "person:local:creator-recovery";
        let protection =
            crate::auth::store_test_principal_root_protection(data_dir.path(), principal_id);
        let kit = crate::auth::recovery_kit_from_archive(
            data_dir.path(),
            protection.protectors[0].archive.as_ref().unwrap(),
        )
        .unwrap();
        let data_key = crate::auth::recovery_kit_data_key(&kit).unwrap();
        let expected = elastos_protected_content_custody::derive_creator_recovery_public_key(
            &data_key,
            principal_id,
            &crate::auth::principal_localhost_root(principal_id),
        )
        .unwrap();

        let authority = creator_recovery_authority(data_dir.path(), principal_id)
            .unwrap()
            .unwrap();
        assert_eq!(authority.public_key(), &expected);
    }

    #[test]
    fn finalized_wrap_requires_the_expected_key_and_envelope_commitment() {
        let data_dir = tempfile::tempdir().unwrap();
        let principal_id = "person:local:creator-recovery-validation";
        let authority = configured_authority(data_dir.path(), principal_id);
        let (commitment, valid) = valid_wrap(&authority);
        assert!(validate_creator_recovery_wrap_binding(
            Some(&authority),
            commitment,
            Some(valid.clone()),
        )
        .unwrap()
        .is_some());
        let wrong_key = elastos_protected_content_custody::derive_creator_recovery_public_key(
            &[0x91; 32],
            "person:local:other",
            "localhost://Person/other",
        )
        .unwrap();
        assert!(validate_creator_recovery_wrap_binding(
            Some(&authority),
            commitment,
            Some(
                CreatorRecoveryWrapV1::new(
                    wrong_key,
                    commitment,
                    valid.encrypted_backup_cek().to_vec(),
                )
                .unwrap(),
            ),
        )
        .is_err());
        assert!(validate_creator_recovery_wrap_binding(
            Some(&authority),
            commitment,
            Some(
                CreatorRecoveryWrapV1::new(
                    *valid.creator_recovery_public_key(),
                    Digest32::new([0x52; 32]),
                    valid.encrypted_backup_cek().to_vec(),
                )
                .unwrap(),
            ),
        )
        .is_err());
        let mut tampered = valid.encrypted_backup_cek().to_vec();
        *tampered.last_mut().unwrap() ^= 0x80;
        assert!(validate_creator_recovery_wrap_binding(
            Some(&authority),
            commitment,
            Some(
                CreatorRecoveryWrapV1::new(
                    *valid.creator_recovery_public_key(),
                    commitment,
                    tampered,
                )
                .unwrap(),
            ),
        )
        .is_err());
        assert!(
            validate_creator_recovery_wrap_binding(Some(&authority), commitment, None).is_err()
        );
        assert!(validate_creator_recovery_wrap_binding(None, commitment, Some(valid),).is_err());
        assert!(
            validate_creator_recovery_wrap_binding(None, commitment, None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn canonical_sidecar_is_atomic_owner_only_and_immutable() {
        let data_dir = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            fs::set_permissions(data_dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
        let mint_id = Digest32::new([0x61; 32]);
        let authority = configured_authority(data_dir.path(), "person:local:sidecar");
        let (commitment, first) = valid_wrap(&authority);
        persist_creator_recovery_wrap_file(data_dir.path(), mint_id, &first).unwrap();
        let path = creator_recovery_wrap_path(data_dir.path(), mint_id);
        assert_eq!(fs::read(&path).unwrap(), first.canonical_bytes().unwrap());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        persist_creator_recovery_wrap_file(data_dir.path(), mint_id, &first).unwrap();
        let rebound = CreatorRecoveryWrapV1::new(
            *first.creator_recovery_public_key(),
            Digest32::new([0x63; 32]),
            first.encrypted_backup_cek().to_vec(),
        )
        .unwrap();
        assert!(persist_creator_recovery_wrap_file(data_dir.path(), mint_id, &rebound).is_err());
        assert_eq!(first.envelope_commitment(), commitment);
        assert_eq!(fs::read(&path).unwrap(), first.canonical_bytes().unwrap());
    }

    #[test]
    fn bundle_entry_contains_only_the_mint_and_encrypted_canonical_wrap() {
        let data_dir = tempfile::tempdir().unwrap();
        let mint_id = Digest32::new([0x71; 32]);
        let authority = configured_authority(data_dir.path(), "person:local:bundle-sidecar");
        let (_, recovery_wrap) = valid_wrap(&authority);
        let canonical = recovery_wrap.canonical_bytes().unwrap();
        let entry = creator_recovery_bundle_entry(mint_id, &canonical);
        let fields = entry.as_object().unwrap();
        assert_eq!(fields.len(), 2);
        assert!(fields.contains_key("mint_id"));
        assert!(fields.contains_key("canonical_creator_recovery_wrap"));
        assert_eq!(entry["mint_id"], hex::encode(mint_id.as_bytes()));
        let decoded = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(entry["canonical_creator_recovery_wrap"].as_str().unwrap())
            .unwrap();
        assert_eq!(decoded, canonical);
        assert_eq!(
            CreatorRecoveryWrapV1::from_canonical_bytes(&decoded).unwrap(),
            recovery_wrap
        );
    }

    #[test]
    fn imported_sidecar_reservation_rolls_back_and_retries_cleanly() {
        let source = tempfile::tempdir().unwrap();
        let (authority, kit) = configured_authority_and_kit(
            source.path(),
            "person:local:creator-recovery-reservation",
        );
        let mint_id = Digest32::new([0x72; 32]);
        let (_, recovery_wrap) = valid_wrap(&authority);
        let bundle = json!({
            "creator_recovery_wraps": [creator_recovery_bundle_entry(
                mint_id,
                &recovery_wrap.canonical_bytes().unwrap(),
            )],
        });
        let destination = tempfile::tempdir().unwrap();
        crate::auth::create_owner_only_dir_all(
            destination.path(),
            &protected_content_root(destination.path()),
        )
        .unwrap();
        let wrap_path = creator_recovery_wrap_path(destination.path(), mint_id);
        let binding_path = creator_recovery_wrap_binding_path(destination.path(), mint_id);

        let prepared = prepare_creator_recovery_wraps_from_bundle(&bundle, &kit).unwrap();
        let reservation =
            reserve_prepared_creator_recovery_wraps(destination.path(), prepared).unwrap();
        assert!(wrap_path.is_file());
        assert!(binding_path.is_file());
        reservation.rollback().unwrap();
        assert!(!wrap_path.exists());
        assert!(!binding_path.exists());

        let retry = prepare_creator_recovery_wraps_from_bundle(&bundle, &kit).unwrap();
        restore_prepared_creator_recovery_wraps(destination.path(), retry).unwrap();
        assert_eq!(
            load_creator_recovery_wrap(destination.path(), mint_id).unwrap(),
            Some(recovery_wrap)
        );
        assert!(binding_path.is_file());

        let idempotent = prepare_creator_recovery_wraps_from_bundle(&bundle, &kit).unwrap();
        restore_prepared_creator_recovery_wraps(destination.path(), idempotent).unwrap();
    }

    #[test]
    fn imported_sidecar_reservation_refuses_conflicting_mint_journal_record() {
        let source = tempfile::tempdir().unwrap();
        let (authority, kit) = configured_authority_and_kit(
            source.path(),
            "person:local:creator-recovery-journal-conflict",
        );
        let (_, recovery_wrap) = valid_wrap(&authority);
        let destination = tempfile::tempdir().unwrap();
        crate::auth::create_owner_only_dir_all(
            destination.path(),
            &protected_content_root(destination.path()),
        )
        .unwrap();
        let draft =
            crate::protected_content_runtime::tests::mint_draft_for_composition_journal_test();
        assert_ne!(
            draft.content_key_commitment(),
            recovery_wrap.envelope_commitment()
        );
        runtime_mint_journal(destination.path())
            .persist_bound(&draft)
            .unwrap();
        let mint_id = draft.mint_id();
        let bundle = json!({
            "creator_recovery_wraps": [creator_recovery_bundle_entry(
                mint_id,
                &recovery_wrap.canonical_bytes().unwrap(),
            )],
        });
        let prepared = prepare_creator_recovery_wraps_from_bundle(&bundle, &kit).unwrap();

        let error = reserve_prepared_creator_recovery_wraps(destination.path(), prepared)
            .err()
            .expect("a conflicting mint journal record must refuse the reservation");

        assert!(error.to_string().contains("mint journal"), "{error}");
        assert!(!creator_recovery_wrap_path(destination.path(), mint_id).exists());
        assert!(!creator_recovery_wrap_binding_path(destination.path(), mint_id).exists());
    }

    #[test]
    fn imported_mint_bindings_reject_complete_filename_swaps() {
        let data_dir = tempfile::tempdir().unwrap();
        crate::auth::create_owner_only_dir_all(
            data_dir.path(),
            &protected_content_root(data_dir.path()),
        )
        .unwrap();
        let principal_id = "person:local:creator-recovery-filename-swap";
        let (authority, kit) = configured_authority_and_kit(data_dir.path(), principal_id);
        let first_mint_id = Digest32::new([0x73; 32]);
        let second_mint_id = Digest32::new([0x74; 32]);
        let (_, first_wrap) = valid_wrap(&authority);
        let (_, second_wrap) = valid_wrap(&authority);
        let bundle = json!({
            "creator_recovery_wraps": [
                creator_recovery_bundle_entry(
                    first_mint_id,
                    &first_wrap.canonical_bytes().unwrap(),
                ),
                creator_recovery_bundle_entry(
                    second_mint_id,
                    &second_wrap.canonical_bytes().unwrap(),
                ),
            ],
        });
        let prepared = prepare_creator_recovery_wraps_from_bundle(&bundle, &kit).unwrap();
        restore_prepared_creator_recovery_wraps(data_dir.path(), prepared).unwrap();
        assert_eq!(
            export_creator_recovery_wraps_for_principal(data_dir.path(), principal_id)
                .unwrap()
                .len(),
            2
        );

        let first_wrap_path = creator_recovery_wrap_path(data_dir.path(), first_mint_id);
        let second_wrap_path = creator_recovery_wrap_path(data_dir.path(), second_mint_id);
        let first_binding_path = creator_recovery_wrap_binding_path(data_dir.path(), first_mint_id);
        let second_binding_path =
            creator_recovery_wrap_binding_path(data_dir.path(), second_mint_id);
        let first_wrap_bytes = fs::read(&first_wrap_path).unwrap();
        let second_wrap_bytes = fs::read(&second_wrap_path).unwrap();
        let first_binding = fs::read(&first_binding_path).unwrap();
        let second_binding = fs::read(&second_binding_path).unwrap();
        write_owner_only_bytes(&first_wrap_path, &second_wrap_bytes).unwrap();
        write_owner_only_bytes(&second_wrap_path, &first_wrap_bytes).unwrap();
        write_owner_only_bytes(&first_binding_path, &second_binding).unwrap();
        write_owner_only_bytes(&second_binding_path, &first_binding).unwrap();

        let error =
            export_creator_recovery_wraps_for_principal(data_dir.path(), principal_id).unwrap_err();
        assert!(error.to_string().contains("mint binding"), "{error}");
    }
}
