//! Creator recovery sidecars bound to the Home Recovery Kit.

use super::*;

use base64::Engine as _;
use elastos_protected_content_contracts::{CreatorRecoveryWrapV1, PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES};
use elastos_runtime::auth::PrincipalRootProtectorKind;
use std::io::Read as _;

const CREATOR_RECOVERY_WRAP_ROOT: &str = "protected-content/creator-recovery-wraps";
const CREATOR_RECOVERY_WRAP_LOCK_FILE: &str = ".lock";
const MAX_CREATOR_RECOVERY_WRAP_BYTES: usize = 16 * 1024;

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

fn creator_recovery_bundle_entry(mint_id: Digest32, canonical_wrap: &[u8]) -> serde_json::Value {
    json!({
        "mint_id": hex::encode(mint_id.as_bytes()),
        "canonical_creator_recovery_wrap":
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(canonical_wrap),
    })
}

/// Returns the encrypted creator sidecars owned by `principal_id` for the
/// existing Full Recovery Bundle. The canonical wrap's recovery public key is
/// the principal index; the persisted mint record supplies the independent
/// mint/envelope binding.
pub(crate) fn export_creator_recovery_wraps_for_principal(
    data_dir: &Path,
    principal_id: &str,
) -> anyhow::Result<Vec<serde_json::Value>> {
    let Some(authority) = creator_recovery_authority(data_dir, principal_id)? else {
        return Ok(Vec::new());
    };
    let root = creator_recovery_wrap_root(data_dir);
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(error.into()),
    };
    validate_owner_only_directory(&root, "creator recovery sidecar directory")?;
    let journal = runtime_mint_journal(data_dir);
    let mut exported = Vec::new();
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
        let recorded = match journal.load(mint_id) {
            Ok(recorded) => recorded,
            Err(elastos_protected_content_runtime::RuntimeMintJournalError::NotFound) => continue,
            Err(_) => {
                anyhow::bail!("Runtime custody creator recovery mint record is unavailable")
            }
        };
        if wrap.envelope_commitment() != recorded.draft().content_key_commitment() {
            anyhow::bail!("Runtime custody creator recovery sidecar mint binding is invalid");
        }
        // Recheck the AEAD and recovered CEK commitment at export time. Owner-
        // only storage protects the boundary, but disk corruption or same-user
        // modification must fail now instead of producing a bundle that fails
        // only during disaster recovery.
        elastos_protected_content_custody::verify_creator_backup_cek(
            &wrap,
            recorded.draft().content_key_commitment(),
            &authority.data_key,
            &authority.principal_id,
            &authority.localhost_root,
        )
        .map_err(|_| {
            anyhow::anyhow!("Runtime custody creator recovery sidecar is not recoverable")
        })?;
        exported.push(creator_recovery_bundle_entry(mint_id, &bytes));
    }
    exported.sort_by(|left, right| left["mint_id"].as_str().cmp(&right["mint_id"].as_str()));
    Ok(exported)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn configured_authority(data_dir: &Path, principal_id: &str) -> CreatorRecoveryAuthority {
        crate::auth::store_test_principal_root_protection(data_dir, principal_id);
        creator_recovery_authority(data_dir, principal_id)
            .unwrap()
            .unwrap()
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
}
