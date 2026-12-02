//! Creator-only CEK recovery under a Home Recovery Kit data key.

use hkdf::Hkdf;
use hpke::rand_core::{CryptoRng, RngCore};
use rand09::{rngs::StdRng, SeedableRng as _};
use sha2::Sha256;
use subtle::ConstantTimeEq as _;
use x_wing::{Decapsulator as _, KeyExport as _, KeyInit as _};
use zeroize::Zeroizing;

use elastos_protected_content_contracts::{
    CreatorRecoveryWrapV1, Digest32, PqHybridSealedShareV1, PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES,
};

use crate::share_wrap::{open_share, seal_share};
use crate::{ContentEncryptionKeyV1, CustodyError};

const CREATOR_RECOVERY_KEY_DERIVATION_INFO_V1: &[u8] =
    b"elastos.protected-content.creator-recovery-key/v1";

/// The public canonical-contract domain is crate-private in the contracts
/// crate. Keep this exported copy pinned by the canonical-prefix unit test.
pub const CREATOR_RECOVERY_WRAP_INFO_V1: &[u8] =
    b"elastos.protected-content.creator-recovery-wrap/v1";

fn creator_recovery_secret_seed(
    data_key: &[u8; 32],
    principal_id: &str,
    localhost_root: &str,
) -> Result<Zeroizing<[u8; 32]>, CustodyError> {
    if principal_id.is_empty() || localhost_root.is_empty() {
        return Err(CustodyError::BindingMismatch("creator_recovery_binding"));
    }
    let principal_len = u32::try_from(principal_id.len())
        .map_err(|_| CustodyError::BindingMismatch("creator_recovery_binding"))?;
    let root_len = u32::try_from(localhost_root.len())
        .map_err(|_| CustodyError::BindingMismatch("creator_recovery_binding"))?;
    let mut info = Vec::with_capacity(
        CREATOR_RECOVERY_KEY_DERIVATION_INFO_V1.len()
            + 1
            + 4
            + principal_id.len()
            + 4
            + localhost_root.len(),
    );
    info.extend_from_slice(CREATOR_RECOVERY_KEY_DERIVATION_INFO_V1);
    info.push(0);
    info.extend_from_slice(&principal_len.to_be_bytes());
    info.extend_from_slice(principal_id.as_bytes());
    info.extend_from_slice(&root_len.to_be_bytes());
    info.extend_from_slice(localhost_root.as_bytes());

    let hkdf = Hkdf::<Sha256>::new(None, data_key);
    let mut seed = Zeroizing::new([0u8; 32]);
    hkdf.expand(&info, &mut *seed)
        .map_err(|_| CustodyError::BindingMismatch("creator_recovery_binding"))?;
    if seed.ct_eq(&[0u8; 32]).into() {
        return Err(CustodyError::BindingMismatch("creator_recovery_secret"));
    }
    Ok(seed)
}

fn creator_recovery_public_key_from_secret_seed(
    secret_seed: &[u8; 32],
) -> Result<[u8; PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES], CustodyError> {
    let secret = x_wing::DecapsulationKey::new_from_slice(secret_seed)
        .map_err(|_| CustodyError::BindingMismatch("creator_recovery_secret"))?;
    Ok(secret.encapsulation_key().to_bytes().into())
}

/// Derives the stable X-Wing public key for one Recovery Kit data key and its
/// exact principal/root owner. Secret material does not leave this crate.
pub fn derive_creator_recovery_public_key(
    data_key: &[u8; 32],
    principal_id: &str,
    localhost_root: &str,
) -> Result<[u8; PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES], CustodyError> {
    let seed = creator_recovery_secret_seed(data_key, principal_id, localhost_root)?;
    creator_recovery_public_key_from_secret_seed(&seed)
}

/// Seals a backup CEK to the creator key and binds it to the custody manifest's
/// content-key commitment.
pub fn wrap_creator_backup_cek<R: CryptoRng + RngCore>(
    content_key: &ContentEncryptionKeyV1,
    envelope_commitment: Digest32,
    creator_recovery_public_key: &[u8; PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES],
    rng: &mut R,
) -> Result<CreatorRecoveryWrapV1, CustodyError> {
    if !content_key.matches_commitment(envelope_commitment) {
        return Err(CustodyError::ContentKeyCommitmentMismatch);
    }
    let sealed = content_key.with_bytes(|cek| {
        seal_share(
            creator_recovery_public_key,
            CREATOR_RECOVERY_WRAP_INFO_V1,
            envelope_commitment.as_bytes(),
            cek,
            rng,
        )
    })?;
    Ok(CreatorRecoveryWrapV1::new(
        *creator_recovery_public_key,
        envelope_commitment,
        sealed.envelope().to_vec(),
    )?)
}

/// OS-random convenience for provider finalization. Tests and protocol tools
/// use [`wrap_creator_backup_cek`] directly with their explicit RNG.
pub fn wrap_creator_backup_cek_with_os_rng(
    content_key: &ContentEncryptionKeyV1,
    envelope_commitment: Digest32,
    creator_recovery_public_key: &[u8; PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES],
) -> Result<CreatorRecoveryWrapV1, CustodyError> {
    let mut rng = StdRng::try_from_os_rng().map_err(|_| CustodyError::RandomnessUnavailable)?;
    wrap_creator_backup_cek(
        content_key,
        envelope_commitment,
        creator_recovery_public_key,
        &mut rng,
    )
}

/// Opens a creator backup only for the Recovery Kit data key, principal/root
/// binding and manifest commitment it was created for.
pub fn unwrap_creator_backup_cek(
    creator_recovery_wrap: &CreatorRecoveryWrapV1,
    expected_envelope_commitment: Digest32,
    data_key: &[u8; 32],
    principal_id: &str,
    localhost_root: &str,
) -> Result<ContentEncryptionKeyV1, CustodyError> {
    let secret = creator_recovery_secret_seed(data_key, principal_id, localhost_root)?;
    let public = creator_recovery_public_key_from_secret_seed(&secret)?;
    if !bool::from(
        public
            .as_slice()
            .ct_eq(creator_recovery_wrap.creator_recovery_public_key()),
    ) {
        return Err(CustodyError::BindingMismatch("creator_recovery_public_key"));
    }
    if creator_recovery_wrap.envelope_commitment() != expected_envelope_commitment {
        return Err(CustodyError::BindingMismatch(
            "creator_recovery_envelope_commitment",
        ));
    }
    let sealed = PqHybridSealedShareV1::new(creator_recovery_wrap.encrypted_backup_cek().to_vec())?;
    let opened = open_share(
        &sealed,
        &secret,
        CREATOR_RECOVERY_WRAP_INFO_V1,
        expected_envelope_commitment.as_bytes(),
    )?;
    let content_key = ContentEncryptionKeyV1::from_guarded_bytes(opened);
    if !content_key.matches_commitment(expected_envelope_commitment) {
        return Err(CustodyError::ContentKeyCommitmentMismatch);
    }
    Ok(content_key)
}

/// Proves that a creator recovery wrap opens to the CEK committed by its
/// manifest without returning the plaintext key to the caller. The recovered
/// key remains zeroizing and is dropped inside this custody boundary.
pub fn verify_creator_backup_cek(
    creator_recovery_wrap: &CreatorRecoveryWrapV1,
    expected_envelope_commitment: Digest32,
    data_key: &[u8; 32],
    principal_id: &str,
    localhost_root: &str,
) -> Result<(), CustodyError> {
    let content_key = unwrap_creator_backup_cek(
        creator_recovery_wrap,
        expected_envelope_commitment,
        data_key,
        principal_id,
        localhost_root,
    )?;
    drop(content_key);
    Ok(())
}

#[cfg(test)]
mod tests {
    use rand09::{rngs::StdRng, SeedableRng as _};

    use super::*;
    use crate::test_support::{content_key, provisioned_envelope};
    use elastos_protected_content_contracts::{CanonicalContract, CustodyEnvelopeV1};

    const PRINCIPAL: &str = "did:key:z6MkCreator";
    const ROOT: &str = "localhost://Users/creator-root";

    fn wrap() -> (CustodyEnvelopeV1, CreatorRecoveryWrapV1) {
        let envelope = provisioned_envelope();
        let envelope_commitment = envelope.manifest().content_key_commitment();
        let public = derive_creator_recovery_public_key(&[0x51; 32], PRINCIPAL, ROOT).unwrap();
        let wrap = wrap_creator_backup_cek(
            &content_key(),
            envelope_commitment,
            &public,
            &mut StdRng::from_seed([0x52; 32]),
        )
        .unwrap();
        (envelope, wrap)
    }

    #[test]
    fn creator_recovery_round_trips_and_domain_matches_canonical_contract() {
        let (envelope, wrap) = wrap();
        let seed = creator_recovery_secret_seed(&[0x51; 32], PRINCIPAL, ROOT).unwrap();
        let x_wing_secret = x_wing::DecapsulationKey::new_from_slice(seed.as_ref()).unwrap();
        assert_eq!(
            derive_creator_recovery_public_key(&[0x51; 32], PRINCIPAL, ROOT).unwrap(),
            <[u8; PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES]>::from(
                x_wing_secret.encapsulation_key().to_bytes()
            )
        );
        let recovered = unwrap_creator_backup_cek(
            &wrap,
            envelope.manifest().content_key_commitment(),
            &[0x51; 32],
            PRINCIPAL,
            ROOT,
        )
        .unwrap();
        assert!(recovered.matches_commitment(content_key().commitment()));

        let mut canonical_prefix = CREATOR_RECOVERY_WRAP_INFO_V1.to_vec();
        canonical_prefix.push(0);
        assert!(wrap
            .canonical_bytes()
            .unwrap()
            .starts_with(&canonical_prefix));
    }

    #[test]
    fn creator_recovery_refuses_wrong_seed_and_principal_root_binding() {
        let (envelope, wrap) = wrap();
        for (seed, principal, root) in [
            ([0x50; 32], PRINCIPAL, ROOT),
            ([0x51; 32], "did:key:z6MkOther", ROOT),
            ([0x51; 32], PRINCIPAL, "localhost://Users/other-root"),
        ] {
            assert!(matches!(
                unwrap_creator_backup_cek(
                    &wrap,
                    envelope.manifest().content_key_commitment(),
                    &seed,
                    principal,
                    root,
                ),
                Err(CustodyError::BindingMismatch("creator_recovery_public_key"))
            ));
        }
    }

    #[test]
    fn creator_recovery_refuses_tampered_envelope_commitment() {
        let (envelope, wrap) = wrap();
        let rebound = CreatorRecoveryWrapV1::new(
            *wrap.creator_recovery_public_key(),
            crate::test_support::digest(0x71),
            wrap.encrypted_backup_cek().to_vec(),
        )
        .unwrap();
        assert!(matches!(
            unwrap_creator_backup_cek(
                &rebound,
                envelope.manifest().content_key_commitment(),
                &[0x51; 32],
                PRINCIPAL,
                ROOT,
            ),
            Err(CustodyError::BindingMismatch(
                "creator_recovery_envelope_commitment"
            ))
        ));
        assert!(unwrap_creator_backup_cek(
            &rebound,
            rebound.envelope_commitment(),
            &[0x51; 32],
            PRINCIPAL,
            ROOT,
        )
        .is_err());
    }

    #[test]
    fn creator_recovery_refuses_tampered_ciphertext() {
        let (envelope, wrap) = wrap();
        let mut encrypted = wrap.encrypted_backup_cek().to_vec();
        *encrypted.last_mut().unwrap() ^= 0x80;
        let tampered = CreatorRecoveryWrapV1::new(
            *wrap.creator_recovery_public_key(),
            wrap.envelope_commitment(),
            encrypted,
        )
        .unwrap();
        assert!(unwrap_creator_backup_cek(
            &tampered,
            envelope.manifest().content_key_commitment(),
            &[0x51; 32],
            PRINCIPAL,
            ROOT
        )
        .is_err());
    }

    #[test]
    fn creator_recovery_refuses_a_cek_outside_the_manifest_commitment() {
        let envelope = provisioned_envelope();
        let secret = creator_recovery_secret_seed(&[0x51; 32], PRINCIPAL, ROOT).unwrap();
        let public = creator_recovery_public_key_from_secret_seed(&secret).unwrap();
        let envelope_commitment = envelope.manifest().content_key_commitment();
        let sealed = seal_share(
            &public,
            CREATOR_RECOVERY_WRAP_INFO_V1,
            envelope_commitment.as_bytes(),
            &[0x99; 32],
            &mut StdRng::from_seed([0x53; 32]),
        )
        .unwrap();
        let wrap =
            CreatorRecoveryWrapV1::new(public, envelope_commitment, sealed.envelope().to_vec())
                .unwrap();
        assert!(matches!(
            unwrap_creator_backup_cek(&wrap, envelope_commitment, &[0x51; 32], PRINCIPAL, ROOT,),
            Err(CustodyError::ContentKeyCommitmentMismatch)
        ));
    }
}
