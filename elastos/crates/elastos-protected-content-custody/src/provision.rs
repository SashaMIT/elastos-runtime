use elastos_protected_content_contracts::{
    ContractError, CustodyCommitteeAuthorizationIdentityV1, CustodyEnvelopeManifestV1,
    CustodyEnvelopeV1, CustodyEpochIdentityV1, CustodyNodeIdentityV1, CustodyPoolIdentityV1,
    EncryptedContentIdentityV1, NodeCustodyPublicKeyV1, NodePublicKey, ShareCoordinateV1,
    ThresholdV1, ValidatedCustodyCommitteeV1,
};
use hpke::rand_core::{CryptoRng as HpkeCryptoRng, RngCore as HpkeRngCore};
use rand09::{rngs::StdRng as HpkeStdRng, SeedableRng as _};
use rand10::{
    rngs::{StdRng as ShamirStdRng, SysRng as ShamirSysRng},
    CryptoRng as CryptoRng10, SeedableRng as _,
};
use vsss_rs::Gf256;

use crate::{
    secrets::{ContentEncryptionKeyV1, NodeCustodySecretKeyV1},
    share_wrap::{open_share, seal_share},
    CustodyError, NodeLocalStoredShareV1, CONTENT_KEY_BYTES,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExactCustodyEnvelopeNodeV1 {
    node_public_key: NodePublicKey,
    node_custody_public_key: NodeCustodyPublicKeyV1,
}

impl ExactCustodyEnvelopeNodeV1 {
    pub const fn new(
        node_public_key: NodePublicKey,
        node_custody_public_key: NodeCustodyPublicKeyV1,
    ) -> Self {
        Self {
            node_public_key,
            node_custody_public_key,
        }
    }

    pub const fn node_public_key(&self) -> NodePublicKey {
        self.node_public_key
    }

    pub const fn node_custody_public_key(&self) -> NodeCustodyPublicKeyV1 {
        self.node_custody_public_key
    }
}

pub fn provision_custody_envelope(
    encrypted_content: EncryptedContentIdentityV1,
    content_key: &ContentEncryptionKeyV1,
    committee: &ValidatedCustodyCommitteeV1,
) -> Result<CustodyEnvelopeV1, CustodyError> {
    let mut hpke_rng =
        HpkeStdRng::try_from_os_rng().map_err(|_| CustodyError::RandomnessUnavailable)?;
    let mut shamir_rng = ShamirStdRng::try_from_rng(&mut ShamirSysRng)
        .map_err(|_| CustodyError::RandomnessUnavailable)?;
    provision_custody_envelope_with_rng(
        encrypted_content,
        content_key,
        committee,
        &mut hpke_rng,
        &mut shamir_rng,
    )
}

pub fn provision_custody_envelope_for_exact_nodes(
    encrypted_content: EncryptedContentIdentityV1,
    content_key: &ContentEncryptionKeyV1,
    custody_pool: CustodyPoolIdentityV1,
    custody_epoch: CustodyEpochIdentityV1,
    custody_committee_authorization: CustodyCommitteeAuthorizationIdentityV1,
    nodes: &[ExactCustodyEnvelopeNodeV1],
) -> Result<CustodyEnvelopeV1, CustodyError> {
    let mut hpke_rng =
        HpkeStdRng::try_from_os_rng().map_err(|_| CustodyError::RandomnessUnavailable)?;
    let mut shamir_rng = ShamirStdRng::try_from_rng(&mut ShamirSysRng)
        .map_err(|_| CustodyError::RandomnessUnavailable)?;
    provision_custody_envelope_for_exact_nodes_with_rng(
        encrypted_content,
        content_key,
        custody_pool,
        custody_epoch,
        custody_committee_authorization,
        nodes,
        &mut hpke_rng,
        &mut shamir_rng,
    )
}

/// Reconstruct an existing 2-of-3 content key from two healthy nodes and
/// immediately split and seal it for an exact successor committee. The
/// ciphertext identity is unchanged; the returned key envelope is bound to
/// the successor pool, epoch, authorization and node set.
#[allow(
    clippy::too_many_arguments,
    reason = "rollover binds the predecessor shares and every successor identity explicitly"
)]
pub fn reshare_custody_envelope_for_exact_nodes(
    predecessor_shares: [(&NodeLocalStoredShareV1, &NodeCustodySecretKeyV1); 2],
    successor_pool: CustodyPoolIdentityV1,
    successor_epoch: CustodyEpochIdentityV1,
    successor_committee_authorization: CustodyCommitteeAuthorizationIdentityV1,
    successor_nodes: &[ExactCustodyEnvelopeNodeV1],
) -> Result<CustodyEnvelopeV1, CustodyError> {
    let mut hpke_rng =
        HpkeStdRng::try_from_os_rng().map_err(|_| CustodyError::RandomnessUnavailable)?;
    let mut shamir_rng = ShamirStdRng::try_from_rng(&mut ShamirSysRng)
        .map_err(|_| CustodyError::RandomnessUnavailable)?;
    reshare_custody_envelope_for_exact_nodes_with_rng(
        predecessor_shares,
        successor_pool,
        successor_epoch,
        successor_committee_authorization,
        successor_nodes,
        &mut hpke_rng,
        &mut shamir_rng,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "rollover binds the predecessor shares and every successor identity explicitly"
)]
fn reshare_custody_envelope_for_exact_nodes_with_rng<RHpke, RShamir>(
    predecessor_shares: [(&NodeLocalStoredShareV1, &NodeCustodySecretKeyV1); 2],
    successor_pool: CustodyPoolIdentityV1,
    successor_epoch: CustodyEpochIdentityV1,
    successor_committee_authorization: CustodyCommitteeAuthorizationIdentityV1,
    successor_nodes: &[ExactCustodyEnvelopeNodeV1],
    hpke_rng: &mut RHpke,
    shamir_rng: &mut RShamir,
) -> Result<CustodyEnvelopeV1, CustodyError>
where
    RHpke: HpkeCryptoRng + HpkeRngCore,
    RShamir: CryptoRng10,
{
    let content_key = recover_content_key_from_node_shares(predecessor_shares)?;
    provision_custody_envelope_for_exact_nodes_with_rng(
        predecessor_shares[0]
            .0
            .manifest()
            .encrypted_content()
            .clone(),
        &content_key,
        successor_pool,
        successor_epoch,
        successor_committee_authorization,
        successor_nodes,
        hpke_rng,
        shamir_rng,
    )
}

fn recover_content_key_from_node_shares(
    predecessor_shares: [(&NodeLocalStoredShareV1, &NodeCustodySecretKeyV1); 2],
) -> Result<ContentEncryptionKeyV1, CustodyError> {
    let first = predecessor_shares[0].0;
    if first.manifest().threshold() != ThresholdV1::new(2, 3)? {
        return Err(CustodyError::BindingMismatch("rollover_threshold"));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut raw_shares = zeroize::Zeroizing::new(Vec::with_capacity(2));
    for (share, secret) in predecessor_shares {
        if share.key_envelope_identity() != first.key_envelope_identity()
            || share.manifest() != first.manifest()
            || !seen.insert(share.node_public_key())
        {
            return Err(CustodyError::BindingMismatch("rollover_predecessor_shares"));
        }
        let node = share.node()?;
        if secret.public_key()? != node.custody_public_key() {
            return Err(CustodyError::BindingMismatch("node_custody_public_key"));
        }
        let opened = open_share(
            share.stored_share(),
            secret.secret_bytes(),
            elastos_protected_content_contracts::STORED_SHARE_HPKE_INFO_V1,
            &share.stored_share_aad_bytes()?,
        )?;
        let mut raw = vec![0u8; CONTENT_KEY_BYTES + 1];
        raw[0] = node.share_coordinate().get();
        raw[1..].copy_from_slice(&opened[..]);
        raw_shares.push(raw);
    }
    let reconstructed = zeroize::Zeroizing::new(Gf256::combine_bytes(&*raw_shares)?);
    if reconstructed.len() != CONTENT_KEY_BYTES {
        return Err(CustodyError::MalformedShare("reshared_content_key"));
    }
    let mut bytes = zeroize::Zeroizing::new([0u8; CONTENT_KEY_BYTES]);
    bytes.copy_from_slice(&reconstructed);
    let content_key = ContentEncryptionKeyV1::from_guarded_bytes(bytes);
    if !content_key.matches_commitment(first.manifest().content_key_commitment()) {
        return Err(CustodyError::ContentKeyCommitmentMismatch);
    }
    Ok(content_key)
}

pub(crate) fn provision_custody_envelope_with_rng<RHpke, RShamir>(
    encrypted_content: EncryptedContentIdentityV1,
    content_key: &ContentEncryptionKeyV1,
    committee: &ValidatedCustodyCommitteeV1,
    hpke_rng: &mut RHpke,
    shamir_rng: &mut RShamir,
) -> Result<CustodyEnvelopeV1, CustodyError>
where
    RHpke: HpkeCryptoRng + HpkeRngCore,
    RShamir: CryptoRng10,
{
    let verified_epoch = committee.committee();
    provision_custody_envelope_from_manifest_nodes_with_rng(
        encrypted_content,
        content_key,
        committee.pool_identity(),
        verified_epoch.epoch_identity(),
        committee.authorization_identity(),
        verified_epoch.threshold(),
        verified_epoch.nodes().to_vec(),
        hpke_rng,
        shamir_rng,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "envelope provisioning binds every committee identity explicitly instead of hiding them in an intermediate struct"
)]
pub(crate) fn provision_custody_envelope_for_exact_nodes_with_rng<RHpke, RShamir>(
    encrypted_content: EncryptedContentIdentityV1,
    content_key: &ContentEncryptionKeyV1,
    custody_pool: CustodyPoolIdentityV1,
    custody_epoch: CustodyEpochIdentityV1,
    custody_committee_authorization: CustodyCommitteeAuthorizationIdentityV1,
    nodes: &[ExactCustodyEnvelopeNodeV1],
    hpke_rng: &mut RHpke,
    shamir_rng: &mut RShamir,
) -> Result<CustodyEnvelopeV1, CustodyError>
where
    RHpke: HpkeCryptoRng + HpkeRngCore,
    RShamir: CryptoRng10,
{
    if nodes.len() != 3 {
        return Err(CustodyError::BindingMismatch("custody_nodes"));
    }
    let mut node_keys = std::collections::BTreeSet::new();
    let mut custody_keys = std::collections::BTreeSet::new();
    let mut manifest_nodes = Vec::with_capacity(nodes.len());
    for (index, node) in nodes.iter().enumerate() {
        if !node_keys.insert(node.node_public_key())
            || !custody_keys.insert(node.node_custody_public_key())
        {
            return Err(CustodyError::BindingMismatch("custody_nodes"));
        }
        manifest_nodes.push(CustodyNodeIdentityV1::new(
            node.node_public_key(),
            node.node_custody_public_key(),
            ShareCoordinateV1::new(
                u8::try_from(index + 1)
                    .map_err(|_| ContractError::InvalidField("share_coordinate"))?,
            )?,
        )?);
    }
    provision_custody_envelope_from_manifest_nodes_with_rng(
        encrypted_content,
        content_key,
        custody_pool,
        custody_epoch,
        custody_committee_authorization,
        ThresholdV1::new(2, 3)?,
        manifest_nodes,
        hpke_rng,
        shamir_rng,
    )
}

#[allow(
    clippy::too_many_arguments,
    reason = "envelope provisioning binds every committee identity explicitly instead of hiding them in an intermediate struct"
)]
fn provision_custody_envelope_from_manifest_nodes_with_rng<RHpke, RShamir>(
    encrypted_content: EncryptedContentIdentityV1,
    content_key: &ContentEncryptionKeyV1,
    custody_pool: CustodyPoolIdentityV1,
    custody_epoch: CustodyEpochIdentityV1,
    custody_committee_authorization: CustodyCommitteeAuthorizationIdentityV1,
    threshold: ThresholdV1,
    nodes: Vec<CustodyNodeIdentityV1>,
    hpke_rng: &mut RHpke,
    shamir_rng: &mut RShamir,
) -> Result<CustodyEnvelopeV1, CustodyError>
where
    RHpke: HpkeCryptoRng + HpkeRngCore,
    RShamir: CryptoRng10,
{
    let manifest = CustodyEnvelopeManifestV1::new(
        encrypted_content,
        custody_pool,
        custody_epoch,
        custody_committee_authorization,
        threshold,
        content_key.commitment(),
        nodes,
    )?;
    let manifest_hash = manifest.manifest_hash()?;
    let share_values = split_content_key(content_key, manifest.threshold(), shamir_rng)?;
    let mut stored_shares = Vec::with_capacity(share_values.len());
    for (node, share_value) in manifest.nodes().iter().zip(share_values.iter()) {
        let aad = node.stored_share_aad_bytes(manifest_hash)?;
        stored_shares.push(seal_share(
            node.custody_public_key().as_bytes(),
            elastos_protected_content_contracts::STORED_SHARE_HPKE_INFO_V1,
            &aad,
            share_value,
            hpke_rng,
        )?);
    }
    CustodyEnvelopeV1::new(manifest, stored_shares).map_err(Into::into)
}

fn split_content_key<R: CryptoRng10>(
    content_key: &ContentEncryptionKeyV1,
    threshold: ThresholdV1,
    shamir_rng: &mut R,
) -> Result<Vec<zeroize::Zeroizing<[u8; CONTENT_KEY_BYTES]>>, CustodyError> {
    let raw_shares = zeroize::Zeroizing::new(content_key.with_bytes(|bytes| {
        Gf256::split_bytes(
            usize::from(threshold.required()),
            usize::from(threshold.total()),
            bytes,
            shamir_rng,
        )
    })?);
    normalize_share_values(raw_shares, threshold.total())
}

fn normalize_share_values(
    mut raw_shares: zeroize::Zeroizing<Vec<Vec<u8>>>,
    total: u8,
) -> Result<Vec<zeroize::Zeroizing<[u8; CONTENT_KEY_BYTES]>>, CustodyError> {
    let mut ordered = vec![None; usize::from(total)];
    while let Some(share) = raw_shares.pop() {
        let share = zeroize::Zeroizing::new(share);
        if share.len() != CONTENT_KEY_BYTES + 1 {
            return Err(CustodyError::MalformedShare("split_share_length"));
        }
        let coordinate = share[0];
        if coordinate == 0 || coordinate > total {
            return Err(CustodyError::MalformedShare("split_share_coordinate"));
        }
        let mut value = zeroize::Zeroizing::new([0u8; CONTENT_KEY_BYTES]);
        value.copy_from_slice(&share[1..]);
        let slot = &mut ordered[usize::from(coordinate - 1)];
        if slot.replace(value).is_some() {
            return Err(CustodyError::MalformedShare(
                "duplicate_split_share_coordinate",
            ));
        }
    }
    ordered
        .into_iter()
        .map(|share| share.ok_or(CustodyError::MalformedShare("missing_split_share")))
        .collect()
}

#[cfg(test)]
mod tests {
    use rand09::{rngs::StdRng as HpkeStdRng, SeedableRng as _};
    use rand10::{rngs::StdRng as ShamirStdRng, SeedableRng as _};

    use elastos_protected_content_contracts::NodeCustodyPublicKeyV1;

    use super::*;
    use crate::test_support::{
        content_key, digest, node_custody_secret, provisioned_envelope, validated_custody_committee,
    };

    #[test]
    fn provision_is_deterministic_under_test_rng_and_binds_identity() {
        let mut hpke_rng_a = HpkeStdRng::from_seed([0x41; 32]);
        let mut shamir_rng_a = ShamirStdRng::from_seed([0x42; 32]);
        let mut hpke_rng_b = HpkeStdRng::from_seed([0x41; 32]);
        let mut shamir_rng_b = ShamirStdRng::from_seed([0x42; 32]);
        let envelope_a = provision_custody_envelope_with_rng(
            EncryptedContentIdentityV1::new(digest(0x11), 4096).unwrap(),
            &content_key(),
            &validated_custody_committee(),
            &mut hpke_rng_a,
            &mut shamir_rng_a,
        )
        .unwrap();
        let envelope_b = provision_custody_envelope_with_rng(
            EncryptedContentIdentityV1::new(digest(0x11), 4096).unwrap(),
            &content_key(),
            &validated_custody_committee(),
            &mut hpke_rng_b,
            &mut shamir_rng_b,
        )
        .unwrap();
        assert_eq!(envelope_a, envelope_b);
        assert!(envelope_a
            .matches_key_envelope_identity(&envelope_a.key_envelope_identity().unwrap())
            .unwrap());
    }

    #[test]
    fn provision_derives_authority_from_validated_committee_only() {
        let committee = validated_custody_committee();
        let envelope = provision_custody_envelope(
            EncryptedContentIdentityV1::new(digest(0x11), 4096).unwrap(),
            &content_key(),
            &committee,
        )
        .unwrap();
        assert_eq!(
            envelope.manifest().custody_pool(),
            committee.pool_identity()
        );
        assert_eq!(
            envelope.manifest().custody_epoch(),
            committee.committee().epoch_identity()
        );
        assert_eq!(
            envelope.manifest().custody_committee_authorization(),
            committee.authorization_identity()
        );
        assert_eq!(
            envelope.manifest().threshold(),
            committee.committee().threshold()
        );
        assert_eq!(envelope.manifest().nodes(), committee.committee().nodes());
    }

    #[test]
    fn contract_rejects_low_order_node_custody_public_key_before_provision() {
        let mut low_order = *node_custody_secret(1).public_key().unwrap().as_bytes();
        let x25519_offset = low_order.len() - 32;
        low_order[x25519_offset..].fill(0);
        low_order[x25519_offset] = 1;
        assert_eq!(
            NodeCustodyPublicKeyV1::new(low_order),
            Err(
                elastos_protected_content_contracts::ContractError::InvalidField(
                    "node_custody_public_key"
                )
            )
        );
    }

    #[test]
    fn two_healthy_nodes_reshare_for_a_successor_that_replaces_dead_node_c() {
        let predecessor = provisioned_envelope();
        let share_a = NodeLocalStoredShareV1::extract_from_envelope(
            &predecessor,
            crate::test_support::node_public_key(1),
        )
        .unwrap();
        let share_b = NodeLocalStoredShareV1::extract_from_envelope(
            &predecessor,
            crate::test_support::node_public_key(2),
        )
        .unwrap();
        let secret_a = node_custody_secret(1);
        let secret_b = node_custody_secret(2);
        let successor_nodes = [
            ExactCustodyEnvelopeNodeV1::new(
                crate::test_support::node_public_key(1),
                secret_a.public_key().unwrap(),
            ),
            ExactCustodyEnvelopeNodeV1::new(
                crate::test_support::node_public_key(2),
                secret_b.public_key().unwrap(),
            ),
            ExactCustodyEnvelopeNodeV1::new(
                crate::test_support::node_public_key(4),
                node_custody_secret(4).public_key().unwrap(),
            ),
        ];
        let successor_epoch = CustodyEpochIdentityV1::new(digest(0x84), 512).unwrap();
        let successor_authorization =
            CustodyCommitteeAuthorizationIdentityV1::new(digest(0x85), 512).unwrap();
        let mut hpke_rng = HpkeStdRng::from_seed([0x91; 32]);
        let mut shamir_rng = ShamirStdRng::from_seed([0x92; 32]);

        let successor = reshare_custody_envelope_for_exact_nodes_with_rng(
            [(&share_a, &secret_a), (&share_b, &secret_b)],
            predecessor.manifest().custody_pool(),
            successor_epoch,
            successor_authorization,
            &successor_nodes,
            &mut hpke_rng,
            &mut shamir_rng,
        )
        .unwrap();

        assert_eq!(
            successor.manifest().encrypted_content(),
            predecessor.manifest().encrypted_content()
        );
        assert_eq!(successor.manifest().custody_epoch(), successor_epoch);
        assert_eq!(
            successor.manifest().threshold(),
            ThresholdV1::new(2, 3).unwrap()
        );
        assert_eq!(
            successor
                .manifest()
                .nodes()
                .iter()
                .map(|node| node.share_coordinate().get())
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert!(successor
            .manifest()
            .node(crate::test_support::node_public_key(3))
            .is_none());
        assert!(successor
            .manifest()
            .node(crate::test_support::node_public_key(4))
            .is_some());

        let successor_a = NodeLocalStoredShareV1::extract_from_envelope(
            &successor,
            crate::test_support::node_public_key(1),
        )
        .unwrap();
        let successor_b = NodeLocalStoredShareV1::extract_from_envelope(
            &successor,
            crate::test_support::node_public_key(2),
        )
        .unwrap();
        let recovered = recover_content_key_from_node_shares([
            (&successor_a, &secret_a),
            (&successor_b, &secret_b),
        ])
        .unwrap();
        assert!(recovered.matches_commitment(content_key().commitment()));
    }

    fn local_share(envelope: &CustodyEnvelopeV1, node_seed: u8) -> NodeLocalStoredShareV1 {
        NodeLocalStoredShareV1::extract_from_envelope(
            envelope,
            crate::test_support::node_public_key(node_seed),
        )
        .unwrap()
    }

    fn successor_nodes() -> [ExactCustodyEnvelopeNodeV1; 3] {
        [
            ExactCustodyEnvelopeNodeV1::new(
                crate::test_support::node_public_key(1),
                node_custody_secret(1).public_key().unwrap(),
            ),
            ExactCustodyEnvelopeNodeV1::new(
                crate::test_support::node_public_key(2),
                node_custody_secret(2).public_key().unwrap(),
            ),
            ExactCustodyEnvelopeNodeV1::new(
                crate::test_support::node_public_key(4),
                node_custody_secret(4).public_key().unwrap(),
            ),
        ]
    }

    fn reshare_for_test(
        predecessor_shares: [(&NodeLocalStoredShareV1, &NodeCustodySecretKeyV1); 2],
        successor_nodes: &[ExactCustodyEnvelopeNodeV1],
    ) -> Result<CustodyEnvelopeV1, CustodyError> {
        let mut hpke_rng = HpkeStdRng::from_seed([0xa1; 32]);
        let mut shamir_rng = ShamirStdRng::from_seed([0xa2; 32]);
        reshare_custody_envelope_for_exact_nodes_with_rng(
            predecessor_shares,
            predecessor_shares[0].0.manifest().custody_pool(),
            CustodyEpochIdentityV1::new(digest(0xa3), 512).unwrap(),
            CustodyCommitteeAuthorizationIdentityV1::new(digest(0xa4), 512).unwrap(),
            successor_nodes,
            &mut hpke_rng,
            &mut shamir_rng,
        )
    }

    #[test]
    fn reshare_rejects_duplicate_predecessor_share() {
        let predecessor = provisioned_envelope();
        let share_a = local_share(&predecessor, 1);
        let secret_a = node_custody_secret(1);

        assert!(matches!(
            reshare_for_test(
                [(&share_a, &secret_a), (&share_a, &secret_a)],
                &successor_nodes(),
            ),
            Err(CustodyError::BindingMismatch("rollover_predecessor_shares"))
        ));
    }

    #[test]
    fn reshare_rejects_predecessor_from_a_different_envelope() {
        let predecessor = provisioned_envelope();
        let share_a = local_share(&predecessor, 1);
        let mut stored_shares = predecessor.stored_shares().to_vec();
        let node_c = crate::test_support::node_public_key(3);
        let index = predecessor.manifest().node_index(node_c).unwrap();
        stored_shares[index] = stored_shares[index].tamper_envelope();
        let different =
            CustodyEnvelopeV1::new(predecessor.manifest().clone(), stored_shares).unwrap();
        let share_b = local_share(&different, 2);
        let secret_a = node_custody_secret(1);
        let secret_b = node_custody_secret(2);

        assert!(matches!(
            reshare_for_test(
                [(&share_a, &secret_a), (&share_b, &secret_b)],
                &successor_nodes(),
            ),
            Err(CustodyError::BindingMismatch("rollover_predecessor_shares"))
        ));
    }

    #[test]
    fn reshare_rejects_predecessor_from_a_different_epoch_manifest() {
        let predecessor = provisioned_envelope();
        let share_a = local_share(&predecessor, 1);
        let manifest = CustodyEnvelopeManifestV1::new(
            predecessor.manifest().encrypted_content().clone(),
            predecessor.manifest().custody_pool(),
            CustodyEpochIdentityV1::new(digest(0xb1), 512).unwrap(),
            predecessor.manifest().custody_committee_authorization(),
            predecessor.manifest().threshold(),
            predecessor.manifest().content_key_commitment(),
            predecessor.manifest().nodes().to_vec(),
        )
        .unwrap();
        let different =
            CustodyEnvelopeV1::new(manifest, predecessor.stored_shares().to_vec()).unwrap();
        let share_b = local_share(&different, 2);
        let secret_a = node_custody_secret(1);
        let secret_b = node_custody_secret(2);

        assert!(matches!(
            reshare_for_test(
                [(&share_a, &secret_a), (&share_b, &secret_b)],
                &successor_nodes(),
            ),
            Err(CustodyError::BindingMismatch("rollover_predecessor_shares"))
        ));
    }

    #[test]
    fn reshare_rejects_wrong_predecessor_node_secret() {
        let predecessor = provisioned_envelope();
        let share_a = local_share(&predecessor, 1);
        let share_b = local_share(&predecessor, 2);
        let wrong_secret = node_custody_secret(2);
        let secret_b = node_custody_secret(2);

        assert!(matches!(
            reshare_for_test(
                [(&share_a, &wrong_secret), (&share_b, &secret_b)],
                &successor_nodes(),
            ),
            Err(CustodyError::BindingMismatch("node_custody_public_key"))
        ));
    }

    #[test]
    fn reshare_rejects_predecessor_threshold_other_than_two_of_three() {
        let predecessor = provisioned_envelope();
        let manifest = CustodyEnvelopeManifestV1::new(
            predecessor.manifest().encrypted_content().clone(),
            predecessor.manifest().custody_pool(),
            predecessor.manifest().custody_epoch(),
            predecessor.manifest().custody_committee_authorization(),
            ThresholdV1::new(3, 3).unwrap(),
            predecessor.manifest().content_key_commitment(),
            predecessor.manifest().nodes().to_vec(),
        )
        .unwrap();
        let invalid =
            CustodyEnvelopeV1::new(manifest, predecessor.stored_shares().to_vec()).unwrap();
        let share_a = local_share(&invalid, 1);
        let share_b = local_share(&invalid, 2);
        let secret_a = node_custody_secret(1);
        let secret_b = node_custody_secret(2);

        assert!(matches!(
            reshare_for_test(
                [(&share_a, &secret_a), (&share_b, &secret_b)],
                &successor_nodes(),
            ),
            Err(CustodyError::BindingMismatch("rollover_threshold"))
        ));
    }

    #[test]
    fn reshare_rejects_invalid_successor_node_sets() {
        let predecessor = provisioned_envelope();
        let share_a = local_share(&predecessor, 1);
        let share_b = local_share(&predecessor, 2);
        let secret_a = node_custody_secret(1);
        let secret_b = node_custody_secret(2);
        let shares = [(&share_a, &secret_a), (&share_b, &secret_b)];
        let nodes = successor_nodes();
        assert!(matches!(
            reshare_for_test(shares, &nodes[..2]),
            Err(CustodyError::BindingMismatch("custody_nodes"))
        ));

        let mut duplicate_node = nodes;
        duplicate_node[1] = ExactCustodyEnvelopeNodeV1::new(
            duplicate_node[0].node_public_key(),
            duplicate_node[1].node_custody_public_key(),
        );
        assert!(matches!(
            reshare_for_test(shares, &duplicate_node),
            Err(CustodyError::BindingMismatch("custody_nodes"))
        ));

        let mut duplicate_custody_key = nodes;
        duplicate_custody_key[1] = ExactCustodyEnvelopeNodeV1::new(
            duplicate_custody_key[1].node_public_key(),
            duplicate_custody_key[0].node_custody_public_key(),
        );
        assert!(matches!(
            reshare_for_test(shares, &duplicate_custody_key),
            Err(CustodyError::BindingMismatch("custody_nodes"))
        ));
    }

    #[test]
    fn reshare_rejects_tampered_predecessor_share_ciphertext() {
        let predecessor = provisioned_envelope();
        let mut stored_shares = predecessor.stored_shares().to_vec();
        let node_a = crate::test_support::node_public_key(1);
        let index = predecessor.manifest().node_index(node_a).unwrap();
        stored_shares[index] = stored_shares[index].tamper_envelope();
        let tampered =
            CustodyEnvelopeV1::new(predecessor.manifest().clone(), stored_shares).unwrap();
        let share_a = local_share(&tampered, 1);
        let share_b = local_share(&tampered, 2);
        let secret_a = node_custody_secret(1);
        let secret_b = node_custody_secret(2);

        assert!(matches!(
            reshare_for_test(
                [(&share_a, &secret_a), (&share_b, &secret_b)],
                &successor_nodes(),
            ),
            Err(CustodyError::PqHybrid(_))
        ));
    }

    #[test]
    fn reshare_rejects_commitment_that_does_not_match_reconstructed_key() {
        let predecessor = provisioned_envelope();
        let manifest = CustodyEnvelopeManifestV1::new(
            predecessor.manifest().encrypted_content().clone(),
            predecessor.manifest().custody_pool(),
            predecessor.manifest().custody_epoch(),
            predecessor.manifest().custody_committee_authorization(),
            predecessor.manifest().threshold(),
            digest(0xc1),
            predecessor.manifest().nodes().to_vec(),
        )
        .unwrap();
        let mut stored_shares = predecessor.stored_shares().to_vec();
        let mut hpke_rng = HpkeStdRng::from_seed([0xc2; 32]);
        for node_seed in [1, 2] {
            let node_public_key = crate::test_support::node_public_key(node_seed);
            let opened = open_share(
                predecessor.stored_share_for_node(node_public_key).unwrap(),
                node_custody_secret(node_seed).secret_bytes(),
                elastos_protected_content_contracts::STORED_SHARE_HPKE_INFO_V1,
                &predecessor
                    .manifest()
                    .stored_share_aad_bytes_for_node(node_public_key)
                    .unwrap(),
            )
            .unwrap();
            let index = manifest.node_index(node_public_key).unwrap();
            stored_shares[index] = seal_share(
                manifest.nodes()[index].custody_public_key().as_bytes(),
                elastos_protected_content_contracts::STORED_SHARE_HPKE_INFO_V1,
                &manifest
                    .stored_share_aad_bytes_for_node(node_public_key)
                    .unwrap(),
                &opened,
                &mut hpke_rng,
            )
            .unwrap();
        }
        let mismatched = CustodyEnvelopeV1::new(manifest, stored_shares).unwrap();
        let share_a = local_share(&mismatched, 1);
        let share_b = local_share(&mismatched, 2);
        let secret_a = node_custody_secret(1);
        let secret_b = node_custody_secret(2);

        assert!(matches!(
            reshare_for_test(
                [(&share_a, &secret_a), (&share_b, &secret_b)],
                &successor_nodes(),
            ),
            Err(CustodyError::ContentKeyCommitmentMismatch)
        ));
    }
}
