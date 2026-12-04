//! A fresh mint may lend its encrypted folder to the members that accepted its
//! share. The read capability exists only while Creator awaits the copy receipts.
use super::{carrier_peer_refusal, now_secs, validate_content_cid, MemberCopyAsk};
use anyhow::{ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use elastos_protected_content_contracts::{
    CanonicalContract, SignedPoolDescriptorAnyV1, SignedPoolMintShareAnyV1,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    path::{Path, PathBuf},
    sync::{Arc, LazyLock, Mutex},
};

const DOMAIN: &str = "elastos.protected-content.mint-replica.v1";
const RECEIPT_DOMAIN: &str = "elastos.protected-content.mint-replica-receipt.v1";
const WINDOW_SECS: u64 = 15 * 60;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    nonce: String,
    cid: String,
    member: String,
    statement: String,
    expires_at: u64,
}

struct Grants {
    id: String,
    home: PathBuf,
    cid: String,
    targets: Vec<String>,
    proofs: Vec<Value>,
    expires_at: u64,
}

static ACTIVE: LazyLock<Mutex<Vec<Arc<Grants>>>> = LazyLock::new(|| Mutex::new(Vec::new()));

pub(crate) struct MintReplicaScope(Arc<Grants>);

impl MintReplicaScope {
    pub(crate) fn open(
        data_dir: &Path,
        cid: &str,
        descriptor: &SignedPoolDescriptorAnyV1,
        share: &SignedPoolMintShareAnyV1,
    ) -> Result<Self> {
        validate_content_cid(cid).map_err(anyhow::Error::msg)?;
        let now = now_secs();
        let verified = descriptor.verify(now)?;
        verified.admits_new_release()?;
        let epoch = verified.epoch_for_provisioning(share.key_envelope(), now)?;
        ensure!(
            share.origin().is_some() && verified.pool() == share.pool(),
            "mint pool mismatch"
        );
        share.verify_signature()?;
        let (key, did) =
            crate::collaboration_profile_authority::load_existing_device_signing_key(data_dir)?
                .context("missing minting Home identity")?;
        ensure!(
            key.verifying_key().as_bytes() == share.minter_runtime_issuer().as_bytes(),
            "mint belongs to a different Home"
        );
        let statement = STANDARD.encode(share.canonical_bytes()?);
        let expires_at = verified.expires_at().min(now.saturating_add(WINDOW_SECS));
        let mut nonce = [0_u8; 16];
        getrandom::getrandom(&mut nonce)
            .map_err(|_| anyhow::anyhow!("mint transfer nonce unavailable"))?;
        let nonce = hex::encode(nonce);
        let mut targets = Vec::new();
        let mut proofs = Vec::new();
        for node in epoch.signed_epoch().statement().nodes() {
            let member = verified
                .member(node.node_public_key())
                .context("mint member has no Carrier route")?
                .route()
                .peer_did();
            if member == did {
                continue;
            }
            let payload = serde_json::to_value(Payload {
                nonce: nonce.clone(),
                cid: cid.to_owned(),
                member: member.to_owned(),
                statement: statement.clone(),
                expires_at,
            })?;
            let (signature, signer_did) =
                crate::crypto::domain_separated_sign(&key, DOMAIN, &serde_json::to_vec(&payload)?);
            targets.push(member.to_owned());
            proofs.push(serde_json::json!({ "payload": payload, "signature": signature, "signer_did": signer_did }));
        }
        ensure!(!targets.is_empty(), "mint has no remote members");
        let grants = Arc::new(Grants {
            id: nonce,
            home: data_dir.to_owned(),
            cid: cid.to_owned(),
            targets,
            proofs,
            expires_at,
        });
        ACTIVE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(grants.clone());
        Ok(Self(grants))
    }

    pub(crate) fn id(&self) -> &str {
        &self.0.id
    }

    pub(crate) fn placement_targets(&self) -> &[String] {
        &self.0.targets
    }
}

impl Drop for MintReplicaScope {
    fn drop(&mut self) {
        ACTIVE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|entry| !Arc::ptr_eq(entry, &self.0));
    }
}

pub(super) fn active_grant(data_dir: &Path, cid: &str, peer: &str, id: &str) -> Option<Value> {
    let now = now_secs();
    let active = ACTIVE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    active
        .iter()
        .filter(|g| g.id == id && g.home == data_dir && g.cid == cid && now < g.expires_at)
        .find_map(|g| {
            let i = g.targets.iter().position(|target| target == peer)?;
            Some(g.proofs[i].clone())
        })
}

fn verify_grant(
    grant: &Value,
    requester: &str,
    member: &str,
    cid: &str,
    now: u64,
) -> Result<(SignedPoolMintShareAnyV1, u64)> {
    // The outer signature adds the folder and the receiver to the existing
    // share. Both signatures belong to the authenticated requesting Home.
    ensure!(
        grant
            .pointer("/payload/statement")
            .and_then(Value::as_str)
            .is_some_and(|s| s.len() <= 16 * 1024),
        "invalid mint share size"
    );
    let (mut envelope, _) = crate::crypto::verify_signed_json_envelope_against_dids(
        &serde_json::to_vec(grant)?,
        DOMAIN,
        &[requester.to_owned()],
    )?;
    let bound: Payload = serde_json::from_value(envelope["payload"].take())?;
    ensure!(
        bound.member == member
            && bound.cid == cid
            && now < bound.expires_at
            && bound.expires_at <= now.saturating_add(WINDOW_SECS),
        "mint transfer binding mismatch"
    );
    validate_content_cid(cid).map_err(anyhow::Error::msg)?;
    let share = SignedPoolMintShareAnyV1::from_canonical_bytes(&STANDARD.decode(bound.statement)?)?;
    share.verify_signature()?;
    ensure!(
        share.origin().is_some()
            && elastos_identity::decode_did_key(requester)?.as_bytes()
                == share.minter_runtime_issuer().as_bytes(),
        "mint signer mismatch"
    );
    Ok((share, bound.expires_at))
}

// The member countersigns its existing availability receipt and this particular
// offer. A prior exchange for the same CID cannot satisfy a later mint retry.
fn receipt_binding(grant: &Value, receipt: &Value) -> Result<Value> {
    use sha2::{Digest, Sha256};
    let digest = |value: &Value| -> Result<String> {
        Ok(hex::encode(Sha256::digest(serde_json::to_vec(value)?)))
    };
    Ok(serde_json::json!({"grant_sha256": digest(grant)?, "receipt_sha256": digest(receipt)?}))
}

pub(super) fn attach_ack(data_dir: &Path, grant: &Value, response: &mut Value) -> Result<()> {
    let receipt = response
        .pointer("/data/receipt")
        .context("missing local copy receipt")?;
    let payload = receipt_binding(grant, receipt)?;
    let (key, _) =
        crate::collaboration_profile_authority::load_existing_device_signing_key(data_dir)?
            .context("missing custody Home identity")?;
    let (signature, signer_did) =
        crate::crypto::domain_separated_sign(&key, RECEIPT_DOMAIN, &serde_json::to_vec(&payload)?);
    response["data"]["mint_replica_ack"] =
        serde_json::json!({ "payload": payload, "signature": signature, "signer_did": signer_did });
    Ok(())
}

pub(super) fn verify_ack(grant: &Value, member: &str, response: &Value) -> Result<Value> {
    let ack = response
        .pointer("/data/mint_replica_ack")
        .context("missing signed mint copy acknowledgment")?;
    let receipt = response
        .pointer("/data/receipt")
        .context("missing signed mint copy receipt")?;
    let (checked, _) = crate::crypto::verify_signed_json_envelope_against_dids(
        &serde_json::to_vec(ack)?,
        RECEIPT_DOMAIN,
        &[member.to_owned()],
    )?;
    ensure!(
        checked["payload"] == receipt_binding(grant, receipt)?,
        "mint copy acknowledgment is for a different transfer"
    );
    Ok(checked)
}

pub(super) async fn ensure(
    registry: &Arc<elastos_runtime::provider::ProviderRegistry>,
    data_dir: &Path,
    requester: &str,
    cid: &str,
    grant: &Value,
    request: &Value,
) -> std::result::Result<Value, Value> {
    let refused = || carrier_peer_refusal("this Home did not accept this mint copy");
    let member = crate::collaboration_profile_authority::load_existing_device_did(data_dir)
        .ok()
        .flatten()
        .ok_or_else(refused)?;
    let (share, expiry) =
        verify_grant(grant, requester, &member, cid, now_secs()).map_err(|_| refused())?;
    let ask = MemberCopyAsk {
        requester: requester.to_owned(),
        listing_pool: share.key_envelope().custody_pool(),
        statement: Some(share.clone()),
        mint_expires_at: Some(expiry),
    };
    let pool = ask.pool(data_dir).ok_or_else(refused)?;
    let staged = super::stage_member_copy(registry, data_dir, requester, cid, false, Some(grant))
        .await?
        .ok_or_else(refused)?;
    crate::protected_content_runtime::verify_mint_replica_directory(
        staged.staging.path(),
        &staged.manifest,
        &share,
    )
    .map_err(|_| refused())?;
    let bytes = staged.bytes;
    if !super::commit_member_copy(registry, data_dir, &ask, &pool, cid, bytes, Some(staged)).await?
    {
        return Err(refused());
    }
    // The normal local ensure can pin the CID. Keep its dispatch and receipt
    // under the same host lock as withdrawal, and recheck consent after staging.
    let dir = data_dir.to_owned();
    let cid = cid.to_owned();
    let registry = Arc::clone(registry);
    let grant = grant.clone();
    let request = request.clone();
    crate::protected_content_runtime::guarded_host_share_write(
        data_dir.to_owned(),
        0,
        || true,
        move || async move {
            let error = || {
                elastos_runtime::provider::ProviderError::Provider(
                    "the mint copy is no longer held".into(),
                )
            };
            if ask.pool(&dir).as_ref() != Some(&pool)
                || super::local_cid_pinned(&registry, &cid).await != Some(true)
            {
                return Err(error());
            }
            let mut response = registry.send_raw("content", &request).await?;
            if response["status"] == "ok" {
                attach_ack(&dir, &grant, &mut response).map_err(|_| error())?;
            }
            Ok(response)
        },
    )
    .await
    .map_err(|_| refused())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;
    use elastos_protected_content_contracts::{
        test_fixtures::{
            key_envelope_for, pool_bundle, pool_descriptor_routed, signing_key, POOL_AUTHORITY_SEED,
        },
        ContentAccessIdV1, Digest32, EncryptedContentIdentityV1, PoolMintShareStatementV2,
        RuntimeOperationIssuerKeyV1, SignedPoolMintShareV2,
    };

    #[tokio::test]
    async fn mint_replica_repair_without_a_live_scope_refuses_before_admission() {
        let registry = elastos_runtime::provider::ProviderRegistry::new();
        let cid = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
        let target = super::super::placement_target_candidate("a-member", now_secs());
        let request = serde_json::json!({"requirements":{"mint_replica_scope":"closed"}});
        let error = super::super::ensure_content_via_carrier_provider_invocation(
            &registry, &target, cid, &request, None,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("reopen the mint transfer"));
    }

    #[test]
    fn mint_replica_grants_bind_home_member_cid_share_and_lifetime() {
        let home = tempfile::tempdir().unwrap();
        elastos_identity::load_or_create_did(home.path()).unwrap();
        let (key, sender) =
            crate::collaboration_profile_authority::load_existing_device_signing_key(home.path())
                .unwrap()
                .unwrap();
        let now = now_secs();
        let epoch = pool_bundle(
            |seed| {
                use x_wing::{kem::Decapsulator as _, KeyExport as _};
                x_wing::DecapsulationKey::from([seed; x_wing::DECAPSULATION_KEY_SIZE])
                    .encapsulation_key()
                    .to_bytes()
                    .into()
            },
            now,
        );
        let descriptor: SignedPoolDescriptorAnyV1 =
            pool_descriptor_routed(&epoch, 1, now, POOL_AUTHORITY_SEED, &|seed| {
                elastos_identity::encode_signing_key_did(&signing_key(seed))
            })
            .into();
        let envelope = key_envelope_for(
            &epoch,
            &EncryptedContentIdentityV1::new(Digest32::new([3; 32]), 4096).unwrap(),
        );
        let body = PoolMintShareStatementV2::new(
            *descriptor.pool(),
            RuntimeOperationIssuerKeyV1::new(key.verifying_key().to_bytes()).unwrap(),
            envelope,
            ContentAccessIdV1::new([4; 16]).unwrap(),
            8453,
            [5; 20],
        )
        .unwrap();
        let signature = key
            .sign(&body.canonical_bytes().unwrap())
            .to_bytes()
            .to_vec();
        let share = SignedPoolMintShareV2::new(body, signature).unwrap().into();
        let cid = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi";
        let scope = MintReplicaScope::open(home.path(), cid, &descriptor, &share).unwrap();
        let targets = scope.placement_targets();
        assert_eq!(targets.len(), 3);
        let member = targets[0].clone();
        let id = scope.id().to_owned();
        let grant = active_grant(home.path(), cid, &member, &id).unwrap();
        assert_eq!(
            verify_grant(&grant, &sender, &member, cid, now).unwrap().0,
            share
        );
        assert!(verify_grant(&grant, &sender, &targets[1], cid, now).is_err());
        assert!(verify_grant(&grant, &targets[1], &member, cid, now).is_err());
        assert!(verify_grant(&grant, &sender, &member, "another", now).is_err());
        assert!(verify_grant(&grant, &sender, &member, cid, now + WINDOW_SECS + 1).is_err());
        let other_scope = MintReplicaScope::open(home.path(), cid, &descriptor, &share).unwrap();
        let other_grant = &other_scope.0.proofs[0];
        assert_ne!(&grant, other_grant);
        let mut reply =
            serde_json::json!({"data":{"receipt":{"test":"signed availability bytes"}}});
        attach_ack(home.path(), &grant, &mut reply).unwrap();
        assert!(verify_ack(&grant, &sender, &reply).is_ok());
        assert!(verify_ack(other_grant, &sender, &reply).is_err());
        assert!(verify_ack(&grant, &targets[1], &reply).is_err());
        reply["data"]["receipt"]["test"] = Value::Null;
        assert!(verify_ack(&grant, &sender, &reply).is_err());
        drop(other_scope);
        let mut altered = grant.clone();
        altered["payload"]["member"] = serde_json::json!(targets[1]);
        assert!(verify_grant(&altered, &sender, &targets[1], cid, now).is_err());
        assert!(active_grant(home.path(), cid, &targets[1], &id).as_ref() != Some(&grant));
        assert!(active_grant(home.path(), cid, &sender, &id).is_none());
        assert!(active_grant(Path::new("/another-home"), cid, &member, &id).is_none());
        drop(scope);
        assert!(active_grant(home.path(), cid, &member, &id).is_none());
    }
}
