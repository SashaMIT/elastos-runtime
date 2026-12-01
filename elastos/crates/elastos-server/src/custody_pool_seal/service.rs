//! Carrier ingress for remotely sealed objects. The pool provider supplies
//! the authenticated endpoint after checking the Runtime invocation envelope.

use base64::Engine as _;
use elastos_protected_content_contracts::{
    CanonicalContract, ClearPartIndexV1, Digest32, SignedMintRequestV1, SignedPoolDescriptorAnyV1,
    DEFAULT_MAX_SEALS_PER_SEALER_V1, MAX_SIGNED_POOL_DESCRIPTOR_BYTES_V1,
    SEAL_PIECE_MAX_CLEAR_BYTES, SEAL_PIECE_OVERHEAD_BYTES,
};
use elastos_protected_content_provider_contracts::{
    RemoteObjectSealTransferV1, RemoteSealAckFieldsV1, RemoteSealOpenFieldsV1,
    RemoteSealPartFieldsV1, RemoteSealSessionFieldsV1,
};
use elastos_protected_content_runtime::PoolSessionSource;
use elastos_runtime::provider::ProviderRegistry;
use serde::de::DeserializeOwned;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::sync::Mutex;

use super::{prepare_remote_seal_open, FinalizedRemoteObjectUpload, RemoteObjectUploadStaging};
use crate::custody_seal_completion::SealerCompletionStore;
use crate::custody_surface::{
    OP_CUSTODY_POOL_SEAL_FINALIZE, OP_CUSTODY_POOL_SEAL_OPEN, OP_CUSTODY_POOL_SEAL_PART,
    OP_CUSTODY_POOL_SEAL_RESUME,
};

const INVALID: &str = "invalid_request";
const LOST: &str = "seal_session_lost";
const MAX_ACTIVE_SEALS_PER_CREATOR: usize = 2;
const MAX_SEAL_OPENS_PER_CREATOR_WINDOW: usize = 8;
const CREATOR_SEAL_RATE_WINDOW_SECS: u64 = 60;
const MAX_TRACKED_CREATORS: usize = 1_024;

#[derive(Default)]
pub(crate) struct RemoteObjectSealService {
    by_request: Mutex<BTreeMap<Digest32, Arc<LiveUpload>>>,
    creator_admissions: Mutex<BTreeMap<String, VecDeque<u64>>>,
}

struct LiveUpload {
    source: PoolSessionSource,
    session: [u8; 16],
    descriptor_digest: Digest32,
    expires_at: u64,
    storage_root: PathBuf,
    opened: Value,
    state: Mutex<UploadState>,
}

struct UploadState {
    staging: RemoteObjectUploadStaging,
    finalized: Option<FinalizedRemoteObjectUpload>,
    last_piece: Option<(Digest32, Option<ClearPartIndexV1>)>,
}

impl RemoteObjectSealService {
    pub(crate) async fn answer(
        &self,
        data_dir: &Path,
        registry: &Arc<ProviderRegistry>,
        op: &str,
        mut request: Value,
        source: &PoolSessionSource,
        now: u64,
    ) -> Result<Value, &'static str> {
        if source.local {
            return Err("not_eligible_sealer");
        }
        request.as_object_mut().ok_or(INVALID)?.remove("op");
        match op {
            OP_CUSTODY_POOL_SEAL_OPEN => self.open(data_dir, registry, request, source, now).await,
            OP_CUSTODY_POOL_SEAL_PART => self.part(registry, request, source, now).await,
            OP_CUSTODY_POOL_SEAL_RESUME => {
                let id = session_id(request)?;
                let live = self.session(id, source, now).await?;
                let mut state = live.state.lock().await;
                if state.finalized.is_some() {
                    return Err(LOST);
                }
                let last_acked = state
                    .staging
                    .transfer(registry, RemoteObjectSealTransferV1::Resume)
                    .await
                    .map_err(transfer_error)?;
                state.last_piece = None;
                ack(id, None, last_acked)
            }
            OP_CUSTODY_POOL_SEAL_FINALIZE => {
                self.finalize(data_dir, registry, session_id(request)?, source, now)
                    .await
            }
            _ => Err(INVALID),
        }
    }

    async fn open(
        &self,
        data_dir: &Path,
        registry: &ProviderRegistry,
        request: Value,
        source: &PoolSessionSource,
        now: u64,
    ) -> Result<Value, &'static str> {
        let fields: RemoteSealOpenFieldsV1 = fields(request)?;
        let descriptor = SignedPoolDescriptorAnyV1::from_canonical_bytes(&decode_b64(
            &fields.descriptor,
            MAX_SIGNED_POOL_DESCRIPTOR_BYTES_V1,
        )?)
        .map_err(|_| INVALID)?;
        let request =
            SignedMintRequestV1::from_canonical_bytes(&decode_b64(&fields.mint_request, 8 * 1024)?)
                .map_err(|_| INVALID)?;
        let layout = &request.statement().clear_layout;
        let authority = prepare_remote_seal_open(data_dir, source, &descriptor, &request, now)
            .await
            .map_err(|error| match error.to_string().as_str() {
                "seal_publisher_unconfirmed" => "seal_publisher_unconfirmed",
                "self_seal_refused" => "self_seal_refused",
                _ => "not_eligible_sealer",
            })?;
        let request_hash = request.canonical_hash().map_err(|_| INVALID)?;
        let descriptor_digest = descriptor.canonical_hash().map_err(|_| INVALID)?;
        let mut uploads = self.by_request.lock().await;
        uploads.retain(|_, upload| now < upload.expires_at || Arc::strong_count(upload) > 1);
        let active_roots: BTreeSet<_> = uploads
            .values()
            .map(|upload| upload.storage_root.clone())
            .collect();
        {
            let _guard = crate::protected_content_runtime::lock_host_share_writes().await;
            super::storage::garbage_collect_expired_unsealed(data_dir, now, &active_roots)
                .map_err(|_| "host_storage_unavailable")?;
        }
        if let Some(live) = uploads.get(&request_hash) {
            return if live.source == *source && live.descriptor_digest == descriptor_digest {
                Ok(live.opened.clone())
            } else {
                Err(LOST)
            };
        }
        if uploads.len() >= usize::from(DEFAULT_MAX_SEALS_PER_SEALER_V1) {
            return Err("pool_busy");
        }
        let active_for_creator = uploads
            .values()
            .filter(|upload| upload.source.endpoint_did == source.endpoint_did)
            .count();
        let mut admissions = self.creator_admissions.lock().await;
        check_creator_admission(
            &mut admissions,
            &source.endpoint_did,
            active_for_creator,
            now,
        )?;
        drop(admissions);
        let reserved_bytes = super::storage::staging_reservation(layout).map_err(|_| INVALID)?;
        let storage = super::RemoteSealStorage::reserve_for_creator(
            data_dir,
            &source.endpoint_did,
            reserved_bytes,
            request.statement().expires_at,
        )
        .await?;
        let storage_root = storage.charge_root().to_path_buf();
        let staging = authority
            .open_staged_upload(storage, registry, &request)
            .await
            .map_err(|_| "seal_protect_unavailable")?;
        let session = staging.attestation.session_id();
        let expires_at = staging.attestation.statement().expires_at;
        let opened = json!({
            "seal_session_id": hex::encode(session),
            "attestation": base64::engine::general_purpose::STANDARD.encode(
                staging.attestation.canonical_bytes().map_err(|_| INVALID)?,
            ),
        });
        if SealerCompletionStore::new(data_dir)
            .replay(source, session, now)
            .map_err(|_| "publication_unavailable")?
            .is_none()
        {
            uploads.insert(
                request_hash,
                Arc::new(LiveUpload {
                    source: source.clone(),
                    session,
                    descriptor_digest,
                    expires_at,
                    storage_root,
                    opened: opened.clone(),
                    state: Mutex::new(UploadState {
                        staging,
                        finalized: None,
                        last_piece: None,
                    }),
                }),
            );
        }
        Ok(opened)
    }

    async fn part(
        &self,
        registry: &ProviderRegistry,
        request: Value,
        source: &PoolSessionSource,
        now: u64,
    ) -> Result<Value, &'static str> {
        let request: RemoteSealPartFieldsV1 = fields(request)?;
        let id = parse_hex(&request.seal_session_id)?;
        let live = self.session(id, source, now).await?;
        let mut state = live.state.lock().await;
        if state.finalized.is_some() {
            return Err(LOST);
        }
        let piece = request.piece;
        let transfer = RemoteObjectSealTransferV1::Part {
            part: request.part,
            piece,
            piece_count: request.piece_count,
            part_clear_sha256: parse_hex(&request.part_clear_sha256)?,
            sealed: request.sealed,
        };
        if let RemoteObjectSealTransferV1::Part { sealed, .. } = &transfer {
            if sealed.len()
                > (SEAL_PIECE_MAX_CLEAR_BYTES + SEAL_PIECE_OVERHEAD_BYTES).div_ceil(3) * 4
            {
                return Err(INVALID);
            }
        }
        let bytes = serde_json::to_vec(&transfer).map_err(|_| INVALID)?;
        let hash = Digest32::new(Sha256::digest(&bytes).into());
        if let Some((previous, last_acked)) = state.last_piece {
            if previous == hash {
                return ack(id, Some(piece), last_acked);
            }
        }
        let last_acked = state
            .staging
            .transfer(registry, transfer)
            .await
            .map_err(transfer_error)?;
        state.last_piece = Some((hash, last_acked));
        ack(id, Some(piece), last_acked)
    }

    async fn finalize(
        &self,
        data_dir: &Path,
        registry: &Arc<ProviderRegistry>,
        id: [u8; 16],
        source: &PoolSessionSource,
        now: u64,
    ) -> Result<Value, &'static str> {
        let completion = SealerCompletionStore::new(data_dir);
        let frame = serde_json::to_vec(&RemoteSealSessionFieldsV1 {
            seal_session_id: hex::encode(id),
        })
        .map_err(|_| INVALID)?;
        if let Some(replayed) = completion
            .replay_finalize(source, &frame, now)
            .map_err(|_| "publication_unavailable")?
        {
            return Ok(replayed);
        }
        let live = self.session(id, source, now).await?;
        let operation_data = data_dir.to_path_buf();
        let operation_registry = Arc::clone(registry);
        let operation_upload = Arc::clone(&live);
        // The provider bridge can finish a dispatched import after the caller
        // leaves. This task owns the spool and its reservation until settlement.
        let operation = async move {
            let mut guard = operation_upload.state.lock().await;
            let UploadState {
                staging, finalized, ..
            } = &mut *guard;
            if finalized.is_none() {
                *finalized = Some(
                    staging
                        .finalize(&operation_registry)
                        .await
                        .map_err(|_| "seal_finalize_unavailable")?,
                );
            }
            let object = finalized.as_ref().ok_or("seal_finalize_unavailable")?;
            staging
                .deliver_shares(&operation_data, &operation_registry, object)
                .await
                .map_err(|_| "publication_unavailable")?;
            staging
                .complete(&operation_data, &operation_registry, object)
                .await
                .map_err(|_| "publication_unavailable")?;
            drop(guard);
            Ok::<_, &'static str>(())
        };
        let task = match elastos_runtime::provider::dispatch::DispatchFence::current() {
            Some(fence) => tokio::spawn(async move { fence.scope(operation).await }),
            None => tokio::spawn(operation),
        };
        task.await.map_err(|_| "publication_unavailable")??;
        let reply = completion
            .replay_finalize(source, &frame, crate::auth::now_ts())
            .map_err(|_| "publication_unavailable")?
            .ok_or(LOST)?;
        self.by_request
            .lock()
            .await
            .retain(|_, upload| !Arc::ptr_eq(upload, &live));
        Ok(reply)
    }

    async fn session(
        &self,
        id: [u8; 16],
        source: &PoolSessionSource,
        now: u64,
    ) -> Result<Arc<LiveUpload>, &'static str> {
        let mut uploads = self.by_request.lock().await;
        uploads.retain(|_, upload| now < upload.expires_at || Arc::strong_count(upload) > 1);
        uploads
            .values()
            .find(|upload| {
                now < upload.expires_at && upload.session == id && upload.source == *source
            })
            .cloned()
            .ok_or(LOST)
    }
}

fn check_creator_admission(
    admissions: &mut BTreeMap<String, VecDeque<u64>>,
    creator: &str,
    active: usize,
    now: u64,
) -> Result<(), &'static str> {
    if active >= MAX_ACTIVE_SEALS_PER_CREATOR {
        return Err("creator_busy");
    }
    admissions.retain(|_, recent| {
        prune_creator_admissions(recent, now);
        !recent.is_empty()
    });
    if !admissions.contains_key(creator) && admissions.len() >= MAX_TRACKED_CREATORS {
        return Err("creator_rate_limited");
    }
    let recent = admissions.entry(creator.to_owned()).or_default();
    if recent.len() >= MAX_SEAL_OPENS_PER_CREATOR_WINDOW {
        return Err("creator_rate_limited");
    }
    recent.push_back(now);
    Ok(())
}

fn prune_creator_admissions(recent: &mut VecDeque<u64>, now: u64) {
    while recent
        .front()
        .is_some_and(|opened| now.saturating_sub(*opened) >= CREATOR_SEAL_RATE_WINDOW_SECS)
    {
        recent.pop_front();
    }
}

fn transfer_error(error: anyhow::Error) -> &'static str {
    match error.to_string().as_str() {
        "seal_transfer_refused: seal_session_lost" => LOST,
        "seal_transfer_refused: invalid_request" => INVALID,
        "seal_resume_required" => "seal_resume_required",
        _ => "seal_protect_unavailable",
    }
}

fn fields<T: DeserializeOwned>(value: Value) -> Result<T, &'static str> {
    serde_json::from_value(value).map_err(|_| INVALID)
}

fn session_id(value: Value) -> Result<[u8; 16], &'static str> {
    let request: RemoteSealSessionFieldsV1 = fields(value)?;
    parse_hex(&request.seal_session_id)
}

fn parse_hex<const N: usize>(value: &str) -> Result<[u8; N], &'static str> {
    let mut bytes = [0; N];
    hex::decode_to_slice(value, &mut bytes).map_err(|_| INVALID)?;
    if hex::encode(bytes) != value || bytes == [0; N] {
        return Err(INVALID);
    }
    Ok(bytes)
}

fn decode_b64(value: &str, limit: usize) -> Result<Vec<u8>, &'static str> {
    if value.len() > limit.div_ceil(3) * 4 {
        return Err(INVALID);
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(value)
        .map_err(|_| INVALID)?;
    if bytes.len() > limit {
        return Err(INVALID);
    }
    Ok(bytes)
}

fn ack(
    id: [u8; 16],
    piece: Option<u16>,
    last_acked: Option<ClearPartIndexV1>,
) -> Result<Value, &'static str> {
    serde_json::to_value(RemoteSealAckFieldsV1 {
        seal_session_id: hex::encode(id),
        piece,
        last_acked,
    })
    .map_err(|_| INVALID)
}

#[cfg(all(test, unix))]
pub(super) async fn check_expiry_during_part(
    data_dir: &Path,
    registry: &Arc<ProviderRegistry>,
    descriptor: &SignedPoolDescriptorAnyV1,
    request: &SignedMintRequestV1,
    source: &PoolSessionSource,
    clear: &[u8],
) {
    use crate::protected_content_runtime::host_custody_storage_bytes;
    use ed25519_dalek::Signer as _;
    use elastos_protected_content_contracts::{
        test_fixtures::{signing_key, POOL_AUTHORITY_SEED},
        MintPieceAadV1, SignedSealSessionAttestationV1,
    };
    use std::time::Duration;

    let now = crate::auth::now_ts();
    let service = Arc::new(RemoteObjectSealService::default());
    let baseline = host_custody_storage_bytes(data_dir).unwrap();
    let opened = service
        .open(
            data_dir,
            registry,
            json!({
                "descriptor": base64::engine::general_purpose::STANDARD.encode(
                    descriptor.canonical_bytes().unwrap()
                ),
                "mint_request": base64::engine::general_purpose::STANDARD.encode(
                    request.canonical_bytes().unwrap()
                )
            }),
            source,
            now,
        )
        .await
        .unwrap();
    let id = parse_hex(opened["seal_session_id"].as_str().unwrap()).unwrap();
    let attestation = SignedSealSessionAttestationV1::from_canonical_bytes(
        &base64::engine::general_purpose::STANDARD
            .decode(opened["attestation"].as_str().unwrap())
            .unwrap(),
    )
    .unwrap();
    let part = ClearPartIndexV1::ObjectChunk { index: 0 };
    let aad = MintPieceAadV1 {
        mint_request_hash: request.canonical_hash().unwrap(),
        part,
        piece: 0,
        piece_count: 1,
    };
    let sealed = elastos_protected_content_custody::seal_mint_piece_v1(
        &attestation.statement().seal_session_public_key,
        &aad,
        clear,
    )
    .unwrap();
    let fields = serde_json::to_value(RemoteSealPartFieldsV1 {
        seal_session_id: hex::encode(id),
        part,
        piece: 0,
        piece_count: 1,
        part_clear_sha256: hex::encode(Sha256::digest(clear)),
        sealed: base64::engine::general_purpose::STANDARD.encode(sealed),
    })
    .unwrap();
    let live = service.session(id, source, now).await.unwrap();
    let guard = live.state.lock().await;
    let spool = guard.staging.directory().to_owned();

    let signed_variant = |nonce, expires_at| {
        let mut statement = request.statement().clone();
        statement.request_nonce = [nonce; 16];
        statement.expires_at = expires_at;
        let signature = signing_key(POOL_AUTHORITY_SEED)
            .sign(&statement.canonical_bytes().unwrap())
            .to_bytes();
        SignedMintRequestV1::new(statement, signature).unwrap()
    };
    let request_fields = |request: &SignedMintRequestV1| {
        json!({
            "descriptor": base64::engine::general_purpose::STANDARD.encode(
                descriptor.canonical_bytes().unwrap()
            ),
            "mint_request": base64::engine::general_purpose::STANDARD.encode(
                request.canonical_bytes().unwrap()
            )
        })
    };
    let second_request = signed_variant(0x29, live.expires_at + 60);
    service
        .open(
            data_dir,
            registry,
            request_fields(&second_request),
            source,
            now,
        )
        .await
        .unwrap();
    let charged = host_custody_storage_bytes(data_dir).unwrap();

    let start = || {
        let service = Arc::clone(&service);
        let registry = Arc::clone(registry);
        let source = source.clone();
        let fields = fields.clone();
        tokio::spawn(async move { service.part(&registry, fields, &source, now).await })
    };
    let cancelled = start();
    let active = start();
    // Both part calls have looked up the live upload and are waiting for its
    // state. The test holds one reference and the service map holds another.
    tokio::time::timeout(Duration::from_secs(2), async {
        while Arc::strong_count(&live) < 4 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert!(matches!(
        service.session(id, source, live.expires_at).await,
        Err(LOST)
    ));
    assert_eq!(service.by_request.lock().await.len(), 2);

    // Opening another request runs orphan GC while the part tasks retain this
    // expired upload. Its spool and charge remain active, so the creator cap
    // refuses a third concurrent seal.
    let third_request = signed_variant(0x2a, live.expires_at + 60);
    assert!(matches!(
        service
            .open(
                data_dir,
                registry,
                request_fields(&third_request),
                source,
                live.expires_at,
            )
            .await,
        Err("creator_busy")
    ));
    assert_eq!(service.by_request.lock().await.len(), 2);
    cancelled.abort();
    assert!(cancelled.await.unwrap_err().is_cancelled());
    assert!(charged > baseline);
    assert_eq!(host_custody_storage_bytes(data_dir).unwrap(), charged);
    assert!(spool.is_dir());

    drop(guard);
    assert_eq!(active.await.unwrap().unwrap()["last_acked"], json!(part));
    drop(live);
    drop(service);
    assert!(!spool.exists());
    assert_eq!(host_custody_storage_bytes(data_dir).unwrap(), baseline);
}

#[cfg(test)]
mod admission_tests {
    use super::super::{RemoteSealOpenAuthority, StagedUpload};
    use super::*;

    fn live_upload_fixture(
        source: &PoolSessionSource,
        storage: Arc<super::super::RemoteSealStorage>,
        session: [u8; 16],
        expires_at: u64,
    ) -> Arc<LiveUpload> {
        use elastos_protected_content_contracts::test_fixtures::{
            node_public_key, pool_bundle, pool_descriptor, pool_did, recipient_public_key,
            runtime_issuer, POOL_AUTHORITY_SEED,
        };
        use elastos_protected_content_contracts::{
            ClearLayoutV1, ContentAccessIdV1, MintRequestV1, SealSessionAttestationV1,
            SignedSealSessionAttestationV1,
        };
        use x_wing::kem::{Decapsulator as _, KeyExport as _};

        let now = expires_at - 100;
        let x_wing_public_key = |seed| {
            x_wing::DecapsulationKey::from([seed; x_wing::DECAPSULATION_KEY_SIZE])
                .encapsulation_key()
                .to_bytes()
                .into()
        };
        let bundle = pool_bundle(x_wing_public_key, now);
        let descriptor: SignedPoolDescriptorAnyV1 =
            pool_descriptor(&bundle, 2, runtime_issuer(POOL_AUTHORITY_SEED), now).into();
        let request = SignedMintRequestV1::new(
            MintRequestV1 {
                pool: pool_did(),
                epoch: bundle.epoch_identity().unwrap(),
                minter_issuer: runtime_issuer(POOL_AUTHORITY_SEED),
                content_access_id: ContentAccessIdV1::new(session).unwrap(),
                clear_layout: ClearLayoutV1::Object {
                    content_type: "application/octet-stream".into(),
                    length: 1,
                },
                request_nonce: session,
                issued_at: now,
                expires_at,
            },
            [0x41; 64],
        )
        .unwrap();
        let descriptor_digest = descriptor.canonical_hash().unwrap();
        let attestation = SignedSealSessionAttestationV1::new(
            SealSessionAttestationV1 {
                pool: pool_did(),
                epoch: bundle.epoch_identity().unwrap(),
                sealer_node_public_key: node_public_key(1),
                seal_session_id: session,
                descriptor_digest,
                seal_session_public_key: recipient_public_key(x_wing_public_key, session[0]),
                mint_request_hash: request.canonical_hash().unwrap(),
                issued_at: now,
                expires_at,
            },
            [0x42; 64],
        )
        .unwrap();
        let authority = RemoteSealOpenAuthority {
            descriptor,
            node: node_public_key(1),
            minter: runtime_issuer(POOL_AUTHORITY_SEED),
            publisher_did: source.endpoint_did.clone(),
            root_path: "test-pool".into(),
            source: source.clone(),
        };
        let storage_root = storage.charge_root().to_path_buf();
        let staging = authority.staged_upload(
            attestation,
            Arc::clone(&storage),
            StagedUpload::Dash,
            0,
            &request,
        );

        Arc::new(LiveUpload {
            source: source.clone(),
            session,
            descriptor_digest,
            expires_at,
            storage_root,
            opened: json!({"seal_session_id": hex::encode(session)}),
            state: Mutex::new(UploadState {
                staging,
                finalized: None,
                last_piece: None,
            }),
        })
    }

    #[tokio::test]
    async fn expired_upload_stays_active_until_its_live_task_releases_it() {
        let home = tempfile::tempdir().unwrap();
        let data_dir = home.path();
        crate::host_trust::write_host_trust(
            data_dir,
            crate::host_trust::HostTrustModeV1::WciOperated,
            Some(1_000),
        )
        .unwrap();
        let source = PoolSessionSource {
            endpoint_did: "did:key:creator".into(),
            local: false,
        };
        let expires_at = 200;
        let expired_storage = super::super::RemoteSealStorage::reserve_for_creator(
            data_dir,
            &source.endpoint_did,
            1,
            expires_at,
        )
        .await
        .unwrap();
        let expired_spool = expired_storage.directory().to_path_buf();
        let expired_key = Digest32::new([0x31; 32]);
        let expired_session = [0x31; 16];
        let live = live_upload_fixture(
            &source,
            Arc::clone(&expired_storage),
            expired_session,
            expires_at,
        );

        let active_storage = super::super::RemoteSealStorage::reserve_for_creator(
            data_dir,
            &source.endpoint_did,
            1,
            expires_at + 100,
        )
        .await
        .unwrap();
        let active_root = active_storage.charge_root().to_path_buf();
        let active = live_upload_fixture(
            &source,
            Arc::clone(&active_storage),
            [0x32; 16],
            expires_at + 100,
        );
        let service = RemoteObjectSealService::default();
        {
            let mut uploads = service.by_request.lock().await;
            uploads.insert(expired_key, Arc::clone(&live));
            uploads.insert(Digest32::new([0x32; 32]), active);
        }
        drop(active_storage);

        assert!(Arc::strong_count(&live) >= 2);
        assert!(matches!(
            service.session(expired_session, &source, expires_at).await,
            Err(LOST)
        ));
        let active_roots = {
            let uploads = service.by_request.lock().await;
            let retained = uploads.get(&expired_key).unwrap();
            assert_eq!(Arc::strong_count(retained), 2);
            assert_eq!(uploads.len(), MAX_ACTIVE_SEALS_PER_CREATOR);
            uploads
                .values()
                .map(|upload| upload.storage_root.clone())
                .collect()
        };
        assert_eq!(
            super::super::storage::garbage_collect_expired_unsealed(
                data_dir,
                expires_at,
                &active_roots,
            )
            .unwrap(),
            0
        );
        assert!(expired_spool.is_dir());
        assert!(active_root.is_dir());

        let active_for_creator = service
            .by_request
            .lock()
            .await
            .values()
            .filter(|upload| upload.source.endpoint_did == source.endpoint_did)
            .count();
        assert_eq!(active_for_creator, MAX_ACTIVE_SEALS_PER_CREATOR);
        let mut admissions = service.creator_admissions.lock().await;
        assert_eq!(
            check_creator_admission(
                &mut admissions,
                &source.endpoint_did,
                active_for_creator,
                expires_at,
            ),
            Err("creator_busy")
        );
        drop(admissions);

        drop(live);
        assert!(matches!(
            service.session(expired_session, &source, expires_at).await,
            Err(LOST)
        ));
        let active_roots = {
            let uploads = service.by_request.lock().await;
            assert!(!uploads.contains_key(&expired_key));
            assert_eq!(uploads.len(), 1);
            uploads
                .values()
                .map(|upload| upload.storage_root.clone())
                .collect()
        };
        assert_eq!(
            super::super::storage::garbage_collect_expired_unsealed(
                data_dir,
                expires_at,
                &active_roots,
            )
            .unwrap(),
            1
        );
        assert!(!expired_spool.exists());
        assert!(active_root.is_dir());
        drop(expired_storage);
    }

    #[test]
    fn creator_admission_refuses_concurrent_and_rate_limit_overflow() {
        let mut admissions = BTreeMap::new();
        assert_eq!(
            check_creator_admission(
                &mut admissions,
                "did:key:creator",
                MAX_ACTIVE_SEALS_PER_CREATOR,
                100,
            ),
            Err("creator_busy")
        );

        for _ in 0..MAX_SEAL_OPENS_PER_CREATOR_WINDOW {
            check_creator_admission(&mut admissions, "did:key:creator", 0, 100).unwrap();
        }
        assert_eq!(
            check_creator_admission(&mut admissions, "did:key:creator", 0, 100),
            Err("creator_rate_limited")
        );
        check_creator_admission(
            &mut admissions,
            "did:key:creator",
            0,
            100 + CREATOR_SEAL_RATE_WINDOW_SECS,
        )
        .unwrap();
    }

    #[test]
    fn creator_admission_tracker_is_bounded() {
        let mut admissions = (0..MAX_TRACKED_CREATORS)
            .map(|index| (format!("did:key:{index}"), VecDeque::from([100])))
            .collect();
        assert_eq!(
            check_creator_admission(&mut admissions, "did:key:overflow", 0, 100),
            Err("creator_rate_limited")
        );
        check_creator_admission(
            &mut admissions,
            "did:key:overflow",
            0,
            100 + CREATOR_SEAL_RATE_WINDOW_SECS,
        )
        .unwrap();
    }
}
