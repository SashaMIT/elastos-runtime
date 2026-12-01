//! Runtime-backed implementation of the public custody viewer port.
//!
//! This adapter owns only public-viewer lifecycle state. Home viewer records,
//! login sessions and cookies are not inputs to this path.

use std::collections::{HashMap, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use elastos_protected_content_contracts::{
    CanonicalContract, ContentAccessIdV1, Digest32, NodePublicKey, ProfileIdentityV1,
    ProtectedContentBindingV1, RightsActionV1, RightsPolicyBodyV1, RightsPolicyIdentityV1,
    RightsRequestAnyV1, RightsRequestV2, RuntimeOperationIssuerKeyV1, RuntimeReleaseAuditIdV1,
    RuntimeReleaseOperationAnyV1, RuntimeReleaseOperationStatementV2, RuntimeSessionBindingV1,
    SignedNodeContributionV1, SignedRuntimeReleaseOperationV2, SignedTerminalReceiptV1,
    ViewerPartIndexV1, WalletAddress, WalletSignedRightsRequestV2,
};
use elastos_protected_content_provider_contracts::{
    CustodyProviderRequestV1, CustodyProviderResponseV1, PoolCustodyRequestV1,
    PoolCustodyResponseV1, RightsProviderRequestV1, RightsProviderResponseV1,
};
use elastos_protected_content_runtime::{
    PoolSessionClient, ResolvedPoolV1, RuntimeContentIdentityV1, RuntimeCustodyProvider,
    RuntimeMintDraft, RuntimeProviderCallError, RuntimeReleaseCoordinator,
    RuntimeReleaseCoordinatorOutcome, RuntimeRightsProvider, RuntimeSelectedProvider,
};
use elastos_runtime::provider::{ProviderInvocationTransport, ProviderRegistry};
use elastos_wallet_contract::{
    ProtectedContentRightsSignatureResultV1, VerifiedWalletInvocationContext,
    WalletProviderOperationV2, WalletProviderRequestV2, WalletProviderResponseV2, WalletResultV2,
};
use rand::rngs::OsRng;
use rand::RngCore as _;
use serde_json::json;

use super::gateway_public_web_viewer::{
    CustodyOpenResult, CustodyPartRequest, CustodyPrepareResult, MediaRequest,
    PublicWebViewerBackend, PublicWebViewerError, StagedChunk,
};
use crate::protected_content_pool_open::{
    close_pool_viewer, device_issuer_of, epoch_node_transport, open_pool_viewer, pool_content_ref,
    read_pool_viewer, sign_release_operation_v2_with, sign_terminal_receipt_v2_with,
    PoolDeliveryKeys, PoolOpenContext, PoolOpenOutcome, PoolOpenPorts, PoolPendingRelease,
    PoolResume, PoolViewerHandle, RightsDeniedClass, RightsDeniedVerdict, RightsRequestCheck,
};
use crate::protected_content_runtime::{
    invoke_json_provider_classified, invoke_json_provider_with_transport,
    load_runtime_custody_listing, resolve_runtime_rights_policy, runtime_release_journal,
    verify_fresh_runtime_custody_availability, ProviderInvocationFailure, RuntimeCustodyAccessAt,
    RuntimeCustodyOpenProgress, RUNTIME_CUSTODY_EXPECTED_FINALITY_LAG_SECS,
};

const MAX_PUBLIC_VIEWER_SESSIONS: usize = 4096;
const CHAIN_ACCESS_OP: &str = "resolve_protected_content_purchase_access";

pub(crate) struct GatewayPublicWebViewerBackend {
    data_dir: PathBuf,
    registry: Option<Arc<ProviderRegistry>>,
    delivery_keys: PoolDeliveryKeys,
    pending: Mutex<PendingStore>,
    sessions: Mutex<SessionStore>,
}

#[derive(Default)]
struct PendingStore {
    entries: HashMap<String, PendingCustodyOpen>,
    order: VecDeque<String>,
}

struct PendingCustodyOpen {
    wallet: String,
    mint_id: Digest32,
    mint_id_hex: String,
    draft: RuntimeMintDraft,
    resolved: ResolvedPoolV1,
    binding: ProtectedContentBindingV1,
    policy_body: RightsPolicyBodyV1,
    policy_identity: RightsPolicyIdentityV1,
    rights: RightsRequestV2,
    wallet_request: WalletProviderRequestV2,
    wallet_request_bytes: Vec<u8>,
    pending_sessions: crate::protected_content_pool_open::PoolPendingSessions,
    handle: PoolViewerHandle,
    audit_request_id: RuntimeReleaseAuditIdV1,
    content_cid: String,
    network: String,
    own_node_keys: Vec<NodePublicKey>,
    expires_at: u64,
}

#[derive(Default)]
struct SessionStore {
    entries: HashMap<PoolViewerHandle, PublicCustodySession>,
    order: VecDeque<PoolViewerHandle>,
}

#[derive(Clone)]
struct PublicCustodySession {
    wallet: String,
    mint_id: Digest32,
    identity: RuntimeContentIdentityV1,
    expires_at: u64,
}

impl GatewayPublicWebViewerBackend {
    pub(crate) fn new(data_dir: PathBuf, registry: Option<Arc<ProviderRegistry>>) -> Self {
        Self {
            data_dir,
            registry,
            delivery_keys: PoolDeliveryKeys::default(),
            pending: Mutex::new(PendingStore::default()),
            sessions: Mutex::new(SessionStore::default()),
        }
    }

    fn registry(&self) -> Result<Arc<ProviderRegistry>, PublicWebViewerError> {
        self.registry.clone().ok_or(PublicWebViewerError::Backend)
    }

    fn session_client(
        &self,
        registry: Arc<ProviderRegistry>,
    ) -> PoolSessionClient<crate::custody_pool_resolver::RegistryPoolSessionTransport> {
        PoolSessionClient::new(
            crate::custody_pool_resolver::RegistryPoolSessionTransport::new(
                &self.data_dir,
                registry,
            ),
        )
    }

    async fn close_handle(&self, handle: &PoolViewerHandle) {
        let Ok(registry) = self.registry() else {
            let _ = self.delivery_keys.take(handle);
            return;
        };
        let sessions = self.session_client(registry);
        let _ = close_pool_viewer(handle, &sessions, &self.delivery_keys).await;
    }

    async fn prepare(
        &self,
        wallet: &str,
        mint_id_text: &str,
        now: u64,
        session_ttl_secs: u64,
        expected_chain_id: u64,
        max_pending: usize,
    ) -> Result<CustodyPrepareResult, PublicWebViewerError> {
        let mint_id = parse_digest32(mint_id_text)?;
        let registry = self.registry()?;
        let listing = load_runtime_custody_listing(&self.data_dir, mint_id)
            .map_err(|_| PublicWebViewerError::Backend)?
            .ok_or(PublicWebViewerError::Forbidden)?;
        let (draft, _) = verify_fresh_runtime_custody_availability(
            &self.data_dir,
            &registry,
            &listing,
            mint_id,
            now,
        )
        .await
        .map_err(|_| PublicWebViewerError::Backend)?;
        let finalized = chain_access_state(
            registry.as_ref(),
            &listing.package.network,
            wallet,
            draft.content_access_id(),
            mint_id_text,
            "finalized",
        )
        .await;
        if finalized != RuntimeCustodyAccessAt::Granted {
            let latest = chain_access_state(
                registry.as_ref(),
                &listing.package.network,
                wallet,
                draft.content_access_id(),
                mint_id_text,
                "latest",
            )
            .await;
            return Err(
                match crate::protected_content_pool_open::rights_denied_class(finalized, latest) {
                    RightsDeniedClass::Denied => PublicWebViewerError::Forbidden,
                    RightsDeniedClass::Finalizing | RightsDeniedClass::Unavailable => {
                        PublicWebViewerError::Backend
                    }
                },
            );
        }
        let policy = listing_policy(registry.as_ref(), &draft).await?;
        validate_resolved_policy_binding(
            policy.0.chain_id(),
            expected_chain_id,
            &policy.1 == draft.policy(),
        )?;
        let own_node_keys = crate::protected_content_runtime::own_custody_node_keys(&self.data_dir)
            .map_err(|_| PublicWebViewerError::Backend)?;
        let resolved =
            crate::custody_pool_resolver::home_pool_resolver(&self.data_dir, registry.clone())
                .resolve_for_release(draft.key_envelope(), &own_node_keys, now)
                .await
                .map_err(|_| PublicWebViewerError::Backend)?;
        let device_key = load_device_key(&self.data_dir)?;
        let binding = public_binding(&device_key, wallet, &draft)?;
        let handle = random_nonzero_32();
        let audit_request_id = RuntimeReleaseAuditIdV1::new(Digest32::new(random_nonzero_32()))
            .map_err(|_| PublicWebViewerError::Backend)?;
        let prepare_id = hex::encode(random_nonzero_32());
        let expires_at = now
            .checked_add(session_ttl_secs)
            .ok_or(PublicWebViewerError::Backend)?;
        let capture = Mutex::new(PrepareCapture::default());
        let ports = PreparePorts {
            policy_body: policy.0.clone(),
            policy_identity: policy.1.clone(),
            device_key: &device_key,
            wallet,
            prepare_id: &prepare_id,
            handle,
            capture: &capture,
        };
        let sessions = self.session_client(registry);
        let outcome = open_pool_viewer(
            PoolOpenContext {
                resolved: &resolved,
                own_node_keys: &own_node_keys,
                binding: binding.clone(),
                action: RightsActionV1::View,
                content: pool_content_ref(&listing.package.content_cid, &draft),
                audit_request_id,
                handle,
                approval_expires_at: expires_at,
                resume: None,
                now,
            },
            &sessions,
            &ports,
            &self.delivery_keys,
        )
        .await;
        if !matches!(outcome, Ok(PoolOpenOutcome::PendingApproval(_))) {
            self.close_handle(&handle).await;
            return Err(PublicWebViewerError::Backend);
        }
        let captured = match capture.into_inner() {
            Ok(captured) => captured,
            Err(_) => {
                self.close_handle(&handle).await;
                return Err(PublicWebViewerError::Backend);
            }
        };
        let PrepareCapture {
            rights: Some(rights),
            wallet_request: Some(wallet_request),
            wallet_request_bytes: Some(wallet_request_bytes),
            pending_sessions: Some(pending_sessions),
        } = captured
        else {
            self.close_handle(&handle).await;
            return Err(PublicWebViewerError::Backend);
        };
        let signing_message = match rights.signing_message() {
            Ok(message) => message,
            Err(_) => {
                self.close_handle(&handle).await;
                return Err(PublicWebViewerError::Backend);
            }
        };
        let expires_at = rights.expires_at();
        let pending = PendingCustodyOpen {
            wallet: wallet.to_string(),
            mint_id,
            mint_id_hex: mint_id_text.to_string(),
            draft,
            resolved,
            binding,
            policy_body: policy.0,
            policy_identity: policy.1,
            rights: rights.clone(),
            wallet_request,
            wallet_request_bytes,
            pending_sessions,
            handle,
            audit_request_id,
            content_cid: listing.package.content_cid,
            network: listing.package.network,
            own_node_keys,
            expires_at,
        };
        let evicted = match self.insert_pending(prepare_id.clone(), pending, max_pending, now) {
            Ok(evicted) => evicted,
            Err(error) => {
                self.close_handle(&handle).await;
                return Err(error);
            }
        };
        for handle in evicted {
            self.close_handle(&handle).await;
        }
        Ok(CustodyPrepareResult {
            prepare_id,
            signing_message,
            expires_at,
        })
    }

    fn insert_pending(
        &self,
        prepare_id: String,
        pending: PendingCustodyOpen,
        max_pending: usize,
        now: u64,
    ) -> Result<Vec<PoolViewerHandle>, PublicWebViewerError> {
        let cap = max_pending.clamp(1, MAX_PUBLIC_VIEWER_SESSIONS);
        let mut store = self
            .pending
            .lock()
            .map_err(|_| PublicWebViewerError::Backend)?;
        let mut evicted = Vec::new();
        let previous = store.order.drain(..).collect::<Vec<_>>();
        for id in previous {
            if store
                .entries
                .get(&id)
                .is_some_and(|entry| entry.expires_at > now)
            {
                store.order.push_back(id);
            } else if let Some(entry) = store.entries.remove(&id) {
                evicted.push(entry.handle);
            }
        }
        while store.entries.len() >= cap {
            let oldest = store
                .order
                .pop_front()
                .or_else(|| store.entries.keys().next().cloned())
                .ok_or(PublicWebViewerError::Capacity)?;
            if let Some(entry) = store.entries.remove(&oldest) {
                evicted.push(entry.handle);
            }
        }
        store.order.push_back(prepare_id.clone());
        store.entries.insert(prepare_id, pending);
        Ok(evicted)
    }

    fn take_pending(
        &self,
        prepare_id: &str,
        now: u64,
    ) -> Result<(Option<PendingCustodyOpen>, Vec<PoolViewerHandle>), PublicWebViewerError> {
        let mut store = self
            .pending
            .lock()
            .map_err(|_| PublicWebViewerError::Backend)?;
        let previous = store.order.drain(..).collect::<Vec<_>>();
        let mut evicted = Vec::new();
        for id in previous {
            if id == prepare_id {
                continue;
            }
            if store
                .entries
                .get(&id)
                .is_some_and(|entry| entry.expires_at > now)
            {
                store.order.push_back(id);
            } else if let Some(entry) = store.entries.remove(&id) {
                evicted.push(entry.handle);
            }
        }
        let pending = store.entries.remove(prepare_id);
        Ok((pending, evicted))
    }

    async fn open(
        &self,
        prepare_id: &str,
        signature: &str,
        now: u64,
    ) -> Result<CustodyOpenResult, PublicWebViewerError> {
        let (pending, evicted) = self.take_pending(prepare_id, now)?;
        for handle in evicted {
            self.close_handle(&handle).await;
        }
        let pending = pending.ok_or(PublicWebViewerError::Unauthorized)?;
        if pending.expires_at <= now {
            self.close_handle(&pending.handle).await;
            return Err(PublicWebViewerError::Unauthorized);
        }
        let opened = self.open_consumed_pending(&pending, signature, now).await;
        let opened = match opened {
            Ok(opened) => opened,
            Err(error) => {
                self.close_handle(&pending.handle).await;
                return Err(error);
            }
        };
        let identity = pending.draft.content_identity().clone();
        let (content_kind, part_count) = match content_shape(&identity) {
            Ok(shape) => shape,
            Err(error) => {
                self.close_handle(&pending.handle).await;
                return Err(error);
            }
        };
        let session = PublicCustodySession {
            wallet: pending.wallet.clone(),
            mint_id: pending.mint_id,
            identity,
            expires_at: opened.expires_at,
        };
        let (inserted, evicted) = match self.insert_session(pending.handle, session, now) {
            Ok(result) => result,
            Err(error) => {
                self.close_handle(&pending.handle).await;
                return Err(error);
            }
        };
        for handle in evicted {
            self.close_handle(&handle).await;
        }
        if !inserted {
            self.close_handle(&pending.handle).await;
            return Err(PublicWebViewerError::Capacity);
        }
        Ok(CustodyOpenResult {
            wallet: pending.wallet,
            mint_id: pending.mint_id_hex,
            viewer_handle: hex::encode(pending.handle),
            expires_at: opened.expires_at,
            content_kind: content_kind.to_string(),
            part_count,
        })
    }

    async fn open_consumed_pending(
        &self,
        pending: &PendingCustodyOpen,
        signature: &str,
        now: u64,
    ) -> Result<crate::protected_content_pool_open::PoolOpened, PublicWebViewerError> {
        let signed_rights = signed_rights(&pending.rights, &pending.wallet, signature, now)?;
        let signed_hex = hex::encode(
            signed_rights
                .canonical_bytes()
                .map_err(|_| PublicWebViewerError::Unauthorized)?,
        );
        let signature_result = ProtectedContentRightsSignatureResultV1::new(
            pending.wallet.clone(),
            pending.wallet.clone(),
            signed_hex,
        )
        .map_err(|_| PublicWebViewerError::Unauthorized)?;
        let wallet_response = WalletProviderResponseV2::for_request(
            &pending.wallet_request,
            WalletResultV2::Ok {
                data: serde_json::to_value(signature_result)
                    .map_err(|_| PublicWebViewerError::Backend)?,
            },
        );
        let wallet_response_bytes =
            serde_json::to_vec(&wallet_response).map_err(|_| PublicWebViewerError::Backend)?;
        let registry = self.registry()?;
        let device_key = load_device_key(&self.data_dir)?;
        let ports = OpenPorts {
            data_dir: &self.data_dir,
            registry: registry.clone(),
            device_key: &device_key,
            runtime_issuer: device_issuer_of(&device_key)
                .map_err(|_| PublicWebViewerError::Backend)?,
            policy_body: &pending.policy_body,
            policy_identity: &pending.policy_identity,
            resolved: &pending.resolved,
            own_node_keys: &pending.own_node_keys,
            kept_card_tickets: crate::custody_pool_setup::kept_card_tickets(&self.data_dir),
            wallet_request: &pending.wallet_request_bytes,
            wallet_response: &wallet_response_bytes,
            signed_rights: &signed_rights,
            network: &pending.network,
            wallet: &pending.wallet,
            content_access_id: pending.draft.content_access_id(),
            request_id: &pending.mint_id_hex,
        };
        let sessions = self.session_client(registry);
        match open_pool_viewer(
            PoolOpenContext {
                resolved: &pending.resolved,
                own_node_keys: &pending.own_node_keys,
                binding: pending.binding.clone(),
                action: RightsActionV1::View,
                content: pool_content_ref(&pending.content_cid, &pending.draft),
                audit_request_id: pending.audit_request_id,
                handle: pending.handle,
                approval_expires_at: pending.expires_at,
                resume: Some(PoolResume {
                    wallet_request: pending.wallet_request_bytes.clone(),
                    sessions: pending.pending_sessions.clone(),
                }),
                now,
            },
            &sessions,
            &ports,
            &self.delivery_keys,
        )
        .await
        .map_err(|error| {
            if error
                .downcast_ref::<RuntimeCustodyOpenProgress>()
                .is_some_and(|progress| !progress.resumable())
            {
                PublicWebViewerError::Forbidden
            } else {
                PublicWebViewerError::Backend
            }
        })? {
            PoolOpenOutcome::Opened(opened) => Ok(opened),
            PoolOpenOutcome::PendingApproval(_) => Err(PublicWebViewerError::Unauthorized),
        }
    }

    fn insert_session(
        &self,
        handle: PoolViewerHandle,
        session: PublicCustodySession,
        now: u64,
    ) -> Result<(bool, Vec<PoolViewerHandle>), PublicWebViewerError> {
        let mut store = self
            .sessions
            .lock()
            .map_err(|_| PublicWebViewerError::Backend)?;
        let previous = store.order.drain(..).collect::<Vec<_>>();
        let mut evicted = Vec::new();
        for candidate in previous {
            if store
                .entries
                .get(&candidate)
                .is_some_and(|entry| entry.expires_at > now)
            {
                store.order.push_back(candidate);
            } else if store.entries.remove(&candidate).is_some() {
                evicted.push(candidate);
            }
        }
        if store.entries.len() >= MAX_PUBLIC_VIEWER_SESSIONS {
            return Ok((false, evicted));
        }
        store.order.push_back(handle);
        store.entries.insert(handle, session);
        Ok((true, evicted))
    }

    async fn read(
        &self,
        wallet: &str,
        mint_id_text: &str,
        viewer_handle: &str,
        requested: CustodyPartRequest,
        max_bytes: u64,
        now: u64,
    ) -> Result<StagedChunk, PublicWebViewerError> {
        let mint_id = parse_digest32(mint_id_text)?;
        let handle = parse_handle(viewer_handle)?;
        let (session, expired) = {
            let mut store = self
                .sessions
                .lock()
                .map_err(|_| PublicWebViewerError::Backend)?;
            let Some(session) = store.entries.get(&handle).cloned() else {
                return Err(PublicWebViewerError::Unauthorized);
            };
            if session.wallet != wallet || session.mint_id != mint_id {
                return Err(PublicWebViewerError::Forbidden);
            }
            if session.expires_at <= now {
                store.entries.remove(&handle);
                store.order.retain(|candidate| candidate != &handle);
                (session, true)
            } else {
                (session, false)
            }
        };
        if expired {
            self.close_handle(&handle).await;
            return Err(PublicWebViewerError::Unauthorized);
        }
        let part = viewer_part(&session.identity, requested)?;
        let content_type = viewer_part_content_type(&session.identity, &part)?;
        let sessions = self.session_client(self.registry()?);
        let clear = read_pool_viewer(&handle, part, &sessions, &self.delivery_keys, now)
            .await
            .map_err(|error| match error {
                crate::protected_content_pool_open::PoolReadError::NoSecret
                | crate::protected_content_pool_open::PoolReadError::RenewalRequired => {
                    PublicWebViewerError::Unauthorized
                }
                crate::protected_content_pool_open::PoolReadError::ServerLost
                | crate::protected_content_pool_open::PoolReadError::Invalid => {
                    PublicWebViewerError::Backend
                }
            })?;
        if clear.is_empty() || u64::try_from(clear.len()).unwrap_or(u64::MAX) > max_bytes {
            return Err(PublicWebViewerError::Capacity);
        }
        Ok(StagedChunk {
            bytes: axum::body::Bytes::copy_from_slice(&clear),
            content_type,
            total_len: None,
            range_start: None,
        })
    }

    async fn close(
        &self,
        wallet: &str,
        mint_id_text: &str,
        viewer_handle: &str,
    ) -> Result<(), PublicWebViewerError> {
        let mint_id = parse_digest32(mint_id_text)?;
        let handle = parse_handle(viewer_handle)?;
        {
            let mut store = self
                .sessions
                .lock()
                .map_err(|_| PublicWebViewerError::Backend)?;
            let session = store
                .entries
                .get(&handle)
                .ok_or(PublicWebViewerError::Unauthorized)?;
            if session.wallet != wallet || session.mint_id != mint_id {
                return Err(PublicWebViewerError::Forbidden);
            }
            store.entries.remove(&handle);
            store.order.retain(|candidate| candidate != &handle);
        }
        self.close_handle(&handle).await;
        Ok(())
    }
}

#[async_trait::async_trait]
impl PublicWebViewerBackend for GatewayPublicWebViewerBackend {
    async fn verify_erc_ownership(
        &self,
        wallet: &str,
        mint_id: &str,
    ) -> Result<bool, PublicWebViewerError> {
        let mint_id = parse_digest32(mint_id)?;
        let Some(listing) = load_runtime_custody_listing(&self.data_dir, mint_id)
            .map_err(|_| PublicWebViewerError::Backend)?
        else {
            return Ok(false);
        };
        let registry = self.registry()?;
        let (draft, _) = verify_fresh_runtime_custody_availability(
            &self.data_dir,
            &registry,
            &listing,
            mint_id,
            crate::auth::now_ts(),
        )
        .await
        .map_err(|_| PublicWebViewerError::Backend)?;
        chain_access(
            registry.as_ref(),
            &listing.package.network,
            wallet,
            draft.content_access_id(),
            &hex::encode(mint_id.as_bytes()),
            "finalized",
        )
        .await
    }

    async fn fetch_media_part(
        &self,
        _wallet: &str,
        _mint_id: &str,
        _range_or_part: MediaRequest,
    ) -> Result<StagedChunk, PublicWebViewerError> {
        // A SIWE session proves browser identity and access only. A WCI read
        // also needs the distinct rights signature obtained by custody/open.
        Err(PublicWebViewerError::Unauthorized)
    }

    async fn prepare_custody_viewer(
        &self,
        wallet: &str,
        mint_id: &str,
        now: u64,
        session_ttl_secs: u64,
        expected_chain_id: u64,
        max_pending: usize,
    ) -> Result<CustodyPrepareResult, PublicWebViewerError> {
        self.prepare(
            wallet,
            mint_id,
            now,
            session_ttl_secs,
            expected_chain_id,
            max_pending,
        )
        .await
    }

    async fn open_custody_viewer(
        &self,
        prepare_id: &str,
        signature: &str,
        now: u64,
    ) -> Result<CustodyOpenResult, PublicWebViewerError> {
        self.open(prepare_id, signature, now).await
    }

    async fn read_custody_viewer(
        &self,
        wallet: &str,
        mint_id: &str,
        viewer_handle: &str,
        part: CustodyPartRequest,
        max_bytes: u64,
        now: u64,
    ) -> Result<StagedChunk, PublicWebViewerError> {
        self.read(wallet, mint_id, viewer_handle, part, max_bytes, now)
            .await
    }

    async fn close_custody_viewer(
        &self,
        wallet: &str,
        mint_id: &str,
        viewer_handle: &str,
    ) -> Result<(), PublicWebViewerError> {
        self.close(wallet, mint_id, viewer_handle).await
    }
}

#[derive(Default)]
struct PrepareCapture {
    rights: Option<RightsRequestV2>,
    wallet_request: Option<WalletProviderRequestV2>,
    wallet_request_bytes: Option<Vec<u8>>,
    pending_sessions: Option<crate::protected_content_pool_open::PoolPendingSessions>,
}

struct PreparePorts<'a> {
    policy_body: RightsPolicyBodyV1,
    policy_identity: RightsPolicyIdentityV1,
    device_key: &'a ed25519_dalek::SigningKey,
    wallet: &'a str,
    prepare_id: &'a str,
    handle: PoolViewerHandle,
    capture: &'a Mutex<PrepareCapture>,
}

#[async_trait::async_trait]
impl PoolOpenPorts for PreparePorts<'_> {
    async fn rights_policy(&self) -> anyhow::Result<(RightsPolicyBodyV1, RightsPolicyIdentityV1)> {
        Ok((self.policy_body.clone(), self.policy_identity.clone()))
    }

    fn device_issuer(&self) -> anyhow::Result<RuntimeOperationIssuerKeyV1> {
        device_issuer_of(self.device_key)
    }

    fn sign_release_operation_v2(
        &self,
        _statement: RuntimeReleaseOperationStatementV2,
    ) -> anyhow::Result<SignedRuntimeReleaseOperationV2> {
        anyhow::bail!("public viewer prepare cannot sign a release")
    }

    fn sign_terminal_receipt_v2(
        &self,
        _operation: &elastos_protected_content_contracts::AuthenticatedRuntimeReleaseOperationV2,
        _server_contributions: &[SignedNodeContributionV1],
        _recipient: &elastos_protected_content_contracts::RecipientKeyIdentityV1,
        _now: u64,
    ) -> anyhow::Result<SignedTerminalReceiptV1> {
        anyhow::bail!("public viewer prepare cannot sign a terminal receipt")
    }

    async fn sign_rights(
        &self,
        fresh: Option<&RightsRequestV2>,
        replay: Option<&[u8]>,
        expected: RightsRequestCheck<'_>,
        now: u64,
    ) -> anyhow::Result<crate::protected_content_pool_open::PoolWalletAnswer> {
        let rights = fresh
            .filter(|_| replay.is_none())
            .ok_or_else(|| anyhow::anyhow!("public viewer prepare rights are unavailable"))?;
        if !expected(&RightsRequestAnyV1::V2(rights.clone())) {
            anyhow::bail!("public viewer prepare rights do not match the pool")
        }
        let request =
            wallet_request_for_rights(self.wallet, self.prepare_id, &self.handle, rights, now)?;
        let request_bytes = serde_json::to_vec(&request)?;
        let mut capture = self
            .capture
            .lock()
            .map_err(|_| anyhow::anyhow!("public viewer prepare state is unavailable"))?;
        capture.rights = Some(rights.clone());
        capture.wallet_request = Some(request);
        capture.wallet_request_bytes = Some(request_bytes.clone());
        Ok(
            crate::protected_content_pool_open::PoolWalletAnswer::PendingApproval {
                request_bytes,
                approval_request_id: self.prepare_id.to_string(),
                external_signer: true,
                connector_id: None,
            },
        )
    }

    async fn release(
        &self,
        _wallet_request: &[u8],
        _wallet_response: &[u8],
        _operation: &SignedRuntimeReleaseOperationV2,
        _now: u64,
    ) -> anyhow::Result<RuntimeReleaseCoordinatorOutcome> {
        anyhow::bail!("public viewer prepare cannot run a release")
    }

    async fn resume_release(
        &self,
        _operation_hash: Digest32,
        _now: u64,
    ) -> anyhow::Result<RuntimeReleaseCoordinatorOutcome> {
        anyhow::bail!("public viewer prepare cannot resume a release")
    }

    async fn rights_denied_verdict(&self, _now: u64) -> RightsDeniedVerdict {
        RightsDeniedVerdict::Unavailable
    }

    fn persist_pending(&self, pending: &PoolPendingRelease) -> anyhow::Result<()> {
        if pending.approval_request_id != self.prepare_id {
            anyhow::bail!("public viewer prepare approval changed")
        }
        let mut capture = self
            .capture
            .lock()
            .map_err(|_| anyhow::anyhow!("public viewer prepare state is unavailable"))?;
        if capture.wallet_request_bytes.as_deref() != Some(pending.wallet_request.as_slice()) {
            anyhow::bail!("public viewer prepare request changed")
        }
        capture.pending_sessions = Some(pending.sessions.clone());
        Ok(())
    }
}

struct OpenPorts<'a> {
    data_dir: &'a Path,
    registry: Arc<ProviderRegistry>,
    device_key: &'a ed25519_dalek::SigningKey,
    runtime_issuer: RuntimeOperationIssuerKeyV1,
    policy_body: &'a RightsPolicyBodyV1,
    policy_identity: &'a RightsPolicyIdentityV1,
    resolved: &'a ResolvedPoolV1,
    own_node_keys: &'a [NodePublicKey],
    kept_card_tickets: crate::custody_pool_resolver::KeptCardTickets,
    wallet_request: &'a [u8],
    wallet_response: &'a [u8],
    signed_rights: &'a WalletSignedRightsRequestV2,
    network: &'a str,
    wallet: &'a str,
    content_access_id: elastos_protected_content_contracts::ContentAccessIdV1,
    request_id: &'a str,
}

impl OpenPorts<'_> {
    fn adapters(&self) -> anyhow::Result<Vec<(NodePublicKey, GatewayCustodyNodeAdapter)>> {
        self.resolved
            .epoch
            .signed_epoch()
            .statement()
            .nodes()
            .iter()
            .map(|node| {
                let key = node.node_public_key();
                let member =
                    self.resolved.descriptor.member(key).ok_or_else(|| {
                        anyhow::anyhow!("public viewer pool member is unavailable")
                    })?;
                Ok((
                    key,
                    GatewayCustodyNodeAdapter {
                        registry: self.registry.clone(),
                        transport: epoch_node_transport(
                            member,
                            self.own_node_keys,
                            &self.kept_card_tickets,
                        ),
                    },
                ))
            })
            .collect()
    }

    fn coordinator<'a>(
        &'a self,
        adapters: &'a [(NodePublicKey, GatewayCustodyNodeAdapter)],
    ) -> anyhow::Result<RuntimeReleaseCoordinator<'a>> {
        let selected = adapters
            .iter()
            .map(|(key, adapter)| RuntimeSelectedProvider::new(*key, adapter, adapter))
            .collect();
        RuntimeReleaseCoordinator::new(
            runtime_release_journal(self.data_dir),
            self.runtime_issuer,
            selected,
        )
        .map(|coordinator| coordinator.with_response_clock(crate::auth::now_ts))
        .map_err(|error| anyhow::anyhow!("public viewer release is unavailable: {error:?}"))
    }
}

#[async_trait::async_trait]
impl PoolOpenPorts for OpenPorts<'_> {
    async fn rights_policy(&self) -> anyhow::Result<(RightsPolicyBodyV1, RightsPolicyIdentityV1)> {
        Ok((self.policy_body.clone(), self.policy_identity.clone()))
    }

    fn device_issuer(&self) -> anyhow::Result<RuntimeOperationIssuerKeyV1> {
        device_issuer_of(self.device_key)
    }

    fn sign_release_operation_v2(
        &self,
        statement: RuntimeReleaseOperationStatementV2,
    ) -> anyhow::Result<SignedRuntimeReleaseOperationV2> {
        sign_release_operation_v2_with(self.device_key, statement)
    }

    fn sign_terminal_receipt_v2(
        &self,
        operation: &elastos_protected_content_contracts::AuthenticatedRuntimeReleaseOperationV2,
        server_contributions: &[SignedNodeContributionV1],
        recipient: &elastos_protected_content_contracts::RecipientKeyIdentityV1,
        now: u64,
    ) -> anyhow::Result<SignedTerminalReceiptV1> {
        sign_terminal_receipt_v2_with(
            self.device_key,
            operation,
            server_contributions,
            recipient,
            now,
        )
    }

    async fn sign_rights(
        &self,
        fresh: Option<&RightsRequestV2>,
        replay: Option<&[u8]>,
        expected: RightsRequestCheck<'_>,
        _now: u64,
    ) -> anyhow::Result<crate::protected_content_pool_open::PoolWalletAnswer> {
        if fresh.is_some()
            || replay != Some(self.wallet_request)
            || !expected(&RightsRequestAnyV1::V2(
                self.signed_rights.request().clone(),
            ))
        {
            anyhow::bail!("public viewer signed rights do not match the prepare")
        }
        Ok(
            crate::protected_content_pool_open::PoolWalletAnswer::Signed {
                request_bytes: self.wallet_request.to_vec(),
                response_bytes: self.wallet_response.to_vec(),
                signed_rights: Box::new(self.signed_rights.clone()),
            },
        )
    }

    async fn release(
        &self,
        wallet_request: &[u8],
        wallet_response: &[u8],
        operation: &SignedRuntimeReleaseOperationV2,
        now: u64,
    ) -> anyhow::Result<RuntimeReleaseCoordinatorOutcome> {
        if wallet_request != self.wallet_request || wallet_response != self.wallet_response {
            anyhow::bail!("public viewer Wallet exchange changed")
        }
        let adapters = self.adapters()?;
        self.coordinator(&adapters)?
            .release(
                wallet_request,
                wallet_response,
                RuntimeReleaseOperationAnyV1::from(operation.clone()),
                now,
            )
            .await
            .map_err(|error| anyhow::anyhow!("public viewer release failed: {error:?}"))
    }

    async fn resume_release(
        &self,
        operation_hash: Digest32,
        now: u64,
    ) -> anyhow::Result<RuntimeReleaseCoordinatorOutcome> {
        let adapters = self.adapters()?;
        self.coordinator(&adapters)?
            .resume_exact(operation_hash, now.max(crate::auth::now_ts()))
            .await
            .map_err(|error| anyhow::anyhow!("public viewer release resume failed: {error:?}"))
    }

    async fn rights_denied_verdict(&self, now: u64) -> RightsDeniedVerdict {
        let finalized = chain_access_state(
            self.registry.as_ref(),
            self.network,
            self.wallet,
            self.content_access_id,
            self.request_id,
            "finalized",
        )
        .await;
        let latest = chain_access_state(
            self.registry.as_ref(),
            self.network,
            self.wallet,
            self.content_access_id,
            self.request_id,
            "latest",
        )
        .await;
        match crate::protected_content_pool_open::rights_denied_class(finalized, latest) {
            RightsDeniedClass::Finalizing => {
                RightsDeniedVerdict::Finalizing(RuntimeCustodyOpenProgress::finalizing(
                    now.saturating_add(RUNTIME_CUSTODY_EXPECTED_FINALITY_LAG_SECS),
                ))
            }
            RightsDeniedClass::Denied => RightsDeniedVerdict::Denied,
            RightsDeniedClass::Unavailable => RightsDeniedVerdict::Unavailable,
        }
    }

    fn persist_pending(&self, _pending: &PoolPendingRelease) -> anyhow::Result<()> {
        anyhow::bail!("public viewer open cannot create another approval")
    }
}

struct GatewayCustodyNodeAdapter {
    registry: Arc<ProviderRegistry>,
    transport: ProviderInvocationTransport,
}

impl GatewayCustodyNodeAdapter {
    async fn invoke_rights(
        &self,
        request: &RightsProviderRequestV1,
    ) -> Result<RightsProviderResponseV1, RuntimeProviderCallError> {
        let request = serde_json::from_slice(
            &request
                .to_json_vec()
                .map_err(|_| RuntimeProviderCallError::NoExactResult)?,
        )
        .map_err(|_| RuntimeProviderCallError::NoExactResult)?;
        let response = invoke_json_provider_with_transport(
            self.registry.as_ref(),
            crate::protected_content_runtime::CUSTODY_PROVIDER_ID,
            crate::custody_surface::OP_CUSTODY_EVALUATE,
            request,
            self.transport.clone(),
        )
        .await
        .map_err(|_| RuntimeProviderCallError::NoExactResult)?;
        RightsProviderResponseV1::from_json_slice(
            &serde_json::to_vec(&response).map_err(|_| RuntimeProviderCallError::NoExactResult)?,
        )
        .map_err(|_| RuntimeProviderCallError::NoExactResult)
    }

    async fn invoke_custody(
        &self,
        op: &'static str,
        request: &CustodyProviderRequestV1,
    ) -> Result<CustodyProviderResponseV1, RuntimeProviderCallError> {
        let request = serde_json::from_slice(
            &request
                .to_json_vec()
                .map_err(|_| RuntimeProviderCallError::NotDispatched)?,
        )
        .map_err(|_| RuntimeProviderCallError::NotDispatched)?;
        let response = invoke_json_provider_classified(
            self.registry.as_ref(),
            crate::protected_content_runtime::CUSTODY_PROVIDER_ID,
            op,
            request,
            self.transport.clone(),
        )
        .await
        .map_err(|failure| classify_custody_failure(&failure))?;
        CustodyProviderResponseV1::from_json_slice(
            &serde_json::to_vec(&response).map_err(|_| RuntimeProviderCallError::NoExactResult)?,
        )
        .map_err(|_| RuntimeProviderCallError::NoExactResult)
    }

    async fn invoke_pool_custody(
        &self,
        op: &'static str,
        request: &PoolCustodyRequestV1,
    ) -> Result<PoolCustodyResponseV1, RuntimeProviderCallError> {
        let request = serde_json::from_slice(
            &request
                .to_json_vec()
                .map_err(|_| RuntimeProviderCallError::NotDispatched)?,
        )
        .map_err(|_| RuntimeProviderCallError::NotDispatched)?;
        let response = invoke_json_provider_classified(
            self.registry.as_ref(),
            crate::protected_content_runtime::CUSTODY_PROVIDER_ID,
            op,
            request,
            self.transport.clone(),
        )
        .await
        .map_err(|failure| classify_custody_failure(&failure))?;
        PoolCustodyResponseV1::from_json_slice(
            &serde_json::to_vec(&response).map_err(|_| RuntimeProviderCallError::NoExactResult)?,
        )
        .map_err(|_| RuntimeProviderCallError::NoExactResult)
    }
}

#[async_trait::async_trait]
impl RuntimeRightsProvider for GatewayCustodyNodeAdapter {
    async fn evaluate_rights(
        &self,
        request: &RightsProviderRequestV1,
    ) -> Result<RightsProviderResponseV1, RuntimeProviderCallError> {
        self.invoke_rights(request).await
    }
}

#[async_trait::async_trait]
impl RuntimeCustodyProvider for GatewayCustodyNodeAdapter {
    async fn release_contribution(
        &self,
        request: &CustodyProviderRequestV1,
    ) -> Result<CustodyProviderResponseV1, RuntimeProviderCallError> {
        self.invoke_custody(
            crate::custody_surface::OP_CUSTODY_RELEASE_CONTRIBUTION,
            request,
        )
        .await
    }

    async fn provision_node_share(
        &self,
        request: &CustodyProviderRequestV1,
    ) -> Result<CustodyProviderResponseV1, RuntimeProviderCallError> {
        self.invoke_custody(
            crate::custody_surface::OP_CUSTODY_PROVISION_NODE_SHARE,
            request,
        )
        .await
    }

    async fn release_pool_contribution(
        &self,
        request: &PoolCustodyRequestV1,
    ) -> Result<PoolCustodyResponseV1, RuntimeProviderCallError> {
        self.invoke_pool_custody(
            crate::custody_surface::OP_CUSTODY_RELEASE_POOL_CONTRIBUTION,
            request,
        )
        .await
    }

    async fn provision_pool_node_share(
        &self,
        request: &PoolCustodyRequestV1,
    ) -> Result<PoolCustodyResponseV1, RuntimeProviderCallError> {
        self.invoke_pool_custody(
            crate::custody_surface::OP_CUSTODY_PROVISION_POOL_NODE_SHARE,
            request,
        )
        .await
    }
}

fn classify_custody_failure(failure: &ProviderInvocationFailure) -> RuntimeProviderCallError {
    match failure {
        ProviderInvocationFailure::Refused { code, .. }
            if matches!(
                code.as_str(),
                "invalid_request"
                    | "provisioning_refused"
                    | crate::host_trust::HOST_STORAGE_FULL
                    | crate::host_trust::HOST_STORAGE_MAX_UNSET
                    | "rights_denied"
                    | "operation_expired"
                    | "evidence_expired"
                    | "unknown_envelope"
                    | crate::custody_release_limits::RATE_LIMITED_CODE
            ) =>
        {
            RuntimeProviderCallError::RefusedWithoutEffect
        }
        ProviderInvocationFailure::Refused { .. }
        | ProviderInvocationFailure::NotCompleted { .. }
        | ProviderInvocationFailure::MalformedResponse { .. } => {
            RuntimeProviderCallError::NoExactResult
        }
    }
}

fn parse_digest32(value: &str) -> Result<Digest32, PublicWebViewerError> {
    let bytes =
        hex::decode(value).map_err(|_| PublicWebViewerError::BadRequest("invalid mint id"))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| PublicWebViewerError::BadRequest("invalid mint id"))?;
    Ok(Digest32::new(bytes))
}

fn parse_handle(value: &str) -> Result<PoolViewerHandle, PublicWebViewerError> {
    let bytes = hex::decode(value).map_err(|_| PublicWebViewerError::Unauthorized)?;
    bytes
        .try_into()
        .map_err(|_| PublicWebViewerError::Unauthorized)
}

async fn chain_access(
    registry: &ProviderRegistry,
    network: &str,
    wallet: &str,
    content_access_id: ContentAccessIdV1,
    request_id: &str,
    block: &'static str,
) -> Result<bool, PublicWebViewerError> {
    match chain_access_state(
        registry,
        network,
        wallet,
        content_access_id,
        request_id,
        block,
    )
    .await
    {
        RuntimeCustodyAccessAt::Granted => Ok(true),
        RuntimeCustodyAccessAt::NotGranted => Ok(false),
        RuntimeCustodyAccessAt::Unanswered => Err(PublicWebViewerError::Backend),
    }
}

async fn chain_access_state(
    registry: &ProviderRegistry,
    network: &str,
    wallet: &str,
    content_access_id: ContentAccessIdV1,
    request_id: &str,
    block: &'static str,
) -> RuntimeCustodyAccessAt {
    let content_access_id_hex = format!("0x{}", hex::encode(content_access_id.as_bytes()));
    let request_id = format!("{request_id}:{block}");
    let response = invoke_json_provider_classified(
        registry,
        elastos_protected_content_rights::CHAIN_PROVIDER_ID,
        CHAIN_ACCESS_OP,
        json!({
            "op": CHAIN_ACCESS_OP,
            "request_id": request_id,
            "network": network,
            "wallet": wallet,
            "content_access_id": content_access_id_hex,
            "block": block,
        }),
        ProviderInvocationTransport::Local,
    )
    .await;
    match response {
        Ok(data)
            if data["request_id"] == request_id.as_str()
                && data["content_access_id"]
                    .as_str()
                    .is_some_and(|value| value.eq_ignore_ascii_case(&content_access_id_hex)) =>
        {
            match data["has_access"].as_bool() {
                Some(true) => RuntimeCustodyAccessAt::Granted,
                Some(false) => RuntimeCustodyAccessAt::NotGranted,
                None => RuntimeCustodyAccessAt::Unanswered,
            }
        }
        Err(ProviderInvocationFailure::Refused { code, .. })
            if code == "unknown_protected_content_object" =>
        {
            RuntimeCustodyAccessAt::NotGranted
        }
        Ok(_) | Err(_) => RuntimeCustodyAccessAt::Unanswered,
    }
}

async fn listing_policy(
    registry: &ProviderRegistry,
    draft: &RuntimeMintDraft,
) -> Result<(RightsPolicyBodyV1, RightsPolicyIdentityV1), PublicWebViewerError> {
    let policy = resolve_runtime_rights_policy(
        registry,
        draft.encrypted_content(),
        draft.content_access_id(),
        RightsActionV1::View,
    )
    .await
    .map_err(|_| PublicWebViewerError::Backend)?;
    Ok((policy.body().clone(), policy.identity().clone()))
}

fn load_device_key(data_dir: &Path) -> Result<ed25519_dalek::SigningKey, PublicWebViewerError> {
    crate::collaboration_profile_authority::load_existing_device_signing_key(data_dir)
        .map_err(|_| PublicWebViewerError::Backend)?
        .map(|(key, _)| key)
        .ok_or(PublicWebViewerError::Backend)
}

fn public_binding(
    device_key: &ed25519_dalek::SigningKey,
    wallet: &str,
    draft: &RuntimeMintDraft,
) -> Result<ProtectedContentBindingV1, PublicWebViewerError> {
    let wallet_bytes = hex::decode(wallet.strip_prefix("0x").unwrap_or(wallet))
        .map_err(|_| PublicWebViewerError::BadRequest("invalid wallet address"))?;
    let wallet_bytes: [u8; 20] = wallet_bytes
        .try_into()
        .map_err(|_| PublicWebViewerError::BadRequest("invalid wallet address"))?;
    let profile = ProfileIdentityV1::from_public_key_bytes(device_key.verifying_key().to_bytes())
        .map_err(|_| PublicWebViewerError::Backend)?;
    let runtime_session_binding = RuntimeSessionBindingV1::new(Digest32::new(random_nonzero_32()))
        .map_err(|_| PublicWebViewerError::Backend)?;
    ProtectedContentBindingV1::new(
        draft.encrypted_content().clone(),
        draft.key_envelope().clone(),
        draft.policy().clone(),
        profile,
        WalletAddress::new(wallet_bytes),
        runtime_session_binding,
    )
    .map_err(|_| PublicWebViewerError::Backend)
}

fn random_nonzero_32() -> [u8; 32] {
    loop {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        if bytes != [0; 32] {
            return bytes;
        }
    }
}

fn wallet_request_for_rights(
    wallet: &str,
    prepare_id: &str,
    handle: &PoolViewerHandle,
    rights: &RightsRequestV2,
    now: u64,
) -> anyhow::Result<WalletProviderRequestV2> {
    let context = VerifiedWalletInvocationContext::new(
        format!("public-viewer:{wallet}"),
        prepare_id,
        None,
        "public-viewer-rights",
        crate::protected_content_runtime::RUNTIME_PROVIDER_ID,
        format!("public-viewer:{}", hex::encode(handle)),
    )?;
    WalletProviderRequestV2::new(
        &context,
        format!("wallet-request:{}", &prepare_id[..32]),
        now,
        rights.expires_at(),
        WalletProviderOperationV2::RequestProtectedContentRightsSignature {
            account_id: wallet.to_string(),
            canonical_rights_request_hex: hex::encode(rights.canonical_bytes()?),
            reason: "Open protected content".to_string(),
        },
    )
    .map_err(Into::into)
}

fn signed_rights(
    rights: &RightsRequestV2,
    wallet: &str,
    signature: &str,
    now: u64,
) -> Result<WalletSignedRightsRequestV2, PublicWebViewerError> {
    let message = rights
        .signing_message()
        .map_err(|_| PublicWebViewerError::Unauthorized)?;
    let recovered = super::gateway_public_web_viewer::recover_wallet_strict(&message, signature)?;
    if recovered != wallet {
        return Err(PublicWebViewerError::Unauthorized);
    }
    let mut bytes = hex::decode(signature.strip_prefix("0x").unwrap_or(signature))
        .map_err(|_| PublicWebViewerError::Unauthorized)?;
    if bytes.len() != 65 {
        return Err(PublicWebViewerError::Unauthorized);
    }
    bytes[64] = match bytes[64] {
        0 | 1 => bytes[64],
        27 | 28 => bytes[64] - 27,
        _ => return Err(PublicWebViewerError::Unauthorized),
    };
    let signed = WalletSignedRightsRequestV2::new(rights.clone(), bytes)
        .map_err(|_| PublicWebViewerError::Unauthorized)?;
    signed
        .verify_unclaimed_at(now)
        .map_err(|_| PublicWebViewerError::Unauthorized)?;
    Ok(signed)
}

fn content_shape(
    identity: &RuntimeContentIdentityV1,
) -> Result<(&'static str, u32), PublicWebViewerError> {
    match identity {
        RuntimeContentIdentityV1::Media(media) => {
            let segments = u32::try_from(media.encrypted_segments().len())
                .map_err(|_| PublicWebViewerError::Backend)?;
            Ok((
                crate::protected_content_runtime::RUNTIME_CUSTODY_VIEWER_CONTENT_KIND_MEDIA,
                segments
                    .checked_add(1)
                    .ok_or(PublicWebViewerError::Backend)?,
            ))
        }
        RuntimeContentIdentityV1::Object(object) => Ok((
            crate::protected_content_runtime::RUNTIME_CUSTODY_VIEWER_CONTENT_KIND_OBJECT,
            object.chunk_count(),
        )),
        RuntimeContentIdentityV1::MediaDash(head) => {
            let count = head.renditions().iter().try_fold(0u32, |total, rendition| {
                total
                    .checked_add(rendition.segment_count())
                    .and_then(|value| value.checked_add(1))
            });
            Ok((
                crate::protected_content_runtime::RUNTIME_CUSTODY_VIEWER_CONTENT_KIND_MEDIA,
                count.ok_or(PublicWebViewerError::Backend)?,
            ))
        }
    }
}

fn viewer_part(
    identity: &RuntimeContentIdentityV1,
    requested: CustodyPartRequest,
) -> Result<ViewerPartIndexV1, PublicWebViewerError> {
    match (identity, requested) {
        (RuntimeContentIdentityV1::Media(_), CustodyPartRequest::MediaInit { rendition: None }) => {
            Ok(ViewerPartIndexV1::MediaV1Init)
        }
        (
            RuntimeContentIdentityV1::Media(media),
            CustodyPartRequest::MediaSegment {
                index,
                rendition: None,
            },
        ) if usize::try_from(index).ok() < Some(media.encrypted_segments().len()) => {
            Ok(ViewerPartIndexV1::MediaV1Segment(index))
        }
        (
            RuntimeContentIdentityV1::MediaDash(head),
            CustodyPartRequest::MediaInit {
                rendition: Some(rendition),
            },
        ) if usize::from(rendition) < head.renditions().len() => {
            Ok(ViewerPartIndexV1::DashInit { rendition })
        }
        (
            RuntimeContentIdentityV1::MediaDash(head),
            CustodyPartRequest::MediaSegment {
                index,
                rendition: Some(rendition),
            },
        ) if head
            .renditions()
            .get(usize::from(rendition))
            .is_some_and(|entry| index < entry.segment_count()) =>
        {
            Ok(ViewerPartIndexV1::DashSegment { rendition, index })
        }
        (
            RuntimeContentIdentityV1::Object(object),
            CustodyPartRequest::ObjectChunk { chunk_index },
        ) if chunk_index < object.chunk_count() => Ok(ViewerPartIndexV1::ObjectChunk(chunk_index)),
        (RuntimeContentIdentityV1::Media(_), CustodyPartRequest::MediaSegment { .. })
        | (RuntimeContentIdentityV1::MediaDash(_), CustodyPartRequest::MediaInit { .. })
        | (RuntimeContentIdentityV1::MediaDash(_), CustodyPartRequest::MediaSegment { .. })
        | (RuntimeContentIdentityV1::Object(_), CustodyPartRequest::ObjectChunk { .. }) => {
            Err(PublicWebViewerError::NotFound)
        }
        _ => Err(PublicWebViewerError::BadRequest(
            "content part does not match its content kind",
        )),
    }
}

fn viewer_part_content_type(
    identity: &RuntimeContentIdentityV1,
    part: &ViewerPartIndexV1,
) -> Result<String, PublicWebViewerError> {
    let rendition = match part {
        ViewerPartIndexV1::DashInit { rendition }
        | ViewerPartIndexV1::DashSegment { rendition, .. } => Some(*rendition),
        ViewerPartIndexV1::MediaV1Init
        | ViewerPartIndexV1::MediaV1Segment(_)
        | ViewerPartIndexV1::ObjectChunk(_) => None,
    };
    match (identity, rendition) {
        (RuntimeContentIdentityV1::MediaDash(head), Some(rendition)) => head
            .renditions()
            .get(usize::from(rendition))
            .map(|entry| entry.mime_type().to_string())
            .ok_or(PublicWebViewerError::NotFound),
        (RuntimeContentIdentityV1::MediaDash(_), None) => Err(PublicWebViewerError::Backend),
        (RuntimeContentIdentityV1::Media(_) | RuntimeContentIdentityV1::Object(_), None) => {
            Ok(identity.content_type().to_string())
        }
        (RuntimeContentIdentityV1::Media(_) | RuntimeContentIdentityV1::Object(_), Some(_)) => {
            Err(PublicWebViewerError::Backend)
        }
    }
}

fn validate_resolved_policy_binding(
    resolved_chain_id: u64,
    expected_chain_id: u64,
    identity_matches: bool,
) -> Result<(), PublicWebViewerError> {
    if resolved_chain_id != expected_chain_id {
        return Err(PublicWebViewerError::Forbidden);
    }
    if !identity_matches {
        return Err(PublicWebViewerError::Backend);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use elastos_protected_content_contracts::EncryptedContentIdentityV1;
    use elastos_protected_content_provider_contracts::ChunkedPayloadObjectIdentityV1;

    const WALLET: &str = "0x1111111111111111111111111111111111111111";
    const OTHER_WALLET: &str = "0x2222222222222222222222222222222222222222";

    fn object_identity() -> RuntimeContentIdentityV1 {
        let encrypted = EncryptedContentIdentityV1::new(Digest32::new([7; 32]), 8192).unwrap();
        RuntimeContentIdentityV1::Object(
            ChunkedPayloadObjectIdentityV1::new(encrypted, "application/pdf", 4096, 64).unwrap(),
        )
    }

    fn session(wallet: &str, mint_id: Digest32, expires_at: u64) -> PublicCustodySession {
        PublicCustodySession {
            wallet: wallet.to_string(),
            mint_id,
            identity: object_identity(),
            expires_at,
        }
    }

    #[test]
    fn resolved_policy_errors_separate_buyer_denial_from_backend_inconsistency() {
        assert_eq!(
            validate_resolved_policy_binding(1, 8453, true),
            Err(PublicWebViewerError::Forbidden)
        );
        assert_eq!(
            validate_resolved_policy_binding(8453, 8453, false),
            Err(PublicWebViewerError::Backend)
        );
        assert_eq!(validate_resolved_policy_binding(8453, 8453, true), Ok(()));
    }

    #[tokio::test]
    async fn missing_listing_is_not_owned_without_a_provider_registry() {
        let directory = tempfile::tempdir().unwrap();
        let backend = GatewayPublicWebViewerBackend::new(directory.path().to_path_buf(), None);
        let mint_id = hex::encode([3; 32]);

        assert!(!backend
            .verify_erc_ownership(WALLET, &mint_id)
            .await
            .unwrap());
        assert!(matches!(
            backend
                .fetch_media_part(
                    WALLET,
                    &mint_id,
                    MediaRequest::Media {
                        range: None,
                        max_bytes: 4096,
                    },
                )
                .await,
            Err(PublicWebViewerError::Unauthorized)
        ));
    }

    #[tokio::test]
    async fn session_scope_expiry_and_close_revoke_production_backend_state() {
        let directory = tempfile::tempdir().unwrap();
        let backend = GatewayPublicWebViewerBackend::new(directory.path().to_path_buf(), None);
        let mint_id = Digest32::new([4; 32]);
        let mint_id_hex = hex::encode(mint_id.as_bytes());
        let active_handle = [5; 32];
        let expired_handle = [6; 32];
        backend
            .insert_session(active_handle, session(WALLET, mint_id, 200), 100)
            .unwrap();
        backend
            .insert_session(expired_handle, session(WALLET, mint_id, 100), 99)
            .unwrap();

        assert!(matches!(
            backend
                .read(
                    OTHER_WALLET,
                    &mint_id_hex,
                    &hex::encode(active_handle),
                    CustodyPartRequest::ObjectChunk { chunk_index: 0 },
                    4096,
                    100,
                )
                .await,
            Err(PublicWebViewerError::Forbidden)
        ));
        assert!(matches!(
            backend
                .read(
                    WALLET,
                    &mint_id_hex,
                    &hex::encode(expired_handle),
                    CustodyPartRequest::ObjectChunk { chunk_index: 0 },
                    4096,
                    100,
                )
                .await,
            Err(PublicWebViewerError::Unauthorized)
        ));
        backend
            .close(WALLET, &mint_id_hex, &hex::encode(active_handle))
            .await
            .unwrap();
        assert_eq!(
            backend
                .close(WALLET, &mint_id_hex, &hex::encode(active_handle))
                .await,
            Err(PublicWebViewerError::Unauthorized)
        );
        assert!(backend.sessions.lock().unwrap().entries.is_empty());
    }

    #[test]
    fn session_capacity_preserves_live_viewers() {
        let directory = tempfile::tempdir().unwrap();
        let backend = GatewayPublicWebViewerBackend::new(directory.path().to_path_buf(), None);
        let mint_id = Digest32::new([8; 32]);
        for index in 0..MAX_PUBLIC_VIEWER_SESSIONS {
            let mut handle = [0; 32];
            handle[..2].copy_from_slice(&(index as u16).to_be_bytes());
            let (inserted, evicted) = backend
                .insert_session(handle, session(WALLET, mint_id, 200), 100)
                .unwrap();
            assert!(inserted);
            assert!(evicted.is_empty());
        }

        let (inserted, evicted) = backend
            .insert_session([0xff; 32], session(WALLET, mint_id, 200), 100)
            .unwrap();
        assert!(!inserted);
        assert!(evicted.is_empty());
        assert_eq!(
            backend.sessions.lock().unwrap().entries.len(),
            MAX_PUBLIC_VIEWER_SESSIONS
        );
    }
}
