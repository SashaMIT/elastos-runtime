//! Runtime-owned mint coordinator for one media flow.
//!
//! Provisions one sealed share per selected custody node against the existing
//! v1 provisioning contracts. Journal records stay identity-only. Partial
//! provision is a durable terminal abort. Successful custody provisioning is
//! not content availability or a product listing, and this does not replace
//! live `key`/`rights`.

use std::collections::BTreeSet;
use std::fmt;

use elastos_protected_content_contracts::{
    validate_custody_epoch_against_pool_at, CanonicalContract, ContentAccessIdV1, ContractError,
    CustodyCommitteeAuthorizationIdentityV1, CustodyEnvelopeV1, CustodyEpochIssuerKeyV1,
    CustodyNodeProvisioningRecordV1, Digest32, NodeCustodyPublicKeyV1, NodePublicKey,
    PoolMintShareStatementV2, RemoteShareAdmissionV1, RuntimeCustodyProvisioningIdV1,
    RuntimeCustodyProvisioningStatementV1, RuntimeOperationIssuerKeyV1,
    SignedCustodyCommitteeAuthorizationV1, SignedCustodyEpochV1, SignedCustodyPoolV1,
    SignedPoolDescriptorAnyV1, SignedPoolMintShareAnyV1, SignedPoolMintShareV2,
    SignedRuntimeCustodyProvisioningV1, MAX_RUNTIME_CUSTODY_PROVISIONING_LIFETIME_SECS,
    PQ_HYBRID_SEALED_SHARE_MIN_BYTES,
};
use elastos_protected_content_provider_contracts::{
    CustodyProviderRequestV1, PoolCustodyRequestV1, RemoteShareProvisionRequestV1,
};
use sha2::{Digest as _, Sha256};
use thiserror::Error;

use crate::{
    PersistedRuntimeMint, RuntimeContentAvailabilityRequirement, RuntimeCustodyProvider,
    RuntimeCustodyTerminalKind, RuntimeMintDraft, RuntimeMintJournal, RuntimeMintJournalError,
    RuntimeMintNodeBinding, RuntimeMintNodeReceipt, RuntimeVerifiedContentAvailability,
};

const PROVISIONING_ID_DOMAIN: &[u8] =
    b"elastos.protected-content.runtime-mint-node-provisioning-id/v1";
const REMOTE_PROVISIONING_EFFECT_DOMAIN: &[u8] =
    b"elastos.protected-content.remote-mint-provisioning-effect/v1";
const REQUIRED_NODES: usize = 3;
type RuntimeMintSigner = dyn Fn(&[u8]) -> [u8; 64] + Send + Sync + 'static;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum RuntimeMintCoordinatorError {
    #[error("runtime mint provider selection is invalid")]
    ProviderSelection,
    #[error("runtime mint provider result is invalid")]
    ProviderResult,
    #[error("runtime mint operation authority is invalid")]
    OperationAuthority,
    #[error("runtime mint journal failed")]
    Journal,
    #[error("runtime mint record conflicts with existing authority")]
    Conflict,
}

impl From<RuntimeMintJournalError> for RuntimeMintCoordinatorError {
    fn from(error: RuntimeMintJournalError) -> Self {
        match error {
            RuntimeMintJournalError::InvalidSelection => Self::ProviderSelection,
            RuntimeMintJournalError::Conflict => Self::Conflict,
            RuntimeMintJournalError::Unavailable
            | RuntimeMintJournalError::Corrupt
            | RuntimeMintJournalError::NotFound => Self::Journal,
        }
    }
}

impl From<ContractError> for RuntimeMintCoordinatorError {
    fn from(_: ContractError) -> Self {
        Self::OperationAuthority
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeMintNonterminalReason {
    ProviderEffectAlreadyStarted,
}

#[derive(Clone, PartialEq, Eq)]
pub enum RuntimeMintCoordinatorOutcome {
    CustodyProvisioned {
        mint_id: Digest32,
    },
    ContentAvailable {
        mint_id: Digest32,
    },
    AbortedPartialProvision {
        mint_id: Digest32,
        accepted_orphan_count: usize,
    },
    Nonterminal {
        mint_id: Digest32,
        reason: RuntimeMintNonterminalReason,
    },
}

impl fmt::Debug for RuntimeMintCoordinatorOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CustodyProvisioned { mint_id } => formatter
                .debug_struct("CustodyProvisioned")
                .field("mint_id", mint_id)
                .finish(),
            Self::ContentAvailable { mint_id } => formatter
                .debug_struct("ContentAvailable")
                .field("mint_id", mint_id)
                .finish(),
            Self::AbortedPartialProvision {
                mint_id,
                accepted_orphan_count,
            } => formatter
                .debug_struct("AbortedPartialProvision")
                .field("mint_id", mint_id)
                .field("accepted_orphan_count", accepted_orphan_count)
                .finish(),
            Self::Nonterminal { mint_id, reason } => formatter
                .debug_struct("Nonterminal")
                .field("mint_id", mint_id)
                .field("reason", reason)
                .finish(),
        }
    }
}

pub struct RuntimeMintSelectedNode<'a> {
    binding: RuntimeMintNodeBinding,
    custody: &'a dyn RuntimeCustodyProvider,
}

/// Runtime-owned custody provider selection data.
///
/// This contains only the configured provider identity and its opaque
/// owner-state-root commitment. Pool operator and failure-domain claims are
/// deliberately absent: they come only from the verified signed pool.
pub struct RuntimeMintConfiguredCustodyProvider<'a> {
    node_public_key: NodePublicKey,
    custody_public_key: NodeCustodyPublicKeyV1,
    owner_state_root: Digest32,
    custody: &'a dyn RuntimeCustodyProvider,
}

impl<'a> RuntimeMintConfiguredCustodyProvider<'a> {
    pub fn new(
        node_public_key: NodePublicKey,
        custody_public_key: NodeCustodyPublicKeyV1,
        owner_state_root: Digest32,
        custody: &'a dyn RuntimeCustodyProvider,
    ) -> Result<Self, RuntimeMintCoordinatorError> {
        if owner_state_root == Digest32::new([0; 32]) {
            return Err(RuntimeMintCoordinatorError::ProviderSelection);
        }
        Ok(Self {
            node_public_key,
            custody_public_key,
            owner_state_root,
            custody,
        })
    }

    pub const fn node_public_key(&self) -> NodePublicKey {
        self.node_public_key
    }

    pub const fn custody_public_key(&self) -> NodeCustodyPublicKeyV1 {
        self.custody_public_key
    }

    pub const fn owner_state_root(&self) -> Digest32 {
        self.owner_state_root
    }
}

impl fmt::Debug for RuntimeMintConfiguredCustodyProvider<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RuntimeMintConfiguredCustodyProvider")
            .field("node_public_key", &self.node_public_key)
            .field("custody_public_key", &self.custody_public_key)
            .field("owner_state_root", &self.owner_state_root)
            .field("custody", &"[redacted]")
            .finish()
    }
}

/// Resolve exactly the signed two-of-three custody committee to Runtime-owned
/// configured providers, in the epoch's canonical node order.
pub fn resolve_runtime_mint_selected_nodes<'a>(
    expected_policy_authority: CustodyEpochIssuerKeyV1,
    expected_authorization_identity: CustodyCommitteeAuthorizationIdentityV1,
    signed_pool: &SignedCustodyPoolV1,
    signed_epoch: &SignedCustodyEpochV1,
    signed_committee_authorization: &SignedCustodyCommitteeAuthorizationV1,
    now_unix_seconds: u64,
    configured: &'a [RuntimeMintConfiguredCustodyProvider<'a>],
) -> Result<Vec<RuntimeMintSelectedNode<'a>>, RuntimeMintCoordinatorError> {
    let validated = validate_custody_epoch_against_pool_at(
        expected_policy_authority,
        expected_authorization_identity,
        signed_pool,
        signed_epoch,
        signed_committee_authorization,
        now_unix_seconds,
    )
    .map_err(|_| RuntimeMintCoordinatorError::ProviderSelection)?;
    select_validated_nodes(
        validated,
        expected_policy_authority,
        signed_pool,
        configured,
    )
}

/// Plan B POOL-MINT (PM-F5): the same selection for work a mint already
/// recorded: the release rule (a member must have started and not be
/// revoked), not the pool term, so settling a recorded mint never re-checks
/// the freshness only new provisioning needs.
pub fn resolve_recorded_runtime_mint_selected_nodes<'a>(
    expected_policy_authority: CustodyEpochIssuerKeyV1,
    expected_authorization_identity: CustodyCommitteeAuthorizationIdentityV1,
    signed_pool: &SignedCustodyPoolV1,
    signed_epoch: &SignedCustodyEpochV1,
    signed_committee_authorization: &SignedCustodyCommitteeAuthorizationV1,
    now_unix_seconds: u64,
    configured: &'a [RuntimeMintConfiguredCustodyProvider<'a>],
) -> Result<Vec<RuntimeMintSelectedNode<'a>>, RuntimeMintCoordinatorError> {
    let validated = elastos_protected_content_contracts::validate_custody_epoch_for_release_at(
        expected_policy_authority,
        expected_authorization_identity,
        signed_pool,
        signed_epoch,
        signed_committee_authorization,
        now_unix_seconds,
    )
    .map_err(|_| RuntimeMintCoordinatorError::ProviderSelection)?;
    select_validated_nodes(
        validated,
        expected_policy_authority,
        signed_pool,
        configured,
    )
}

fn select_validated_nodes<'a>(
    validated: elastos_protected_content_contracts::ValidatedCustodyCommitteeV1,
    expected_policy_authority: CustodyEpochIssuerKeyV1,
    signed_pool: &SignedCustodyPoolV1,
    configured: &'a [RuntimeMintConfiguredCustodyProvider<'a>],
) -> Result<Vec<RuntimeMintSelectedNode<'a>>, RuntimeMintCoordinatorError> {
    let verified_pool = signed_pool
        .verify(expected_policy_authority)
        .map_err(|_| RuntimeMintCoordinatorError::ProviderSelection)?;
    let committee = validated.committee().nodes();
    if committee.len() != REQUIRED_NODES || configured.len() != REQUIRED_NODES {
        return Err(RuntimeMintCoordinatorError::ProviderSelection);
    }

    let mut configured_nodes = BTreeSet::new();
    let mut configured_custody_keys = BTreeSet::new();
    let mut configured_roots = BTreeSet::new();
    for (index, candidate) in configured.iter().enumerate() {
        if !configured_nodes.insert(candidate.node_public_key)
            || !configured_custody_keys.insert(candidate.custody_public_key.as_bytes())
            || !configured_roots.insert(candidate.owner_state_root)
            || configured[..index]
                .iter()
                .any(|previous| std::ptr::eq(previous.custody, candidate.custody))
        {
            return Err(RuntimeMintCoordinatorError::ProviderSelection);
        }
    }

    committee
        .iter()
        .map(|node| {
            let candidate = configured
                .iter()
                .find(|candidate| candidate.node_public_key == node.node_public_key())
                .ok_or(RuntimeMintCoordinatorError::ProviderSelection)?;
            if candidate.custody_public_key != node.custody_public_key() {
                return Err(RuntimeMintCoordinatorError::ProviderSelection);
            }
            let member = verified_pool
                .member(node.node_public_key())
                .ok_or(RuntimeMintCoordinatorError::ProviderSelection)?;
            if member.custody_public_key() != node.custody_public_key() {
                return Err(RuntimeMintCoordinatorError::ProviderSelection);
            }
            let binding = RuntimeMintNodeBinding::new(
                node.node_public_key(),
                member.operator_id(),
                member.failure_domain_id(),
                candidate.owner_state_root,
            )
            .map_err(|_| RuntimeMintCoordinatorError::ProviderSelection)?;
            Ok(RuntimeMintSelectedNode::new(binding, candidate.custody))
        })
        .collect()
}

impl<'a> RuntimeMintSelectedNode<'a> {
    pub fn new(binding: RuntimeMintNodeBinding, custody: &'a dyn RuntimeCustodyProvider) -> Self {
        Self { binding, custody }
    }

    pub fn binding(&self) -> &RuntimeMintNodeBinding {
        &self.binding
    }
}

impl fmt::Debug for RuntimeMintSelectedNode<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RuntimeMintSelectedNode")
            .field("binding", &self.binding)
            .field("custody", &"[redacted]")
            .finish()
    }
}

pub struct RuntimeMintCoordinator<'a> {
    journal: RuntimeMintJournal,
    expected_runtime_issuer: RuntimeOperationIssuerKeyV1,
    sign_statement: Box<RuntimeMintSigner>,
    selected: Vec<RuntimeMintSelectedNode<'a>>,
    dispatch_clock: Option<fn() -> u64>,
    pool: Option<RuntimeMintPoolProvisioning>,
}

/// Plan B POOL-MINT: a Home provisions into a pool it uses but does not own.
/// Each node gets `provision_pool_node_share` with this Runtime's signed share
/// statement and the pool's descriptor; the V1 abort-on-node-failure
/// semantics are unchanged.
#[derive(Debug, Clone)]
pub struct RuntimeMintPoolProvisioning {
    descriptor: SignedPoolDescriptorAnyV1,
    share: SignedPoolMintShareAnyV1,
}

impl RuntimeMintPoolProvisioning {
    pub fn new(descriptor: SignedPoolDescriptorAnyV1, share: SignedPoolMintShareAnyV1) -> Self {
        Self { descriptor, share }
    }

    pub fn descriptor(&self) -> &SignedPoolDescriptorAnyV1 {
        &self.descriptor
    }
}

/// This Runtime's signed share statement for one item of the descriptor's
/// pool (Plan B POOL-MINT). It has no clock, so signing it again gives the
/// same bytes (Ed25519 is deterministic).
pub fn sign_pool_mint_share(
    descriptor: &SignedPoolDescriptorAnyV1,
    key_envelope: &elastos_protected_content_contracts::KeyEnvelopeIdentityV1,
    content_access_id: ContentAccessIdV1,
    origin_chain_id: u64,
    rights_contract: [u8; 20],
    issuer: RuntimeOperationIssuerKeyV1,
    sign_statement: &(dyn Fn(&[u8]) -> [u8; 64] + Send + Sync),
) -> Result<SignedPoolMintShareAnyV1, RuntimeMintCoordinatorError> {
    let statement = PoolMintShareStatementV2::new(
        *descriptor.pool(),
        issuer,
        key_envelope.clone(),
        content_access_id,
        origin_chain_id,
        rights_contract,
    )?;
    let signature = sign_statement(
        &statement
            .canonical_bytes()
            .map_err(|_| RuntimeMintCoordinatorError::OperationAuthority)?,
    );
    Ok(SignedPoolMintShareV2::new(statement, signature.to_vec())?.into())
}

impl fmt::Debug for RuntimeMintCoordinator<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RuntimeMintCoordinator")
            .field("journal", &self.journal)
            .field("expected_runtime_issuer", &self.expected_runtime_issuer)
            .field("sign_statement", &"[redacted]")
            .field("selected", &self.selected)
            .finish()
    }
}

impl<'a> RuntimeMintCoordinator<'a> {
    pub fn new<F>(
        journal: RuntimeMintJournal,
        expected_runtime_issuer: RuntimeOperationIssuerKeyV1,
        sign_statement: F,
        selected: Vec<RuntimeMintSelectedNode<'a>>,
    ) -> Result<Self, RuntimeMintCoordinatorError>
    where
        F: Fn(&[u8]) -> [u8; 64] + Send + Sync + 'static,
    {
        if selected.len() != REQUIRED_NODES {
            return Err(RuntimeMintCoordinatorError::ProviderSelection);
        }
        let mut keys = BTreeSet::new();
        let mut roots = BTreeSet::new();
        for node in &selected {
            if !keys.insert(node.binding.node_public_key())
                || !roots.insert(node.binding.owner_state_root())
            {
                return Err(RuntimeMintCoordinatorError::ProviderSelection);
            }
        }
        Ok(Self {
            journal,
            expected_runtime_issuer,
            sign_statement: Box::new(sign_statement),
            selected,
            dispatch_clock: None,
            pool: None,
        })
    }

    /// Plan B S7-lite T7.6: provision into a pool this Runtime is admitted to.
    #[must_use]
    pub fn with_pool_provisioning(mut self, pool: RuntimeMintPoolProvisioning) -> Self {
        self.pool = Some(pool);
        self
    }

    /// Stamp each node's provisioning statement from a live clock instead of
    /// the operation-start `now`. A mint reads `now` before protection, and
    /// protection is unbounded — encrypting and fragmenting a large source
    /// routinely outlives the
    /// `MAX_RUNTIME_CUSTODY_PROVISIONING_LIFETIME_SECS` window, so a frozen
    /// `now` hands every node a statement that expired before it was sent.
    /// The same drift accumulates *inside* the fan-out: the third node
    /// receives a statement stamped before the first node was even called.
    /// The clock is only ever moved forward — `now_unix_seconds` remains the
    /// floor — so an injected clock can never backdate a statement.
    #[must_use]
    pub fn with_dispatch_clock(mut self, dispatch_clock: fn() -> u64) -> Self {
        self.dispatch_clock = Some(dispatch_clock);
        self
    }

    fn dispatch_now(&self, floor_unix_seconds: u64) -> u64 {
        match self.dispatch_clock {
            Some(clock) => clock().max(floor_unix_seconds),
            None => floor_unix_seconds,
        }
    }

    pub async fn provision(
        &self,
        draft: &RuntimeMintDraft,
        envelope: &CustodyEnvelopeV1,
        now_unix_seconds: u64,
    ) -> Result<RuntimeMintCoordinatorOutcome, RuntimeMintCoordinatorError> {
        self.require_selected_match_draft(draft)?;
        if let Some(pool) = &self.pool {
            if pool.share.pool() != pool.descriptor.pool()
                || pool.share.minter_runtime_issuer() != self.expected_runtime_issuer
            {
                return Err(RuntimeMintCoordinatorError::OperationAuthority);
            }
            pool.share
                .verify_for_item(draft.key_envelope(), draft.content_access_id())
                .map_err(|_| RuntimeMintCoordinatorError::OperationAuthority)?;
        }
        match self.journal.load(draft.mint_id()) {
            Ok(existing) => {
                if let Some(outcome) = self.outcome_from_persisted(&existing)? {
                    return Ok(outcome);
                }
            }
            Err(RuntimeMintJournalError::NotFound) => {}
            Err(error) => return Err(error.into()),
        }
        validate_pq_hybrid_envelope(draft, envelope)?;
        let persisted = self.journal.persist_bound(draft)?;
        if let Some(outcome) = self.outcome_from_persisted(&persisted)? {
            return Ok(outcome);
        }
        for node in draft.nodes() {
            let selected = self.selected_for(node.node_public_key())?;
            let dispatched_at = self.dispatch_now(now_unix_seconds);
            // Build before marking: signing the statement is local and cannot
            // reach the node, so a failure here must not leave the record
            // claiming an effect started.
            let result = match &self.pool {
                None => {
                    self.provision_owner_node(draft, envelope, node, selected, dispatched_at)
                        .await?
                }
                Some(pool) => {
                    self.provision_pool_node(draft, envelope, node, selected, pool, dispatched_at)
                        .await?
                }
            };
            match result {
                Ok(receipt) => {
                    self.journal.mark_node_receipt(draft.mint_id(), receipt)?;
                }
                // Either way the fan-out is over: the envelope these shares
                // were sealed against lives only for this request, so nothing
                // can continue it afterwards. What differs is what was left
                // behind, and that is recorded per node before the record is
                // closed -- a node that says it refused before writing strands
                // nothing, and is no longer counted among those that might.
                Err(error) => {
                    if error.proves_no_effect() {
                        self.journal.mark_node_refused_without_effect(
                            draft.mint_id(),
                            node.node_public_key(),
                        )?;
                    }
                    let aborted = self
                        .journal
                        .mark_aborted_partial_provision(draft.mint_id())?;
                    return Ok(abort_outcome(&aborted));
                }
            }
        }
        let provisioned = self.journal.mark_custody_provisioned(draft.mint_id())?;
        Ok(RuntimeMintCoordinatorOutcome::CustodyProvisioned {
            mint_id: provisioned.draft().mint_id(),
        })
    }

    pub fn record_content_availability(
        &self,
        draft: &RuntimeMintDraft,
        requirement: &RuntimeContentAvailabilityRequirement,
        evidence: RuntimeVerifiedContentAvailability,
    ) -> Result<RuntimeMintCoordinatorOutcome, RuntimeMintCoordinatorError> {
        self.require_selected_match_draft(draft)?;
        let available =
            self.journal
                .mark_content_available(draft.mint_id(), requirement, evidence)?;
        Ok(RuntimeMintCoordinatorOutcome::ContentAvailable {
            mint_id: available.draft().mint_id(),
        })
    }
}

impl RuntimeMintCoordinator<'_> {
    /// The V1 owner provisioning of one node. The outer error is local (no
    /// effect started); the inner one is the node's.
    async fn provision_owner_node(
        &self,
        draft: &RuntimeMintDraft,
        envelope: &CustodyEnvelopeV1,
        node: &RuntimeMintNodeBinding,
        selected: &RuntimeMintSelectedNode<'_>,
        dispatched_at: u64,
    ) -> Result<
        Result<RuntimeMintNodeReceipt, crate::RuntimeProviderCallError>,
        RuntimeMintCoordinatorError,
    > {
        let request = signed_provision_request(
            draft,
            envelope,
            node,
            self.expected_runtime_issuer,
            self.sign_statement.as_ref(),
            dispatched_at,
        )?;
        self.journal
            .mark_node_effect_started(draft.mint_id(), node.node_public_key())?;
        match selected.custody.provision_node_share(&request).await {
            Ok(response) => {
                response
                    .validate_against_request_at(
                        &request,
                        self.expected_runtime_issuer,
                        node.node_public_key(),
                        self.dispatch_now(dispatched_at),
                    )
                    .map_err(|_| RuntimeMintCoordinatorError::ProviderResult)?;
                Ok(Ok(RuntimeMintNodeReceipt::new(
                    node.node_public_key(),
                    response
                        .provisioned_id()
                        .map_err(|_| RuntimeMintCoordinatorError::ProviderResult)?,
                    response
                        .provisioned_record_identity()
                        .map_err(|_| RuntimeMintCoordinatorError::ProviderResult)?,
                    node.owner_state_root(),
                )?))
            }
            Err(error) => Ok(Err(error)),
        }
    }

    /// Plan B POOL-MINT: one pool node, with this Runtime's share statement
    /// and the pool's descriptor. A retry signs a fresh runtime statement
    /// (it lives ≤ 60 s).
    async fn provision_pool_node(
        &self,
        draft: &RuntimeMintDraft,
        envelope: &CustodyEnvelopeV1,
        node: &RuntimeMintNodeBinding,
        selected: &RuntimeMintSelectedNode<'_>,
        pool: &RuntimeMintPoolProvisioning,
        dispatched_at: u64,
    ) -> Result<
        Result<RuntimeMintNodeReceipt, crate::RuntimeProviderCallError>,
        RuntimeMintCoordinatorError,
    > {
        let (record, statement) = signed_provision_parts(
            draft,
            envelope,
            node,
            self.expected_runtime_issuer,
            self.sign_statement.as_ref(),
            dispatched_at,
        )?;
        let request = PoolCustodyRequestV1::new_provision_pool_node_share(
            &record,
            &statement,
            &pool.share,
            &pool.descriptor,
        )
        .map_err(|_| RuntimeMintCoordinatorError::OperationAuthority)?;
        self.journal
            .mark_node_effect_started(draft.mint_id(), node.node_public_key())?;
        let mut answer = selected.custody.provision_pool_node_share(&request).await;
        // STAB-14: a lost reply leaves the node's effect unknown. The identical
        // request is sent once more while its statement is still valid: a node
        // that stored the share answers an exact repeat with its stored
        // receipt. A second loss aborts as before.
        let statement_valid_until =
            dispatched_at.saturating_add(MAX_RUNTIME_CUSTODY_PROVISIONING_LIFETIME_SECS);
        if matches!(answer, Err(crate::RuntimeProviderCallError::NoExactResult))
            && self.dispatch_now(dispatched_at) < statement_valid_until
        {
            tracing::debug!("runtime pool mint: resending one lost pool node provisioning");
            answer = selected.custody.provision_pool_node_share(&request).await;
        }
        match answer {
            Ok(response) => {
                response
                    .validate_provisioned_against(&statement, &record)
                    .map_err(|_| RuntimeMintCoordinatorError::ProviderResult)?;
                Ok(Ok(RuntimeMintNodeReceipt::new(
                    node.node_public_key(),
                    response
                        .provisioned_id()
                        .map_err(|_| RuntimeMintCoordinatorError::ProviderResult)?,
                    record
                        .record_identity()
                        .map_err(|_| RuntimeMintCoordinatorError::ProviderResult)?,
                    node.owner_state_root(),
                )?))
            }
            Err(error) => Ok(Err(error)),
        }
    }

    fn require_selected_match_draft(
        &self,
        draft: &RuntimeMintDraft,
    ) -> Result<(), RuntimeMintCoordinatorError> {
        if draft.nodes().len() != REQUIRED_NODES || self.selected.len() != REQUIRED_NODES {
            return Err(RuntimeMintCoordinatorError::ProviderSelection);
        }
        for node in draft.nodes() {
            let selected = self.selected_for(node.node_public_key())?;
            if selected.binding != *node {
                return Err(RuntimeMintCoordinatorError::ProviderSelection);
            }
        }
        Ok(())
    }

    fn selected_for(
        &self,
        node_public_key: NodePublicKey,
    ) -> Result<&RuntimeMintSelectedNode<'_>, RuntimeMintCoordinatorError> {
        self.selected
            .iter()
            .find(|node| node.binding.node_public_key() == node_public_key)
            .ok_or(RuntimeMintCoordinatorError::ProviderSelection)
    }

    fn outcome_from_persisted(
        &self,
        persisted: &PersistedRuntimeMint,
    ) -> Result<Option<RuntimeMintCoordinatorOutcome>, RuntimeMintCoordinatorError> {
        match persisted.custody_terminal() {
            Some(RuntimeCustodyTerminalKind::CustodyProvisioned) => {
                Ok(Some(if persisted.content_availability().is_some() {
                    RuntimeMintCoordinatorOutcome::ContentAvailable {
                        mint_id: persisted.draft().mint_id(),
                    }
                } else {
                    RuntimeMintCoordinatorOutcome::CustodyProvisioned {
                        mint_id: persisted.draft().mint_id(),
                    }
                }))
            }
            Some(RuntimeCustodyTerminalKind::AbortedPartialProvision) => {
                Ok(Some(abort_outcome(persisted)))
            }
            None if persisted.any_effect_uncertain() => {
                Ok(Some(RuntimeMintCoordinatorOutcome::Nonterminal {
                    mint_id: persisted.draft().mint_id(),
                    reason: RuntimeMintNonterminalReason::ProviderEffectAlreadyStarted,
                }))
            }
            None => Ok(None),
        }
    }
}

fn abort_outcome(persisted: &PersistedRuntimeMint) -> RuntimeMintCoordinatorOutcome {
    RuntimeMintCoordinatorOutcome::AbortedPartialProvision {
        mint_id: persisted.draft().mint_id(),
        accepted_orphan_count: persisted.accepted_orphans().len(),
    }
}

fn validate_pq_hybrid_envelope(
    draft: &RuntimeMintDraft,
    envelope: &CustodyEnvelopeV1,
) -> Result<(), RuntimeMintCoordinatorError> {
    let identity = envelope
        .key_envelope_identity()
        .map_err(|_| RuntimeMintCoordinatorError::ProviderSelection)?;
    if identity != *draft.key_envelope() {
        return Err(RuntimeMintCoordinatorError::ProviderSelection);
    }
    if envelope.manifest().encrypted_content() != draft.encrypted_content()
        || envelope.manifest().threshold() != draft.threshold()
        || envelope.manifest().content_key_commitment() != draft.content_key_commitment()
    {
        return Err(RuntimeMintCoordinatorError::ProviderSelection);
    }
    for node in draft.nodes() {
        let share = envelope
            .stored_share_for_node(node.node_public_key())
            .ok_or(RuntimeMintCoordinatorError::ProviderSelection)?;
        if share.envelope().len() < PQ_HYBRID_SEALED_SHARE_MIN_BYTES {
            return Err(RuntimeMintCoordinatorError::ProviderSelection);
        }
    }
    Ok(())
}

fn signed_provision_request(
    draft: &RuntimeMintDraft,
    envelope: &CustodyEnvelopeV1,
    node: &RuntimeMintNodeBinding,
    issuer: RuntimeOperationIssuerKeyV1,
    sign_statement: &RuntimeMintSigner,
    now_unix_seconds: u64,
) -> Result<CustodyProviderRequestV1, RuntimeMintCoordinatorError> {
    let (record, signed) = signed_provision_parts(
        draft,
        envelope,
        node,
        issuer,
        sign_statement,
        now_unix_seconds,
    )?;
    CustodyProviderRequestV1::new_provision_node_share(&record, &signed)
        .map_err(|_| RuntimeMintCoordinatorError::OperationAuthority)
}

/// One node's record and this Runtime's signed provisioning statement for it.
fn signed_provision_parts(
    draft: &RuntimeMintDraft,
    envelope: &CustodyEnvelopeV1,
    node: &RuntimeMintNodeBinding,
    issuer: RuntimeOperationIssuerKeyV1,
    sign_statement: &RuntimeMintSigner,
    now_unix_seconds: u64,
) -> Result<
    (
        CustodyNodeProvisioningRecordV1,
        SignedRuntimeCustodyProvisioningV1,
    ),
    RuntimeMintCoordinatorError,
> {
    let sealed_share = envelope
        .stored_share_for_node(node.node_public_key())
        .ok_or(RuntimeMintCoordinatorError::ProviderSelection)?
        .clone();
    let record = CustodyNodeProvisioningRecordV1::new(
        draft.key_envelope().clone(),
        envelope.manifest().clone(),
        node.node_public_key(),
        sealed_share,
    )?;
    let expires_at = now_unix_seconds
        .checked_add(MAX_RUNTIME_CUSTODY_PROVISIONING_LIFETIME_SECS)
        .ok_or(RuntimeMintCoordinatorError::OperationAuthority)?;
    let signed = sign_node_provisioning(
        &record,
        draft.mint_id(),
        issuer,
        sign_statement,
        now_unix_seconds,
        expires_at,
    )?;
    Ok((record, signed))
}

/// Build the private request for one exact recipient in a remotely sealed
/// envelope. Renewing the authorization preserves the node effect identity.
pub fn prepare_remote_share_provision_request(
    admission: RemoteShareAdmissionV1,
    envelope: &CustodyEnvelopeV1,
    recipient: NodePublicKey,
    sign_statement: &(dyn Fn(&[u8]) -> [u8; 64] + Send + Sync),
    now: u64,
) -> Result<RemoteShareProvisionRequestV1, RuntimeMintCoordinatorError> {
    let identity = envelope.key_envelope_identity()?;
    let (authorization, _) = admission
        .authorization
        .verify_for_mint_request(&admission.descriptor, &admission.request, &identity, now)
        .map_err(|_| RuntimeMintCoordinatorError::OperationAuthority)?;
    let sealed_share = envelope
        .stored_share_for_node(recipient)
        .ok_or(RuntimeMintCoordinatorError::ProviderSelection)?;
    let mut effect = Sha256::new();
    effect.update(REMOTE_PROVISIONING_EFFECT_DOMAIN);
    effect.update(authorization.mint_request_hash.as_bytes());
    effect.update(identity.canonical_hash()?.as_bytes());
    let effect = Digest32::new(effect.finalize().into());
    let record = CustodyNodeProvisioningRecordV1::new(
        identity,
        envelope.manifest().clone(),
        recipient,
        sealed_share.clone(),
    )?;
    let issuer = authorization.sealer_runtime_issuer;
    let signed_provisioning = sign_node_provisioning(
        &record,
        effect,
        issuer,
        sign_statement,
        now,
        authorization.expires_at,
    )?;
    signed_provisioning
        .verify_for_record(&record, issuer, now)
        .map_err(|_| RuntimeMintCoordinatorError::OperationAuthority)?;
    Ok(RemoteShareProvisionRequestV1 {
        record,
        signed_provisioning,
        admission,
    })
}

fn sign_node_provisioning(
    record: &CustodyNodeProvisioningRecordV1,
    mint: Digest32,
    issuer: RuntimeOperationIssuerKeyV1,
    sign_statement: &(dyn Fn(&[u8]) -> [u8; 64] + Send + Sync),
    now: u64,
    expires_at: u64,
) -> Result<SignedRuntimeCustodyProvisioningV1, RuntimeMintCoordinatorError> {
    let statement = RuntimeCustodyProvisioningStatementV1::new(
        issuer,
        record.record_identity()?,
        mint_node_provisioning_id(mint, record.selected_node_public_key())?,
        now,
        expires_at,
    )?;
    let signature = sign_statement(&statement.canonical_bytes()?);
    Ok(SignedRuntimeCustodyProvisioningV1::new(
        statement,
        signature.to_vec(),
    )?)
}

fn mint_node_provisioning_id(
    mint_id: Digest32,
    node_public_key: NodePublicKey,
) -> Result<RuntimeCustodyProvisioningIdV1, RuntimeMintCoordinatorError> {
    let mut hasher = Sha256::new();
    hasher.update(PROVISIONING_ID_DOMAIN);
    hasher.update(mint_id.as_bytes());
    hasher.update(node_public_key.as_bytes());
    RuntimeCustodyProvisioningIdV1::new(Digest32::new(hasher.finalize().into()))
        .map_err(|_| RuntimeMintCoordinatorError::OperationAuthority)
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::Mutex;

    use ed25519_dalek::{Signer as _, SigningKey};
    use elastos_protected_content_contracts::{
        ContentAccessIdV1, CustodyApprovedSuitesV1, CustodyCommitteeAuthorizationIdentityV1,
        CustodyCommitteeAuthorizationStatementV1, CustodyEnvelopeManifestV1, CustodyEnvelopeV1,
        CustodyEpochIdentityV1, CustodyEpochIssuerKeyV1, CustodyEpochStatementV1,
        CustodyNodeIdentityV1, CustodyPoolFailureDomainIdV1, CustodyPoolIdentityV1,
        CustodyPoolMemberStateV1, CustodyPoolMemberV1, CustodyPoolOperatorIdV1,
        CustodyPoolStatementV1, Digest32, KeyEnvelopeIdentityV1, NodeCustodyPublicKeyV1,
        NodePublicKey, PqHybridSealedShareV1, RightsPolicyIdentityV1, RuntimeOperationIssuerKeyV1,
        ShareCoordinateV1, SignedCustodyCommitteeAuthorizationV1, SignedCustodyEpochV1,
        SignedCustodyPoolV1, ThresholdV1, CUSTODY_X_WING_AES256GCM_SUITE_ID_V1,
        PQ_HYBRID_SEALED_SHARE_ENVELOPE_BYTES, X_WING_DRAFT06_CIPHERTEXT_BYTES,
    };
    use elastos_protected_content_provider_contracts::{
        CencFmp4MediaIdentityV1, CustodyProviderRequestV1, CustodyProviderResponseV1,
        PoolCustodyRequestV1, PoolCustodyResponseV1, ValidatedCustodyProviderRequestV1,
    };
    use tempfile::tempdir;
    use x_wing::kem::{Decapsulator as _, KeyExport as _};
    use x_wing::TryKeyInit as _;

    use super::*;
    use crate::test_media;
    use crate::{RuntimeMintJournal, RuntimeProviderCallError};

    const NOW: u64 = 2_000_000_000;
    const RUNTIME_SEED: u8 = 0x71;
    const PQ_HYBRID_AEAD_NONCE_BYTES: usize = 12;
    const PQ_HYBRID_WRAPPED_SHARE_BYTES: usize = 48;

    thread_local! {
        /// Wall clock shared by the injected dispatch clock and the fakes that
        /// advance it, so a test can make a node call *take* time. Thread-local
        /// because `#[tokio::test]` gives each test its own thread and a
        /// current-thread runtime, so no test can see another's clock.
        static DISPATCH_CLOCK_SECS: Cell<u64> = const { Cell::new(0) };
    }

    fn dispatch_clock() -> u64 {
        DISPATCH_CLOCK_SECS.with(Cell::get)
    }

    fn set_dispatch_clock(unix_seconds: u64) {
        DISPATCH_CLOCK_SECS.with(|clock| clock.set(unix_seconds));
    }

    fn advance_dispatch_clock(seconds: u64) {
        DISPATCH_CLOCK_SECS.with(|clock| clock.set(clock.get() + seconds));
    }

    struct FakeMintCustody {
        expected_issuer: RuntimeOperationIssuerKeyV1,
        node: NodePublicKey,
        fail: bool,
        /// What `fail` returns. Defaults to the effect-uncertain variant.
        refusal: RuntimeProviderCallError,
        now: u64,
        /// `Some(seconds)` validates against `DISPATCH_CLOCK_SECS` and then
        /// advances it, standing in for the time this node's call took.
        call_duration_secs: Option<u64>,
        journal_root: PathBuf,
        mint_id: Digest32,
        requests: Mutex<Vec<CustodyProviderRequestV1>>,
    }

    impl FakeMintCustody {
        fn new(node: NodePublicKey, fail: bool, journal_root: PathBuf, mint_id: Digest32) -> Self {
            Self {
                expected_issuer: runtime_issuer(),
                node,
                fail,
                refusal: RuntimeProviderCallError::NoExactResult,
                now: NOW + 10,
                call_duration_secs: None,
                journal_root,
                mint_id,
                requests: Mutex::new(Vec::new()),
            }
        }

        fn refusing(mut self, refusal: RuntimeProviderCallError) -> Self {
            self.fail = true;
            self.refusal = refusal;
            self
        }

        fn taking(mut self, call_duration_secs: u64) -> Self {
            self.call_duration_secs = Some(call_duration_secs);
            self
        }

        fn request_count(&self) -> usize {
            self.requests.lock().unwrap().len()
        }

        fn validation_now(&self) -> u64 {
            match self.call_duration_secs {
                Some(_) => dispatch_clock(),
                None => self.now,
            }
        }
    }

    #[async_trait::async_trait]
    impl RuntimeCustodyProvider for FakeMintCustody {
        async fn release_contribution(
            &self,
            _request: &CustodyProviderRequestV1,
        ) -> Result<CustodyProviderResponseV1, RuntimeProviderCallError> {
            Err(RuntimeProviderCallError::NoExactResult)
        }

        async fn provision_node_share(
            &self,
            request: &CustodyProviderRequestV1,
        ) -> Result<CustodyProviderResponseV1, RuntimeProviderCallError> {
            let record_path = self.journal_root.join(hex::encode(self.mint_id.as_bytes()));
            if !record_path.exists() {
                return Err(RuntimeProviderCallError::NoExactResult);
            }
            self.requests.lock().unwrap().push(request.clone());
            if self.fail {
                return Err(self.refusal);
            }
            let bytes = request
                .to_json_vec()
                .map_err(|_| RuntimeProviderCallError::NoExactResult)?;
            let validated = ValidatedCustodyProviderRequestV1::decode_and_validate_at(
                &bytes,
                self.expected_issuer,
                self.node,
                self.validation_now(),
            )
            .map_err(|_| RuntimeProviderCallError::NoExactResult)?;
            if let Some(seconds) = self.call_duration_secs {
                advance_dispatch_clock(seconds);
            }
            let provision = validated
                .provision_node_share()
                .map_err(|_| RuntimeProviderCallError::NoExactResult)?;
            CustodyProviderResponseV1::new_provisioned(provision)
                .map_err(|_| RuntimeProviderCallError::NoExactResult)
        }

        async fn release_pool_contribution(
            &self,
            _request: &PoolCustodyRequestV1,
        ) -> Result<PoolCustodyResponseV1, RuntimeProviderCallError> {
            Err(RuntimeProviderCallError::NoExactResult)
        }
    }

    fn digest(byte: u8) -> Digest32 {
        Digest32::new([byte; 32])
    }

    fn content_access_id(seed: u8) -> ContentAccessIdV1 {
        ContentAccessIdV1::new([seed; 16]).unwrap()
    }

    fn node_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn node_public_key(seed: u8) -> NodePublicKey {
        NodePublicKey::new(node_key(seed).verifying_key().to_bytes()).unwrap()
    }

    fn runtime_key() -> SigningKey {
        SigningKey::from_bytes(&[RUNTIME_SEED; 32])
    }

    fn xwing_public_key_bytes(
        seed: u8,
    ) -> [u8; elastos_protected_content_contracts::PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES] {
        let secret = x_wing::DecapsulationKey::from([seed; x_wing::DECAPSULATION_KEY_SIZE]);
        secret.encapsulation_key().to_bytes().into()
    }

    fn node_custody_public_key(seed: u8) -> NodeCustodyPublicKeyV1 {
        NodeCustodyPublicKeyV1::new(xwing_public_key_bytes(seed)).unwrap()
    }

    fn sealed_share(seed: u8) -> PqHybridSealedShareV1 {
        let public =
            x_wing::EncapsulationKey::new_from_slice(&xwing_public_key_bytes(seed)).unwrap();
        let (ciphertext, _) =
            public.encapsulate_deterministic(&[seed; x_wing::ENCAPSULATION_RANDOMNESS_SIZE].into());
        let ciphertext: [u8; X_WING_DRAFT06_CIPHERTEXT_BYTES] = ciphertext.into();
        let mut envelope = Vec::with_capacity(PQ_HYBRID_SEALED_SHARE_ENVELOPE_BYTES);
        envelope.extend_from_slice(&ciphertext);
        envelope.extend_from_slice(&[seed; PQ_HYBRID_AEAD_NONCE_BYTES]);
        envelope.extend_from_slice(&[seed ^ 0x5a; PQ_HYBRID_WRAPPED_SHARE_BYTES]);
        PqHybridSealedShareV1::new(envelope).unwrap()
    }

    fn runtime_issuer() -> RuntimeOperationIssuerKeyV1 {
        RuntimeOperationIssuerKeyV1::new(runtime_key().verifying_key().to_bytes()).unwrap()
    }

    fn sign_statement(bytes: &[u8]) -> [u8; 64] {
        runtime_key().sign(bytes).to_bytes()
    }

    #[test]
    fn captured_signer_closure_verifies_against_exact_runtime_issuer() {
        let signing_key = SigningKey::from_bytes(&[0x7a; 32]);
        let issuer =
            RuntimeOperationIssuerKeyV1::new(signing_key.verifying_key().to_bytes()).unwrap();
        let envelope = envelope();
        let draft = draft_for(&envelope);
        let node = binding(1);
        let request = signed_provision_request(
            &draft,
            &envelope,
            &node,
            issuer,
            &move |bytes| signing_key.sign(bytes).to_bytes(),
            NOW + 10,
        )
        .unwrap();
        let bytes = request.to_json_vec().unwrap();
        let validated = ValidatedCustodyProviderRequestV1::decode_and_validate_at(
            &bytes,
            issuer,
            node.node_public_key(),
            NOW + 10,
        )
        .unwrap();
        let provision = validated.provision_node_share().unwrap();
        assert_eq!(
            provision
                .signed_runtime_custody_provisioning()
                .statement()
                .runtime_operation_issuer(),
            issuer
        );
        assert_eq!(provision.selected_node_public_key(), node.node_public_key());
    }

    fn binding(seed: u8) -> RuntimeMintNodeBinding {
        RuntimeMintNodeBinding::new(
            node_public_key(seed),
            CustodyPoolOperatorIdV1::new([0x80 + seed; 32]),
            CustodyPoolFailureDomainIdV1::new([0x90 + seed; 32]),
            digest(0xa0 + seed),
        )
        .unwrap()
    }

    fn selection_policy() -> (
        CustodyEpochIssuerKeyV1,
        CustodyCommitteeAuthorizationIdentityV1,
        SignedCustodyPoolV1,
        SignedCustodyEpochV1,
        SignedCustodyCommitteeAuthorizationV1,
    ) {
        let policy_key = SigningKey::from_bytes(&[0x74; 32]);
        let issuer = CustodyEpochIssuerKeyV1::new(policy_key.verifying_key().to_bytes()).unwrap();
        let suites = CustodyApprovedSuitesV1::new(
            CUSTODY_X_WING_AES256GCM_SUITE_ID_V1,
            CUSTODY_X_WING_AES256GCM_SUITE_ID_V1,
            CUSTODY_X_WING_AES256GCM_SUITE_ID_V1,
        )
        .unwrap();
        let pool_statement = CustodyPoolStatementV1::new(
            issuer,
            [
                (1, 0x31, 0xa1, 0xb1),
                (2, 0x32, 0xa2, 0xb2),
                (3, 0x33, 0xa3, 0xb3),
            ]
            .into_iter()
            .map(|(node, custody, operator, domain)| {
                CustodyPoolMemberV1::new(
                    node_public_key(node),
                    node_custody_public_key(custody),
                    CustodyPoolOperatorIdV1::new([operator; 32]),
                    CustodyPoolFailureDomainIdV1::new([domain; 32]),
                    suites.clone(),
                    (NOW - 10, NOW + 10),
                    CustodyPoolMemberStateV1::Active,
                )
                .unwrap()
            })
            .collect(),
        )
        .unwrap();
        let pool = SignedCustodyPoolV1::new(
            pool_statement.clone(),
            policy_key
                .sign(&pool_statement.canonical_bytes().unwrap())
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        let epoch_statement = CustodyEpochStatementV1::new(
            issuer,
            suites,
            ThresholdV1::new(2, 3).unwrap(),
            vec![
                CustodyNodeIdentityV1::new(
                    node_public_key(1),
                    node_custody_public_key(0x31),
                    ShareCoordinateV1::new(1).unwrap(),
                )
                .unwrap(),
                CustodyNodeIdentityV1::new(
                    node_public_key(2),
                    node_custody_public_key(0x32),
                    ShareCoordinateV1::new(2).unwrap(),
                )
                .unwrap(),
                CustodyNodeIdentityV1::new(
                    node_public_key(3),
                    node_custody_public_key(0x33),
                    ShareCoordinateV1::new(3).unwrap(),
                )
                .unwrap(),
            ],
        )
        .unwrap();
        let epoch = SignedCustodyEpochV1::new(
            epoch_statement.clone(),
            policy_key
                .sign(&epoch_statement.canonical_bytes().unwrap())
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        let authorization_statement = CustodyCommitteeAuthorizationStatementV1::new(
            issuer,
            pool.pool_identity().unwrap(),
            epoch.epoch_identity().unwrap(),
        )
        .unwrap();
        let authorization = SignedCustodyCommitteeAuthorizationV1::new(
            authorization_statement.clone(),
            policy_key
                .sign(&authorization_statement.canonical_bytes().unwrap())
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        let authorization_identity = authorization.authorization_identity().unwrap();
        (issuer, authorization_identity, pool, epoch, authorization)
    }

    fn configured_provider<'a>(
        node_seed: u8,
        custody_seed: u8,
        root: u8,
        custody: &'a dyn RuntimeCustodyProvider,
    ) -> RuntimeMintConfiguredCustodyProvider<'a> {
        RuntimeMintConfiguredCustodyProvider::new(
            node_public_key(node_seed),
            node_custody_public_key(custody_seed),
            digest(root),
            custody,
        )
        .unwrap()
    }

    fn envelope() -> CustodyEnvelopeV1 {
        let media_identity = media_identity();
        let nodes = vec![
            CustodyNodeIdentityV1::new(
                node_public_key(1),
                node_custody_public_key(0x31),
                ShareCoordinateV1::new(1).unwrap(),
            )
            .unwrap(),
            CustodyNodeIdentityV1::new(
                node_public_key(2),
                node_custody_public_key(0x32),
                ShareCoordinateV1::new(2).unwrap(),
            )
            .unwrap(),
            CustodyNodeIdentityV1::new(
                node_public_key(3),
                node_custody_public_key(0x33),
                ShareCoordinateV1::new(3).unwrap(),
            )
            .unwrap(),
        ];
        let manifest = CustodyEnvelopeManifestV1::new(
            media_identity.encrypted_content().clone(),
            CustodyPoolIdentityV1::new(digest(0x35), 512).unwrap(),
            CustodyEpochIdentityV1::new(digest(0x33), 512).unwrap(),
            CustodyCommitteeAuthorizationIdentityV1::new(digest(0x36), 512).unwrap(),
            ThresholdV1::new(2, 3).unwrap(),
            digest(0x19),
            nodes,
        )
        .unwrap();
        let shares = [0x51u8, 0x52, 0x53].into_iter().map(sealed_share).collect();
        CustodyEnvelopeV1::new(manifest, shares).unwrap()
    }

    fn media_identity() -> CencFmp4MediaIdentityV1 {
        test_media::media_identity(0x11)
    }

    fn media_components() -> (Vec<u8>, Vec<Vec<u8>>, &'static str, &'static str) {
        test_media::media_components(0x11)
    }

    fn draft_for(envelope: &CustodyEnvelopeV1) -> RuntimeMintDraft {
        let (init_segment, encrypted_segments, mime_type, codecs) = media_components();
        RuntimeMintDraft::new(
            &init_segment,
            &encrypted_segments,
            mime_type,
            codecs,
            content_access_id(0x41),
            envelope.key_envelope_identity().unwrap(),
            RightsPolicyIdentityV1::new(digest(0x44), 384).unwrap(),
            envelope.manifest().content_key_commitment(),
            envelope.manifest().threshold(),
            vec![binding(1), binding(2), binding(3)],
        )
        .unwrap()
    }

    fn owner_only_journal_root(temp: &tempfile::TempDir) -> PathBuf {
        let parent = temp.path().join("owner-only-parent");
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(&parent).unwrap();
        parent.join("runtime-mint")
    }

    fn coordinator_with<'a>(
        journal: RuntimeMintJournal,
        nodes: Vec<RuntimeMintSelectedNode<'a>>,
    ) -> RuntimeMintCoordinator<'a> {
        RuntimeMintCoordinator::new(journal, runtime_issuer(), sign_statement, nodes).unwrap()
    }

    #[test]
    fn one_node_selection_is_rejected() {
        let one = FakeMintCustody::new(node_public_key(1), false, PathBuf::new(), digest(1));
        assert!(RuntimeMintCoordinator::new(
            RuntimeMintJournal::new("/tmp/mint-one-node"),
            runtime_issuer(),
            sign_statement,
            vec![RuntimeMintSelectedNode::new(binding(1), &one)],
        )
        .is_err());
        let nodes = vec![binding(1)];
        let media = media_identity();
        let (init_segment, encrypted_segments, mime_type, codecs) = media_components();
        assert_eq!(
            RuntimeMintDraft::new(
                &init_segment,
                &encrypted_segments,
                mime_type,
                codecs,
                content_access_id(0x41),
                KeyEnvelopeIdentityV1::new(
                    media.encrypted_content().clone(),
                    digest(0x22),
                    512,
                    digest(0x23),
                    ThresholdV1::new(2, 3).unwrap(),
                    CustodyPoolIdentityV1::new(digest(0x35), 512).unwrap(),
                    CustodyEpochIdentityV1::new(digest(0x33), 512).unwrap(),
                    CustodyCommitteeAuthorizationIdentityV1::new(digest(0x36), 512).unwrap(),
                )
                .unwrap(),
                RightsPolicyIdentityV1::new(digest(0x44), 384).unwrap(),
                digest(0x19),
                ThresholdV1::new(2, 3).unwrap(),
                nodes,
            )
            .unwrap_err(),
            RuntimeMintJournalError::InvalidSelection
        );
    }

    #[test]
    fn duplicate_operator_and_failure_domain_are_allowed() {
        let mut nodes = vec![binding(1), binding(2), binding(3)];
        nodes[2] = RuntimeMintNodeBinding::new(
            node_public_key(3),
            binding(1).operator_id(),
            binding(1).failure_domain_id(),
            binding(3).owner_state_root(),
        )
        .unwrap();
        let envelope = envelope();
        let (init_segment, encrypted_segments, mime_type, codecs) = media_components();
        let draft = RuntimeMintDraft::new(
            &init_segment,
            &encrypted_segments,
            mime_type,
            codecs,
            content_access_id(0x41),
            envelope.key_envelope_identity().unwrap(),
            RightsPolicyIdentityV1::new(digest(0x44), 384).unwrap(),
            envelope.manifest().content_key_commitment(),
            envelope.manifest().threshold(),
            nodes.clone(),
        )
        .unwrap();
        let temp = tempdir().unwrap();
        let journal_root = owner_only_journal_root(&temp);
        let providers = [1u8, 2, 3].map(|seed| {
            FakeMintCustody::new(
                node_public_key(seed),
                false,
                journal_root.clone(),
                draft.mint_id(),
            )
        });
        assert!(RuntimeMintCoordinator::new(
            RuntimeMintJournal::new(journal_root),
            runtime_issuer(),
            sign_statement,
            nodes
                .into_iter()
                .zip(&providers)
                .map(|(binding, provider)| RuntimeMintSelectedNode::new(binding, provider))
                .collect(),
        )
        .is_ok());
    }

    #[tokio::test]
    async fn three_distinct_nodes_commit_custody_provisioning() {
        let temp = tempdir().unwrap();
        let journal_root = owner_only_journal_root(&temp);
        let envelope = envelope();
        let draft = draft_for(&envelope);
        let node1 = FakeMintCustody::new(
            node_public_key(1),
            false,
            journal_root.clone(),
            draft.mint_id(),
        );
        let node2 = FakeMintCustody::new(
            node_public_key(2),
            false,
            journal_root.clone(),
            draft.mint_id(),
        );
        let node3 = FakeMintCustody::new(
            node_public_key(3),
            false,
            journal_root.clone(),
            draft.mint_id(),
        );
        let coordinator = coordinator_with(
            RuntimeMintJournal::new(&journal_root),
            vec![
                RuntimeMintSelectedNode::new(binding(1), &node1),
                RuntimeMintSelectedNode::new(binding(2), &node2),
                RuntimeMintSelectedNode::new(binding(3), &node3),
            ],
        );

        let outcome = coordinator
            .provision(&draft, &envelope, NOW + 10)
            .await
            .unwrap();
        assert_eq!(
            outcome,
            RuntimeMintCoordinatorOutcome::CustodyProvisioned {
                mint_id: draft.mint_id()
            }
        );
        assert_eq!(node1.request_count(), 1);
        assert_eq!(node2.request_count(), 1);
        assert_eq!(node3.request_count(), 1);

        let loaded = RuntimeMintJournal::new(&journal_root)
            .load(draft.mint_id())
            .unwrap();
        assert_eq!(
            loaded.custody_terminal(),
            Some(RuntimeCustodyTerminalKind::CustodyProvisioned)
        );
        assert_eq!(loaded.accepted_orphans().len(), 3);

        let replay = coordinator
            .provision(&draft, &envelope, NOW + 10)
            .await
            .unwrap();
        assert_eq!(replay, outcome);
        assert_eq!(node1.request_count(), 1);
        assert_eq!(node2.request_count(), 1);
        assert_eq!(node3.request_count(), 1);

        let record_bytes =
            fs::read(journal_root.join(hex::encode(draft.mint_id().as_bytes()))).unwrap();
        for seed in [0x51u8, 0x52, 0x53] {
            let share = sealed_share(seed);
            assert!(
                !record_bytes
                    .windows(share.envelope().len())
                    .any(|window| window == share.envelope()),
                "mint journal must not persist sealed share bytes"
            );
        }
        let debug = format!("{loaded:?} {draft:?} {coordinator:?} {outcome:?}");
        assert!(!debug.contains("sealed_share"));
        assert!(!debug.contains("/tmp/"));
    }

    // -------------------------------------------------------------------
    // Plan B S7-lite T7.6: an admitted minter provisions into a pool.
    // -------------------------------------------------------------------

    /// A pool node that answers `provision_pool_node_share` only.
    struct FakePoolNode {
        node: NodePublicKey,
        fail: bool,
        requests: Mutex<Vec<PoolCustodyRequestV1>>,
    }

    impl FakePoolNode {
        fn new(seed: u8, fail: bool) -> Self {
            Self {
                node: node_public_key(seed),
                fail,
                requests: Mutex::new(Vec::new()),
            }
        }

        fn requests(&self) -> Vec<PoolCustodyRequestV1> {
            self.requests.lock().unwrap().clone()
        }
    }

    #[async_trait::async_trait]
    impl RuntimeCustodyProvider for FakePoolNode {
        async fn release_contribution(
            &self,
            _request: &CustodyProviderRequestV1,
        ) -> Result<CustodyProviderResponseV1, RuntimeProviderCallError> {
            Err(RuntimeProviderCallError::NoExactResult)
        }

        async fn provision_node_share(
            &self,
            _request: &CustodyProviderRequestV1,
        ) -> Result<CustodyProviderResponseV1, RuntimeProviderCallError> {
            // A pool mint never sends the owner-only V1 provisioning.
            Err(RuntimeProviderCallError::NoExactResult)
        }

        async fn release_pool_contribution(
            &self,
            _request: &PoolCustodyRequestV1,
        ) -> Result<
            elastos_protected_content_provider_contracts::PoolCustodyResponseV1,
            RuntimeProviderCallError,
        > {
            Err(RuntimeProviderCallError::NoExactResult)
        }

        async fn provision_pool_node_share(
            &self,
            request: &PoolCustodyRequestV1,
        ) -> Result<
            elastos_protected_content_provider_contracts::PoolCustodyResponseV1,
            RuntimeProviderCallError,
        > {
            self.requests.lock().unwrap().push(request.clone());
            if self.fail {
                return Err(RuntimeProviderCallError::NoExactResult);
            }
            let (record, statement, _) = request.provision_contents().unwrap();
            assert_eq!(record.selected_node_public_key(), self.node);
            let identity = record.record_identity().unwrap();
            let answer = serde_json::json!({
                "status": "provisioned",
                "schema": elastos_protected_content_provider_contracts::POOL_CUSTODY_RESPONSE_SCHEMA_V1,
                "provisioning_id": statement.statement().provisioning_id().digest().as_bytes(),
                "provisioning_operation_hash": statement.statement().canonical_hash().unwrap().as_bytes(),
                "custody_node_provisioning_record_sha256": identity.record_sha256().as_bytes(),
                "custody_node_provisioning_record_bytes": identity.record_bytes(),
                "selected_node_public_key": self.node.as_bytes(),
            });
            Ok(
                elastos_protected_content_provider_contracts::PoolCustodyResponseV1::from_json_slice(
                    &serde_json::to_vec(&answer).unwrap(),
                )
                .unwrap(),
            )
        }
    }

    fn pool_provisioning(draft: &RuntimeMintDraft) -> RuntimeMintPoolProvisioning {
        use elastos_protected_content_contracts::test_fixtures::{
            pool_bundle, pool_descriptor_signed_by, POOL_AUTHORITY_SEED,
        };
        fn xwing(
            seed: u8,
        ) -> [u8; elastos_protected_content_contracts::PQ_HYBRID_WRAP_PUBLIC_KEY_BYTES] {
            use x_wing::kem::Decapsulator as _;
            use x_wing::KeyExport as _;
            let secret = x_wing::DecapsulationKey::from([seed; x_wing::DECAPSULATION_KEY_SIZE]);
            secret.encapsulation_key().to_bytes().into()
        }
        let bundle = pool_bundle(xwing, NOW);
        let descriptor = pool_descriptor_signed_by(&bundle, 3, NOW, POOL_AUTHORITY_SEED).into();
        let share = sign_pool_mint_share(
            &descriptor,
            draft.key_envelope(),
            draft.content_access_id(),
            8453,
            [0x11; 20],
            runtime_issuer(),
            &sign_statement,
        )
        .unwrap();
        RuntimeMintPoolProvisioning::new(descriptor, share)
    }

    #[tokio::test]
    async fn interrupted_pool_mint_sends_exact_restored_v1_bytes_to_each_member() {
        use elastos_protected_content_contracts::{
            PoolMintShareStatementV1, SignedPoolMintShareV1,
        };
        let temp = tempdir().unwrap();
        let journal_root = owner_only_journal_root(&temp);
        let envelope = envelope();
        let draft = draft_for(&envelope);
        let mut pool = pool_provisioning(&draft);
        let legacy = PoolMintShareStatementV1::new(
            *pool.descriptor.pool(),
            runtime_issuer(),
            draft.key_envelope().clone(),
            draft.content_access_id(),
        )
        .unwrap();
        let signature = sign_statement(&legacy.canonical_bytes().unwrap());
        pool.share = SignedPoolMintShareV1::new(legacy, signature.to_vec())
            .unwrap()
            .into();
        let expected = pool.share.canonical_bytes().unwrap();
        let nodes = [1u8, 2, 3].map(|seed| FakePoolNode::new(seed, false));
        let selected = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| RuntimeMintSelectedNode::new(binding(u8::try_from(i + 1).unwrap()), n))
            .collect();
        let coordinator = coordinator_with(RuntimeMintJournal::new(&journal_root), selected)
            .with_pool_provisioning(pool);
        for _ in 0..2 {
            assert!(matches!(
                coordinator
                    .provision(&draft, &envelope, NOW + 10)
                    .await
                    .unwrap(),
                RuntimeMintCoordinatorOutcome::CustodyProvisioned { .. }
            ));
        }
        for node in nodes {
            let requests = node.requests();
            assert_eq!(requests.len(), 1);
            let (_, _, saved) = requests[0].provision_contents().unwrap();
            assert_eq!(saved.canonical_bytes().unwrap(), expected);
        }
    }

    #[tokio::test]
    async fn shares_go_to_every_epoch_node_as_pool_provisioning() {
        let temp = tempdir().unwrap();
        let journal_root = owner_only_journal_root(&temp);
        let envelope = envelope();
        let draft = draft_for(&envelope);
        let nodes = [1u8, 2, 3].map(|seed| FakePoolNode::new(seed, false));
        let pool = pool_provisioning(&draft);
        let coordinator = coordinator_with(
            RuntimeMintJournal::new(&journal_root),
            vec![
                RuntimeMintSelectedNode::new(binding(1), &nodes[0]),
                RuntimeMintSelectedNode::new(binding(2), &nodes[1]),
                RuntimeMintSelectedNode::new(binding(3), &nodes[2]),
            ],
        )
        .with_pool_provisioning(pool.clone());
        assert_eq!(
            coordinator
                .provision(&draft, &envelope, NOW + 10)
                .await
                .unwrap(),
            RuntimeMintCoordinatorOutcome::CustodyProvisioned {
                mint_id: draft.mint_id()
            }
        );
        for node in &nodes {
            let requests = node.requests();
            assert_eq!(requests.len(), 1);
            let (record, statement, mint_share) = requests[0].provision_contents().unwrap();
            let (descriptor, selected) = requests[0].provision_pool().unwrap();
            assert_eq!(&descriptor, pool.descriptor());
            assert_eq!(selected, node.node);
            assert_eq!(record.key_envelope_identity(), draft.key_envelope());
            // The minter signs both: its share statement names the item's KID.
            assert_eq!(
                statement.statement().runtime_operation_issuer(),
                runtime_issuer()
            );
            let decoded = elastos_protected_content_contracts::SignedPoolMintShareAnyV1::from_canonical_bytes(
                &mint_share.canonical_bytes().unwrap(),
            )
            .unwrap();
            let elastos_protected_content_contracts::SignedPoolMintShareAnyV1::V2(mint_share) =
                decoded
            else {
                panic!("new pool mint share was not V2");
            };
            let signed = mint_share.verify_signature().unwrap();
            assert_eq!(signed.minter_runtime_issuer(), runtime_issuer());
            assert_eq!(signed.content_access_id(), draft.content_access_id());
            assert_eq!(signed.key_envelope(), draft.key_envelope());
            assert_eq!(signed.origin_chain_id(), 8453);
            assert_eq!(signed.rights_contract(), &[0x11; 20]);
        }
        let loaded = RuntimeMintJournal::new(&journal_root)
            .load(draft.mint_id())
            .unwrap();
        assert_eq!(loaded.accepted_orphans().len(), 3);
    }

    #[tokio::test]
    async fn pool_node_failure_aborts_as_v1() {
        let temp = tempdir().unwrap();
        let journal_root = owner_only_journal_root(&temp);
        let envelope = envelope();
        let draft = draft_for(&envelope);
        let nodes =
            [(1u8, false), (2, true), (3, false)].map(|(seed, fail)| FakePoolNode::new(seed, fail));
        let coordinator = coordinator_with(
            RuntimeMintJournal::new(&journal_root),
            vec![
                RuntimeMintSelectedNode::new(binding(1), &nodes[0]),
                RuntimeMintSelectedNode::new(binding(2), &nodes[1]),
                RuntimeMintSelectedNode::new(binding(3), &nodes[2]),
            ],
        )
        .with_pool_provisioning(pool_provisioning(&draft));
        assert_eq!(
            coordinator
                .provision(&draft, &envelope, NOW + 10)
                .await
                .unwrap(),
            RuntimeMintCoordinatorOutcome::AbortedPartialProvision {
                mint_id: draft.mint_id(),
                accepted_orphan_count: 1,
            }
        );
        // STAB-14: the failing node got its one exact resend before the abort.
        assert_eq!(nodes[1].requests().len(), 2);
        assert_eq!(nodes[2].requests().len(), 0);
    }

    #[tokio::test]
    async fn partial_provision_is_durable_abort() {
        let temp = tempdir().unwrap();
        let journal_root = owner_only_journal_root(&temp);
        let envelope = envelope();
        let draft = draft_for(&envelope);
        let node1 = FakeMintCustody::new(
            node_public_key(1),
            false,
            journal_root.clone(),
            draft.mint_id(),
        );
        let node2 = FakeMintCustody::new(
            node_public_key(2),
            true,
            journal_root.clone(),
            draft.mint_id(),
        );
        let node3 = FakeMintCustody::new(
            node_public_key(3),
            false,
            journal_root.clone(),
            draft.mint_id(),
        );
        let coordinator = coordinator_with(
            RuntimeMintJournal::new(&journal_root),
            vec![
                RuntimeMintSelectedNode::new(binding(1), &node1),
                RuntimeMintSelectedNode::new(binding(2), &node2),
                RuntimeMintSelectedNode::new(binding(3), &node3),
            ],
        );

        let outcome = coordinator
            .provision(&draft, &envelope, NOW + 10)
            .await
            .unwrap();
        assert_eq!(
            outcome,
            RuntimeMintCoordinatorOutcome::AbortedPartialProvision {
                mint_id: draft.mint_id(),
                accepted_orphan_count: 1,
            }
        );
        assert_eq!(node1.request_count(), 1);
        assert_eq!(node2.request_count(), 1);
        assert_eq!(node3.request_count(), 0);

        let loaded = RuntimeMintJournal::new(&journal_root)
            .load(draft.mint_id())
            .unwrap();
        assert_eq!(
            loaded.custody_terminal(),
            Some(RuntimeCustodyTerminalKind::AbortedPartialProvision)
        );
        assert_eq!(loaded.accepted_orphans().len(), 1);
        assert_eq!(
            RuntimeMintJournal::new(&journal_root).mark_custody_provisioned(draft.mint_id()),
            Err(RuntimeMintJournalError::Conflict)
        );

        let replay = coordinator
            .provision(&draft, &envelope, NOW + 10)
            .await
            .unwrap();
        assert_eq!(replay, outcome);
        assert_eq!(node1.request_count(), 1);
        assert_eq!(node3.request_count(), 0);
    }

    /// Protection is unbounded; the mint reads `now` before it starts. A mint
    /// whose protect step outlived
    /// `MAX_RUNTIME_CUSTODY_PROVISIONING_LIFETIME_SECS` must still provision,
    /// because the statement is stamped when the node is called, not when the
    /// operation began.
    #[tokio::test]
    async fn clock_read_at_dispatch_survives_a_long_protect_step() {
        let temp = tempdir().unwrap();
        let journal_root = owner_only_journal_root(&temp);
        let envelope = envelope();
        let draft = draft_for(&envelope);
        let nodes = [1u8, 2, 3].map(|seed| {
            FakeMintCustody::new(
                node_public_key(seed),
                false,
                journal_root.clone(),
                draft.mint_id(),
            )
        });
        let [node1, node2, node3] = &nodes;
        let coordinator = coordinator_with(
            RuntimeMintJournal::new(&journal_root),
            vec![
                RuntimeMintSelectedNode::new(binding(1), node1),
                RuntimeMintSelectedNode::new(binding(2), node2),
                RuntimeMintSelectedNode::new(binding(3), node3),
            ],
        )
        .with_dispatch_clock(|| NOW + 10);

        // Ten minutes of protection before the first node is called.
        let protect_started_at = NOW + 10 - 600;
        let outcome = coordinator
            .provision(&draft, &envelope, protect_started_at)
            .await
            .unwrap();

        assert_eq!(
            outcome,
            RuntimeMintCoordinatorOutcome::CustodyProvisioned {
                mint_id: draft.mint_id()
            }
        );
        assert_eq!(node1.request_count(), 1);
        assert_eq!(node3.request_count(), 1);
    }

    /// The same mint without an injected clock: the statement expired before it
    /// was sent, every node refuses it, and the first refusal is a durable
    /// abort. This is the failure the dispatch clock exists to remove.
    #[tokio::test]
    async fn frozen_operation_clock_aborts_after_a_long_protect_step() {
        let temp = tempdir().unwrap();
        let journal_root = owner_only_journal_root(&temp);
        let envelope = envelope();
        let draft = draft_for(&envelope);
        let nodes = [1u8, 2, 3].map(|seed| {
            FakeMintCustody::new(
                node_public_key(seed),
                false,
                journal_root.clone(),
                draft.mint_id(),
            )
        });
        let [node1, node2, node3] = &nodes;
        let coordinator = coordinator_with(
            RuntimeMintJournal::new(&journal_root),
            vec![
                RuntimeMintSelectedNode::new(binding(1), node1),
                RuntimeMintSelectedNode::new(binding(2), node2),
                RuntimeMintSelectedNode::new(binding(3), node3),
            ],
        );

        let outcome = coordinator
            .provision(&draft, &envelope, NOW + 10 - 600)
            .await
            .unwrap();

        assert_eq!(
            outcome,
            RuntimeMintCoordinatorOutcome::AbortedPartialProvision {
                mint_id: draft.mint_id(),
                accepted_orphan_count: 0,
            }
        );
        assert_eq!(node1.request_count(), 1);
        assert_eq!(node2.request_count(), 0);
        assert_eq!(node3.request_count(), 0);
    }

    /// Drift also accumulates inside the fan-out. Three nodes taking 45s each
    /// put the last dispatch 90s after the first, past the statement lifetime;
    /// each node must get its own freshly stamped statement.
    #[tokio::test]
    async fn each_node_in_the_fan_out_is_stamped_at_its_own_dispatch() {
        set_dispatch_clock(NOW + 10);
        let temp = tempdir().unwrap();
        let journal_root = owner_only_journal_root(&temp);
        let envelope = envelope();
        let draft = draft_for(&envelope);
        let nodes = [1u8, 2, 3].map(|seed| {
            FakeMintCustody::new(
                node_public_key(seed),
                false,
                journal_root.clone(),
                draft.mint_id(),
            )
            .taking(45)
        });
        let [node1, node2, node3] = &nodes;
        let coordinator = coordinator_with(
            RuntimeMintJournal::new(&journal_root),
            vec![
                RuntimeMintSelectedNode::new(binding(1), node1),
                RuntimeMintSelectedNode::new(binding(2), node2),
                RuntimeMintSelectedNode::new(binding(3), node3),
            ],
        )
        .with_dispatch_clock(dispatch_clock);

        let outcome = coordinator
            .provision(&draft, &envelope, NOW + 10)
            .await
            .unwrap();

        assert_eq!(
            outcome,
            RuntimeMintCoordinatorOutcome::CustodyProvisioned {
                mint_id: draft.mint_id()
            }
        );
        assert_eq!(node3.request_count(), 1);
        assert_eq!(dispatch_clock(), NOW + 10 + 135);
    }

    /// A node that says it refused before writing strands nothing *on that
    /// node*, and the record says so -- but the fan-out is still over, because
    /// the envelope these shares were sealed against does not outlive the
    /// request. The mint closes, and what it left behind is legible: one share
    /// accepted, and nobody left who might be holding another.
    #[tokio::test]
    async fn refusal_without_effect_closes_the_mint_and_records_what_was_left() {
        let temp = tempdir().unwrap();
        let journal_root = owner_only_journal_root(&temp);
        let envelope = envelope();
        let draft = draft_for(&envelope);
        let node1 = FakeMintCustody::new(
            node_public_key(1),
            false,
            journal_root.clone(),
            draft.mint_id(),
        );
        let node2 = FakeMintCustody::new(
            node_public_key(2),
            false,
            journal_root.clone(),
            draft.mint_id(),
        )
        .refusing(RuntimeProviderCallError::RefusedWithoutEffect);
        let node3 = FakeMintCustody::new(
            node_public_key(3),
            false,
            journal_root.clone(),
            draft.mint_id(),
        );
        let coordinator = coordinator_with(
            RuntimeMintJournal::new(&journal_root),
            vec![
                RuntimeMintSelectedNode::new(binding(1), &node1),
                RuntimeMintSelectedNode::new(binding(2), &node2),
                RuntimeMintSelectedNode::new(binding(3), &node3),
            ],
        );

        assert_eq!(
            coordinator
                .provision(&draft, &envelope, NOW + 10)
                .await
                .unwrap(),
            RuntimeMintCoordinatorOutcome::AbortedPartialProvision {
                mint_id: draft.mint_id(),
                accepted_orphan_count: 1,
            }
        );
        assert_eq!(node3.request_count(), 0);

        let loaded = RuntimeMintJournal::new(&journal_root)
            .load(draft.mint_id())
            .unwrap();
        assert_eq!(
            loaded.custody_terminal(),
            Some(RuntimeCustodyTerminalKind::AbortedPartialProvision),
            "a fan-out that cannot continue must close, whatever the reason"
        );
        assert_eq!(loaded.accepted_orphans().len(), 1);
        assert_eq!(
            loaded.uncertain_node_count(),
            0,
            "the refusing node said it stored nothing and the third was never \
             called, so nobody is left who might be holding a share"
        );
    }

    /// The same shape with an effect-uncertain refusal still aborts durably:
    /// an unknown effect is not an absent one.
    #[tokio::test]
    async fn effect_uncertain_refusal_still_aborts_durably() {
        let temp = tempdir().unwrap();
        let journal_root = owner_only_journal_root(&temp);
        let envelope = envelope();
        let draft = draft_for(&envelope);
        let node1 = FakeMintCustody::new(
            node_public_key(1),
            false,
            journal_root.clone(),
            draft.mint_id(),
        );
        let node2 = FakeMintCustody::new(
            node_public_key(2),
            false,
            journal_root.clone(),
            draft.mint_id(),
        )
        .refusing(RuntimeProviderCallError::NoExactResult);
        let node3 = FakeMintCustody::new(
            node_public_key(3),
            false,
            journal_root.clone(),
            draft.mint_id(),
        );
        let coordinator = coordinator_with(
            RuntimeMintJournal::new(&journal_root),
            vec![
                RuntimeMintSelectedNode::new(binding(1), &node1),
                RuntimeMintSelectedNode::new(binding(2), &node2),
                RuntimeMintSelectedNode::new(binding(3), &node3),
            ],
        );

        assert_eq!(
            coordinator
                .provision(&draft, &envelope, NOW + 10)
                .await
                .unwrap(),
            RuntimeMintCoordinatorOutcome::AbortedPartialProvision {
                mint_id: draft.mint_id(),
                accepted_orphan_count: 1,
            }
        );
        assert_eq!(node3.request_count(), 0);
        let loaded = RuntimeMintJournal::new(&journal_root)
            .load(draft.mint_id())
            .unwrap();
        assert_eq!(
            loaded.custody_terminal(),
            Some(RuntimeCustodyTerminalKind::AbortedPartialProvision)
        );
        assert_eq!(
            loaded.uncertain_node_count(),
            1,
            "the node was called and never answered usefully, so it may be \
             holding a share and the record must keep saying so"
        );
    }

    /// Only the two variants whose contract guarantees the refusal precedes any
    /// durable write may claim it. Unknown is never absent.
    #[test]
    fn only_dispatch_and_pre_write_refusals_prove_no_effect() {
        assert!(RuntimeProviderCallError::NotDispatched.proves_no_effect());
        assert!(RuntimeProviderCallError::RefusedWithoutEffect.proves_no_effect());
        assert!(!RuntimeProviderCallError::NoExactResult.proves_no_effect());
    }

    /// An injected clock that runs behind the operation's `now` must never
    /// backdate a statement: `now_unix_seconds` is the floor.
    #[tokio::test]
    async fn dispatch_clock_never_moves_a_statement_backwards() {
        let temp = tempdir().unwrap();
        let journal_root = owner_only_journal_root(&temp);
        let envelope = envelope();
        let draft = draft_for(&envelope);
        let nodes = [1u8, 2, 3].map(|seed| {
            FakeMintCustody::new(
                node_public_key(seed),
                false,
                journal_root.clone(),
                draft.mint_id(),
            )
        });
        let [node1, node2, node3] = &nodes;
        let coordinator = coordinator_with(
            RuntimeMintJournal::new(&journal_root),
            vec![
                RuntimeMintSelectedNode::new(binding(1), node1),
                RuntimeMintSelectedNode::new(binding(2), node2),
                RuntimeMintSelectedNode::new(binding(3), node3),
            ],
        )
        .with_dispatch_clock(|| NOW - 5_000);

        let outcome = coordinator
            .provision(&draft, &envelope, NOW + 10)
            .await
            .unwrap();

        assert_eq!(
            outcome,
            RuntimeMintCoordinatorOutcome::CustodyProvisioned {
                mint_id: draft.mint_id()
            }
        );
    }

    #[tokio::test]
    async fn restart_after_effect_started_stays_nonterminal() {
        let temp = tempdir().unwrap();
        let journal_root = owner_only_journal_root(&temp);
        let envelope = envelope();
        let draft = draft_for(&envelope);
        let journal = RuntimeMintJournal::new(&journal_root);
        journal.persist_bound(&draft).unwrap();
        journal
            .mark_node_effect_started(draft.mint_id(), node_public_key(1))
            .unwrap();

        let node1 = FakeMintCustody::new(
            node_public_key(1),
            false,
            journal_root.clone(),
            draft.mint_id(),
        );
        let node2 = FakeMintCustody::new(
            node_public_key(2),
            false,
            journal_root.clone(),
            draft.mint_id(),
        );
        let node3 = FakeMintCustody::new(
            node_public_key(3),
            false,
            journal_root.clone(),
            draft.mint_id(),
        );
        let coordinator = coordinator_with(
            RuntimeMintJournal::new(&journal_root),
            vec![
                RuntimeMintSelectedNode::new(binding(1), &node1),
                RuntimeMintSelectedNode::new(binding(2), &node2),
                RuntimeMintSelectedNode::new(binding(3), &node3),
            ],
        );
        assert_eq!(
            coordinator
                .provision(&draft, &envelope, NOW + 10)
                .await
                .unwrap(),
            RuntimeMintCoordinatorOutcome::Nonterminal {
                mint_id: draft.mint_id(),
                reason: RuntimeMintNonterminalReason::ProviderEffectAlreadyStarted,
            }
        );
        assert_eq!(node1.request_count(), 0);
        let loaded = RuntimeMintJournal::new(&journal_root)
            .load(draft.mint_id())
            .unwrap();
        assert!(loaded.custody_terminal().is_none());
    }

    #[tokio::test]
    async fn custody_provisioned_replays_without_redispatch() {
        let temp = tempdir().unwrap();
        let journal_root = owner_only_journal_root(&temp);
        let envelope = envelope();
        let draft = draft_for(&envelope);
        let journal = RuntimeMintJournal::new(&journal_root);
        journal.persist_bound(&draft).unwrap();
        for seed in [1u8, 2, 3] {
            let node = binding(seed);
            journal
                .mark_node_effect_started(draft.mint_id(), node.node_public_key())
                .unwrap();
            journal
                .mark_node_receipt(
                    draft.mint_id(),
                    RuntimeMintNodeReceipt::new(
                        node.node_public_key(),
                        mint_node_provisioning_id(draft.mint_id(), node.node_public_key()).unwrap(),
                        elastos_protected_content_contracts::CustodyNodeProvisioningRecordIdentityV1::new(
                            digest(0xb0 + seed),
                            128,
                        )
                        .unwrap(),
                        node.owner_state_root(),
                    )
                    .unwrap(),
                )
                .unwrap();
        }
        journal.mark_custody_provisioned(draft.mint_id()).unwrap();
        let loaded = journal.load(draft.mint_id()).unwrap();
        assert_eq!(
            loaded.custody_terminal(),
            Some(RuntimeCustodyTerminalKind::CustodyProvisioned)
        );

        let node1 = FakeMintCustody::new(
            node_public_key(1),
            false,
            journal_root.clone(),
            draft.mint_id(),
        );
        let node2 = FakeMintCustody::new(
            node_public_key(2),
            false,
            journal_root.clone(),
            draft.mint_id(),
        );
        let node3 = FakeMintCustody::new(
            node_public_key(3),
            false,
            journal_root.clone(),
            draft.mint_id(),
        );
        let coordinator = coordinator_with(
            RuntimeMintJournal::new(&journal_root),
            vec![
                RuntimeMintSelectedNode::new(binding(1), &node1),
                RuntimeMintSelectedNode::new(binding(2), &node2),
                RuntimeMintSelectedNode::new(binding(3), &node3),
            ],
        );
        assert_eq!(
            coordinator
                .provision(&draft, &envelope, NOW + 10)
                .await
                .unwrap(),
            RuntimeMintCoordinatorOutcome::CustodyProvisioned {
                mint_id: draft.mint_id()
            }
        );
        assert_eq!(node1.request_count(), 0);
        assert_eq!(
            RuntimeMintJournal::new(&journal_root)
                .load(draft.mint_id())
                .unwrap()
                .custody_terminal(),
            Some(RuntimeCustodyTerminalKind::CustodyProvisioned)
        );
    }

    #[test]
    fn resolver_maps_only_the_validated_committee_in_canonical_order() {
        let temporary = tempdir().unwrap();
        let journal_root = owner_only_journal_root(&temporary);
        let mint_id = digest(0x51);
        let node1 = FakeMintCustody::new(node_public_key(1), false, journal_root.clone(), mint_id);
        let node2 = FakeMintCustody::new(node_public_key(2), false, journal_root.clone(), mint_id);
        let node3 = FakeMintCustody::new(node_public_key(3), false, journal_root, mint_id);
        let (issuer, authorization_identity, pool, epoch, authorization) = selection_policy();
        let configured = vec![
            configured_provider(3, 0x33, 0xd3, &node3),
            configured_provider(1, 0x31, 0xd1, &node1),
            configured_provider(2, 0x32, 0xd2, &node2),
        ];

        let selected = resolve_runtime_mint_selected_nodes(
            issuer,
            authorization_identity,
            &pool,
            &epoch,
            &authorization,
            NOW,
            &configured,
        )
        .unwrap();

        assert_eq!(selected.len(), 3);
        assert_eq!(
            selected
                .iter()
                .map(|node| node.binding().node_public_key())
                .collect::<Vec<_>>(),
            epoch
                .verify()
                .unwrap()
                .nodes()
                .iter()
                .map(|node| node.node_public_key())
                .collect::<Vec<_>>(),
        );
        for selected_node in &selected {
            let configured_node = configured
                .iter()
                .find(|candidate| {
                    candidate.node_public_key() == selected_node.binding().node_public_key()
                })
                .unwrap();
            assert_eq!(
                selected_node.binding().owner_state_root(),
                configured_node.owner_state_root()
            );
        }
        assert_eq!(node1.request_count(), 0);
        assert_eq!(node2.request_count(), 0);
        assert_eq!(node3.request_count(), 0);
    }

    #[test]
    fn resolver_rejects_nonexact_or_mismatched_configured_providers() {
        let temporary = tempdir().unwrap();
        let journal_root = owner_only_journal_root(&temporary);
        let mint_id = digest(0x52);
        let node1 = FakeMintCustody::new(node_public_key(1), false, journal_root.clone(), mint_id);
        let node2 = FakeMintCustody::new(node_public_key(2), false, journal_root.clone(), mint_id);
        let node3 = FakeMintCustody::new(node_public_key(3), false, journal_root.clone(), mint_id);
        let node4 = FakeMintCustody::new(node_public_key(4), false, journal_root, mint_id);
        let (issuer, authorization_identity, pool, epoch, authorization) = selection_policy();
        let resolve = |configured| {
            resolve_runtime_mint_selected_nodes(
                issuer,
                authorization_identity,
                &pool,
                &epoch,
                &authorization,
                NOW,
                configured,
            )
        };
        let exact = [
            configured_provider(1, 0x31, 0xd1, &node1),
            configured_provider(2, 0x32, 0xd2, &node2),
            configured_provider(3, 0x33, 0xd3, &node3),
        ];
        assert!(resolve(&exact[..2]).is_err(), "missing provider must fail");

        let extra = vec![
            configured_provider(1, 0x31, 0xd1, &node1),
            configured_provider(2, 0x32, 0xd2, &node2),
            configured_provider(3, 0x33, 0xd3, &node3),
            configured_provider(4, 0x34, 0xd4, &node4),
        ];
        assert!(resolve(&extra).is_err(), "extra provider must fail");

        let duplicate_node = vec![
            configured_provider(1, 0x31, 0xd1, &node1),
            configured_provider(1, 0x31, 0xd2, &node2),
            configured_provider(3, 0x33, 0xd3, &node3),
        ];
        assert!(resolve(&duplicate_node).is_err());

        let alternate_node = vec![
            configured_provider(1, 0x31, 0xd1, &node1),
            configured_provider(2, 0x32, 0xd2, &node2),
            configured_provider(4, 0x34, 0xd3, &node4),
        ];
        assert!(resolve(&alternate_node).is_err());

        let wrong_custody_key = vec![
            configured_provider(1, 0x41, 0xd1, &node1),
            configured_provider(2, 0x32, 0xd2, &node2),
            configured_provider(3, 0x33, 0xd3, &node3),
        ];
        assert!(resolve(&wrong_custody_key).is_err());

        let duplicate_root = vec![
            configured_provider(1, 0x31, 0xd1, &node1),
            configured_provider(2, 0x32, 0xd1, &node2),
            configured_provider(3, 0x33, 0xd3, &node3),
        ];
        assert!(resolve(&duplicate_root).is_err());
        assert!(RuntimeMintConfiguredCustodyProvider::new(
            node_public_key(1),
            node_custody_public_key(0x31),
            Digest32::new([0; 32]),
            &node1,
        )
        .is_err());

        let duplicate_provider = vec![
            configured_provider(1, 0x31, 0xd1, &node1),
            configured_provider(2, 0x32, 0xd2, &node1),
            configured_provider(3, 0x33, 0xd3, &node3),
        ];
        assert!(resolve(&duplicate_provider).is_err());
        assert_eq!(node1.request_count(), 0);
        assert_eq!(node2.request_count(), 0);
        assert_eq!(node3.request_count(), 0);
        assert_eq!(node4.request_count(), 0);
    }

    #[test]
    fn resolver_rejects_wrong_pinned_policy_or_committee_authorization() {
        let temporary = tempdir().unwrap();
        let journal_root = owner_only_journal_root(&temporary);
        let mint_id = digest(0x53);
        let node1 = FakeMintCustody::new(node_public_key(1), false, journal_root.clone(), mint_id);
        let node2 = FakeMintCustody::new(node_public_key(2), false, journal_root.clone(), mint_id);
        let node3 = FakeMintCustody::new(node_public_key(3), false, journal_root, mint_id);
        let (issuer, authorization_identity, pool, epoch, authorization) = selection_policy();
        let configured = vec![
            configured_provider(1, 0x31, 0xd1, &node1),
            configured_provider(2, 0x32, 0xd2, &node2),
            configured_provider(3, 0x33, 0xd3, &node3),
        ];
        let wrong_issuer = CustodyEpochIssuerKeyV1::new(
            SigningKey::from_bytes(&[0x75; 32])
                .verifying_key()
                .to_bytes(),
        )
        .unwrap();
        assert!(resolve_runtime_mint_selected_nodes(
            wrong_issuer,
            authorization_identity,
            &pool,
            &epoch,
            &authorization,
            NOW,
            &configured,
        )
        .is_err());
        assert!(resolve_runtime_mint_selected_nodes(
            issuer,
            CustodyCommitteeAuthorizationIdentityV1::new(digest(0xf1), 1).unwrap(),
            &pool,
            &epoch,
            &authorization,
            NOW,
            &configured,
        )
        .is_err());
        assert_eq!(node1.request_count(), 0);
        assert_eq!(node2.request_count(), 0);
        assert_eq!(node3.request_count(), 0);
    }

    // AUDIT-REPRO J1 (red tests, no fix).
    mod audit_j1_mint_retry;
}
