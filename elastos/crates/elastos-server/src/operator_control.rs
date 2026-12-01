use std::fs::OpenOptions;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result};
use futures_lite::future::Boxed;
use iroh::protocol::{AcceptError, ProtocolHandler};
use iroh::{Endpoint, Watcher};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tokio::io::BufReader;
use tokio::sync::Mutex;

use crate::carrier::decode_ticket_endpoints;
use crate::crypto::{
    domain_separated_sign, verify_release_envelope, verify_release_envelope_against_dids,
};
use crate::local_http::LoopbackHttpBaseUrl;
use crate::sources::{load_trusted_sources, TrustedSource};
use crate::{
    browser_app_hosts::load_browser_app_hosted_endpoint,
    notifications::sync_room_notifications,
    room_service::{
        approve_next_request, approve_request, deny_next_request, deny_request, load_summary,
        local_runtime_access, room_slug, ApprovalOutcome, DenyOutcome, RoomSummary,
    },
};

pub const OPERATOR_ALPN: &[u8] = b"elastos/operator/1";
pub const OPERATOR_ACTION_STATUS_READ: &str = "status.read";
pub const OPERATOR_ACTION_UPDATE_CHECK: &str = "update.check";
pub const OPERATOR_ACTION_UPDATE_APPLY: &str = "update.apply";
pub const OPERATOR_ACTION_ROOM_READ: &str = "room.read";
pub const OPERATOR_ACTION_ROOM_APPROVE: &str = "room.approve";
pub const OPERATOR_ACTION_ROOM_DENY: &str = "room.deny";
pub const OPERATOR_ACTION_ROOM_OPEN: &str = "room.open";
/// Lets a Carrier peer place content replicas on this node. It is a
/// storage permission for the peer, not a remote operator command.
pub const OPERATOR_ACTION_CONTENT_REPLICA: &str = "content.replica";
/// Answered only to the pool owner a custody node was set up to trust, never
/// through an allow list.
pub const OPERATOR_ACTION_CUSTODY_NODE_CARD_READ: &str =
    crate::custody_surface::OPERATOR_ACTION_NODE_CARD_READ;
/// A custody node's refusal when it holds no card to give.
pub(crate) const CUSTODY_NODE_HAS_NO_CARD: &str = "this node has no custody card";

/// Provider target name for the content plane (kubo). A peer that declares
/// its capabilities and omits this one does not store content.
pub const OPERATOR_PROVIDES_IPFS: &str = "ipfs";

const OPERATOR_CONFIG_SCHEMA: &str = "elastos.operator-control/v1";
const OPERATOR_REQUEST_DOMAIN: &str = "elastos.operator.request.v1";
const OPERATOR_RESPONSE_DOMAIN: &str = "elastos.operator.response.v1";
const OPERATOR_AUDIT_FILE: &str = "operator-control-audit.jsonl";
const OPERATOR_REQUEST_LOG_FILE: &str = "operator-control-requests.jsonl";
/// The audit only grows; a reader of recent activity reads this much of its end.
const OPERATOR_AUDIT_TAIL_BYTES: u64 = 256 * 1024;
const OPERATOR_CONNECT_TIMEOUT_SECS: u64 = 10;
const OPERATOR_UPDATE_CHECK_TIMEOUT: Duration = Duration::from_secs(15);
const OPERATOR_UPDATE_CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_UPDATE_METADATA_BYTES: usize = 256 * 1024;
/// A signed operator request is an action, a request id and small arguments.
/// It is read before the signature is checked, so it stays small and quick.
const OPERATOR_REQUEST_MAX_BYTES: u64 = 64 * 1024;
const OPERATOR_REQUEST_WAIT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 10 });
/// The largest answer carries update metadata, escaped and signed.
const OPERATOR_RESPONSE_MAX_BYTES: u64 = 4 * MAX_UPDATE_METADATA_BYTES as u64;
/// `update.apply` answers after the install finishes.
const OPERATOR_RESPONSE_WAIT: Duration = Duration::from_secs(60 * 60);
const OPERATOR_TS_SKEW_SECS: u64 = 5 * 60;
/// A card answer is small: the dial gets the connect timeout, the answer as
/// long again.
const CUSTODY_NODE_CARD_WAIT: Duration = Duration::from_secs(2 * OPERATOR_CONNECT_TIMEOUT_SECS);
/// An answered connection closes in milliseconds; an unanswered dial drains
/// for about 3 s (three probe timeouts at QUIC's initial RTT). Callers with a
/// wait never spend it on a close, so the bound only stops a hung one.
const OPERATOR_ENDPOINT_CLOSE_WAIT: Duration = Duration::from_secs(4);
const REQUEST_STATE_RESERVED: &str = "reserved";
const REQUEST_STATE_COMPLETED: &str = "completed";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OperatorControlConfig {
    pub schema: String,
    #[serde(default)]
    pub peers: Vec<OperatorPeer>,
}

impl OperatorControlConfig {
    pub fn empty() -> Self {
        Self {
            schema: OPERATOR_CONFIG_SCHEMA.to_string(),
            peers: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OperatorPeer {
    pub did: String,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub connect_ticket: String,
    #[serde(default)]
    pub allow: Vec<String>,
    /// Provider target names this peer actually hosts, spelled the way the
    /// provider host reports them (`custody`, `ipfs`, `availability`,
    /// `chain`, `content`). Empty means "not declared": callers must treat
    /// that as unknown, never as "hosts nothing", so records written before
    /// this field existed keep their previous behaviour.
    #[serde(default)]
    pub provides: Vec<String>,
    /// The peer's kubo node, when it runs one. Carried here so peering can be
    /// arranged by libp2p identity rather than inferred from the Carrier DID,
    /// which is a different key space.
    #[serde(default)]
    pub ipfs_peer: Option<OperatorPeerIpfs>,
}

impl OperatorPeer {
    /// Whether this peer may be asked to hold a content replica.
    ///
    /// A custody node's only role is key-share custody and release: it has no
    /// content plane worth pinning to, and conscripting it as a replica makes
    /// key custody a failure point for content availability. So a peer that
    /// declares its capabilities and does not list the content target is not
    /// a storage candidate.
    ///
    /// An empty `provides` means the record predates capability declaration,
    /// not that the peer stores nothing. Those peers stay eligible on purpose:
    /// every deployment registered before this field existed must keep
    /// behaving exactly as it did.
    pub fn hosts_content_storage(&self) -> bool {
        self.provides.is_empty()
            || self
                .provides
                .iter()
                .any(|target| target == OPERATOR_PROVIDES_IPFS)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq, Eq)]
pub struct OperatorPeerIpfs {
    /// kubo libp2p PeerID (`12D3Koo…` / `Qm…`, base58btc).
    pub id: String,
    /// Dialable swarm multiaddrs. May be empty: peering by ID alone is valid
    /// and is all a node behind a Docker bridge can honestly advertise.
    #[serde(default)]
    pub addrs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OperatorSourceStatus {
    pub name: String,
    pub installed_version: String,
    pub channel: String,
    #[serde(default)]
    pub gateway: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OperatorNodeStatus {
    pub did: String,
    pub runtime_running: bool,
    #[serde(default)]
    pub runtime_kind: Option<String>,
    #[serde(default)]
    pub runtime_version: Option<String>,
    #[serde(default)]
    pub api_url: Option<String>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub source: Option<OperatorSourceStatus>,
    #[serde(default)]
    pub peer_count: Option<usize>,
    #[serde(default)]
    pub node_id: Option<String>,
    #[serde(default)]
    pub connect_ticket: Option<String>,
    #[serde(default)]
    pub running_capsules: Vec<String>,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum UpdateVersionStatus {
    #[default]
    Current,
    Available,
    InstalledNewer,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OperatorUpdateCheck {
    pub source_name: String,
    pub channel: String,
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    #[serde(default)]
    pub version_status: UpdateVersionStatus,
    pub discovery: String,
    #[serde(default)]
    pub head_cid: Option<String>,
    #[serde(default)]
    pub release_cid: Option<String>,
    #[serde(default)]
    pub publisher_did: String,
    #[serde(default)]
    pub changes: Vec<String>,
}

/// The operation signals this owner on completion or cancellation. Its separate
/// task retains the close future until the short-lived endpoint has drained.
struct OperatorCarrierDrain {
    signal: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<Result<()>>>,
}

impl OperatorCarrierDrain {
    fn new(close: impl std::future::Future<Output = ()> + Send + 'static) -> Self {
        Self::with_result(async move {
            close.await;
            Ok(())
        })
    }

    fn with_result(close: impl std::future::Future<Output = Result<()>> + Send + 'static) -> Self {
        let (signal, shutdown) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(async move {
            let _ = shutdown.await;
            close.await
        });
        Self {
            signal: Some(signal),
            task: Some(task),
        }
    }

    async fn finish(mut self) -> Result<()> {
        self.signal.take();
        self.task
            .take()
            .expect("Carrier drain task remains owned")
            .await
            .context("drain temporary operator Carrier client")?
    }
}

struct OperatorCarrierSession {
    client: Arc<crate::carrier::CarrierClient>,
    drain: OperatorCarrierDrain,
}

impl OperatorCarrierSession {
    fn new(client: crate::carrier::CarrierClient) -> Self {
        let client = Arc::new(client);
        let closing = client.clone();
        let drain = OperatorCarrierDrain::new(async move { closing.close().await });
        Self { client, drain }
    }

    fn for_update_check(client: crate::carrier::CarrierClient) -> Self {
        let client = Arc::new(client);
        let closing = client.clone();
        let drain = OperatorCarrierDrain::with_result(async move {
            closing
                .close_update_check(OPERATOR_UPDATE_CLOSE_TIMEOUT)
                .await
        });
        Self { client, drain }
    }

    async fn finish(self) -> Result<()> {
        self.drain.finish().await
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OperatorUpdateApply {
    pub source_name: String,
    pub channel: String,
    pub previous_version: String,
    pub installed_version: String,
    pub changed: bool,
    pub runtime_running: bool,
    #[serde(default)]
    pub runtime_version: Option<String>,
    pub restart_required: bool,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct OperatorRoomOpen {
    pub bind_addr: String,
    #[serde(default)]
    pub open_urls: Vec<String>,
    #[serde(default)]
    pub room_urls: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct OperatorRoomApproveArgs {
    #[serde(default)]
    request_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct OperatorRoomDenyArgs {
    #[serde(default)]
    request_id: Option<String>,
    #[serde(default)]
    reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OperatorRoomOpenArgs {
    addr: String,
}

impl Default for OperatorRoomOpenArgs {
    fn default() -> Self {
        Self {
            addr: "0.0.0.0:8090".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SignedEnvelope<T> {
    payload: T,
    signature: String,
    signer_did: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OperatorRequestPayload {
    version: u8,
    request_id: String,
    requester_did: String,
    target_did: String,
    ts: u64,
    action: String,
    #[serde(default)]
    args: serde_json::Value,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct OperatorResponsePayload {
    version: u8,
    request_id: String,
    accepted: bool,
    target_did: String,
    ts: u64,
    #[serde(default)]
    result: serde_json::Value,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AuditEntry {
    ts: u64,
    request_id: String,
    requester_did: String,
    action: String,
    accepted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RequestLogEntry {
    ts: u64,
    request_id: String,
    requester_did: String,
    action: String,
    state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    accepted: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct AttachResponse {
    token: String,
}

#[derive(Debug, Clone, Deserialize)]
struct CapsulesResponse {
    capsules: Vec<CapsuleInfo>,
}

#[derive(Debug, Clone, Deserialize)]
struct CapsuleInfo {
    name: String,
}

#[derive(Debug, Clone, Deserialize)]
struct SupervisorStartGatewayOutput {
    status: String,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct PeerProviderEnvelope {
    data: serde_json::Value,
}

/// A remote node's signed answer: its result, or its own refusal reason.
#[derive(Debug)]
pub(crate) enum OperatorAnswer {
    Accepted(serde_json::Value),
    Refused(String),
}

#[derive(Debug, Clone)]
pub struct OperatorRuntimeContext {
    pub data_dir: PathBuf,
    pub local_did: String,
    pub endpoint: Endpoint,
    pub peers: Arc<Mutex<Vec<String>>>,
    pub request_serial: Arc<Mutex<()>>,
}

#[derive(Debug, Clone)]
pub struct OperatorHandler {
    ctx: OperatorRuntimeContext,
}

impl OperatorHandler {
    pub fn new(ctx: OperatorRuntimeContext) -> Self {
        Self { ctx }
    }
}

#[allow(refining_impl_trait)]
impl ProtocolHandler for OperatorHandler {
    fn accept(
        &self,
        conn: iroh::endpoint::Connection,
    ) -> Boxed<std::result::Result<(), AcceptError>> {
        let ctx = self.ctx.clone();
        Box::pin(async move {
            handle_operator_connection(conn, ctx)
                .await
                .map_err(|e| AcceptError::from(std::io::Error::other(e.to_string())))
        })
    }
}

pub fn operator_control_path(data_dir: &Path) -> PathBuf {
    data_dir.join("operator-control.json")
}

pub fn supported_actions() -> &'static [&'static str] {
    &[
        OPERATOR_ACTION_STATUS_READ,
        OPERATOR_ACTION_UPDATE_CHECK,
        OPERATOR_ACTION_UPDATE_APPLY,
        OPERATOR_ACTION_ROOM_READ,
        OPERATOR_ACTION_ROOM_APPROVE,
        OPERATOR_ACTION_ROOM_DENY,
        OPERATOR_ACTION_ROOM_OPEN,
        OPERATOR_ACTION_CONTENT_REPLICA,
        OPERATOR_ACTION_CUSTODY_NODE_CARD_READ,
    ]
}

pub fn load_operator_control(data_dir: &Path) -> Result<OperatorControlConfig> {
    let path = operator_control_path(data_dir);
    if !path.exists() {
        return Ok(OperatorControlConfig::empty());
    }

    let data = std::fs::read_to_string(path)?;
    let mut config: OperatorControlConfig = serde_json::from_str(&data)?;
    if config.schema.is_empty() {
        config.schema = OPERATOR_CONFIG_SCHEMA.to_string();
    }
    for peer in &mut config.peers {
        peer.allow = normalize_actions(&peer.allow)?;
        peer.provides = normalize_provides(&peer.provides)?;
        if let Some(ipfs_peer) = peer.ipfs_peer.as_mut() {
            *ipfs_peer = normalize_ipfs_peer(ipfs_peer)?;
        }
    }
    config.peers.sort_by(|a, b| a.did.cmp(&b.did));
    Ok(config)
}

pub fn save_operator_control(data_dir: &Path, config: &OperatorControlConfig) -> Result<()> {
    std::fs::create_dir_all(data_dir)?;
    let path = operator_control_path(data_dir);
    let data = serde_json::to_vec_pretty(config)?;
    std::fs::write(&path, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}

/// The actions an operator peer's allow list can grant.
pub fn grantable_actions() -> Vec<&'static str> {
    supported_actions()
        .iter()
        .copied()
        .filter(|action| *action != OPERATOR_ACTION_CUSTODY_NODE_CARD_READ)
        .collect()
}

pub fn upsert_peer(data_dir: &Path, mut peer: OperatorPeer) -> Result<OperatorPeer> {
    validate_peer_did(&peer.did)?;
    peer.allow = normalize_actions(&peer.allow)?;
    // Refused only here: a stored config that names it still loads, and the
    // grant is ignored when a request is authorised.
    if peer
        .allow
        .iter()
        .any(|action| action == OPERATOR_ACTION_CUSTODY_NODE_CARD_READ)
    {
        anyhow::bail!(
            "{OPERATOR_ACTION_CUSTODY_NODE_CARD_READ} is answered only to the node's pool owner and cannot be granted"
        );
    }
    peer.provides = normalize_provides(&peer.provides)?;
    if let Some(ipfs_peer) = peer.ipfs_peer.as_mut() {
        *ipfs_peer = normalize_ipfs_peer(ipfs_peer)?;
    }

    let mut config = load_operator_control(data_dir)?;
    if let Some(existing) = config.peers.iter_mut().find(|entry| entry.did == peer.did) {
        if !peer.label.is_empty() {
            existing.label = peer.label.clone();
        }
        if !peer.connect_ticket.is_empty() {
            existing.connect_ticket = peer.connect_ticket.clone();
        }
        if !peer.allow.is_empty() {
            existing.allow = peer.allow.clone();
        }
        // Same "omitted means unchanged" rule the other fields follow, so a
        // re-add that only refreshes the ticket cannot silently erase the
        // capability declaration this peer was registered with.
        if !peer.provides.is_empty() {
            existing.provides = peer.provides.clone();
        }
        if let Some(mut ipfs_peer) = peer.ipfs_peer.clone() {
            // A node card names the kubo id only; addresses the operator
            // registered for that same node stay, so peering can dial it.
            // If that node's kubo later moves port, the kept address only
            // costs a failed dial beside the ones discovery finds; the
            // operator replaces it by re-adding the peer with new addresses.
            if ipfs_peer.addrs.is_empty() {
                if let Some(known) = existing
                    .ipfs_peer
                    .as_ref()
                    .filter(|known| known.id == ipfs_peer.id)
                {
                    ipfs_peer.addrs = known.addrs.clone();
                }
            }
            existing.ipfs_peer = Some(ipfs_peer);
        }
        peer = existing.clone();
    } else {
        config.peers.push(peer.clone());
    }

    config.peers.sort_by(|a, b| a.did.cmp(&b.did));
    save_operator_control(data_dir, &config)?;
    Ok(peer)
}

/// Adds `action` to `did`'s allow list and keeps every other field and
/// action, registering `did` when it is unknown. `upsert_peer` replaces a
/// given allow list, so the list sent is the kept one plus `action`.
pub(crate) fn grant_peer_action(data_dir: &Path, did: &str, action: &str) -> Result<()> {
    let mut allow = granted_peer_actions(data_dir, did).unwrap_or_default();
    if allow.iter().any(|granted| granted == action) {
        return Ok(());
    }
    allow.push(action.to_string());
    upsert_peer(
        data_dir,
        OperatorPeer {
            did: did.to_string(),
            allow,
            ..OperatorPeer::default()
        },
    )
    .map(drop)
}

/// Takes `action` from `did`'s allow list and keeps everything else.
pub(crate) fn revoke_peer_action(data_dir: &Path, did: &str, action: &str) -> Result<()> {
    validate_peer_did(did)?;
    let mut config = load_operator_control(data_dir)?;
    let Some(peer) = config.peers.iter_mut().find(|peer| peer.did == did) else {
        return Ok(());
    };
    let before = peer.allow.len();
    peer.allow.retain(|granted| granted != action);
    if peer.allow.len() != before {
        save_operator_control(data_dir, &config)?;
    }
    Ok(())
}

/// The actions the owner granted to `did` in the operator peer store, or
/// `None` when the peer is not registered (or the store cannot be read).
pub fn granted_peer_actions(data_dir: &Path, did: &str) -> Option<Vec<String>> {
    load_operator_control(data_dir)
        .ok()?
        .peers
        .into_iter()
        .find(|peer| peer.did == did)
        .map(|peer| peer.allow)
}

pub fn remove_peer(data_dir: &Path, did: &str) -> Result<Option<OperatorPeer>> {
    validate_peer_did(did)?;

    let mut config = load_operator_control(data_dir)?;
    let removed = config
        .peers
        .iter()
        .position(|entry| entry.did == did)
        .map(|index| config.peers.remove(index));
    save_operator_control(data_dir, &config)?;
    Ok(removed)
}

pub async fn gather_local_node_status(data_dir: &Path) -> Result<OperatorNodeStatus> {
    let (_signing_key, did) = elastos_identity::load_or_create_did(data_dir)?;
    let source = load_default_source_status(data_dir);
    let Some(coords) = read_runtime_coords(data_dir).await else {
        return Ok(OperatorNodeStatus {
            did,
            runtime_running: false,
            source,
            note: Some("No active local runtime".to_string()),
            ..OperatorNodeStatus::default()
        });
    };

    let client = build_http_client(3)?;
    let runtime_version = fetch_runtime_version(&client, &coords.api_url).await;
    let mut status = OperatorNodeStatus {
        did,
        runtime_running: true,
        runtime_kind: Some(coords.runtime_kind.clone()),
        runtime_version,
        api_url: Some(coords.api_url.clone()),
        pid: Some(coords.pid),
        source,
        ..OperatorNodeStatus::default()
    };

    let shell_token = match attach_shell_token(&client, &coords).await {
        Ok(token) => token,
        Err(err) => {
            status.note = Some(format!("attach failed: {}", err));
            return Ok(status);
        }
    };

    if let Ok(capsules) = list_runtime_capsules(&client, &coords.api_url, &shell_token).await {
        status.running_capsules = capsules;
    }
    if let Ok(peer_count) = fetch_peer_count(&client, &coords.api_url, &shell_token).await {
        status.peer_count = Some(peer_count);
    }
    if let Ok((ticket, node_id)) =
        fetch_ticket_and_node_id(&client, &coords.api_url, &shell_token).await
    {
        status.connect_ticket = Some(ticket);
        status.node_id = Some(node_id);
    }

    Ok(status)
}

pub async fn gather_local_update_check(data_dir: &Path) -> Result<OperatorUpdateCheck> {
    let source = load_default_trusted_source(data_dir)?;
    crate::update::installed_release_version(&source.installed_version)?;
    let client = tokio::time::timeout(
        Duration::from_secs(OPERATOR_CONNECT_TIMEOUT_SECS),
        crate::carrier::CarrierClient::connect_trusted_source(
            &source,
            OPERATOR_CONNECT_TIMEOUT_SECS,
        ),
    )
    .await
    .context(crate::update::UpdateSourceUnavailable)?
    .with_context(|| {
        format!(
            "Carrier connection to trusted source '{}' failed. Remote operator update check stays Carrier-only.",
            source.name
        )
    }).context(crate::update::UpdateSourceUnavailable)?;
    let session = OperatorCarrierSession::for_update_check(client);
    let result = tokio::time::timeout(
        OPERATOR_UPDATE_CHECK_TIMEOUT,
        gather_update_check_with_client(&session.client, &source),
    )
    .await
    .context(crate::update::UpdateSourceUnavailable)
    .and_then(|result| result);
    let drained = session.finish().await;
    result.and_then(|check| drained.map(|()| check))
}

async fn gather_update_check_with_client(
    client: &crate::carrier::CarrierClient,
    source: &TrustedSource,
) -> Result<OperatorUpdateCheck> {
    let primary_publisher =
        source.publisher_dids.first().cloned().ok_or_else(|| {
            anyhow::anyhow!("Trusted source '{}' has no publisher DID", source.name)
        })?;
    let discovered = crate::update::discover_carrier_release_head(client, source)
        .await
        .with_context(|| {
            format!(
                "Carrier release discovery for trusted source '{}' failed",
                source.name
            )
        })?;
    anyhow::ensure!(
        discovered.bytes.len() <= MAX_UPDATE_METADATA_BYTES,
        "signed release head is too large"
    );
    let head = verify_release_envelope(
        &discovered.bytes,
        "elastos.release.head.v1",
        &primary_publisher,
    )?;
    let release_cid = bounded_release_text(&head["payload"], "latest_release_cid", 128)?;
    cid::Cid::try_from(release_cid).context("signed release head CID is invalid")?;
    let release_bytes = client
        .fetch_content(release_cid, None)
        .await
        .context(crate::update::UpdateSourceUnavailable)?;
    verified_update_check(source, &discovered, &release_bytes)
}

fn verified_update_check(
    source: &TrustedSource,
    discovered: &crate::update::DiscoveredHead,
    release_bytes: &[u8],
) -> Result<OperatorUpdateCheck> {
    anyhow::ensure!(
        discovered.bytes.len() <= MAX_UPDATE_METADATA_BYTES
            && release_bytes.len() <= MAX_UPDATE_METADATA_BYTES,
        "signed update metadata is too large"
    );
    anyhow::ensure!(
        !source.name.is_empty()
            && source.name.len() <= 128
            && source.installed_version.len() <= 128
            && normalized_channel(source).len() <= 64,
        "trusted update source fields exceed their bounds"
    );
    let publisher_did = source
        .publisher_dids
        .first()
        .filter(|did| !did.is_empty() && did.len() <= 256)
        .context("trusted update source requires a publisher DID")?;
    let head =
        verify_release_envelope(&discovered.bytes, "elastos.release.head.v1", publisher_did)?;
    if let Some(cid) = &discovered.head_cid {
        anyhow::ensure!(cid.len() <= 128, "signed update head CID is too long");
        crate::update::verify_release_metadata_cid(cid, &discovered.bytes)?;
    }
    let head_payload = &head["payload"];
    if let Some(signer) = head_payload.get("signer_did") {
        anyhow::ensure!(
            signer.as_str() == Some(publisher_did.as_str()),
            "signed update head publisher differs from its trusted source"
        );
    }
    let release_cid = bounded_release_text(head_payload, "latest_release_cid", 128)?;
    crate::update::verify_release_metadata_cid(release_cid, release_bytes)?;
    let (release, _) = verify_release_envelope_against_dids(
        release_bytes,
        "elastos.release.v1",
        &source.publisher_dids,
    )?;
    crate::update::verify_release_binding(&head, release_bytes, &release)?;
    let latest_version = bounded_release_text(head_payload, "version", 128)?;
    let channel = bounded_release_text(head_payload, "channel", 64)?;
    crate::update::verify_source_channel(source, channel)?;
    let payload = &release["payload"];
    let origin = payload["source"]
        .as_object()
        .context("signed release requires source commit and tree")?;
    anyhow::ensure!(origin.len() == 2, "signed release source fields differ");
    for field in ["commit", "tree"] {
        let oid = bounded_release_text(&payload["source"], field, 40)?;
        anyhow::ensure!(
            oid.len() == 40
                && oid
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "signed release source {field} is invalid"
        );
    }
    if let Some(head_origin) = head_payload.get("source") {
        anyhow::ensure!(
            head_origin == &payload["source"],
            "signed update head and release source differ"
        );
    }
    let platform = &payload["platforms"][crate::update::detect_release_platform()];
    for artifact in ["binary", "components"] {
        let descriptor = &platform[artifact];
        let cid = cid::Cid::try_from(bounded_release_text(descriptor, "cid", 128)?)
            .with_context(|| format!("signed release {artifact} CID is invalid"))?;
        anyhow::ensure!(
            matches!(cid.codec(), 0x55 | 0x70)
                && cid.hash().code() == 0x12
                && cid.hash().digest().len() == 32,
            "signed release {artifact} CID is unsupported"
        );
        let hash = bounded_release_text(descriptor, "sha256", 64)?;
        anyhow::ensure!(
            hash.len() == 64
                && hash
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                && descriptor["size"].as_u64().is_some_and(|size| size > 0),
            "signed release {artifact} descriptor is invalid"
        );
        if cid.codec() == 0x55 {
            anyhow::ensure!(
                hex::encode(cid.hash().digest()) == hash,
                "signed release {artifact} raw CID differs from its SHA-256"
            );
        }
    }
    let changes = match payload.get("changes") {
        None => Vec::new(),
        Some(value) => {
            let entries = value
                .as_array()
                .context("signed release changes must be a string array")?;
            anyhow::ensure!(entries.len() <= 32, "signed release has too many changes");
            let mut total = 0usize;
            let mut changes = Vec::with_capacity(entries.len());
            for entry in entries {
                let change = entry
                    .as_str()
                    .context("signed release changes must be strings")?;
                total = total.saturating_add(change.len());
                anyhow::ensure!(
                    !change.trim().is_empty()
                        && change.len() <= 500
                        && total <= 8 * 1024
                        && !change.chars().any(char::is_control),
                    "signed release changes exceed their text bounds"
                );
                changes.push(change.to_owned());
            }
            changes
        }
    };
    let version_status =
        match crate::update::compare_release_versions(&source.installed_version, latest_version)? {
            std::cmp::Ordering::Greater => UpdateVersionStatus::Available,
            std::cmp::Ordering::Equal => UpdateVersionStatus::Current,
            std::cmp::Ordering::Less => UpdateVersionStatus::InstalledNewer,
        };
    Ok(OperatorUpdateCheck {
        source_name: source.name.clone(),
        channel: channel.to_owned(),
        current_version: source.installed_version.clone(),
        latest_version: latest_version.to_owned(),
        update_available: version_status == UpdateVersionStatus::Available,
        version_status,
        discovery: "Carrier".to_string(),
        head_cid: discovered.head_cid.clone(),
        release_cid: Some(release_cid.to_owned()),
        publisher_did: publisher_did.clone(),
        changes,
    })
}

fn bounded_release_text<'a>(
    value: &'a serde_json::Value,
    field: &str,
    max_bytes: usize,
) -> Result<&'a str> {
    value[field]
        .as_str()
        .filter(|text| {
            !text.is_empty() && text.len() <= max_bytes && !text.chars().any(char::is_control)
        })
        .with_context(|| format!("signed release {field} is invalid"))
}

pub async fn apply_local_update(data_dir: &Path) -> Result<OperatorUpdateApply> {
    let source = load_default_trusted_source(data_dir)?;
    crate::update::installed_release_version(&source.installed_version)?;
    let source_name = source.name.clone();
    let channel = normalized_channel(&source);
    let previous_version = source.installed_version.clone();

    let session = OperatorCarrierSession::new(
        crate::carrier::CarrierClient::connect_trusted_source(
            &source,
            OPERATOR_CONNECT_TIMEOUT_SECS,
        )
        .await
        .with_context(|| {
            format!(
                "Carrier connection to trusted source '{}' failed. Remote operator apply stays Carrier-only.",
                source.name
            )
        })?,
    );

    let carrier_for_fetch = session.client.clone();
    let fetch_fn: crate::update::FetchFn = Box::new(move |cid| {
        let client = carrier_for_fetch.clone();
        Box::pin(async move { client.fetch_content(&cid, None).await })
    });

    let carrier_for_discovery = session.client.clone();
    // One attempt on the session's connection; a retry needs a new connection.
    let try_p2p: crate::update::TryP2pFn = Box::new(move |source, _publisher_did| {
        let client = carrier_for_discovery.clone();
        Box::pin(async move {
            tokio::time::timeout(
                crate::update::DISCOVERY_ATTEMPT_TIMEOUT,
                try_operator_p2p_discovery(&client, &source),
            )
            .await
            .unwrap_or(Ok(None))
        })
    });

    let result = crate::update::run_update_for_data_dir_in_context(
        data_dir,
        &fetch_fn,
        Some(&try_p2p),
        false,
        None,
        env!("ELASTOS_VERSION"),
        true,
        false,
        false,
        crate::setup::FirstPartyCarrierContext::Runtime,
    )
    .await;
    drop(fetch_fn);
    drop(try_p2p);
    let drained = session.finish().await;
    result.and(drained)?;

    let installed_source = load_default_trusted_source(data_dir)?;
    let installed_version = installed_source.installed_version.clone();
    let runtime_status = gather_local_node_status(data_dir).await.ok();
    let runtime_running = runtime_status
        .as_ref()
        .map(|status| status.runtime_running)
        .unwrap_or(false);
    let runtime_version = runtime_status.and_then(|status| status.runtime_version);
    let restart_required =
        runtime_running && runtime_version.as_deref() != Some(installed_version.as_str());
    let changed = installed_version != previous_version;
    let note = if restart_required {
        Some("Update installed. Restart the remote runtime to activate the new binary.".to_string())
    } else if !changed {
        Some("Installed release was already current.".to_string())
    } else {
        None
    };

    Ok(OperatorUpdateApply {
        source_name,
        channel,
        previous_version,
        installed_version,
        changed,
        runtime_running,
        runtime_version,
        restart_required,
        note,
    })
}

pub async fn request_remote_status(
    data_dir: &Path,
    peer: &OperatorPeer,
) -> Result<OperatorNodeStatus> {
    request_remote_typed(data_dir, peer, OPERATOR_ACTION_STATUS_READ).await
}

pub async fn request_remote_update_check(
    data_dir: &Path,
    peer: &OperatorPeer,
) -> Result<OperatorUpdateCheck> {
    request_remote_typed(data_dir, peer, OPERATOR_ACTION_UPDATE_CHECK).await
}

pub async fn request_remote_update_apply(
    data_dir: &Path,
    peer: &OperatorPeer,
) -> Result<OperatorUpdateApply> {
    request_remote_typed(data_dir, peer, OPERATOR_ACTION_UPDATE_APPLY).await
}

pub async fn request_remote_room_read(data_dir: &Path, peer: &OperatorPeer) -> Result<RoomSummary> {
    request_remote_typed(data_dir, peer, OPERATOR_ACTION_ROOM_READ).await
}

pub async fn request_remote_room_approve(
    data_dir: &Path,
    peer: &OperatorPeer,
    request_id: Option<&str>,
) -> Result<Option<ApprovalOutcome>> {
    request_remote_typed_with_args(
        data_dir,
        peer,
        OPERATOR_ACTION_ROOM_APPROVE,
        serde_json::json!({ "request_id": request_id }),
    )
    .await
}

pub async fn request_remote_room_deny(
    data_dir: &Path,
    peer: &OperatorPeer,
    request_id: Option<&str>,
    reason: &str,
) -> Result<Option<DenyOutcome>> {
    request_remote_typed_with_args(
        data_dir,
        peer,
        OPERATOR_ACTION_ROOM_DENY,
        serde_json::json!({
            "request_id": request_id,
            "reason": reason,
        }),
    )
    .await
}

pub async fn request_remote_room_open(
    data_dir: &Path,
    peer: &OperatorPeer,
    addr: &str,
) -> Result<OperatorRoomOpen> {
    request_remote_typed_with_args(
        data_dir,
        peer,
        OPERATOR_ACTION_ROOM_OPEN,
        serde_json::json!({ "addr": addr }),
    )
    .await
}

fn validate_action(action: &str) -> Result<()> {
    if supported_actions().contains(&action) {
        Ok(())
    } else {
        anyhow::bail!(
            "unsupported operator action '{}'. Supported actions: {}",
            action,
            grantable_actions().join(", ")
        );
    }
}

fn normalize_actions(actions: &[String]) -> Result<Vec<String>> {
    let mut normalized = Vec::new();
    for action in actions {
        let trimmed = action.trim();
        if trimmed.is_empty() {
            continue;
        }
        validate_action(trimmed)?;
        if !normalized.iter().any(|entry| entry == trimmed) {
            normalized.push(trimmed.to_string());
        }
    }
    normalized.sort();
    Ok(normalized)
}

/// Provider target names are an open set (the provider host owns the
/// vocabulary), so this only enforces that every entry is a real name: a
/// blank entry would silently widen or narrow a capability check depending on
/// how the reader treats it, which is exactly the ambiguity to reject.
fn normalize_provides(provides: &[String]) -> Result<Vec<String>> {
    let mut normalized: Vec<String> = Vec::new();
    for target in provides {
        let trimmed = target.trim();
        if trimmed.is_empty() {
            anyhow::bail!("operator peer 'provides' entries must not be empty or whitespace");
        }
        if !normalized.iter().any(|entry| entry == trimmed) {
            normalized.push(trimmed.to_string());
        }
    }
    normalized.sort();
    Ok(normalized)
}

/// A kubo PeerID is base58btc, so anything outside `[A-Za-z0-9]` is either a
/// typo or a multiaddr pasted into the wrong flag. Reject it here rather than
/// write it to disk and let a peering call fail far from the mistake.
pub(crate) fn normalize_ipfs_peer(ipfs_peer: &OperatorPeerIpfs) -> Result<OperatorPeerIpfs> {
    let id = ipfs_peer.id.trim();
    if id.is_empty() {
        anyhow::bail!("operator peer 'ipfs_peer.id' must not be empty");
    }
    if !id.chars().all(|ch| ch.is_ascii_alphanumeric()) {
        anyhow::bail!(
            "invalid kubo peer id '{}': expected a base58btc PeerID (alphanumeric only)",
            id
        );
    }

    let mut addrs: Vec<String> = Vec::new();
    for addr in &ipfs_peer.addrs {
        let trimmed = addr.trim();
        if trimmed.is_empty() {
            anyhow::bail!("operator peer 'ipfs_peer.addrs' entries must not be empty");
        }
        if !addrs.iter().any(|entry| entry == trimmed) {
            addrs.push(trimmed.to_string());
        }
    }

    Ok(OperatorPeerIpfs {
        id: id.to_string(),
        addrs,
    })
}

fn validate_peer_did(did: &str) -> Result<()> {
    crate::crypto::decode_did_key(did)
        .map(|_| ())
        .with_context(|| format!("invalid peer DID '{}'", did))
}

fn action_allowed(peer: &OperatorPeer, action: &str) -> bool {
    peer.allow.iter().any(|entry| entry == action)
}

fn is_mutating_action(action: &str) -> bool {
    matches!(
        action,
        OPERATOR_ACTION_UPDATE_APPLY
            | OPERATOR_ACTION_ROOM_APPROVE
            | OPERATOR_ACTION_ROOM_DENY
            | OPERATOR_ACTION_ROOM_OPEN
    )
}

fn build_http_client(timeout_secs: u64) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(timeout_secs))
        .build()
        .map_err(Into::into)
}

async fn read_runtime_coords(data_dir: &Path) -> Option<crate::runtime_control::RuntimeCoords> {
    crate::runtime_control::read_attachable_runtime_coords(
        data_dir,
        crate::runtime_control::AttachableRuntimeKind::Operator,
    )
    .await
}

async fn read_runtime_coords_for_kind(
    data_dir: &Path,
    runtime_kind: crate::runtime_control::AttachableRuntimeKind,
) -> Option<crate::runtime_control::RuntimeCoords> {
    crate::runtime_control::read_attachable_runtime_coords(data_dir, runtime_kind).await
}

async fn attach_shell_token(
    client: &reqwest::Client,
    coords: &crate::runtime_control::RuntimeCoords,
) -> Result<String> {
    let api_base = LoopbackHttpBaseUrl::parse(&coords.api_url)?;
    let response = client
        .post(api_base.join("/api/auth/attach")?)
        .json(&serde_json::json!({
            "secret": coords.attach_secret,
            "scope": "shell",
        }))
        .send()
        .await?
        .error_for_status()?
        .json::<AttachResponse>()
        .await?;
    Ok(response.token)
}

/// Query only daemons whose coordinates belong to the selected Home.
pub(crate) async fn probe_local_custody_share(data_dir: &Path, node_key: &str) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .redirect(reqwest::redirect::Policy::none())
        .build()
    else {
        return false;
    };
    for path in [
        crate::runtime_control::gateway_runtime_coord_path(data_dir),
        data_dir.join("runtime-coords.json"),
        crate::runtime_control::home_runtime_coord_path(data_dir),
    ] {
        let Some(coords) = crate::runtime_control::read_private_runtime_coords(&path) else {
            continue;
        };
        let Ok(token) = attach_shell_token(&client, &coords).await else {
            continue;
        };
        let response = client
            .get(format!(
                "{}/api/custody/local-share/{node_key}",
                coords.api_url
            ))
            .bearer_auth(&token)
            .send()
            .await;
        let _ = client
            .post(format!("{}/api/auth/detach", coords.api_url))
            .bearer_auth(token)
            .send()
            .await;
        if response.is_ok_and(|r| r.status() == reqwest::StatusCode::NO_CONTENT) {
            return true;
        }
    }
    false
}

async fn fetch_runtime_version(client: &reqwest::Client, api_url: &str) -> Option<String> {
    client
        .get(format!("{}/api/health", api_url))
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .json::<serde_json::Value>()
        .await
        .ok()?
        .get("version")
        .and_then(|value| value.as_str())
        .map(|value| value.to_string())
}

async fn list_runtime_capsules(
    client: &reqwest::Client,
    api_url: &str,
    shell_token: &str,
) -> Result<Vec<String>> {
    let response = client
        .get(format!("{}/api/capsules", api_url))
        .header("Authorization", format!("Bearer {}", shell_token))
        .send()
        .await?
        .error_for_status()?
        .json::<CapsulesResponse>()
        .await?;
    let mut names: Vec<String> = response
        .capsules
        .into_iter()
        .map(|capsule| capsule.name)
        .collect();
    names.sort();
    Ok(names)
}

async fn call_peer_provider(
    client: &reqwest::Client,
    api_url: &str,
    shell_token: &str,
    op: &str,
) -> Result<serde_json::Value> {
    let response = client
        .post(format!("{}/api/provider/peer/{}", api_url, op))
        .header("Authorization", format!("Bearer {}", shell_token))
        .json(&serde_json::json!({}))
        .send()
        .await?
        .error_for_status()?
        .json::<PeerProviderEnvelope>()
        .await?;
    Ok(response.data)
}

async fn fetch_peer_count(
    client: &reqwest::Client,
    api_url: &str,
    shell_token: &str,
) -> Result<usize> {
    let data = call_peer_provider(client, api_url, shell_token, "list_peers").await?;
    Ok(data
        .get("peers")
        .and_then(|value| value.as_array())
        .map(|peers| peers.len())
        .unwrap_or(0))
}

async fn fetch_ticket_and_node_id(
    client: &reqwest::Client,
    api_url: &str,
    shell_token: &str,
) -> Result<(String, String)> {
    let data = call_peer_provider(client, api_url, shell_token, "get_ticket").await?;
    let ticket = data
        .get("ticket")
        .and_then(|value| value.as_str())
        .map(|value| value.to_string())
        .ok_or_else(|| anyhow::anyhow!("ticket response missing ticket"))?;
    let node_id = data
        .get("node_id")
        .and_then(|value| value.as_str())
        .map(|value| value.to_string())
        .ok_or_else(|| anyhow::anyhow!("ticket response missing node_id"))?;
    Ok((crate::carrier::export_connect_ticket(&ticket)?, node_id))
}

pub(crate) async fn fetch_local_carrier_bootstrap(
    data_dir: &Path,
    runtime_kind: crate::runtime_control::AttachableRuntimeKind,
) -> Result<(String, String)> {
    let coords = read_runtime_coords_for_kind(data_dir, runtime_kind)
        .await
        .ok_or_else(|| {
            let message = match runtime_kind {
                crate::runtime_control::AttachableRuntimeKind::Operator => {
                    crate::runtime_control::OPERATOR_RUNTIME_REQUIRED_MESSAGE
                }
                crate::runtime_control::AttachableRuntimeKind::Gateway => {
                    "This command requires a running gateway in the explicit data root."
                }
            };
            anyhow::anyhow!(message)
        })?;
    let client = build_http_client(5)
        .map_err(|_| anyhow::anyhow!("failed to create local Runtime operator client"))?;
    let shell_token = attach_shell_token(&client, &coords)
        .await
        .map_err(|_| anyhow::anyhow!("failed to attach to the local Runtime"))?;
    fetch_ticket_and_node_id(&client, &coords.api_url, &shell_token)
        .await
        .map_err(|_| anyhow::anyhow!("local Carrier Provider get_ticket failed"))
}

fn load_default_trusted_source(data_dir: &Path) -> Result<TrustedSource> {
    let sources = load_trusted_sources(data_dir)?;
    sources.default_source().cloned().ok_or_else(|| {
        anyhow::anyhow!("No trusted source configured. Run `elastos source add ...` first.")
    })
}

fn load_default_source_status(data_dir: &Path) -> Option<OperatorSourceStatus> {
    let sources = load_trusted_sources(data_dir).ok()?;
    let source = sources.default_source()?;
    Some(OperatorSourceStatus {
        name: source.name.clone(),
        installed_version: source.installed_version.clone(),
        channel: normalized_channel(source),
        gateway: source.gateways.first().cloned(),
    })
}

fn normalized_channel(source: &TrustedSource) -> String {
    if source.channel.trim().is_empty() {
        "stable".to_string()
    } else {
        source.channel.trim().to_string()
    }
}

async fn try_operator_p2p_discovery(
    client: &crate::carrier::CarrierClient,
    source: &TrustedSource,
) -> Result<Option<crate::update::DiscoveredHead>> {
    crate::update::discover_carrier_release_head(client, source)
        .await
        .map(Some)
}

fn now_ts() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn within_ts_skew(ts: u64) -> bool {
    let now = now_ts();
    ts <= now.saturating_add(OPERATOR_TS_SKEW_SECS)
        && ts.saturating_add(OPERATOR_TS_SKEW_SECS) >= now
}

fn random_request_id() -> String {
    let mut bytes = [0u8; 16];
    getrandom::getrandom(&mut bytes).expect("OS entropy unavailable for request id");
    hex::encode(bytes)
}

fn sign_envelope<T: Serialize + Clone>(
    signing_key: &ed25519_dalek::SigningKey,
    domain: &str,
    payload: &T,
) -> Result<SignedEnvelope<T>> {
    let canonical = serde_json::to_string(&serde_json::to_value(payload)?)?;
    let (signature, signer_did) = domain_separated_sign(signing_key, domain, canonical.as_bytes());
    Ok(SignedEnvelope {
        payload: payload.clone(),
        signature,
        signer_did,
    })
}

fn verify_request_envelope(
    envelope_bytes: &[u8],
    expected_requesters: &[String],
) -> Result<OperatorRequestPayload> {
    // Operator requests require a configured peer before envelope verification.
    if expected_requesters.is_empty() {
        anyhow::bail!("requester DID is not configured for operator control");
    }
    let (value, signer_did) = verify_release_envelope_against_dids(
        envelope_bytes,
        OPERATOR_REQUEST_DOMAIN,
        expected_requesters,
    )?;
    let envelope: SignedEnvelope<OperatorRequestPayload> = serde_json::from_value(value)?;
    if envelope.signer_did != signer_did || envelope.payload.requester_did != signer_did {
        anyhow::bail!("request signer DID does not match requester DID");
    }
    if envelope.payload.version != 1 {
        anyhow::bail!(
            "unsupported operator request version {}",
            envelope.payload.version
        );
    }
    Ok(envelope.payload)
}

fn verify_response_envelope(
    envelope_bytes: &[u8],
    expected_target_did: &str,
) -> Result<OperatorResponsePayload> {
    let (value, signer_did) = verify_release_envelope_against_dids(
        envelope_bytes,
        OPERATOR_RESPONSE_DOMAIN,
        &[expected_target_did.to_string()],
    )?;
    let envelope: SignedEnvelope<OperatorResponsePayload> = serde_json::from_value(value)?;
    if envelope.signer_did != signer_did || envelope.payload.target_did != signer_did {
        anyhow::bail!("response signer DID does not match target DID");
    }
    if envelope.payload.version != 1 {
        anyhow::bail!(
            "unsupported operator response version {}",
            envelope.payload.version
        );
    }
    if !within_ts_skew(envelope.payload.ts) {
        anyhow::bail!("operator response timestamp is outside the allowed skew window");
    }
    Ok(envelope.payload)
}

async fn request_remote_typed<T: DeserializeOwned>(
    data_dir: &Path,
    peer: &OperatorPeer,
    action: &str,
) -> Result<T> {
    request_remote_typed_with_args(data_dir, peer, action, serde_json::Value::Null).await
}

/// Ask a custody node for its card. An error means the node was not reached
/// or its answer did not verify; a refusal is the node's own.
pub(crate) async fn request_remote_custody_node_card(
    data_dir: &Path,
    peer: &OperatorPeer,
) -> Result<OperatorAnswer> {
    request_remote_custody_node_card_within(
        data_dir,
        peer,
        OPERATOR_CONNECT_TIMEOUT_SECS,
        CUSTODY_NODE_CARD_WAIT,
    )
    .await
}

/// The card request with the caller's connect timeout and overall wait, for
/// callers that must not stall on a stopped node.
pub(crate) async fn request_remote_custody_node_card_within(
    data_dir: &Path,
    peer: &OperatorPeer,
    connect_timeout_secs: u64,
    wait: Duration,
) -> Result<OperatorAnswer> {
    let (client, response) = tokio::time::timeout(wait, async {
        let client = OperatorClient::connect(peer, connect_timeout_secs).await?;
        let response = client
            .exchange(
                data_dir,
                peer,
                OPERATOR_ACTION_CUSTODY_NODE_CARD_READ,
                serde_json::Value::Null,
            )
            .await;
        anyhow::Ok((client, response))
    })
    .await
    .map_err(|_| anyhow::anyhow!("custody node card request timed out"))??;
    // The answer is in hand: the endpoint closes in the background, outside
    // the caller's wait. These callers run in the long-lived gateway.
    drop(client);
    let response = response?;
    Ok(if response.accepted {
        OperatorAnswer::Accepted(response.result)
    } else {
        OperatorAnswer::Refused(
            response
                .error
                .unwrap_or_else(|| "operator request was denied".to_string()),
        )
    })
}

async fn request_remote_typed_with_args<T: DeserializeOwned>(
    data_dir: &Path,
    peer: &OperatorPeer,
    action: &str,
    args: serde_json::Value,
) -> Result<T> {
    let response = exchange_remote_request(data_dir, peer, action, args).await?;
    if !response.accepted {
        anyhow::bail!(
            "{}",
            response
                .error
                .unwrap_or_else(|| "operator request was denied".to_string())
        );
    }

    serde_json::from_value(response.result)
        .map_err(|err| anyhow::anyhow!("invalid operator response payload: {}", err))
}

/// One request with no caller wait around it. The close is awaited, so a
/// command that exits right after still closes its endpoint.
async fn exchange_remote_request(
    data_dir: &Path,
    peer: &OperatorPeer,
    action: &str,
    args: serde_json::Value,
) -> Result<OperatorResponsePayload> {
    validate_action(action)?;
    let client = OperatorClient::connect(peer, OPERATOR_CONNECT_TIMEOUT_SECS).await?;
    let response = client.exchange(data_dir, peer, action, args).await;
    client.close().await;
    response
}

async fn handle_operator_connection(
    conn: iroh::endpoint::Connection,
    ctx: OperatorRuntimeContext,
) -> Result<()> {
    let peer = conn.remote_id();
    loop {
        let (mut send, recv) = match conn.accept_bi().await {
            Ok(streams) => streams,
            Err(_) => break,
        };
        let stream_ctx = ctx.clone();
        tokio::spawn(async move {
            if let Err(err) = handle_operator_stream(&mut send, recv, &stream_ctx, peer).await {
                tracing::debug!("operator control stream error: {:#}", err);
            }
        });
    }
    Ok(())
}

async fn handle_operator_stream(
    send: &mut iroh::endpoint::SendStream,
    recv: iroh::endpoint::RecvStream,
    ctx: &OperatorRuntimeContext,
    peer: iroh::EndpointId,
) -> Result<()> {
    let line = crate::carrier::read_peer_line(
        &mut BufReader::new(recv),
        OPERATOR_REQUEST_MAX_BYTES,
        OPERATOR_REQUEST_WAIT,
    )
    .await?;

    let request_meta = extract_request_meta(line.as_bytes());
    let request_id = request_meta
        .as_ref()
        .map(|meta| meta.request_id.clone())
        .unwrap_or_default();
    let requester_did = request_meta
        .as_ref()
        .map(|meta| meta.requester_did.clone())
        .unwrap_or_default();
    let action = request_meta
        .as_ref()
        .map(|meta| meta.action.clone())
        .unwrap_or_default();

    let _request_guard = ctx.request_serial.lock().await;

    let config =
        load_operator_control(&ctx.data_dir).unwrap_or_else(|_| OperatorControlConfig::empty());
    let expected_requesters: Vec<String> =
        config.peers.iter().map(|peer| peer.did.clone()).collect();
    // A card request claiming the owner is checked against the owner alone.
    // Anything else, a failed owner claim included, meets the peer set exactly
    // as before, so no refusal or audit entry tells a stranger who the owner is.
    // Plan B T2.2: each root answers its own owner; the requester is an owner
    // when some root trusts it.
    let custody_owner = (action == OPERATOR_ACTION_CUSTODY_NODE_CARD_READ)
        .then(|| custody_root_of_owner(&ctx.data_dir, &requester_did))
        .flatten()
        .map(|_| requester_did.clone());
    let owner_request = custody_owner.as_ref().and_then(|owner| {
        verify_request_envelope(line.trim().as_bytes(), std::slice::from_ref(owner)).ok()
    });
    let verified = match owner_request {
        Some(request) => Ok(request),
        None => verify_request_envelope(line.trim().as_bytes(), &expected_requesters),
    };

    let authenticated = verified.is_ok();
    let response = match verified {
        Ok(request) => {
            build_operator_response(ctx, &config, custody_owner.as_deref(), request).await
        }
        Err(err) => {
            tracing::debug!("operator control request from {peer} did not verify");
            OperatorResponsePayload {
                version: 1,
                request_id,
                accepted: false,
                target_did: ctx.local_did.clone(),
                ts: now_ts(),
                result: serde_json::Value::Null,
                error: Some(err.to_string()),
            }
        }
    };

    // Requests whose envelope verified are audited, accepted or denied; the
    // audit file is also the replay record for read-only actions.
    if authenticated {
        append_audit_entry(
            &ctx.data_dir,
            AuditEntry {
                ts: response.ts,
                request_id: response.request_id.clone(),
                requester_did,
                action,
                accepted: response.accepted,
                error: response.error.clone(),
            },
        );
    }

    let (signing_key, _did) = elastos_identity::load_or_create_did(&ctx.data_dir)?;
    let envelope = sign_envelope(&signing_key, OPERATOR_RESPONSE_DOMAIN, &response)?;
    send_json_line(send, &envelope).await
}

/// Plan B T2.2: the custody root that answers its card to `owner`, the DID
/// of the Runtime issuer that root trusts (a Home's issuer is its DID key).
/// Each root's owner comes from that root alone. An owner a later pool key
/// of which this Home also serves is answered by the first such root.
pub(crate) fn custody_root_of_owner(data_dir: &Path, owner: &str) -> Option<String> {
    crate::custody_consent::custody_root_trusts(data_dir)
        .inspect_err(|error| tracing::debug!(error = %format!("{error:#}"), "custody roots are unreadable"))
        .ok()?
        .into_iter()
        .find(|(_, trust)| {
            matches!(trust, crate::custody_consent::RootTrust::Trusts(trusted) if trusted == owner)
        })
        .map(|(root, _)| root)
}

async fn build_operator_response(
    ctx: &OperatorRuntimeContext,
    config: &OperatorControlConfig,
    custody_owner: Option<&str>,
    request: OperatorRequestPayload,
) -> OperatorResponsePayload {
    let peer = config
        .peers
        .iter()
        .find(|entry| entry.did == request.requester_did);
    let is_custody_owner = request.action == OPERATOR_ACTION_CUSTODY_NODE_CARD_READ
        && custody_owner == Some(request.requester_did.as_str());
    if peer.is_none() && !is_custody_owner {
        return denied_response(
            &ctx.local_did,
            request.request_id,
            "requester DID is not configured for operator control",
        );
    }

    if request.target_did != ctx.local_did {
        return denied_response(
            &ctx.local_did,
            request.request_id,
            "operator request target DID does not match this runtime",
        );
    }
    if !within_ts_skew(request.ts) {
        return denied_response(
            &ctx.local_did,
            request.request_id,
            "operator request timestamp is outside the allowed skew window",
        );
    }
    // The card goes to the trusted owner alone; an allow list cannot grant it.
    let allowed = if request.action == OPERATOR_ACTION_CUSTODY_NODE_CARD_READ {
        is_custody_owner
    } else {
        peer.is_some_and(|peer| action_allowed(peer, &request.action))
    };
    if !allowed {
        return denied_response(
            &ctx.local_did,
            request.request_id,
            &format!(
                "requester DID {} is not allowed to perform {}",
                request.requester_did, request.action
            ),
        );
    }
    if is_mutating_action(&request.action) {
        if request_log_contains_request_id(
            &ctx.data_dir,
            &request.requester_did,
            &request.request_id,
        ) {
            return denied_response(
                &ctx.local_did,
                request.request_id,
                "operator request replay detected",
            );
        }
        if let Err(err) = reserve_request_id(&ctx.data_dir, &request) {
            return error_response(&ctx.local_did, request.request_id, err);
        }
    } else if audit_contains_request_id(&ctx.data_dir, &request.requester_did, &request.request_id)
    {
        return denied_response(
            &ctx.local_did,
            request.request_id,
            "operator request replay detected",
        );
    }

    let request_id = request.request_id.clone();
    let response = match request.action.as_str() {
        OPERATOR_ACTION_STATUS_READ => match gather_local_node_status(&ctx.data_dir).await {
            Ok(mut status) => {
                status
                    .node_id
                    .get_or_insert_with(|| ctx.endpoint.id().to_string());
                if status.peer_count.is_none() {
                    status.peer_count = Some(ctx.peers.lock().await.len());
                }
                if status.connect_ticket.is_none() {
                    status.connect_ticket = local_endpoint_ticket(&ctx.endpoint);
                }
                success_response(
                    &ctx.local_did,
                    request_id.clone(),
                    serde_json::to_value(status),
                )
            }
            Err(err) => error_response(&ctx.local_did, request_id.clone(), err),
        },
        OPERATOR_ACTION_UPDATE_CHECK => match gather_local_update_check(&ctx.data_dir).await {
            Ok(update) => success_response(
                &ctx.local_did,
                request_id.clone(),
                serde_json::to_value(update),
            ),
            Err(err) => error_response(&ctx.local_did, request_id.clone(), err),
        },
        OPERATOR_ACTION_UPDATE_APPLY => match apply_local_update(&ctx.data_dir).await {
            Ok(update) => success_response(
                &ctx.local_did,
                request_id.clone(),
                serde_json::to_value(update),
            ),
            Err(err) => error_response(&ctx.local_did, request_id.clone(), err),
        },
        OPERATOR_ACTION_ROOM_READ => match gather_local_room_summary(&ctx.data_dir, &ctx.local_did)
        {
            Ok(summary) => success_response(
                &ctx.local_did,
                request_id.clone(),
                serde_json::to_value(summary),
            ),
            Err(err) => error_response(&ctx.local_did, request_id.clone(), err),
        },
        OPERATOR_ACTION_ROOM_APPROVE => {
            match parse_operator_args::<OperatorRoomApproveArgs>(&request.args) {
                Ok(args) => {
                    match approve_local_room_request(&ctx.data_dir, args.request_id.as_deref())
                        .await
                    {
                        Ok(outcome) => success_response(
                            &ctx.local_did,
                            request_id.clone(),
                            serde_json::to_value(outcome),
                        ),
                        Err(err) => error_response(&ctx.local_did, request_id.clone(), err),
                    }
                }
                Err(err) => error_response(&ctx.local_did, request_id.clone(), err),
            }
        }
        OPERATOR_ACTION_ROOM_DENY => {
            match parse_operator_args::<OperatorRoomDenyArgs>(&request.args) {
                Ok(args) => match deny_local_room_request(
                    &ctx.data_dir,
                    args.request_id.as_deref(),
                    args.reason.as_deref(),
                )
                .await
                {
                    Ok(outcome) => success_response(
                        &ctx.local_did,
                        request_id.clone(),
                        serde_json::to_value(outcome),
                    ),
                    Err(err) => error_response(&ctx.local_did, request_id.clone(), err),
                },
                Err(err) => error_response(&ctx.local_did, request_id.clone(), err),
            }
        }
        OPERATOR_ACTION_ROOM_OPEN => {
            match parse_operator_args::<OperatorRoomOpenArgs>(&request.args) {
                Ok(args) => match start_local_room_gateway(&ctx.data_dir, &args.addr).await {
                    Ok(opened) => success_response(
                        &ctx.local_did,
                        request_id.clone(),
                        serde_json::to_value(opened),
                    ),
                    Err(err) => error_response(&ctx.local_did, request_id.clone(), err),
                },
                Err(err) => error_response(&ctx.local_did, request_id.clone(), err),
            }
        }
        OPERATOR_ACTION_CUSTODY_NODE_CARD_READ => {
            let root = custody_root_of_owner(&ctx.data_dir, &request.requester_did)
                .unwrap_or_else(|| custody_provider::CUSTODY_INACTIVE_ROOT_PATH.to_string());
            match crate::custody_node_card::local_node_card_answer(&ctx.data_dir, &root) {
                Ok(Some(answer)) => success_response(
                    &ctx.local_did,
                    request_id.clone(),
                    serde_json::to_value(answer),
                ),
                Ok(None) => {
                    denied_response(&ctx.local_did, request_id.clone(), CUSTODY_NODE_HAS_NO_CARD)
                }
                Err(err) => error_response(&ctx.local_did, request_id.clone(), err),
            }
        }
        _ => denied_response(&ctx.local_did, request_id, "unsupported operator action"),
    };

    if is_mutating_action(&request.action) {
        finalize_reserved_request(&ctx.data_dir, &request, &response);
    }
    response
}

fn parse_operator_args<T>(args: &serde_json::Value) -> Result<T>
where
    T: DeserializeOwned + Default,
{
    if args.is_null() {
        Ok(T::default())
    } else {
        serde_json::from_value(args.clone())
            .map_err(|err| anyhow::anyhow!("invalid operator action args: {}", err))
    }
}

fn room_capsule_installed(data_dir: &Path) -> bool {
    data_dir
        .join("capsules")
        .join(room_slug())
        .join("capsule.json")
        .exists()
}

fn gather_local_room_summary(data_dir: &Path, local_did: &str) -> Result<RoomSummary> {
    let mut summary = load_summary(data_dir)?;
    let access = local_runtime_access(data_dir, Some(local_did))?;
    let hosted = load_browser_app_hosted_endpoint(data_dir, room_slug())?;
    summary.local_runtime_did = Some(local_did.to_string());
    summary.local_runtime_role = access.member_role;
    summary.browser_access_allowed = access.browser_access_allowed;
    summary.browser_access_block_reason = access.block_reason;
    summary.canonical_hosted_guest_url = hosted.canonical_url;
    summary.ephemeral_hosted_guest_url = hosted.ephemeral_url;
    Ok(summary)
}

async fn approve_local_room_request(
    data_dir: &Path,
    request_id: Option<&str>,
) -> Result<Option<ApprovalOutcome>> {
    let outcome = match request_id {
        Some(request_id) => approve_request(data_dir, request_id)?,
        None => approve_next_request(data_dir)?,
    };
    let summary =
        gather_local_room_summary(data_dir, &elastos_identity::load_or_create_did(data_dir)?.1)?;
    sync_room_notifications(data_dir, &summary)?;
    Ok(outcome)
}

async fn deny_local_room_request(
    data_dir: &Path,
    request_id: Option<&str>,
    reason: Option<&str>,
) -> Result<Option<DenyOutcome>> {
    let reason = reason.unwrap_or("Denied from remote operator CLI");
    let outcome = match request_id {
        Some(request_id) => deny_request(data_dir, request_id, reason)?,
        None => deny_next_request(data_dir, reason)?,
    };
    let summary =
        gather_local_room_summary(data_dir, &elastos_identity::load_or_create_did(data_dir)?.1)?;
    sync_room_notifications(data_dir, &summary)?;
    Ok(outcome)
}

pub async fn start_local_room_gateway(data_dir: &Path, addr: &str) -> Result<OperatorRoomOpen> {
    if !room_capsule_installed(data_dir) {
        anyhow::bail!("Room browser capsule is not installed. Run `elastos setup` first.");
    }

    let coords = read_runtime_coords(data_dir).await.ok_or_else(|| {
        anyhow::anyhow!("no active local runtime. Start `elastos serve` on the target and retry.")
    })?;
    let client = build_http_client(10)?;
    let shell_token = attach_shell_token(&client, &coords).await?;
    let api_base = LoopbackHttpBaseUrl::parse(&coords.api_url)?;
    let response = client
        .post(api_base.join("/api/supervisor/start-gateway")?)
        .header("Authorization", format!("Bearer {}", shell_token))
        .json(&serde_json::json!({
            "addr": addr,
            "cache_dir": serde_json::Value::Null,
        }))
        .send()
        .await?;
    let status = response.status();
    let body = response.text().await?;
    if !status.is_success() {
        let message = body.trim();
        if message.is_empty() {
            anyhow::bail!("failed to start room gateway at {}", addr);
        }
        anyhow::bail!("{}", message);
    }
    let response: SupervisorStartGatewayOutput = serde_json::from_str(&body).map_err(|err| {
        anyhow::anyhow!(
            "invalid start-gateway response from {}: {} ({})",
            addr,
            err,
            body
        )
    })?;
    if response.status != "ok" {
        anyhow::bail!(
            "{}",
            response
                .error
                .unwrap_or_else(|| "failed to start room gateway".to_string())
        );
    }
    let bind_addr = response.path.unwrap_or_else(|| addr.to_string());
    let open_urls = crate::api::gateway::advertised_gateway_urls(&bind_addr);
    let room_urls = open_urls
        .iter()
        .map(|url| format!("{}apps/{}/", url, room_slug()))
        .collect();
    Ok(OperatorRoomOpen {
        bind_addr,
        open_urls,
        room_urls,
    })
}

fn success_response(
    local_did: &str,
    request_id: String,
    result: serde_json::Result<serde_json::Value>,
) -> OperatorResponsePayload {
    match result {
        Ok(value) => OperatorResponsePayload {
            version: 1,
            request_id,
            accepted: true,
            target_did: local_did.to_string(),
            ts: now_ts(),
            result: value,
            error: None,
        },
        Err(err) => error_response(local_did, request_id, err),
    }
}

fn denied_response(local_did: &str, request_id: String, message: &str) -> OperatorResponsePayload {
    OperatorResponsePayload {
        version: 1,
        request_id,
        accepted: false,
        target_did: local_did.to_string(),
        ts: now_ts(),
        result: serde_json::Value::Null,
        error: Some(message.to_string()),
    }
}

fn error_response(
    local_did: &str,
    request_id: String,
    err: impl std::fmt::Display,
) -> OperatorResponsePayload {
    OperatorResponsePayload {
        version: 1,
        request_id,
        accepted: false,
        target_did: local_did.to_string(),
        ts: now_ts(),
        result: serde_json::Value::Null,
        error: Some(err.to_string()),
    }
}

fn append_audit_entry(data_dir: &Path, entry: AuditEntry) {
    let path = data_dir.join(OPERATOR_AUDIT_FILE);
    let _ = append_jsonl_entry(&path, &entry);
}

fn append_request_log_entry(data_dir: &Path, entry: &RequestLogEntry) -> Result<()> {
    let path = data_dir.join(OPERATOR_REQUEST_LOG_FILE);
    append_jsonl_entry(&path, entry)
}

fn append_jsonl_entry<T: Serialize>(path: &Path, entry: &T) -> Result<()> {
    let Some(parent) = path.parent() else {
        anyhow::bail!("{} has no parent directory", path.display());
    };
    std::fs::create_dir_all(parent)?;

    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    }
    let line = serde_json::to_string(entry)?;
    writeln!(file, "{}", line)?;
    Ok(())
}

fn audit_contains_request_id(data_dir: &Path, requester_did: &str, request_id: &str) -> bool {
    if requester_did.is_empty() || request_id.is_empty() {
        return false;
    }

    let path = data_dir.join(OPERATOR_AUDIT_FILE);
    let Ok(data) = std::fs::read_to_string(path) else {
        return false;
    };

    data.lines().rev().any(|line| {
        serde_json::from_str::<AuditEntry>(line)
            .ok()
            .is_some_and(|entry| {
                entry.requester_did == requester_did && entry.request_id == request_id
            })
    })
}

/// When `requester_did` last had a request accepted, read from the newest
/// audit entries only. Nothing of any other entry leaves this function.
pub(crate) fn last_accepted_request_at(data_dir: &Path, requester_did: &str) -> Option<u64> {
    use std::io::{Read as _, Seek as _, SeekFrom};

    if requester_did.is_empty() {
        return None;
    }
    let mut file = std::fs::File::open(data_dir.join(OPERATOR_AUDIT_FILE)).ok()?;
    let start = file
        .metadata()
        .ok()?
        .len()
        .saturating_sub(OPERATOR_AUDIT_TAIL_BYTES);
    file.seek(SeekFrom::Start(start)).ok()?;
    let mut bytes = Vec::new();
    file.take(OPERATOR_AUDIT_TAIL_BYTES)
        .read_to_end(&mut bytes)
        .ok()?;
    let tail = String::from_utf8_lossy(&bytes);
    // A tail that starts mid-file starts mid-entry.
    let whole_lines = if start > 0 {
        tail.split_once('\n').map_or("", |(_, rest)| rest)
    } else {
        &tail
    };
    whole_lines.lines().rev().find_map(|line| {
        let entry = serde_json::from_str::<AuditEntry>(line).ok()?;
        (entry.accepted && entry.requester_did == requester_did).then_some(entry.ts)
    })
}

fn request_log_contains_request_id(data_dir: &Path, requester_did: &str, request_id: &str) -> bool {
    if requester_did.is_empty() || request_id.is_empty() {
        return false;
    }

    let path = data_dir.join(OPERATOR_REQUEST_LOG_FILE);
    let Ok(data) = std::fs::read_to_string(path) else {
        return false;
    };

    data.lines().rev().any(|line| {
        serde_json::from_str::<RequestLogEntry>(line)
            .ok()
            .is_some_and(|entry| {
                entry.requester_did == requester_did && entry.request_id == request_id
            })
    })
}

fn reserve_request_id(data_dir: &Path, request: &OperatorRequestPayload) -> Result<()> {
    append_request_log_entry(
        data_dir,
        &RequestLogEntry {
            ts: now_ts(),
            request_id: request.request_id.clone(),
            requester_did: request.requester_did.clone(),
            action: request.action.clone(),
            state: REQUEST_STATE_RESERVED.to_string(),
            accepted: None,
            error: None,
        },
    )
}

fn finalize_reserved_request(
    data_dir: &Path,
    request: &OperatorRequestPayload,
    response: &OperatorResponsePayload,
) {
    let _ = append_request_log_entry(
        data_dir,
        &RequestLogEntry {
            ts: now_ts(),
            request_id: request.request_id.clone(),
            requester_did: request.requester_did.clone(),
            action: request.action.clone(),
            state: REQUEST_STATE_COMPLETED.to_string(),
            accepted: Some(response.accepted),
            error: response.error.clone(),
        },
    );
}

fn local_endpoint_ticket(endpoint: &Endpoint) -> Option<String> {
    let mut watcher = endpoint.watch_addr();
    let addr = crate::carrier::shared_endpoint_addr(watcher.get());
    let ticket_json = serde_json::json!({
        "topic": null,
        "endpoints": [addr],
    });
    let ticket_bytes = serde_json::to_vec(&ticket_json).ok()?;
    let mut ticket = data_encoding::BASE32_NOPAD.encode(&ticket_bytes);
    ticket.make_ascii_lowercase();
    Some(ticket)
}

async fn send_json_line<T: Serialize>(
    send: &mut iroh::endpoint::SendStream,
    value: &T,
) -> Result<()> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    send.write_all(&bytes).await?;
    send.finish()?;
    Ok(())
}

fn extract_request_meta(envelope_bytes: &[u8]) -> Option<OperatorRequestPayload> {
    serde_json::from_slice::<serde_json::Value>(envelope_bytes)
        .ok()?
        .get("payload")
        .cloned()
        .and_then(|payload| serde_json::from_value(payload).ok())
}

struct OperatorClient {
    conn: iroh::endpoint::Connection,
    /// Closes the short-lived endpoint when the request ends, or in the
    /// background when the caller drops the request, as an expired wait does.
    endpoint_drain: OperatorCarrierDrain,
}

impl OperatorClient {
    async fn connect_endpoint_addr(addr: iroh::EndpointAddr, timeout_secs: u64) -> Result<Self> {
        let (endpoint, addr) = crate::carrier::bind_short_lived_carrier_dial(addr).await?;
        let endpoint_drain = operator_endpoint_drain(&endpoint, addr.id);

        let connected = match tokio::time::timeout(
            Duration::from_secs(timeout_secs),
            endpoint.connect(addr, OPERATOR_ALPN),
        )
        .await
        {
            Ok(conn) => conn.context("operator connect failed"),
            Err(_) => Err(anyhow::anyhow!("operator connection timed out")),
        };
        match connected {
            Ok(conn) => Ok(Self {
                conn,
                endpoint_drain,
            }),
            Err(error) => {
                // Closes in the background, so the next ticket endpoint is
                // tried at once.
                drop(endpoint_drain);
                Err(error)
            }
        }
    }

    async fn close(self) {
        finish_operator_endpoint(self.endpoint_drain).await;
    }

    async fn connect(peer: &OperatorPeer, timeout_secs: u64) -> Result<Self> {
        validate_peer_did(&peer.did)?;

        if !peer.connect_ticket.trim().is_empty() {
            let ticket_endpoints = decode_ticket_endpoints(&peer.connect_ticket);
            if ticket_endpoints.is_empty() {
                anyhow::bail!("operator peer '{}' has an invalid connect ticket", peer.did);
            }

            let mut ticket_errors = Vec::new();
            for endpoint in ticket_endpoints {
                match Self::connect_endpoint_addr(endpoint, timeout_secs).await {
                    Ok(client) => return Ok(client),
                    Err(err) => ticket_errors.push(err.to_string()),
                }
            }
            anyhow::bail!(
                "operator connection failed using the explicit ticket route: {}",
                ticket_errors.join(" | ")
            );
        }

        let public_key = public_key_from_did(&peer.did)?;
        let endpoint = iroh::EndpointAddr::from(public_key);
        Self::connect_endpoint_addr(endpoint, timeout_secs).await
    }

    /// Sign one request, send it and return the peer's verified answer to it.
    async fn exchange(
        &self,
        data_dir: &Path,
        peer: &OperatorPeer,
        action: &str,
        args: serde_json::Value,
    ) -> Result<OperatorResponsePayload> {
        let (signing_key, requester_did) = elastos_identity::load_or_create_did(data_dir)?;
        let request_payload = OperatorRequestPayload {
            version: 1,
            request_id: random_request_id(),
            requester_did,
            target_did: peer.did.clone(),
            ts: now_ts(),
            action: action.to_string(),
            args,
        };
        let request = sign_envelope(&signing_key, OPERATOR_REQUEST_DOMAIN, &request_payload)?;
        let response_bytes = self.send_request(&request).await?;
        let response = verify_response_envelope(&response_bytes, &peer.did)?;

        if response.request_id != request_payload.request_id {
            anyhow::bail!(
                "operator response request_id mismatch: expected {}, got {}",
                request_payload.request_id,
                response.request_id
            );
        }
        Ok(response)
    }

    async fn send_request<T: Serialize>(&self, value: &T) -> Result<Vec<u8>> {
        let (mut send, recv) = self.conn.open_bi().await?;
        let mut bytes = serde_json::to_vec(value)?;
        bytes.push(b'\n');
        send.write_all(&bytes).await?;
        send.finish()?;

        let line = crate::carrier::read_peer_line(
            &mut BufReader::new(recv),
            OPERATOR_RESPONSE_MAX_BYTES,
            OPERATOR_RESPONSE_WAIT,
        )
        .await?;
        if line.trim().is_empty() {
            anyhow::bail!("operator peer returned an empty response");
        }
        Ok(line.into_bytes())
    }
}

/// iroh logs an error for an endpoint dropped open. The close is bounded so
/// a hung one cannot hold its task.
fn operator_endpoint_drain(endpoint: &Endpoint, dialed: iroh::EndpointId) -> OperatorCarrierDrain {
    let closing = endpoint.clone();
    OperatorCarrierDrain::new(async move {
        let close = async {
            if close_stalls(&dialed) {
                tokio::time::sleep(2 * OPERATOR_ENDPOINT_CLOSE_WAIT).await;
            }
            closing.close().await;
        };
        if tokio::time::timeout(OPERATOR_ENDPOINT_CLOSE_WAIT, close)
            .await
            .is_err()
        {
            tracing::debug!("operator Carrier endpoint did not close in time");
        }
    })
}

/// A close as slow as a bad link makes it, for tests that dial these nodes.
#[cfg(test)]
fn close_stalls(dialed: &iroh::EndpointId) -> bool {
    tests::STALLED_CLOSE_NODES.lock().unwrap().contains(dialed)
}

#[cfg(not(test))]
fn close_stalls(_dialed: &iroh::EndpointId) -> bool {
    false
}

async fn finish_operator_endpoint(drain: OperatorCarrierDrain) {
    if let Err(error) = drain.finish().await {
        tracing::debug!(error = %format!("{error:#}"), "operator Carrier endpoint close failed");
    }
}

fn public_key_from_did(did: &str) -> Result<iroh::PublicKey> {
    let verifying_key = crate::crypto::decode_did_key(did)?;
    iroh::PublicKey::from_bytes(verifying_key.as_bytes())
        .map_err(|err| anyhow::anyhow!("invalid operator DID '{}': {}", did, err))
}

// Gateway journey tests use these existing signed heads and releases through
// the real System verifier, with only network delivery replaced.
#[cfg(test)]
pub(crate) fn signed_update_check_fixture(
    channel: &str,
    subscription: &str,
    installed: &str,
) -> (TrustedSource, Result<OperatorUpdateCheck>) {
    let (mut source, head, release) = tests::signed_check_fixture(
        |payload| payload["channel"] = serde_json::json!(channel),
        |payload| payload["channel"] = serde_json::json!(channel),
    );
    source.channel = subscription.into();
    source.installed_version = installed.into();
    let result = verified_update_check(&source, &head, &release);
    (source, result)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::carrier::start_carrier_node;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::IntoResponse;
    use axum::routing::post;
    use axum::{Json, Router};
    use elastos_runtime::signature::generate_keypair;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn operator_carrier_drain_finishes_once_before_returning() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let drain = OperatorCarrierDrain::new(async move {
            observed.fetch_add(1, Ordering::SeqCst);
        });
        drain.finish().await.unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn operator_carrier_drain_preserves_close_error() {
        let drain = OperatorCarrierDrain::with_result(async {
            Err(crate::update::UpdateSourceUnavailable.into())
        });
        assert!(drain
            .finish()
            .await
            .unwrap_err()
            .is::<crate::update::UpdateSourceUnavailable>());
    }

    #[tokio::test]
    async fn operator_update_check_close_wiring_uses_deadline() {
        use tokio::io::AsyncBufReadExt;
        let dir = tempfile::tempdir().unwrap();
        let server = Endpoint::builder(iroh::endpoint::presets::Minimal)
            .alpns(vec![b"elastos/carrier/1".to_vec()])
            .bind()
            .await
            .unwrap();
        let address = crate::carrier::tests::wait_for_direct_endpoint_addr(&server).await;
        let (mut source, _, _) = signed_check_fixture(|_| {}, |_| {});
        source.publisher_node_id = server.id().to_string();
        source.connect_ticket = crate::carrier::tests::encode_ticket_for(address);
        let mut sources = crate::sources::TrustedSourcesConfig::empty();
        sources.upsert_source(source);
        crate::sources::save_trusted_sources(dir.path(), &sources).unwrap();
        let peer = server.clone();
        let serving = tokio::spawn(async move {
            let connection = peer.accept().await.unwrap().await.unwrap();
            let (mut send, recv) = connection.accept_bi().await.unwrap();
            let mut request = String::new();
            BufReader::new(recv).read_line(&mut request).await.unwrap();
            assert_eq!(
                serde_json::from_str::<serde_json::Value>(&request).unwrap()["op"],
                "release_head"
            );
            send.write_all(b"{\"ok\":false}\n").await.unwrap();
            send.finish().unwrap();
            connection.closed().await;
        });
        let (started, starting) = tokio::sync::oneshot::channel();
        let (dropped, mut stopped) = tokio::sync::oneshot::channel::<()>();
        let (release_close, wait_close) = tokio::sync::oneshot::channel::<()>();
        let path = dir.path().to_path_buf();
        let mut check = tokio::spawn(async move {
            crate::carrier::with_test_client_close(
                async move {
                    let _lifetime = dropped;
                    let _ = started.send(());
                    let _ = wait_close.await;
                },
                gather_local_update_check(&path),
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(10), starting)
            .await
            .unwrap()
            .unwrap();
        tokio::time::pause();
        tokio::time::advance(OPERATOR_UPDATE_CLOSE_TIMEOUT).await;
        let completed = tokio::time::timeout(Duration::from_millis(1), &mut check).await;
        tokio::time::resume();
        if completed.is_err() {
            check.abort();
            let _ = check.await;
        }
        let result = completed
            .expect("real update check must use the bounded close")
            .unwrap();
        assert!(result.is_err(), "fixture has no signed release head");
        assert!(
            matches!(
                stopped.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            ),
            "timed-out close must stay running instead of aborting iroh endpoint shutdown"
        );
        let _ = release_close.send(());
        assert!(
            tokio::time::timeout(Duration::from_secs(1), stopped)
                .await
                .unwrap()
                .is_err(),
            "retained close task must finish and release its endpoint handle once unblocked"
        );
        server.close().await;
        tokio::time::timeout(Duration::from_secs(5), serving)
            .await
            .unwrap()
            .unwrap();
    }

    #[tokio::test]
    async fn operator_carrier_drain_runs_after_operation_refusal() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let (closed, finished) = tokio::sync::oneshot::channel();
        let result: Result<()> = async {
            let _drain = OperatorCarrierDrain::new(async move {
                observed.fetch_add(1, Ordering::SeqCst);
                let _ = closed.send(());
            });
            anyhow::bail!("fixture refusal")
        }
        .await;
        assert!(result.is_err());
        tokio::time::timeout(Duration::from_millis(500), finished)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn operator_carrier_drain_survives_operation_cancellation() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let (ready, waiting) = tokio::sync::oneshot::channel();
        let (closed, finished) = tokio::sync::oneshot::channel();
        let operation = tokio::spawn(async move {
            let _drain = OperatorCarrierDrain::new(async move {
                observed.fetch_add(1, Ordering::SeqCst);
                let _ = closed.send(());
            });
            let _ = ready.send(());
            std::future::pending::<()>().await;
        });
        waiting.await.unwrap();
        operation.abort();
        assert!(operation.await.unwrap_err().is_cancelled());
        tokio::time::timeout(Duration::from_millis(500), finished)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn operator_carrier_drain_survives_cancellation_during_close() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let calls = Arc::new(AtomicUsize::new(0));
        let observed = calls.clone();
        let (started, starting) = tokio::sync::oneshot::channel();
        let (release, paused) = tokio::sync::oneshot::channel();
        let (closed, finished) = tokio::sync::oneshot::channel();
        let operation = tokio::spawn(async move {
            let drain = OperatorCarrierDrain::new(async move {
                observed.fetch_add(1, Ordering::SeqCst);
                let _ = started.send(());
                let _ = paused.await;
                let _ = closed.send(());
            });
            drain.finish().await
        });
        starting.await.unwrap();
        operation.abort();
        assert!(operation.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_millis(500), finished)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 1);
    }

    pub(super) fn signed_check_fixture(
        change_release: impl FnOnce(&mut serde_json::Value),
        change_head: impl FnOnce(&mut serde_json::Value),
    ) -> (TrustedSource, crate::update::DiscoveredHead, Vec<u8>) {
        use sha2::Digest;
        let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        let publisher = crate::crypto::encode_signing_key_did(&key);
        let raw_cid = |bytes: &[u8]| {
            let digest = sha2::Sha256::digest(bytes);
            let hash = cid::multihash::Multihash::<64>::wrap(0x12, digest.as_slice()).unwrap();
            cid::Cid::new_v1(0x55, hash).to_string()
        };
        let envelope = |payload: &serde_json::Value, domain: &str| {
            let (signature, signer_did) =
                domain_separated_sign(&key, domain, &serde_json::to_vec(payload).unwrap());
            serde_json::to_vec(&serde_json::json!({
                "payload": payload, "signature": signature, "signer_did": signer_did
            }))
            .unwrap()
        };
        let descriptor = |bytes: &[u8]| {
            serde_json::json!({
                "cid": raw_cid(bytes), "sha256": hex::encode(sha2::Sha256::digest(bytes)),
                "size": bytes.len()
            })
        };
        let origin = serde_json::json!({"commit": "a".repeat(40), "tree": "b".repeat(40)});
        let mut release = serde_json::json!({
            "schema": "elastos.release/v1", "version": "0.7.2", "channel": "stable",
            "source": origin, "changes": ["Home can restart after a signed update."],
            "platforms": {(crate::update::detect_release_platform()): {
                "binary": descriptor(b"fixture-runtime"), "components": descriptor(b"{}")
            }}
        });
        change_release(&mut release);
        let release_bytes = envelope(&release, "elastos.release.v1");
        let release_cid = raw_cid(&release_bytes);
        let mut head = serde_json::json!({
            "schema": "elastos.release.head/v1", "version": "0.7.2", "channel": "stable",
            "source": origin, "signer_did": publisher, "latest_release_cid": release_cid,
            "release_sha256": hex::encode(sha2::Sha256::digest(&release_bytes))
        });
        change_head(&mut head);
        let head_bytes = envelope(&head, "elastos.release.head.v1");
        let source: TrustedSource = serde_json::from_value(serde_json::json!({
            "name": "fixture", "publisher_dids": [publisher], "channel": "stable",
            "installed_version": "0.7.1"
        }))
        .unwrap();
        (
            source,
            crate::update::DiscoveredHead {
                head_cid: Some(raw_cid(&head_bytes)),
                bytes: head_bytes,
            },
            release_bytes,
        )
    }

    #[test]
    fn signed_update_check_returns_exact_admitted_choice_and_changes() {
        let (source, head, release) = signed_check_fixture(|_| {}, |_| {});
        let check = verified_update_check(&source, &head, &release).unwrap();
        assert_eq!(check.source_name, source.name);
        assert_eq!(check.channel, "stable");
        assert_eq!(check.publisher_did, source.publisher_dids[0]);
        assert_eq!(check.current_version, "0.7.1");
        assert_eq!(check.latest_version, "0.7.2");
        assert!(check.update_available);
        assert_eq!(check.head_cid, head.head_cid);
        assert_eq!(
            check.release_cid.as_deref(),
            serde_json::from_slice::<serde_json::Value>(&head.bytes).unwrap()["payload"]
                ["latest_release_cid"]
                .as_str()
        );
        assert_eq!(
            check.changes,
            vec!["Home can restart after a signed update."]
        );
    }

    #[tokio::test]
    async fn operator_update_refuses_invalid_installed_version_before_connecting() {
        let dir = tempfile::tempdir().unwrap();
        let (mut source, _, _) = signed_check_fixture(|_| {}, |_| {});
        source.installed_version = "broken".into();
        let mut sources = crate::sources::TrustedSourcesConfig::empty();
        sources.upsert_source(source);
        crate::sources::save_trusted_sources(dir.path(), &sources).unwrap();
        let check = gather_local_update_check(dir.path()).await.unwrap_err();
        let apply = apply_local_update(dir.path()).await.unwrap_err();
        for error in [check, apply] {
            assert!(error.is::<crate::update::InvalidInstalledVersion>());
            assert!(error.to_string().contains("elastos update --force"));
        }
    }

    #[test]
    fn signed_update_check_refuses_invalid_installed_version_with_local_repair_hint() {
        let (mut source, head, release) = signed_check_fixture(|_| {}, |_| {});
        source.installed_version = "broken".into();
        let error = verified_update_check(&source, &head, &release).unwrap_err();
        assert!(error.is::<crate::update::InvalidInstalledVersion>());
        assert!(error.to_string().contains("elastos update --force"));
    }

    #[test]
    fn signed_update_check_accepts_missing_notes_and_current_version() {
        let (mut source, head, release) = signed_check_fixture(
            |release| {
                release.as_object_mut().unwrap().remove("changes");
            },
            |_| {},
        );
        source.installed_version = "0.7.2".into();
        let check = verified_update_check(&source, &head, &release).unwrap();
        assert!(!check.update_available);
        assert!(check.changes.is_empty());
        let legacy: OperatorUpdateCheck = serde_json::from_value(serde_json::json!({
            "source_name": "fixture", "channel": "stable", "current_version": "0.7.1",
            "latest_version": "0.7.1", "update_available": false, "discovery": "Carrier"
        }))
        .unwrap();
        assert!(legacy.publisher_did.is_empty() && legacy.changes.is_empty());
    }

    #[test]
    fn signed_update_check_reports_older_release_without_an_offer() {
        let (mut source, head, release) = signed_check_fixture(|_| {}, |_| {});
        source.installed_version = "0.8.0-rc.1".into();
        let check = verified_update_check(&source, &head, &release).unwrap();
        assert!(!check.update_available);
        assert_eq!(check.version_status, UpdateVersionStatus::InstalledNewer);
        assert_eq!(
            serde_json::to_value(&check).unwrap()["version_status"],
            "installed_newer"
        );
        assert_eq!(check.latest_version, "0.7.2");
        assert_eq!(check.head_cid, head.head_cid);
    }

    #[test]
    fn signed_update_check_refuses_unbound_or_mismatched_metadata() {
        for field in ["schema", "version", "channel", "release_sha256", "source"] {
            let (source, head, release) = signed_check_fixture(
                |_| {},
                |head| {
                    head[field] = if field == "source" {
                        serde_json::json!({"commit": "c".repeat(40), "tree": "b".repeat(40)})
                    } else {
                        serde_json::json!("invalid")
                    };
                },
            );
            assert!(
                verified_update_check(&source, &head, &release).is_err(),
                "{field}"
            );
        }
        let (source, head, mut release) = signed_check_fixture(|_| {}, |_| {});
        release.push(b' ');
        assert!(verified_update_check(&source, &head, &release).is_err());
        let mut source = source;
        source.channel = "jetson-test".into();
        assert!(verified_update_check(&source, &head, &release[..release.len() - 1]).is_err());
        source.channel = "canary".into();
        let release = &release[..release.len() - 1];
        let offered = verified_update_check(&source, &head, release).unwrap();
        assert_eq!(
            (offered.channel.as_str(), offered.update_available),
            ("stable", true)
        );
        // System never offers a canary Home an unsigned or wrong-signer stable head.
        let mut unsigned: serde_json::Value = serde_json::from_slice(&head.bytes).unwrap();
        unsigned.as_object_mut().unwrap().remove("signature");
        let unsigned = crate::update::DiscoveredHead {
            head_cid: None,
            bytes: serde_json::to_vec(&unsigned).unwrap(),
        };
        assert!(verified_update_check(&source, &unsigned, release).is_err());
        let mut canary = source.clone();
        canary.publisher_dids = vec![crate::crypto::encode_signing_key_did(
            &ed25519_dalek::SigningKey::from_bytes(&[8; 32]),
        )];
        assert!(verified_update_check(&canary, &head, release).is_err());
        source.channel = "stable".into();
        source.publisher_dids = vec![crate::crypto::encode_signing_key_did(
            &ed25519_dalek::SigningKey::from_bytes(&[8; 32]),
        )];
        assert!(verified_update_check(&source, &head, release).is_err());
    }

    #[test]
    fn signed_update_check_refuses_invalid_source_platform_or_change_fields() {
        for field in ["source", "platforms", "changes"] {
            let (source, head, release) = signed_check_fixture(
                |release| release[field] = serde_json::json!("invalid"),
                |_| {},
            );
            assert!(
                verified_update_check(&source, &head, &release).is_err(),
                "{field}"
            );
        }
        for value in [
            serde_json::json!(["x".repeat(501)]),
            serde_json::json!(["line\nbreak"]),
            serde_json::json!([1]),
            serde_json::json!([" "]),
            serde_json::json!(vec!["change"; 33]),
            serde_json::json!(vec!["x".repeat(500); 17]),
        ] {
            let (source, head, release) =
                signed_check_fixture(|release| release["changes"] = value, |_| {});
            assert!(verified_update_check(&source, &head, &release).is_err());
        }
        for field in ["cid", "sha256", "size"] {
            let (source, head, release) = signed_check_fixture(
                |release| {
                    release["platforms"][crate::update::detect_release_platform()]["binary"]
                        [field] = serde_json::json!("invalid");
                },
                |_| {},
            );
            assert!(
                verified_update_check(&source, &head, &release).is_err(),
                "{field}"
            );
        }
        let (source, head, release) = signed_check_fixture(
            |release| {
                release["platforms"][crate::update::detect_release_platform()]["binary"]
                    ["sha256"] = serde_json::json!("0".repeat(64));
            },
            |_| {},
        );
        assert!(verified_update_check(&source, &head, &release).is_err());
        assert!(
            verified_update_check(&source, &head, &vec![b' '; MAX_UPDATE_METADATA_BYTES + 1])
                .is_err()
        );
    }

    fn write_test_device_key(data_dir: &Path, key: &[u8; 32]) {
        let identity_dir = data_dir.join("identity");
        std::fs::create_dir_all(&identity_dir).unwrap();
        let path = identity_dir.join("device.key");
        std::fs::write(&path, key).unwrap();
        // The identity store refuses a device key that others can read, and
        // the operator handler loads it to sign every answer.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    async fn start_ticket_provider(
        status: StatusCode,
        body: serde_json::Value,
    ) -> (String, tokio::task::JoinHandle<()>) {
        let app = Router::new().route(
            "/api/provider/peer/get_ticket",
            post(move |headers: HeaderMap| {
                let body = body.clone();
                async move {
                    if headers
                        .get("authorization")
                        .and_then(|value| value.to_str().ok())
                        != Some("Bearer shell-test")
                    {
                        return StatusCode::FORBIDDEN.into_response();
                    }
                    (status, Json(body)).into_response()
                }
            }),
        );
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_url = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        (api_url, task)
    }

    #[tokio::test]
    async fn operator_client_rejects_peers_without_direct_routes() {
        let secret = iroh::SecretKey::from_bytes(&[91u8; 32]);
        for addr in [
            iroh::EndpointAddr::from(secret.public()),
            iroh::EndpointAddr::from(secret.public()).with_addrs([iroh::TransportAddr::Relay(
                "https://relay.example.invalid./".parse().unwrap(),
            )]),
        ] {
            let result = OperatorClient::connect_endpoint_addr(addr, 1).await;
            let error = result.err().expect("direct route is required");
            assert!(error.to_string().contains("no IP route"), "{error:#}");
        }
    }

    #[tokio::test]
    async fn ticket_provider_helper_requests_only_get_ticket_and_redacts_failure() {
        let node = iroh::SecretKey::from_bytes(&[217; 32]).public();
        let ticket = data_encoding::BASE32_NOPAD
            .encode(
                &serde_json::to_vec(&serde_json::json!({
                    "topic":null,"endpoints":[iroh::EndpointAddr::new(node)]
                }))
                .unwrap(),
            )
            .to_ascii_lowercase();
        let (api_url, task) = start_ticket_provider(
            StatusCode::OK,
            serde_json::json!({
                "data": {"ticket": ticket, "node_id": node.to_string()}
            }),
        )
        .await;
        let client = build_http_client(2).unwrap();
        assert_eq!(
            fetch_ticket_and_node_id(&client, &api_url, "shell-test")
                .await
                .unwrap(),
            (ticket, node.to_string())
        );
        task.abort();

        let (api_url, task) = start_ticket_provider(
            StatusCode::SERVICE_UNAVAILABLE,
            serde_json::json!({"error": "ticket-secret"}),
        )
        .await;
        let error = fetch_ticket_and_node_id(&client, &api_url, "shell-test")
            .await
            .unwrap_err();
        assert!(!format!("{error:#}").contains("ticket-secret"));
        task.abort();
    }

    #[test]
    fn normalize_actions_rejects_unknown_entries() {
        let err = normalize_actions(&["remote.shell".to_string()]).unwrap_err();
        assert!(err.to_string().contains("unsupported operator action"));
        // The card read is answered only to the pool owner, so it is not offered.
        assert!(err.to_string().contains(OPERATOR_ACTION_STATUS_READ));
        assert!(!err
            .to_string()
            .contains(OPERATOR_ACTION_CUSTODY_NODE_CARD_READ));
    }

    #[test]
    fn supported_actions_include_update_apply_and_content_replica() {
        assert!(supported_actions().contains(&OPERATOR_ACTION_UPDATE_APPLY));
        assert!(supported_actions().contains(&"content.replica"));
    }

    #[test]
    fn upsert_peer_merges_existing_route_and_allowlist() {
        let dir = tempfile::tempdir().unwrap();
        let (sk, _) = generate_keypair();
        let did = elastos_identity::encode_signing_key_did(&sk);

        upsert_peer(
            dir.path(),
            OperatorPeer {
                did: did.clone(),
                label: "jetson".to_string(),
                connect_ticket: "ticket-a".to_string(),
                allow: vec![OPERATOR_ACTION_STATUS_READ.to_string()],
                ..OperatorPeer::default()
            },
        )
        .unwrap();

        let updated = upsert_peer(
            dir.path(),
            OperatorPeer {
                did: did.clone(),
                label: String::new(),
                connect_ticket: String::new(),
                allow: vec![OPERATOR_ACTION_UPDATE_CHECK.to_string()],
                ..OperatorPeer::default()
            },
        )
        .unwrap();

        assert_eq!(updated.connect_ticket, "ticket-a");
        assert_eq!(
            updated.allow,
            vec![OPERATOR_ACTION_UPDATE_CHECK.to_string()]
        );
    }

    #[test]
    fn operator_peer_without_capability_fields_still_deserialises() {
        // Every operator-control.json written before `provides`/`ipfs_peer`
        // existed must keep loading unchanged.
        let peer: OperatorPeer = serde_json::from_str(
            r#"{"did":"did:key:z6Mkexample","label":"jetson","connect_ticket":"ticket-a","allow":[]}"#,
        )
        .unwrap();
        assert!(peer.provides.is_empty());
        assert!(peer.ipfs_peer.is_none());
        assert!(peer.hosts_content_storage());

        let round_tripped: OperatorPeer =
            serde_json::from_str(&serde_json::to_string(&peer).unwrap()).unwrap();
        assert_eq!(round_tripped.did, peer.did);
        assert_eq!(round_tripped.connect_ticket, peer.connect_ticket);
        assert!(round_tripped.provides.is_empty());
        assert!(round_tripped.ipfs_peer.is_none());
    }

    #[test]
    fn operator_peer_capability_fields_round_trip() {
        let peer = OperatorPeer {
            did: "did:key:z6Mkexample".to_string(),
            provides: vec!["custody".to_string(), "ipfs".to_string()],
            ipfs_peer: Some(OperatorPeerIpfs {
                id: "12D3KooWExample".to_string(),
                addrs: vec!["/ip4/10.0.0.2/tcp/4001".to_string()],
            }),
            ..OperatorPeer::default()
        };

        let round_tripped: OperatorPeer =
            serde_json::from_str(&serde_json::to_string(&peer).unwrap()).unwrap();
        assert_eq!(round_tripped.provides, peer.provides);
        assert_eq!(round_tripped.ipfs_peer, peer.ipfs_peer);
        assert!(round_tripped.hosts_content_storage());
    }

    #[test]
    fn hosts_content_storage_excludes_custody_only_peers() {
        let custody_only = OperatorPeer {
            provides: vec!["custody".to_string(), "chain".to_string()],
            ..OperatorPeer::default()
        };
        assert!(!custody_only.hosts_content_storage());

        let full_node = OperatorPeer {
            provides: vec![
                "custody".to_string(),
                "ipfs".to_string(),
                "availability".to_string(),
                "chain".to_string(),
            ],
            ..OperatorPeer::default()
        };
        assert!(full_node.hosts_content_storage());

        // Legacy record: capability unknown, stays eligible.
        assert!(OperatorPeer::default().hosts_content_storage());
    }

    #[test]
    fn upsert_peer_rejects_malformed_capability_fields() {
        let dir = tempfile::tempdir().unwrap();
        let (sk, _) = generate_keypair();
        let did = elastos_identity::encode_signing_key_did(&sk);

        let err = upsert_peer(
            dir.path(),
            OperatorPeer {
                did: did.clone(),
                ipfs_peer: Some(OperatorPeerIpfs {
                    id: "/ip4/10.0.0.2/tcp/4001".to_string(),
                    addrs: Vec::new(),
                }),
                ..OperatorPeer::default()
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("invalid kubo peer id"));

        let err = upsert_peer(
            dir.path(),
            OperatorPeer {
                did: did.clone(),
                provides: vec!["custody".to_string(), "   ".to_string()],
                ..OperatorPeer::default()
            },
        )
        .unwrap_err();
        assert!(err.to_string().contains("must not be empty"));

        // Neither rejected write may have landed on disk.
        assert!(load_operator_control(dir.path()).unwrap().peers.is_empty());
    }

    #[test]
    fn upsert_peer_keeps_capabilities_when_a_later_add_omits_them() {
        let dir = tempfile::tempdir().unwrap();
        let (sk, _) = generate_keypair();
        let did = elastos_identity::encode_signing_key_did(&sk);

        upsert_peer(
            dir.path(),
            OperatorPeer {
                did: did.clone(),
                provides: vec!["custody".to_string(), "chain".to_string()],
                ipfs_peer: Some(OperatorPeerIpfs {
                    id: "12D3KooWExample".to_string(),
                    addrs: Vec::new(),
                }),
                ..OperatorPeer::default()
            },
        )
        .unwrap();

        let updated = upsert_peer(
            dir.path(),
            OperatorPeer {
                did,
                connect_ticket: "ticket-b".to_string(),
                ..OperatorPeer::default()
            },
        )
        .unwrap();

        assert_eq!(updated.connect_ticket, "ticket-b");
        assert_eq!(updated.provides, vec!["chain", "custody"]);
        assert_eq!(
            updated.ipfs_peer.as_ref().map(|peer| peer.id.as_str()),
            Some("12D3KooWExample")
        );
        assert!(!updated.hosts_content_storage());
    }

    #[test]
    fn upsert_peer_keeps_known_ipfs_addrs_when_the_same_kubo_peer_comes_without_them() {
        let dir = tempfile::tempdir().unwrap();
        let (sk, _) = generate_keypair();
        let did = elastos_identity::encode_signing_key_did(&sk);
        let ipfs_peer = |id: &str, addrs: &[&str]| OperatorPeer {
            did: did.clone(),
            ipfs_peer: Some(OperatorPeerIpfs {
                id: id.to_string(),
                addrs: addrs.iter().map(|addr| addr.to_string()).collect(),
            }),
            ..OperatorPeer::default()
        };
        let addrs_of = |peer: OperatorPeer| peer.ipfs_peer.unwrap().addrs;

        upsert_peer(
            dir.path(),
            ipfs_peer("12D3KooWExample", &["/ip4/127.0.0.1/tcp/4011"]),
        )
        .unwrap();

        // A custody node card names the kubo id only; the address the
        // operator registered must still reach the peering list.
        let updated = upsert_peer(dir.path(), ipfs_peer("12D3KooWExample", &[])).unwrap();
        assert_eq!(addrs_of(updated), vec!["/ip4/127.0.0.1/tcp/4011"]);

        let updated = upsert_peer(
            dir.path(),
            ipfs_peer("12D3KooWExample", &["/ip4/127.0.0.1/tcp/4012"]),
        )
        .unwrap();
        assert_eq!(addrs_of(updated), vec!["/ip4/127.0.0.1/tcp/4012"]);

        // A new kubo identity is a new node: the old one's addresses go.
        let updated = upsert_peer(dir.path(), ipfs_peer("12D3KooWReplaced", &[])).unwrap();
        assert!(addrs_of(updated).is_empty());
    }

    #[test]
    fn remove_peer_deletes_existing_entry() {
        let dir = tempfile::tempdir().unwrap();
        let (sk, _) = generate_keypair();
        let did = elastos_identity::encode_signing_key_did(&sk);

        upsert_peer(
            dir.path(),
            OperatorPeer {
                did: did.clone(),
                label: "jetson".to_string(),
                connect_ticket: "ticket-a".to_string(),
                allow: vec![OPERATOR_ACTION_STATUS_READ.to_string()],
                ..OperatorPeer::default()
            },
        )
        .unwrap();

        let removed = remove_peer(dir.path(), &did).unwrap().unwrap();
        assert_eq!(removed.did, did);
        assert!(load_operator_control(dir.path()).unwrap().peers.is_empty());
    }

    #[test]
    fn signed_operator_response_round_trip_verifies_target_did() {
        let (sk, _) = generate_keypair();
        let target_did = elastos_identity::encode_signing_key_did(&sk);
        let payload = OperatorResponsePayload {
            version: 1,
            request_id: "req-1".to_string(),
            accepted: true,
            target_did: target_did.clone(),
            ts: now_ts(),
            result: serde_json::json!({"ok": true}),
            error: None,
        };

        let envelope = sign_envelope(&sk, OPERATOR_RESPONSE_DOMAIN, &payload).unwrap();
        let bytes = serde_json::to_vec(&envelope).unwrap();
        let verified = verify_response_envelope(&bytes, &target_did).unwrap();
        assert_eq!(verified.request_id, "req-1");
        assert!(verified.accepted);
    }

    #[test]
    fn audit_lookup_detects_duplicate_request_ids() {
        let dir = tempfile::tempdir().unwrap();
        append_audit_entry(
            dir.path(),
            AuditEntry {
                ts: now_ts(),
                request_id: "req-1".to_string(),
                requester_did: "did:key:z6Mkexample".to_string(),
                action: OPERATOR_ACTION_UPDATE_APPLY.to_string(),
                accepted: true,
                error: None,
            },
        );

        assert!(audit_contains_request_id(
            dir.path(),
            "did:key:z6Mkexample",
            "req-1"
        ));
        assert!(!audit_contains_request_id(
            dir.path(),
            "did:key:z6Mkexample",
            "req-2"
        ));
    }

    #[test]
    fn last_accepted_request_reads_only_the_audit_tail() {
        const OWNER: &str = "did:key:z6MkOwner";
        let dir = tempfile::tempdir().unwrap();
        let audit = |ts: u64, requester_did: &str, accepted: bool| {
            append_audit_entry(
                dir.path(),
                AuditEntry {
                    ts,
                    request_id: format!("req-{ts}"),
                    requester_did: requester_did.to_string(),
                    action: OPERATOR_ACTION_CUSTODY_NODE_CARD_READ.to_string(),
                    accepted,
                    error: (!accepted).then(|| "refused".to_string()),
                },
            )
        };
        assert_eq!(last_accepted_request_at(dir.path(), OWNER), None);
        audit(100, OWNER, true);
        audit(200, OWNER, false);
        audit(300, "did:key:z6MkStranger", true);
        assert_eq!(last_accepted_request_at(dir.path(), OWNER), Some(100));
        assert_eq!(last_accepted_request_at(dir.path(), ""), None);

        // Once later entries fill the tail, the owner's entry is out of reach.
        let mut ts = 400;
        while std::fs::metadata(dir.path().join(OPERATOR_AUDIT_FILE))
            .unwrap()
            .len()
            < OPERATOR_AUDIT_TAIL_BYTES + 1024
        {
            audit(ts, "did:key:z6MkStranger", true);
            ts += 1;
        }
        assert_eq!(last_accepted_request_at(dir.path(), OWNER), None);
        audit(ts, OWNER, true);
        assert_eq!(last_accepted_request_at(dir.path(), OWNER), Some(ts));
    }

    #[test]
    fn reserved_request_log_blocks_duplicate_mutating_request_ids() {
        let dir = tempfile::tempdir().unwrap();
        let request = OperatorRequestPayload {
            version: 1,
            request_id: "req-apply-1".to_string(),
            requester_did: "did:key:z6Mkexample".to_string(),
            target_did: "did:key:z6Mktarget".to_string(),
            ts: now_ts(),
            action: OPERATOR_ACTION_UPDATE_APPLY.to_string(),
            args: serde_json::Value::Null,
        };

        reserve_request_id(dir.path(), &request).unwrap();
        assert!(request_log_contains_request_id(
            dir.path(),
            &request.requester_did,
            &request.request_id
        ));

        finalize_reserved_request(
            dir.path(),
            &request,
            &OperatorResponsePayload {
                version: 1,
                request_id: request.request_id.clone(),
                accepted: true,
                target_did: request.target_did.clone(),
                ts: now_ts(),
                result: serde_json::json!({"ok": true}),
                error: None,
            },
        );

        let log_path = dir.path().join(OPERATOR_REQUEST_LOG_FILE);
        let data = std::fs::read_to_string(log_path).unwrap();
        assert!(data.contains(REQUEST_STATE_RESERVED));
        assert!(data.contains(REQUEST_STATE_COMPLETED));
    }

    /// Operator request admission requires an explicit configured peer.
    #[test]
    fn operator_request_admission_requires_a_configured_peer() {
        let dir = tempfile::tempdir().unwrap();
        let (sk, did) = elastos_identity::derive_did(&[16u8; 32]);
        let request = OperatorRequestPayload {
            version: 1,
            request_id: "req-self-signed-1".to_string(),
            requester_did: did.clone(),
            target_did: did.clone(),
            ts: now_ts(),
            action: OPERATOR_ACTION_STATUS_READ.to_string(),
            args: serde_json::Value::Null,
        };
        let signed = sign_envelope(&sk, OPERATOR_REQUEST_DOMAIN, &request).unwrap();
        let bytes = serde_json::to_vec(&signed).unwrap();
        for contents in [None, Some("{not json"), Some(r#"{"peers":[]}"#)] {
            if let Some(contents) = contents {
                std::fs::write(operator_control_path(dir.path()), contents).unwrap();
            }
            // As handle_operator_stream builds the list.
            let config = load_operator_control(dir.path())
                .unwrap_or_else(|_| OperatorControlConfig::empty());
            let expected: Vec<String> = config.peers.iter().map(|p| p.did.clone()).collect();
            let err = verify_request_envelope(&bytes, &expected)
                .expect_err("an unconfigured node must refuse a self-signed request");
            assert_eq!(
                err.to_string(),
                "requester DID is not configured for operator control"
            );
        }
    }

    #[test]
    fn operator_request_envelope_requires_a_trusted_signer_list() {
        let (sk, did) = elastos_identity::derive_did(&[16u8; 32]);
        let request = OperatorRequestPayload {
            version: 1,
            request_id: "request-trust-fixture".to_string(),
            requester_did: did.clone(),
            target_did: did,
            ts: now_ts(),
            action: OPERATOR_ACTION_STATUS_READ.to_string(),
            args: serde_json::Value::Null,
        };
        let signed = sign_envelope(&sk, OPERATOR_REQUEST_DOMAIN, &request).unwrap();
        let bytes = serde_json::to_vec(&signed).unwrap();
        let error = verify_release_envelope_against_dids(&bytes, OPERATOR_REQUEST_DOMAIN, &[])
            .expect_err("operator envelopes require a trusted signer list");
        assert_eq!(
            error.to_string(),
            "Signed envelope has no trusted signer DID"
        );
    }

    #[test]
    fn operator_request_admission_accepts_a_configured_peer() {
        let (sk, did) = elastos_identity::derive_did(&[16u8; 32]);
        let request = OperatorRequestPayload {
            version: 1,
            request_id: "request-peer-fixture".to_string(),
            requester_did: did.clone(),
            target_did: did.clone(),
            ts: now_ts(),
            action: OPERATOR_ACTION_STATUS_READ.to_string(),
            args: serde_json::Value::Null,
        };
        let signed = sign_envelope(&sk, OPERATOR_REQUEST_DOMAIN, &request).unwrap();
        let bytes = serde_json::to_vec(&signed).unwrap();
        let accepted = verify_request_envelope(&bytes, std::slice::from_ref(&did)).unwrap();
        assert_eq!(accepted.requester_did, did);
    }

    #[tokio::test]
    async fn operator_stream_drops_oversized_and_stalled_requests_before_auth() {
        let dir = tempfile::tempdir().unwrap();
        let key = [13u8; 32];
        write_test_device_key(dir.path(), &key);
        let (sk, did) = elastos_identity::derive_did(&key);
        let node = start_carrier_node(&sk, &did, dir.path().to_path_buf())
            .await
            .unwrap();
        let ticket = crate::carrier::local_carrier_connect_ticket(&node.endpoint);
        let addr = decode_ticket_endpoints(&ticket).remove(0);
        let client = OperatorClient::connect_endpoint_addr(addr, 10)
            .await
            .unwrap();

        // An endless line is cut at the cap: the handler answers nothing and
        // the stream closes long before the client stops writing.
        let (mut send, mut recv) = client.conn.open_bi().await.unwrap();
        let writer = tokio::spawn(async move {
            let chunk = vec![b'a'; 16 * 1024];
            for _ in 0..1024 {
                if send.write_all(&chunk).await.is_err() {
                    return;
                }
            }
            panic!("handler kept reading an oversized operator request");
        });
        let answer = tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(1024))
            .await
            .unwrap()
            .unwrap_or_default();
        assert!(answer.is_empty());
        let _ = tokio::time::timeout(Duration::from_secs(5), writer)
            .await
            .unwrap();

        // A stalled request is dropped after the request wait.
        let (mut send, mut recv) = client.conn.open_bi().await.unwrap();
        send.write_all(b"{\"payload\":").await.unwrap();
        let started = std::time::Instant::now();
        let answer = tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(1024))
            .await
            .unwrap()
            .unwrap_or_default();
        assert!(answer.is_empty());
        assert!(started.elapsed() >= OPERATOR_REQUEST_WAIT - Duration::from_millis(100));
        drop(send);
    }

    /// A custody node with a Carrier endpoint that trusts `owner` as its
    /// Runtime issuer, the way provisioning leaves it.
    pub(crate) struct CustodyTestNode {
        _dir: tempfile::TempDir,
        pub(crate) data_dir: PathBuf,
        pub(crate) device: ed25519_dalek::VerifyingKey,
        /// The route an owner dials: this node's DID and its ticket.
        pub(crate) peer: OperatorPeer,
        pub(crate) node: crate::carrier::CarrierNode,
    }

    #[cfg(unix)]
    pub(crate) async fn start_custody_test_node(
        seed: u8,
        owner: &ed25519_dalek::VerifyingKey,
    ) -> CustodyTestNode {
        use crate::protected_content_config::ensure_owner_only_dir;
        use crate::protected_content_config::tests::{owner_only_dir, safe_ancestor_tempdir};
        use std::os::unix::fs::PermissionsExt;

        // The issuer loader checks every ancestor, so stay under a safe root.
        let dir = safe_ancestor_tempdir();
        let data_dir = dir.path().join("data");
        owner_only_dir(&data_dir);
        write_test_device_key(&data_dir, &[seed; 32]);
        let root = crate::protected_content_runtime::inactive_custody_state_root(&data_dir);
        let custody_dir = root.parent().unwrap();
        for path in [custody_dir.parent().unwrap(), custody_dir, &root] {
            ensure_owner_only_dir(path, "test custody root").unwrap();
        }
        let issuer_path = root.join("trusted-runtime-issuer");
        std::fs::write(
            &issuer_path,
            format!("0x{}\n", hex::encode(owner.as_bytes())),
        )
        .unwrap();
        std::fs::set_permissions(&issuer_path, std::fs::Permissions::from_mode(0o600)).unwrap();

        let (sk, did) = elastos_identity::derive_did(&[seed; 32]);
        let node = start_carrier_node(&sk, &did, data_dir.clone())
            .await
            .unwrap();
        let peer = OperatorPeer {
            did,
            connect_ticket: local_endpoint_ticket(&node.endpoint).unwrap(),
            ..OperatorPeer::default()
        };
        CustodyTestNode {
            _dir: dir,
            data_dir,
            device: sk.verifying_key(),
            peer,
            node,
        }
    }

    /// Store `bytes` as the node's own descriptor, as provisioning does.
    pub(crate) fn write_custody_node_descriptor(data_dir: &Path, bytes: &[u8]) {
        crate::collaboration_config::create_owner_only_file(
            &crate::protected_content_config::custody_node_descriptor_path(data_dir),
            bytes,
            "test custody node details",
        )
        .unwrap();
    }

    /// A Home that only holds a device key, for signing requests.
    pub(crate) fn test_home(seed: u8) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        write_test_device_key(dir.path(), &[seed; 32]);
        let (_, did) = elastos_identity::derive_did(&[seed; 32]);
        (dir, did)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn custody_card_read_answers_only_the_trusted_owner() {
        use base64::Engine as _;
        use std::os::unix::fs::PermissionsExt;

        let (owner_home, owner_did) = test_home(31);
        let (owner_sk, _) = elastos_identity::derive_did(&[31; 32]);
        let node = start_custody_test_node(32, &owner_sk.verifying_key()).await;
        let descriptor = br#"{"schema":"test-descriptor"}"#;
        write_custody_node_descriptor(&node.data_dir, descriptor);
        let run_dir = node.data_dir.join("run");
        crate::protected_content_config::tests::owner_only_dir(&run_dir);
        let receipt = run_dir.join("provider-host.ready.json");
        std::fs::write(
            &receipt,
            serde_json::to_vec(&serde_json::json!({
                "did": node.peer.did,
                "providers": ["chain-provider", "custody-provider", "ipfs-provider"],
                "ipfs": { "peer_id": "12D3KooWExample", "swarm_addrs": [] },
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::set_permissions(&receipt, std::fs::Permissions::from_mode(0o600)).unwrap();

        // An operator peer allowed every action, this one included: peer add
        // refuses the grant, but a hand-edited config can still name it.
        let (peer_home, peer_did) = test_home(33);
        save_operator_control(
            &node.data_dir,
            &OperatorControlConfig {
                peers: vec![OperatorPeer {
                    did: peer_did.clone(),
                    allow: supported_actions().iter().map(|a| a.to_string()).collect(),
                    ..OperatorPeer::default()
                }],
                ..OperatorControlConfig::empty()
            },
        )
        .unwrap();
        let (stranger_home, stranger_did) = test_home(34);

        match request_remote_custody_node_card(owner_home.path(), &node.peer)
            .await
            .unwrap()
        {
            OperatorAnswer::Accepted(answer) => assert_eq!(
                answer,
                serde_json::json!({
                    "schema": "elastos.protected-content.custody-node-card-read/v1",
                    "node": base64::engine::general_purpose::STANDARD.encode(descriptor),
                    "provides": ["chain", "custody", "ipfs"],
                    "ipfs_peer_id": "12D3KooWExample",
                })
            ),
            refused => panic!("the trusted owner must get the card: {refused:?}"),
        }
        for (home, who) in [
            (&peer_home, "allow-listed peer"),
            (&stranger_home, "stranger"),
        ] {
            let answer = request_remote_custody_node_card(home.path(), &node.peer)
                .await
                .unwrap();
            assert!(
                matches!(answer, OperatorAnswer::Refused(_)),
                "{who} got {answer:?}"
            );
        }
        // Owning the node grants the card, not operator control: for any
        // other action the owner is refused exactly like a stranger.
        let owner_error = request_remote_status(owner_home.path(), &node.peer)
            .await
            .unwrap_err()
            .to_string();
        let stranger_error = request_remote_status(stranger_home.path(), &node.peer)
            .await
            .unwrap_err()
            .to_string();
        assert_eq!(
            owner_error.replace(&owner_did, "<requester>"),
            stranger_error.replace(&stranger_did, "<requester>")
        );
    }

    /// Sign `action` as `claimed_did` with `signing_key` and return the
    /// node's verified answer, for requests the client would never build.
    async fn send_signed_request(
        node: &CustodyTestNode,
        signing_key: &ed25519_dalek::SigningKey,
        claimed_did: &str,
        action: &str,
    ) -> OperatorResponsePayload {
        let client = OperatorClient::connect(&node.peer, 10).await.unwrap();
        let payload = OperatorRequestPayload {
            version: 1,
            request_id: random_request_id(),
            requester_did: claimed_did.to_string(),
            target_did: node.peer.did.clone(),
            ts: now_ts(),
            action: action.to_string(),
            args: serde_json::Value::Null,
        };
        let request = sign_envelope(signing_key, OPERATOR_REQUEST_DOMAIN, &payload).unwrap();
        let bytes = client.send_request(&request).await.unwrap();
        verify_response_envelope(&bytes, &node.peer.did).unwrap()
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn custody_card_read_keeps_stranger_refusals_unchanged() {
        let (owner_sk, owner_did) = elastos_identity::derive_did(&[61; 32]);
        let node = start_custody_test_node(62, &owner_sk.verifying_key()).await;
        write_custody_node_descriptor(&node.data_dir, b"{}");
        let (stranger_sk, stranger_did) = elastos_identity::derive_did(&[63; 32]);
        let (_, other_did) = elastos_identity::derive_did(&[64; 32]);
        let refusal = |response: OperatorResponsePayload| {
            assert!(!response.accepted);
            response.error.unwrap()
        };

        // An empty peer store, as on most custody nodes: the stranger meets
        // the refusal it met before the node answered cards.
        for action in [
            OPERATOR_ACTION_CUSTODY_NODE_CARD_READ,
            OPERATOR_ACTION_STATUS_READ,
        ] {
            let error =
                refusal(send_signed_request(&node, &stranger_sk, &stranger_did, action).await);
            assert_eq!(
                error, "requester DID is not configured for operator control",
                "{action}"
            );
        }
        // Claiming a DID it cannot sign for reads the same whether or not
        // that DID is the owner, so a guess cannot be confirmed.
        let claims_owner = refusal(
            send_signed_request(
                &node,
                &stranger_sk,
                &owner_did,
                OPERATOR_ACTION_CUSTODY_NODE_CARD_READ,
            )
            .await,
        );
        let claims_other = refusal(
            send_signed_request(
                &node,
                &stranger_sk,
                &other_did,
                OPERATOR_ACTION_CUSTODY_NODE_CARD_READ,
            )
            .await,
        );
        assert_eq!(claims_owner, claims_other);

        // With operator peers configured, the refusal names them, never the owner.
        let (_, peer_did) = elastos_identity::derive_did(&[65; 32]);
        upsert_peer(
            &node.data_dir,
            OperatorPeer {
                did: peer_did.clone(),
                allow: vec![OPERATOR_ACTION_STATUS_READ.to_string()],
                ..OperatorPeer::default()
            },
        )
        .unwrap();
        let error = refusal(
            send_signed_request(
                &node,
                &stranger_sk,
                &stranger_did,
                OPERATOR_ACTION_CUSTODY_NODE_CARD_READ,
            )
            .await,
        );
        assert!(error.contains(&peer_did), "{error}");
        assert!(!error.contains(&owner_did), "{error}");

        // Only verified requests are audited, so a stranger may leave no file.
        let audit =
            std::fs::read_to_string(node.data_dir.join(OPERATOR_AUDIT_FILE)).unwrap_or_default();
        for line in audit.lines() {
            let entry: AuditEntry = serde_json::from_str(line).unwrap();
            let error = entry.error.unwrap_or_default();
            assert!(
                !error.contains(&owner_did),
                "audit names the owner: {error}"
            );
        }
    }

    #[test]
    fn peer_add_refuses_the_card_grant_but_a_config_naming_it_loads() {
        let dir = tempfile::tempdir().unwrap();
        let (_, did) = elastos_identity::derive_did(&[66; 32]);
        let error = upsert_peer(
            dir.path(),
            OperatorPeer {
                did: did.clone(),
                allow: vec![OPERATOR_ACTION_CUSTODY_NODE_CARD_READ.to_string()],
                ..OperatorPeer::default()
            },
        )
        .unwrap_err();
        assert_eq!(
            error.to_string(),
            format!(
                "{OPERATOR_ACTION_CUSTODY_NODE_CARD_READ} is answered only to the node's pool owner and cannot be granted"
            )
        );
        assert!(load_operator_control(dir.path()).unwrap().peers.is_empty());
        assert!(!grantable_actions().contains(&OPERATOR_ACTION_CUSTODY_NODE_CARD_READ));

        let mut config = OperatorControlConfig::empty();
        config.peers.push(OperatorPeer {
            did: did.clone(),
            allow: vec![OPERATOR_ACTION_CUSTODY_NODE_CARD_READ.to_string()],
            ..OperatorPeer::default()
        });
        save_operator_control(dir.path(), &config).unwrap();
        let loaded = load_operator_control(dir.path()).unwrap();
        assert_eq!(
            loaded.peers[0].allow,
            [OPERATOR_ACTION_CUSTODY_NODE_CARD_READ]
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn custody_card_read_refuses_without_node_card() {
        let (owner_home, _) = test_home(41);
        let (owner_sk, _) = elastos_identity::derive_did(&[41; 32]);
        let node = start_custody_test_node(42, &owner_sk.verifying_key()).await;

        match request_remote_custody_node_card(owner_home.path(), &node.peer)
            .await
            .unwrap()
        {
            OperatorAnswer::Refused(reason) => assert_eq!(reason, CUSTODY_NODE_HAS_NO_CARD),
            accepted => panic!("a node without a card has nothing to give: {accepted:?}"),
        }
    }

    /// Nodes whose endpoint close stalls for its whole bound.
    pub(super) static STALLED_CLOSE_NODES: std::sync::Mutex<Vec<iroh::EndpointId>> =
        std::sync::Mutex::new(Vec::new());

    /// An answer in hand is an answer, however long the close after it takes,
    /// and a failed ticket endpoint does not hold the next one.
    #[cfg(unix)]
    #[tokio::test]
    async fn slow_close_never_turns_an_answer_into_a_timeout() {
        use crate::custody_node_card::tests::ticket_at;

        let (owner_home, _) = test_home(47);
        let (owner_sk, _) = elastos_identity::derive_did(&[47; 32]);
        let node = start_custody_test_node(48, &owner_sk.verifying_key()).await;
        let live = decode_ticket_endpoints(&node.peer.connect_ticket).remove(0);
        STALLED_CLOSE_NODES.lock().unwrap().push(live.id);
        let answered = |answer: Result<OperatorAnswer>| match answer {
            Ok(OperatorAnswer::Refused(reason)) => assert_eq!(reason, CUSTODY_NODE_HAS_NO_CARD),
            other => panic!("the node answered within the wait: {other:?}"),
        };

        // A loopback answer takes milliseconds; the stalled close takes its
        // whole bound.
        answered(
            request_remote_custody_node_card_within(
                owner_home.path(),
                &node.peer,
                1,
                Duration::from_millis(900),
            )
            .await,
        );

        // First a ticket endpoint with nothing bound, then the live one.
        let gone = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let gone_addr = gone.local_addr().unwrap().to_string();
        drop(gone);
        let dead = decode_ticket_endpoints(&ticket_at(&node.device, &gone_addr)).remove(0);
        let ticket = serde_json::json!({ "topic": null, "endpoints": [dead, live] });
        let two_endpoints = OperatorPeer {
            connect_ticket: data_encoding::BASE32_NOPAD
                .encode(&serde_json::to_vec(&ticket).unwrap())
                .to_ascii_lowercase(),
            ..node.peer.clone()
        };
        // The dead endpoint spends its 1 s connect timeout; its close must
        // not add another second before the live one is tried.
        answered(
            request_remote_custody_node_card_within(
                owner_home.path(),
                &two_endpoints,
                1,
                Duration::from_millis(1700),
            )
            .await,
        );
    }

    /// iroh logs an ERROR for every endpoint dropped open, which every health
    /// probe and card fetch did on each way out.
    #[cfg(unix)]
    #[tokio::test]
    async fn operator_requests_close_their_endpoint_on_every_path() {
        use crate::custody_node_card::tests::ticket_at;
        use std::io::Write;
        use std::sync::{Arc as StdArc, Mutex as StdMutex};

        #[derive(Clone)]
        struct LogWriter(StdArc<StdMutex<Vec<u8>>>);
        impl Write for LogWriter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        let (owner_home, _) = test_home(45);
        let (owner_sk, _) = elastos_identity::derive_did(&[45; 32]);
        let node = start_custody_test_node(46, &owner_sk.verifying_key()).await;
        let log = StdArc::new(StdMutex::new(Vec::new()));
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .with_max_level(tracing::Level::ERROR)
            .with_writer({
                let log = log.clone();
                move || LogWriter(log.clone())
            })
            .finish();
        let _guard = tracing::subscriber::set_default(subscriber);

        // Answered.
        match request_remote_custody_node_card(owner_home.path(), &node.peer)
            .await
            .unwrap()
        {
            OperatorAnswer::Refused(reason) => assert_eq!(reason, CUSTODY_NODE_HAS_NO_CARD),
            accepted => panic!("a node without a card has nothing to give: {accepted:?}"),
        }
        // Not reached: nothing is bound at the ticket's address.
        let gone = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let gone_addr = gone.local_addr().unwrap().to_string();
        drop(gone);
        let unreachable = OperatorPeer {
            connect_ticket: ticket_at(&node.device, &gone_addr),
            ..node.peer.clone()
        };
        request_remote_custody_node_card_within(
            owner_home.path(),
            &unreachable,
            1,
            Duration::from_secs(3),
        )
        .await
        .unwrap_err();
        // Cancelled: the caller's wait ends while the dial to a silent node
        // is still pending.
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let silent_peer = OperatorPeer {
            connect_ticket: ticket_at(&node.device, &silent.local_addr().unwrap().to_string()),
            ..node.peer.clone()
        };
        request_remote_custody_node_card_within(
            owner_home.path(),
            &silent_peer,
            3,
            Duration::from_millis(300),
        )
        .await
        .unwrap_err();
        // The failed and cancelled requests' endpoints close in the
        // background, each within its bound.
        tokio::time::sleep(OPERATOR_ENDPOINT_CLOSE_WAIT + Duration::from_millis(500)).await;

        let output = String::from_utf8(log.lock().unwrap().clone()).unwrap();
        assert!(!output.contains("Endpoint dropped"), "{output}");
    }

    #[tokio::test]
    async fn operator_stream_audits_verified_requests_only() {
        let dir = tempfile::tempdir().unwrap();
        let key = [14u8; 32];
        write_test_device_key(dir.path(), &key);
        let (sk, did) = elastos_identity::derive_did(&key);
        let node = start_carrier_node(&sk, &did, dir.path().to_path_buf())
            .await
            .unwrap();
        let ticket = crate::carrier::local_carrier_connect_ticket(&node.endpoint);
        let addr = decode_ticket_endpoints(&ticket).remove(0);
        let client = OperatorClient::connect_endpoint_addr(addr, 10)
            .await
            .unwrap();
        let audit_path = dir.path().join(OPERATOR_AUDIT_FILE);

        let (requester_sk, requester_did) = elastos_identity::derive_did(&[15u8; 32]);

        // With no operator peers configured (the default), a request signed
        // by any key is denied and leaves no audit entry.
        let unconfigured = OperatorRequestPayload {
            version: 1,
            request_id: "req-unconfigured-1".to_string(),
            requester_did: requester_did.clone(),
            target_did: did.clone(),
            ts: now_ts(),
            action: OPERATOR_ACTION_STATUS_READ.to_string(),
            args: serde_json::Value::Null,
        };
        let signed = sign_envelope(&requester_sk, OPERATOR_REQUEST_DOMAIN, &unconfigured).unwrap();
        let answer = client.send_request(&signed).await.unwrap();
        let denied = verify_response_envelope(&answer, &did).unwrap();
        assert!(!denied.accepted);
        assert_eq!(
            denied.error.as_deref(),
            Some("requester DID is not configured for operator control")
        );
        assert!(!audit_path.exists());

        upsert_peer(
            dir.path(),
            OperatorPeer {
                did: requester_did.clone(),
                label: "requester".to_string(),
                connect_ticket: String::new(),
                allow: vec![OPERATOR_ACTION_STATUS_READ.to_string()],
                provides: Vec::new(),
                ipfs_peer: None,
            },
        )
        .unwrap();

        // An unsigned request is denied and leaves no audit entry.
        let unsigned = serde_json::json!({
            "payload": {
                "version": 1,
                "request_id": "r".repeat(32 * 1024),
                "requester_did": requester_did,
                "target_did": did,
                "ts": now_ts(),
                "action": OPERATOR_ACTION_STATUS_READ,
                "args": null,
            },
            "signature": "",
            "signer_did": requester_did,
        });
        let answer = client.send_request(&unsigned).await.unwrap();
        let denied = verify_response_envelope(&answer, &did).unwrap();
        assert!(!denied.accepted);
        assert!(!audit_path.exists());

        // A signed request is audited, and repeating it is refused as a replay.
        let request = OperatorRequestPayload {
            version: 1,
            request_id: "req-status-1".to_string(),
            requester_did: requester_did.clone(),
            target_did: did.clone(),
            ts: now_ts(),
            action: OPERATOR_ACTION_STATUS_READ.to_string(),
            args: serde_json::Value::Null,
        };
        let signed = sign_envelope(&requester_sk, OPERATOR_REQUEST_DOMAIN, &request).unwrap();
        let answer = client.send_request(&signed).await.unwrap();
        let accepted = verify_response_envelope(&answer, &did).unwrap();
        assert!(accepted.accepted, "{:?}", accepted.error);
        assert!(audit_contains_request_id(
            dir.path(),
            &requester_did,
            &request.request_id
        ));

        let answer = client.send_request(&signed).await.unwrap();
        let replayed = verify_response_envelope(&answer, &did).unwrap();
        assert!(!replayed.accepted);
        assert_eq!(
            replayed.error.as_deref(),
            Some("operator request replay detected")
        );

        // A verified request for an action the peer may not run is denied
        // and still audited, as is the refused repeat above.
        let unallowed = OperatorRequestPayload {
            request_id: "req-check-1".to_string(),
            action: OPERATOR_ACTION_UPDATE_CHECK.to_string(),
            ts: now_ts(),
            ..request.clone()
        };
        let signed = sign_envelope(&requester_sk, OPERATOR_REQUEST_DOMAIN, &unallowed).unwrap();
        let answer = client.send_request(&signed).await.unwrap();
        let refused = verify_response_envelope(&answer, &did).unwrap();
        assert!(!refused.accepted);

        let audit = std::fs::read_to_string(&audit_path).unwrap();
        let entries: Vec<(String, bool)> = audit
            .lines()
            .map(|line| {
                let entry: serde_json::Value = serde_json::from_str(line).unwrap();
                (
                    entry["request_id"].as_str().unwrap().to_string(),
                    entry["accepted"].as_bool().unwrap(),
                )
            })
            .collect();
        assert_eq!(
            entries,
            vec![
                ("req-status-1".to_string(), true),
                ("req-status-1".to_string(), false),
                ("req-check-1".to_string(), false),
            ]
        );
    }

    #[tokio::test]
    #[ignore = "requires network socket binding (fails in sandboxed environments)"]
    async fn test_two_node_operator_status() {
        let dir1 = tempfile::tempdir().unwrap();
        let dir2 = tempfile::tempdir().unwrap();

        let key1 = [11u8; 32];
        let key2 = [12u8; 32];
        write_test_device_key(dir1.path(), &key1);
        write_test_device_key(dir2.path(), &key2);

        let (sk1, did1) = elastos_identity::derive_did(&key1);
        let (sk2, did2) = elastos_identity::derive_did(&key2);

        let _node1 = start_carrier_node(&sk1, &did1, dir1.path().to_path_buf())
            .await
            .unwrap();
        let node2 = start_carrier_node(&sk2, &did2, dir2.path().to_path_buf())
            .await
            .unwrap();
        let ticket2 = crate::carrier::local_carrier_connect_ticket(&node2.endpoint);

        upsert_peer(
            dir1.path(),
            OperatorPeer {
                did: did2.clone(),
                label: "node2".to_string(),
                connect_ticket: ticket2,
                allow: Vec::new(),
                ..OperatorPeer::default()
            },
        )
        .unwrap();
        upsert_peer(
            dir2.path(),
            OperatorPeer {
                did: did1.clone(),
                label: "node1".to_string(),
                connect_ticket: String::new(),
                allow: vec![OPERATOR_ACTION_STATUS_READ.to_string()],
                ..OperatorPeer::default()
            },
        )
        .unwrap();

        let peer = load_operator_control(dir1.path())
            .unwrap()
            .peers
            .into_iter()
            .find(|entry| entry.did == did2)
            .unwrap();
        let status = tokio::time::timeout(
            Duration::from_secs(15),
            request_remote_status(dir1.path(), &peer),
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(status.did, did2);
        assert!(!status.runtime_running);
        assert_eq!(status.note.as_deref(), Some("No active local runtime"));
    }
}
