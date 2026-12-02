//! Durable, headless completion of creator mints after Wallet approval.
//!
//! The foreground creator request records the exact non-secret context needed
//! to finish an already-authorized mint before it raises the Wallet effect.
//! This task only advances effects which durable state reports as signed,
//! mined, or settled. It never creates, reissues, or approves an effect.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::Duration;

use elastos_protected_content_contracts::Digest32;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::api::gateway::GatewayState;

pub(crate) const CREATOR_FINALITY_WATCH_SCHEMA_V1: &str =
    "elastos.protected-content.creator-finality-watch/v1";
const CREATOR_FINALITY_WATCH_ROOT: &str = "protected-content/pending-finality";
const CREATOR_FINALITY_WATCH_LOCK_FILE: &str = ".lock";
const MAX_CREATOR_FINALITY_WATCH_BYTES: usize = 1024 * 1024;
const MAX_CREATOR_FINALITY_WATCHES: usize = 1024;
const CREATOR_FINALITY_TICK_INTERVAL: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreatorFinalityWatchV1 {
    pub(crate) schema: String,
    pub(crate) mint_id: String,
    pub(crate) principal_id: String,
    pub(crate) object_uri: String,
    pub(crate) source_storage: String,
    pub(crate) creator_mint_source_digest: String,
    pub(crate) recorded_at: u64,
    #[serde(default)]
    pub(crate) generation: u64,
    pub(crate) attempt_count: u64,
    pub(crate) authority: CreatorFinalityAuthorityV1,
    pub(crate) chain_plan: CreatorFinalityChainPlanV1,
    pub(crate) request: CreatorFinalityRequestV1,
    pub(crate) facts: CreatorFinalityFactsV1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreatorFinalityAuthorityV1 {
    pub(crate) principal_id: String,
    pub(crate) session_id: String,
    pub(crate) proof_binding_id: Option<String>,
    pub(crate) grant_id: String,
    pub(crate) actor: String,
    pub(crate) launch_id: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreatorFinalityChainPlanV1 {
    pub(crate) network: String,
    pub(crate) chain_namespace: String,
    pub(crate) ledger: String,
    pub(crate) pay_token: String,
    pub(crate) to: String,
    pub(crate) data: String,
    pub(crate) value: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreatorFinalityRequestV1 {
    pub(crate) effect_id: String,
    pub(crate) approval_request_id: String,
    pub(crate) request_sha256: String,
    pub(crate) account_id: String,
    pub(crate) address: String,
    pub(crate) chain_namespace: String,
    pub(crate) network: String,
    pub(crate) to: String,
    pub(crate) value: String,
    pub(crate) data: String,
    pub(crate) approval_reason: String,
    pub(crate) metadata: Value,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreatorFinalityFactsV1 {
    pub(crate) content_cid: String,
    pub(crate) content_id: String,
    pub(crate) display_name: String,
    pub(crate) availability: Value,
    pub(crate) receipt: Value,
    pub(crate) content_security: Value,
    pub(crate) listing_uri: Option<String>,
    pub(crate) capsule_uri: Option<String>,
}

impl CreatorFinalityWatchV1 {
    pub(crate) fn mint_id(&self) -> anyhow::Result<Digest32> {
        super::parse_mint_id_hex(&self.mint_id)
    }

    fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.schema == CREATOR_FINALITY_WATCH_SCHEMA_V1,
            "creator finality watch has an unsupported schema"
        );
        self.mint_id()?;
        for value in [
            self.principal_id.as_str(),
            self.object_uri.as_str(),
            self.source_storage.as_str(),
            self.creator_mint_source_digest.as_str(),
            self.authority.principal_id.as_str(),
            self.authority.session_id.as_str(),
            self.authority.grant_id.as_str(),
            self.authority.actor.as_str(),
            self.authority.launch_id.as_str(),
            self.chain_plan.network.as_str(),
            self.chain_plan.chain_namespace.as_str(),
            self.chain_plan.ledger.as_str(),
            self.chain_plan.to.as_str(),
            self.request.effect_id.as_str(),
            self.request.approval_request_id.as_str(),
            self.request.request_sha256.as_str(),
            self.request.account_id.as_str(),
            self.request.address.as_str(),
            self.facts.content_cid.as_str(),
            self.facts.content_id.as_str(),
        ] {
            anyhow::ensure!(
                !value.trim().is_empty() && value.len() <= 16 * 1024,
                "creator finality watch contains an invalid field"
            );
        }
        anyhow::ensure!(
            self.creator_mint_source_digest.len() == 64
                && self
                    .creator_mint_source_digest
                    .bytes()
                    .all(|byte| byte.is_ascii_hexdigit()),
            "creator finality watch has an invalid creator mint source digest"
        );
        anyhow::ensure!(
            self.principal_id == self.authority.principal_id
                && self.request.chain_namespace == self.chain_plan.chain_namespace
                && self.request.network == self.chain_plan.network
                && self.request.to == self.chain_plan.to
                && self.request.data == self.chain_plan.data
                && self.request.value == self.chain_plan.value,
            "creator finality watch bindings disagree"
        );
        Ok(())
    }

    /// A retry under a newer Home launch may carry a different authority. Once
    /// an effect exists, the first authority remains the one that can read its
    /// approval. Every transaction and content binding must still be exact.
    fn same_resumption_as(&self, other: &Self) -> bool {
        self.mint_id == other.mint_id
            && self.principal_id == other.principal_id
            && self.object_uri == other.object_uri
            && self.source_storage == other.source_storage
            && self.creator_mint_source_digest == other.creator_mint_source_digest
            && self.chain_plan == other.chain_plan
            && self.request == other.request
            && self.facts == other.facts
    }
}

fn creator_finality_watch_root(data_dir: &Path) -> PathBuf {
    data_dir.join(CREATOR_FINALITY_WATCH_ROOT)
}

fn creator_finality_watch_path(data_dir: &Path, mint_id: Digest32) -> PathBuf {
    creator_finality_watch_root(data_dir).join(format!("{}.json", hex::encode(mint_id.as_bytes())))
}

static CREATOR_FINALITY_NOTIFIERS: OnceLock<StdMutex<BTreeMap<PathBuf, Arc<tokio::sync::Notify>>>> =
    OnceLock::new();

fn creator_finality_notify(data_dir: &Path) -> Arc<tokio::sync::Notify> {
    let key = creator_finality_watch_root(data_dir);
    let mut notifiers = match CREATOR_FINALITY_NOTIFIERS
        .get_or_init(|| StdMutex::new(BTreeMap::new()))
        .lock()
    {
        Ok(notifiers) => notifiers,
        Err(poisoned) => poisoned.into_inner(),
    };
    Arc::clone(
        notifiers
            .entry(key)
            .or_insert_with(|| Arc::new(tokio::sync::Notify::new())),
    )
}

fn ensure_creator_finality_watch_root(data_dir: &Path) -> anyhow::Result<PathBuf> {
    let root = creator_finality_watch_root(data_dir);
    if let Some(parent) = root.parent() {
        fs::create_dir_all(parent)?;
    }
    crate::collaboration_core::ensure_owner_only_directory(&root)?;
    Ok(root)
}

fn read_creator_finality_watch_path(path: &Path) -> anyhow::Result<CreatorFinalityWatchV1> {
    let metadata = fs::symlink_metadata(path)?;
    crate::collaboration_core::validate_owner_only_regular_file(path, &metadata)?;
    anyhow::ensure!(
        metadata.len() <= MAX_CREATOR_FINALITY_WATCH_BYTES as u64,
        "creator finality watch exceeds its size limit"
    );
    let watch: CreatorFinalityWatchV1 = serde_json::from_slice(&fs::read(path)?)?;
    watch.validate()?;
    let expected = path
        .file_stem()
        .and_then(|value| value.to_str())
        .ok_or_else(|| anyhow::anyhow!("creator finality watch has an invalid file name"))?;
    anyhow::ensure!(
        expected == watch.mint_id,
        "creator finality watch file name does not match its mint"
    );
    Ok(watch)
}

/// Persist before binding the effect in the mint journal. `replace_existing`
/// is true only while no journal effect exists, so a retry can replace a watch
/// left before effect creation with its current launch authority.
pub(crate) fn persist_creator_finality_watch(
    data_dir: &Path,
    watch: &CreatorFinalityWatchV1,
    replace_existing: bool,
    refresh_existing_generation: bool,
) -> anyhow::Result<()> {
    watch.validate()?;
    let root = ensure_creator_finality_watch_root(data_dir)?;
    // Admission and replacement share one durable lock across mint ids. The
    // queue limit is therefore checked before a 1,025th effect can be bound,
    // even when different creator requests arrive together.
    let queue_lock_path = root.join(CREATOR_FINALITY_WATCH_LOCK_FILE);
    let _queue_lock = super::ExclusiveFileLock::acquire(&queue_lock_path)?;
    crate::collaboration_core::validate_owner_only_regular_file(
        &queue_lock_path,
        &fs::symlink_metadata(&queue_lock_path)?,
    )?;
    let mint_id = watch.mint_id()?;
    let path = creator_finality_watch_path(data_dir, mint_id);
    let path_exists = match fs::symlink_metadata(&path) {
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.into()),
    };
    if !path_exists {
        let queued = fs::read_dir(&root)?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|candidate| {
                candidate.extension().and_then(|value| value.to_str()) == Some("json")
            })
            .count();
        anyhow::ensure!(
            queued < MAX_CREATOR_FINALITY_WATCHES,
            "creator finality watch queue has reached its entry limit"
        );
    }
    let mut persisted = watch.clone();
    if path_exists {
        let existing = read_creator_finality_watch_path(&path)?;
        if !replace_existing {
            anyhow::ensure!(
                existing.same_resumption_as(watch),
                "creator finality watch conflicts with the recorded effect"
            );
            if !refresh_existing_generation {
                creator_finality_notify(data_dir).notify_one();
                return Ok(());
            }
            persisted = existing.clone();
            persisted.generation = existing
                .generation
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("creator finality watch generation overflow"))?;
        }
        if replace_existing && existing.same_resumption_as(watch) {
            persisted.recorded_at = existing.recorded_at;
            persisted.attempt_count = existing.attempt_count;
        }
        if replace_existing {
            persisted.generation = existing
                .generation
                .checked_add(1)
                .ok_or_else(|| anyhow::anyhow!("creator finality watch generation overflow"))?;
        }
    }
    let bytes = serde_json::to_vec_pretty(&persisted)?;
    anyhow::ensure!(
        bytes.len() <= MAX_CREATOR_FINALITY_WATCH_BYTES,
        "creator finality watch exceeds its size limit"
    );
    crate::auth::atomic_write(&path, &bytes)?;
    // `atomic_write` creates the replacement with 0600 and fsyncs both it and
    // this directory. Validate the promised private mode before proceeding to
    // the effect which makes this record necessary.
    crate::collaboration_core::validate_owner_only_regular_file(
        &path,
        &fs::symlink_metadata(&path)?,
    )?;
    fs::File::open(root)?.sync_all()?;
    creator_finality_notify(data_dir).notify_one();
    Ok(())
}

/// Record one headless attempt before it reaches any external system. The
/// caller holds the shared per-mint lock, so this read-modify-write cannot race
/// either a foreground retry or another watcher tick.
fn record_creator_finality_attempt(
    data_dir: &Path,
    mint_id: Digest32,
) -> anyhow::Result<CreatorFinalityWatchV1> {
    let path = creator_finality_watch_path(data_dir, mint_id);
    let mut watch = read_creator_finality_watch_path(&path)?;
    watch.attempt_count = watch
        .attempt_count
        .checked_add(1)
        .ok_or_else(|| anyhow::anyhow!("creator finality watch attempt count overflow"))?;
    let bytes = serde_json::to_vec_pretty(&watch)?;
    anyhow::ensure!(
        bytes.len() <= MAX_CREATOR_FINALITY_WATCH_BYTES,
        "creator finality watch exceeds its size limit"
    );
    crate::auth::atomic_write(&path, &bytes)?;
    crate::collaboration_core::validate_owner_only_regular_file(
        &path,
        &fs::symlink_metadata(&path)?,
    )?;
    Ok(watch)
}

pub(crate) fn clear_creator_finality_watch(
    data_dir: &Path,
    mint_id: Digest32,
) -> anyhow::Result<()> {
    let path = creator_finality_watch_path(data_dir, mint_id);
    match fs::remove_file(&path) {
        Ok(()) => {
            if let Some(parent) = path.parent() {
                fs::File::open(parent)?.sync_all()?;
            }
            Ok(())
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// Remove only the exact generation that just finished. A foreground archive
/// can remove an old watch and create a new attempt while the headless Library
/// Resume is running; the old result has no authority to delete that new
/// record.
fn clear_creator_finality_watch_if_current(
    data_dir: &Path,
    expected: &CreatorFinalityWatchV1,
) -> anyhow::Result<()> {
    let path = creator_finality_watch_path(data_dir, expected.mint_id()?);
    let current = match read_creator_finality_watch_path(&path) {
        Ok(current) => current,
        Err(error)
            if error
                .downcast_ref::<std::io::Error>()
                .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
        {
            return Ok(())
        }
        Err(error) => return Err(error),
    };
    if current == *expected {
        clear_creator_finality_watch(data_dir, expected.mint_id()?)?;
    }
    Ok(())
}

fn load_creator_finality_watches(
    data_dir: &Path,
) -> anyhow::Result<BTreeMap<Digest32, CreatorFinalityWatchV1>> {
    let root = creator_finality_watch_root(data_dir);
    match fs::symlink_metadata(&root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(error) => return Err(error.into()),
        Ok(metadata) => crate::collaboration_core::validate_owner_only_directory(&root, &metadata)?,
    }
    let mut paths = fs::read_dir(root)?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| path.extension().and_then(|value| value.to_str()) == Some("json"))
        .collect::<Vec<_>>();
    paths.sort();
    let mut watches = BTreeMap::new();
    for path in paths {
        if watches.len() == MAX_CREATOR_FINALITY_WATCHES {
            tracing::warn!(
                limit = MAX_CREATOR_FINALITY_WATCHES,
                "creator finality watcher: excess queue records remain for a later tick"
            );
            break;
        }
        match read_creator_finality_watch_path(&path) {
            Ok(watch) => {
                let mint_id = watch.mint_id()?;
                anyhow::ensure!(
                    watches.insert(mint_id, watch).is_none(),
                    "creator finality watch queue contains duplicate mints"
                );
            }
            Err(error) => tracing::warn!(
                error = %error,
                "creator finality watcher: a queue record is invalid and remains inactive"
            ),
        }
    }
    Ok(watches)
}

/// Scan journal records independently of the watch directory. A normal
/// EffectRaised record always has a watch because the watch is fsynced first;
/// a missing watch is retained and reported rather than reconstructed from
/// guesses (the journal intentionally does not retain the source URI).
fn eligible_open_creator_mints(data_dir: &Path) -> anyhow::Result<BTreeSet<Digest32>> {
    let root = super::runtime_mint_journal_root(data_dir);
    match fs::symlink_metadata(&root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeSet::new()),
        Err(error) => return Err(error.into()),
        Ok(metadata) => anyhow::ensure!(
            metadata.is_dir() && !metadata.file_type().is_symlink(),
            "runtime mint journal root is invalid"
        ),
    }
    let mut eligible = BTreeSet::new();
    let journal = super::runtime_mint_journal(data_dir);
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let Some(name) = entry.file_name().to_str().map(ToString::to_string) else {
            continue;
        };
        if name.len() != 64 || !name.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            continue;
        }
        let mint_id = match super::parse_mint_id_hex(&name) {
            Ok(mint_id) => mint_id,
            Err(_) => continue,
        };
        let Ok(mint) = journal.load(mint_id) else {
            continue;
        };
        let Some(creator) = mint.creator_state() else {
            continue;
        };
        let needs_finality = match creator.stage() {
            elastos_protected_content_runtime::RuntimeMintCreatorStage::EffectRaised => true,
            elastos_protected_content_runtime::RuntimeMintCreatorStage::Settled => {
                match creator_finality_publication_recorded(data_dir, mint_id, None) {
                    Ok(recorded) => !recorded,
                    Err(error) => {
                        // One damaged historical listing stays on disk for
                        // operator recovery, but cannot stop unrelated watch
                        // records from advancing.
                        tracing::warn!(
                            mint_id = %hex::encode(mint_id.as_bytes()),
                            error = %error,
                            "creator finality watcher: a settled journal record could not be classified"
                        );
                        false
                    }
                }
            }
            elastos_protected_content_runtime::RuntimeMintCreatorStage::Recorded => false,
        };
        if needs_finality {
            anyhow::ensure!(
                eligible.len() < MAX_CREATOR_FINALITY_WATCHES,
                "runtime mint journal has too many active finality candidates"
            );
            eligible.insert(mint_id);
        }
    }
    Ok(eligible)
}

/// Whether the Library has durably recorded this local creator listing.
///
/// A settled journal entry remains for the lifetime of the mint, so its stage
/// alone cannot distinguish an unfinished listing from normal history. The
/// listing origin supplies the owner and URI needed for that distinction.
pub(crate) fn creator_finality_publication_recorded(
    data_dir: &Path,
    mint_id: Digest32,
    expected_principal_id: Option<&str>,
) -> anyhow::Result<bool> {
    let Some(listing) = super::load_runtime_custody_listing(data_dir, mint_id)? else {
        return Ok(false);
    };
    let super::RuntimeCustodyListingOrigin::LocalCreator {
        principal_id,
        listing_uri,
        ..
    } = &listing.origin
    else {
        anyhow::ensure!(
            expected_principal_id.is_none(),
            "creator finality listing has a non-creator origin"
        );
        return Ok(false);
    };
    if let Some(expected) = expected_principal_id {
        anyhow::ensure!(
            principal_id == expected,
            "creator finality listing belongs to a different principal"
        );
    }
    Ok(crate::library::listing_publication_recorded(
        data_dir,
        principal_id,
        listing_uri,
    ))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CreatorFinalityObservedState {
    Awaiting,
    ClosedWithoutSignature,
    Signed,
    Mined,
    Settled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CreatorFinalityAction {
    Wait,
    Deactivate,
    Advance,
}

/// The safety boundary shared by the watcher implementation and its tests.
/// Only authority already exercised on a transaction can move headlessly.
pub(crate) const fn creator_finality_action(
    observed: CreatorFinalityObservedState,
) -> CreatorFinalityAction {
    match observed {
        CreatorFinalityObservedState::Awaiting => CreatorFinalityAction::Wait,
        CreatorFinalityObservedState::ClosedWithoutSignature => CreatorFinalityAction::Deactivate,
        CreatorFinalityObservedState::Signed
        | CreatorFinalityObservedState::Mined
        | CreatorFinalityObservedState::Settled => CreatorFinalityAction::Advance,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CreatorFinalityAdvance {
    Pending,
    Completed,
    Deactivated,
}

pub(crate) async fn run_creator_finality_tick<F, Fut>(
    state: &GatewayState,
    advancer: &F,
) -> anyhow::Result<()>
where
    F: Fn(GatewayState, CreatorFinalityWatchV1) -> Fut + Send + Sync,
    Fut: std::future::Future<Output = anyhow::Result<CreatorFinalityAdvance>> + Send,
{
    let watches = load_creator_finality_watches(&state.data_dir)?;
    let eligible = eligible_open_creator_mints(&state.data_dir)?;
    let watched = watches.keys().copied().collect::<BTreeSet<_>>();
    for mint_id in eligible.difference(&watched) {
        tracing::warn!(
            mint_id = %hex::encode(mint_id.as_bytes()),
            "creator finality watcher: an eligible journal record has no durable resumption context"
        );
    }
    for (mint_id, _) in watches {
        let lock = super::runtime_custody_creator_attempt_lock(&state.data_dir, mint_id);
        let watch = {
            // Keep the queue read-modify-write ordered with foreground watch
            // removal. The production advancer then enters Library Resume,
            // which takes this same mint lock itself; carrying this guard into
            // that call would deadlock the normal creator path.
            let _guard = lock.lock().await;
            match record_creator_finality_attempt(&state.data_dir, mint_id) {
                Ok(watch) => watch,
                Err(error)
                    if error
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|error| error.kind() == std::io::ErrorKind::NotFound) =>
                {
                    continue;
                }
                Err(error) => {
                    tracing::warn!(
                        mint_id = %hex::encode(mint_id.as_bytes()),
                        error = %error,
                        "creator finality watcher: the durable attempt could not be updated"
                    );
                    continue;
                }
            }
        };
        match advancer(state.clone(), watch.clone()).await {
            Ok(CreatorFinalityAdvance::Completed | CreatorFinalityAdvance::Deactivated) => {
                // Order deletion with both foreground archive/retry and the
                // next watcher tick, then remove only the generation that the
                // completed call actually consumed.
                let _guard = lock.lock().await;
                clear_creator_finality_watch_if_current(&state.data_dir, &watch)?;
            }
            Ok(CreatorFinalityAdvance::Pending) => {}
            Err(error) => tracing::warn!(
                mint_id = %hex::encode(mint_id.as_bytes()),
                error = %error,
                "creator finality watcher: a retryable advancement did not finish"
            ),
        }
    }
    Ok(())
}

pub(crate) struct CreatorFinalityWatcher {
    shutdown: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

pub(crate) fn start_creator_finality_watcher<F, Fut>(
    state: GatewayState,
    advancer: F,
) -> CreatorFinalityWatcher
where
    F: Fn(GatewayState, CreatorFinalityWatchV1) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = anyhow::Result<CreatorFinalityAdvance>> + Send + 'static,
{
    let (shutdown, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let notify = creator_finality_notify(&state.data_dir);
    let task = tokio::spawn(async move {
        loop {
            let tick = run_creator_finality_tick(&state, &advancer);
            tokio::pin!(tick);
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                result = &mut tick => {
                    if let Err(error) = result {
                        tracing::warn!(
                            error = %error,
                            "creator finality watcher: queue scan failed; the next tick will retry"
                        );
                    }
                }
            }
            tokio::select! {
                _ = shutdown_rx.changed() => break,
                _ = notify.notified() => {}
                _ = tokio::time::sleep(CREATOR_FINALITY_TICK_INTERVAL) => {}
            }
        }
    });
    CreatorFinalityWatcher { shutdown, task }
}

impl CreatorFinalityWatcher {
    pub(crate) async fn shutdown(self) {
        let _ = self.shutdown.send(true);
        let _ = self.task.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(root: &Path) -> GatewayState {
        GatewayState {
            provider_registry: None,
            collaboration_chat_product_port: None,
            collaboration_presence_product_port: None,
            carrier_endpoint: None,
            collaboration_discovery_service: None,
            browser_internet: Default::default(),
            walletconnect: Default::default(),
            identity_manager: Arc::new(OnceLock::new()),
            cache_dir: root.join("cache"),
            data_dir: root.join("data"),
        }
    }

    fn digest(byte: u8) -> Digest32 {
        Digest32::new([byte; 32])
    }

    fn runtime_listing_path(data_dir: &Path, mint_id: Digest32) -> PathBuf {
        data_dir
            .join("protected-content/runtime-listings")
            .join(format!("{}.json", hex::encode(mint_id.as_bytes())))
    }

    fn publish_mock_listing(data_dir: &Path, mint_id: Digest32) -> anyhow::Result<()> {
        let path = runtime_listing_path(data_dir, mint_id);
        crate::auth::atomic_write(
            &path,
            serde_json::to_vec_pretty(&serde_json::json!({
                "mint_id": hex::encode(mint_id.as_bytes()),
                "status": "listed",
            }))?
            .as_slice(),
        )
    }

    fn watch() -> CreatorFinalityWatchV1 {
        let mint_id = hex::encode(digest(0x31).as_bytes());
        CreatorFinalityWatchV1 {
            schema: CREATOR_FINALITY_WATCH_SCHEMA_V1.to_string(),
            mint_id: mint_id.clone(),
            principal_id: "person:local:creator-finality".to_string(),
            object_uri: "localhost://Person/creator-finality/movie.mp4".to_string(),
            source_storage: "local".to_string(),
            creator_mint_source_digest: hex::encode(digest(0x41).as_bytes()),
            recorded_at: 42,
            generation: 0,
            attempt_count: 0,
            authority: CreatorFinalityAuthorityV1 {
                principal_id: "person:local:creator-finality".to_string(),
                session_id: "session:creator-finality".to_string(),
                proof_binding_id: Some("proof:creator-finality".to_string()),
                grant_id: "grant:creator-finality".to_string(),
                actor: "creator".to_string(),
                launch_id: "launch:creator-finality".to_string(),
            },
            chain_plan: CreatorFinalityChainPlanV1 {
                network: "base-sepolia".to_string(),
                chain_namespace: "eip155:84532".to_string(),
                ledger: "0x1111111111111111111111111111111111111111".to_string(),
                pay_token: "0x0000000000000000000000000000000000000000".to_string(),
                to: "0x1111111111111111111111111111111111111111".to_string(),
                data: "0x1234".to_string(),
                value: "0x0".to_string(),
            },
            request: CreatorFinalityRequestV1 {
                effect_id: "transaction-effect:sha256:creator-finality".to_string(),
                approval_request_id: "wallet-request:creator-finality".to_string(),
                request_sha256: "sha256:creator-finality".to_string(),
                account_id: "account:creator-finality".to_string(),
                address: "0x2222222222222222222222222222222222222222".to_string(),
                chain_namespace: "eip155:84532".to_string(),
                network: "base-sepolia".to_string(),
                to: "0x1111111111111111111111111111111111111111".to_string(),
                value: "0x0".to_string(),
                data: "0x1234".to_string(),
                approval_reason: "Create protected-content creator listing".to_string(),
                metadata: serde_json::json!({"mint_id": mint_id}),
            },
            facts: CreatorFinalityFactsV1 {
                content_cid: "bafybeicreatorfinality".to_string(),
                content_id: "content:creator-finality".to_string(),
                display_name: "movie.mp4".to_string(),
                availability: serde_json::json!({"status":"available"}),
                receipt: serde_json::json!({"receipt_digest":"31"}),
                content_security: serde_json::json!({"mint_id": mint_id}),
                listing_uri: None,
                capsule_uri: None,
            },
        }
    }

    #[test]
    fn durable_watch_round_trips_with_private_permissions() {
        let home = tempfile::tempdir().unwrap();
        let expected = watch();
        persist_creator_finality_watch(home.path(), &expected, false, false).unwrap();
        let path = creator_finality_watch_path(home.path(), digest(0x31));
        let loaded = read_creator_finality_watch_path(&path).unwrap();
        assert_eq!(loaded, expected);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                fs::metadata(path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    #[test]
    fn queue_admission_refuses_an_excess_watch_before_writing_it() {
        let home = tempfile::tempdir().unwrap();
        let root = ensure_creator_finality_watch_root(home.path()).unwrap();
        for index in 0..MAX_CREATOR_FINALITY_WATCHES {
            fs::write(root.join(format!("reserved-{index}.json")), b"{}").unwrap();
        }
        let expected = watch();
        let error = persist_creator_finality_watch(home.path(), &expected, false, false)
            .expect_err("the queue limit must be enforced before effect binding");
        assert!(error
            .to_string()
            .contains("creator finality watch queue has reached its entry limit"));
        assert!(!creator_finality_watch_path(home.path(), digest(0x31)).exists());
    }

    #[test]
    fn replay_keeps_the_effects_original_authority() {
        let home = tempfile::tempdir().unwrap();
        let original = watch();
        persist_creator_finality_watch(home.path(), &original, false, false).unwrap();
        let mut newer_launch = original.clone();
        newer_launch.authority.session_id = "session:new".to_string();
        newer_launch.authority.launch_id = "launch:new".to_string();
        persist_creator_finality_watch(home.path(), &newer_launch, false, false).unwrap();
        assert_eq!(
            read_creator_finality_watch_path(&creator_finality_watch_path(
                home.path(),
                digest(0x31)
            ))
            .unwrap()
            .authority,
            original.authority
        );
        let attempted = record_creator_finality_attempt(home.path(), digest(0x31)).unwrap();
        assert_eq!(attempted.recorded_at, 42);
        assert_eq!(attempted.attempt_count, 1);
    }

    #[test]
    fn awaiting_and_closed_effects_never_advance() {
        assert_eq!(
            creator_finality_action(CreatorFinalityObservedState::Awaiting),
            CreatorFinalityAction::Wait
        );
        assert_eq!(
            creator_finality_action(CreatorFinalityObservedState::ClosedWithoutSignature),
            CreatorFinalityAction::Deactivate
        );
        for observed in [
            CreatorFinalityObservedState::Signed,
            CreatorFinalityObservedState::Mined,
            CreatorFinalityObservedState::Settled,
        ] {
            assert_eq!(
                creator_finality_action(observed),
                CreatorFinalityAction::Advance
            );
        }
    }

    #[tokio::test]
    async fn restart_startup_tick_seals_the_listing_and_removes_the_watch() {
        let home = tempfile::tempdir().unwrap();
        let state = state(home.path());
        persist_creator_finality_watch(&state.data_dir, &watch(), false, false).unwrap();
        let completed = Arc::new(tokio::sync::Notify::new());
        let completed_for_callback = Arc::clone(&completed);
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let calls_for_callback = Arc::clone(&calls);
        let watcher = start_creator_finality_watcher(state.clone(), move |state, watch| {
            let completed = Arc::clone(&completed_for_callback);
            let calls = Arc::clone(&calls_for_callback);
            async move {
                assert_eq!(watch.attempt_count, 1);
                let mint_id = watch.mint_id()?;
                publish_mock_listing(&state.data_dir, mint_id)?;
                let listing_uri = "elastos://bafybeicreatorfinalitylisting".to_string();
                let facts = super::super::RuntimeCustodyLibraryPublishFacts {
                    content_cid: watch.facts.content_cid.clone(),
                    mint_id,
                    content_id: watch.facts.content_id.clone(),
                    display_name: watch.facts.display_name.clone(),
                    availability: watch.facts.availability.clone(),
                    receipt: watch.facts.receipt.clone(),
                    content_security: watch.facts.content_security.clone(),
                    listing_uri: Some(listing_uri.clone()),
                    capsule_uri: None,
                };
                crate::library::record_runtime_custody_publication_for_test(
                    &state.data_dir,
                    &watch.principal_id,
                    &watch.object_uri,
                    &facts,
                )?;
                anyhow::ensure!(
                    crate::library::listing_publication_recorded(
                        &state.data_dir,
                        &watch.principal_id,
                        &listing_uri,
                    ),
                    "test Library publication was not recorded"
                );
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                completed.notify_one();
                Ok(CreatorFinalityAdvance::Completed)
            }
        });
        tokio::time::timeout(Duration::from_secs(1), completed.notified())
            .await
            .expect("startup scan did not advance the durable watch");
        tokio::time::timeout(Duration::from_secs(1), async {
            while creator_finality_watch_path(&state.data_dir, digest(0x31)).exists() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("completed startup scan did not remove its durable watch");
        watcher.shutdown().await;
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        let listing_path = runtime_listing_path(&state.data_dir, digest(0x31));
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(&listing_path).unwrap()).unwrap()["mint_id"],
            hex::encode(digest(0x31).as_bytes())
        );
        assert!(!creator_finality_watch_path(&state.data_dir, digest(0x31)).exists());
        assert!(crate::library::listing_publication_recorded(
            &state.data_dir,
            "person:local:creator-finality",
            "elastos://bafybeicreatorfinalitylisting",
        ));
    }

    #[tokio::test]
    async fn persistence_wakes_a_running_watcher_without_waiting_for_polling() {
        let home = tempfile::tempdir().unwrap();
        let state = state(home.path());
        let completed = Arc::new(tokio::sync::Notify::new());
        let completed_for_callback = Arc::clone(&completed);
        let watcher = start_creator_finality_watcher(state.clone(), move |_state, _watch| {
            let completed = Arc::clone(&completed_for_callback);
            async move {
                completed.notify_one();
                Ok(CreatorFinalityAdvance::Completed)
            }
        });
        tokio::task::yield_now().await;
        tokio::task::yield_now().await;
        persist_creator_finality_watch(&state.data_dir, &watch(), false, false).unwrap();
        tokio::time::timeout(Duration::from_secs(1), completed.notified())
            .await
            .expect("persist did not wake the running watcher");
        tokio::time::timeout(Duration::from_secs(1), async {
            while creator_finality_watch_path(&state.data_dir, digest(0x31)).exists() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("woken watcher did not remove its completed entry");
        watcher.shutdown().await;
    }

    #[tokio::test]
    async fn watcher_and_foreground_share_the_lock_and_publish_once_without_approval() {
        let home = tempfile::tempdir().unwrap();
        let state = state(home.path());
        persist_creator_finality_watch(&state.data_dir, &watch(), false, false).unwrap();
        let shared_lock =
            super::super::runtime_custody_creator_attempt_lock(&state.data_dir, digest(0x31));
        let watcher_entered = Arc::new(tokio::sync::Notify::new());
        let release_watcher = Arc::new(tokio::sync::Notify::new());
        let foreground_started = Arc::new(tokio::sync::Notify::new());
        let foreground_acquired = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let publications = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let approvals = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let advancer = {
            let shared_lock = Arc::clone(&shared_lock);
            let watcher_entered = Arc::clone(&watcher_entered);
            let release_watcher = Arc::clone(&release_watcher);
            let publications = Arc::clone(&publications);
            Arc::new(move |state: GatewayState, watch: CreatorFinalityWatchV1| {
                let shared_lock = Arc::clone(&shared_lock);
                let watcher_entered = Arc::clone(&watcher_entered);
                let release_watcher = Arc::clone(&release_watcher);
                let publications = Arc::clone(&publications);
                async move {
                    let _guard = shared_lock.lock().await;
                    publish_mock_listing(&state.data_dir, watch.mint_id()?)?;
                    publications.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    watcher_entered.notify_one();
                    release_watcher.notified().await;
                    Ok(CreatorFinalityAdvance::Completed)
                }
            })
        };
        let watcher_tick = {
            let state = state.clone();
            let advancer = Arc::clone(&advancer);
            tokio::spawn(async move { run_creator_finality_tick(&state, advancer.as_ref()).await })
        };
        watcher_entered.notified().await;

        let foreground = {
            let state = state.clone();
            let shared_lock = Arc::clone(&shared_lock);
            let foreground_started = Arc::clone(&foreground_started);
            let foreground_acquired = Arc::clone(&foreground_acquired);
            let publications = Arc::clone(&publications);
            let approvals = Arc::clone(&approvals);
            tokio::spawn(async move {
                foreground_started.notify_one();
                let _guard = shared_lock.lock().await;
                foreground_acquired.store(true, std::sync::atomic::Ordering::SeqCst);
                let listing_path = runtime_listing_path(&state.data_dir, digest(0x31));
                if !listing_path.exists() {
                    // This is the foreground's normal idempotent publication
                    // path. It must remain unused because the watcher sealed
                    // the same mint while holding the shared lock.
                    publish_mock_listing(&state.data_dir, digest(0x31))?;
                    publications.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
                assert_eq!(approvals.load(std::sync::atomic::Ordering::SeqCst), 0);
                Ok::<_, anyhow::Error>(())
            })
        };
        foreground_started.notified().await;
        tokio::task::yield_now().await;
        assert!(!foreground_acquired.load(std::sync::atomic::Ordering::SeqCst));

        release_watcher.notify_one();
        watcher_tick.await.unwrap().unwrap();
        foreground.await.unwrap().unwrap();
        assert!(foreground_acquired.load(std::sync::atomic::Ordering::SeqCst));
        assert_eq!(publications.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(approvals.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(runtime_listing_path(&state.data_dir, digest(0x31)).exists());
        assert!(!creator_finality_watch_path(&state.data_dir, digest(0x31)).exists());
    }

    #[tokio::test]
    async fn awaiting_tick_does_not_publish_and_closed_tick_removes_the_watch() {
        let home = tempfile::tempdir().unwrap();
        let state = state(home.path());
        persist_creator_finality_watch(&state.data_dir, &watch(), false, false).unwrap();
        let publications = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let observed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let awaiting = {
            let observed = Arc::clone(&observed);
            move |_state: GatewayState, watch: CreatorFinalityWatchV1| {
                let observed = Arc::clone(&observed);
                async move {
                    assert_eq!(watch.attempt_count, 1);
                    observed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    Ok::<_, anyhow::Error>(CreatorFinalityAdvance::Pending)
                }
            }
        };
        run_creator_finality_tick(&state, &awaiting).await.unwrap();
        let watch_path = creator_finality_watch_path(&state.data_dir, digest(0x31));
        assert!(watch_path.exists());
        assert_eq!(
            read_creator_finality_watch_path(&watch_path)
                .unwrap()
                .attempt_count,
            1
        );
        assert_eq!(observed.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(publications.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(!runtime_listing_path(&state.data_dir, digest(0x31)).exists());

        let deactivate = |_state: GatewayState, watch: CreatorFinalityWatchV1| async move {
            assert_eq!(watch.attempt_count, 2);
            Ok::<_, anyhow::Error>(CreatorFinalityAdvance::Deactivated)
        };
        run_creator_finality_tick(&state, &deactivate)
            .await
            .unwrap();
        assert_eq!(publications.load(std::sync::atomic::Ordering::SeqCst), 0);
        assert!(!watch_path.exists());
    }

    #[tokio::test]
    async fn stale_terminal_result_keeps_a_refreshed_watch_generation() {
        let home = tempfile::tempdir().unwrap();
        let state = state(home.path());
        persist_creator_finality_watch(&state.data_dir, &watch(), false, false).unwrap();
        let refresh = |state: GatewayState, attempted: CreatorFinalityWatchV1| async move {
            let mint_id = attempted.mint_id()?;
            let lock = super::super::runtime_custody_creator_attempt_lock(&state.data_dir, mint_id);
            let _guard = lock.lock().await;
            persist_creator_finality_watch(&state.data_dir, &attempted, false, true)?;
            Ok::<_, anyhow::Error>(CreatorFinalityAdvance::Deactivated)
        };
        run_creator_finality_tick(&state, &refresh).await.unwrap();

        let path = creator_finality_watch_path(&state.data_dir, digest(0x31));
        let refreshed = read_creator_finality_watch_path(&path).unwrap();
        assert_eq!(refreshed.generation, 1);
        assert_eq!(refreshed.attempt_count, 1);

        let deactivate = |_state: GatewayState, watch: CreatorFinalityWatchV1| async move {
            assert_eq!(watch.generation, 1);
            assert_eq!(watch.attempt_count, 2);
            Ok::<_, anyhow::Error>(CreatorFinalityAdvance::Deactivated)
        };
        run_creator_finality_tick(&state, &deactivate)
            .await
            .unwrap();
        assert!(!path.exists());
    }
}
