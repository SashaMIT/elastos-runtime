//! Public ElastOS edge for site roots, publisher objects, and CID content.
//!
//! Owns the browser-facing HTTP application routes and resolves them from
//! runtime-owned state (`MyWebSite`, `ElastOS/SystemServices/Publisher`, and
//! `ElastOS/SystemServices/Edge`) plus read-only CID content.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::ffi::OsStr;
use std::path::{Path as FsPath, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::ws::{Message as WebSocketMessage, WebSocket, WebSocketUpgrade};
use axum::extract::{DefaultBodyLimit, Path, Query, RawQuery, State};
use axum::http::{
    header::{
        ACCEPT_RANGES, AUTHORIZATION, CACHE_CONTROL, CONTENT_DISPOSITION, CONTENT_LENGTH,
        CONTENT_RANGE, CONTENT_TYPE, COOKIE, RANGE, SET_COOKIE,
    },
    HeaderMap, HeaderValue, StatusCode,
};
use axum::response::{
    sse::{Event as SseEvent, KeepAlive, Sse},
    Html, IntoResponse, Redirect, Response,
};
use axum::routing::{delete, get, post, put};
use axum::Extension;
use axum::Json;
use axum::Router;
use elastos_common::localhost::{
    edge_binding_path, edge_site_head_path, my_website_root_path, publisher_site_releases_dir,
    rooted_localhost_fs_path, MY_WEBSITE_URI,
};
use elastos_common::{CapsuleRole, CapsuleType};
use elastos_identity::IdentityManager;
use elastos_runtime::auth::RuntimeAuditEventV1;
use elastos_runtime::provider::ProviderRegistry;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};
use url::form_urlencoded;

use super::gateway_public_web_viewer;

#[path = "gateway_assistant.rs"]
mod gateway_assistant;
#[path = "gateway_assistant_workspace_v2.rs"]
mod gateway_assistant_workspace_v2;
#[path = "gateway_browser.rs"]
mod gateway_browser;
#[path = "gateway_browser_internet.rs"]
mod gateway_browser_internet;
pub(crate) use gateway_browser::gateway_browser_operator::{
    register_browser_operator_sessions, BrowserOperatorService,
};
pub(crate) use gateway_browser::gateway_browser_remote::invoke as invoke_remote_browser_engine;
pub(crate) use gateway_browser::gateway_browser_remote::provider_transport_ready as browser_remote_provider_transport_ready;
pub(crate) use gateway_browser_internet::BrowserInternetService;
#[path = "gateway_capsule_catalog.rs"]
mod gateway_capsule_catalog;
#[path = "gateway_collaboration_presence.rs"]
mod gateway_collaboration_presence;
#[path = "gateway_creator_channels.rs"]
mod gateway_creator_channels;
#[path = "gateway_creator_recovery.rs"]
mod gateway_creator_recovery;
#[path = "gateway_custody.rs"]
mod gateway_custody;
#[path = "gateway_esp.rs"]
mod gateway_esp;
#[path = "gateway_frontdoor.rs"]
mod gateway_frontdoor;
#[path = "gateway_home_agent.rs"]
mod gateway_home_agent;
#[path = "gateway_home_external_link.rs"]
mod gateway_home_external_link;
#[path = "gateway_home_runtime.rs"]
mod gateway_home_runtime;
#[path = "gateway_home_shared_content.rs"]
mod gateway_home_shared_content;
#[path = "gateway_home_system.rs"]
mod gateway_home_system;
#[path = "gateway_home_system_ai_provider.rs"]
mod gateway_home_system_ai_provider;
#[path = "gateway_home_terminal.rs"]
mod gateway_home_terminal;
#[path = "gateway_home_token.rs"]
mod gateway_home_token;
#[path = "gateway_home_update.rs"]
mod gateway_home_update;
#[path = "gateway_home_wallet_connector.rs"]
mod gateway_home_wallet_connector;
#[path = "gateway_inbox.rs"]
mod gateway_inbox;
#[path = "gateway_inspect_actions.rs"]
mod gateway_inspect_actions;
#[path = "gateway_marketplace.rs"]
mod gateway_marketplace;
#[path = "gateway_marketplace_buy.rs"]
mod gateway_marketplace_buy;
#[path = "gateway_marketplace_directory.rs"]
mod gateway_marketplace_directory;
#[path = "gateway_marketplace_listing.rs"]
mod gateway_marketplace_listing;
#[path = "gateway_model_remote.rs"]
mod gateway_model_remote;
#[path = "gateway_model_service.rs"]
mod gateway_model_service;
#[path = "gateway_update_notice.rs"]
mod gateway_update_notice;
pub(in crate::api) use gateway_model_service::deny_grant_and_settle as deny_model_grant_and_settle;
pub(crate) use gateway_model_service::{
    invoke as invoke_remote_model, model_grant_id, ModelServiceGrant, MODEL_AUTHORITY_TIMEOUT_CODE,
    MODEL_GRANT_SCHEMA, MODEL_GRANT_SCOPE, MODEL_GRANT_TTL_SECS, MODEL_LOCAL_OFFER,
    MODEL_OPERATIONS, MODEL_SERVICE_KIND, MODEL_SERVICE_URI,
};
#[path = "gateway_onchain_directory.rs"]
mod gateway_onchain_directory;
#[path = "gateway_origin.rs"]
mod gateway_origin;
#[path = "gateway_passkey_step_up.rs"]
mod gateway_passkey_step_up;
#[path = "gateway_provider_proxy.rs"]
mod gateway_provider_proxy;
#[path = "gateway_public_ipfs.rs"]
mod gateway_public_ipfs;
#[path = "gateway_public_web_viewer_backend.rs"]
mod gateway_public_web_viewer_backend;
#[path = "gateway_room.rs"]
mod gateway_room;
#[path = "gateway_server.rs"]
mod gateway_server;
#[path = "gateway_site.rs"]
mod gateway_site;
#[path = "gateway_transaction_effects.rs"]
mod gateway_transaction_effects;
#[path = "gateway_wallet.rs"]
pub(crate) mod gateway_wallet;
#[path = "gateway_wallet_adapter.rs"]
mod gateway_wallet_adapter;
#[path = "gateway_wallet_signin.rs"]
mod gateway_wallet_signin;
#[path = "gateway_walletconnect.rs"]
mod gateway_walletconnect;
#[cfg(test)]
use gateway_browser::browser_runtime_stream_socket_path;
use gateway_capsule_catalog::*;
use gateway_collaboration_presence::*;
use gateway_creator_channels::*;
use gateway_creator_recovery::*;
pub(crate) use gateway_creator_recovery::{
    archive_runtime_custody_creator_attempt, runtime_custody_attempt_may_start_over,
    runtime_custody_unfinished_mint_via_gateway, RuntimeCustodyAttemptArchiveOutcome,
    RuntimeCustodyUnfinishedMintOutcome,
};
use gateway_custody::*;
use gateway_esp::*;
use gateway_home_external_link::*;
pub(crate) use gateway_home_runtime::is_wallet_connector_capsule_id;
use gateway_home_runtime::*;
use gateway_home_shared_content::*;
use gateway_onchain_directory::*;
pub(crate) use gateway_walletconnect::clear_principal_storage as clear_walletconnect_principal_storage;
pub(super) use gateway_walletconnect::connector_launch_authority as walletconnect_connector_launch_authority;
pub(crate) use gateway_walletconnect::retire_inactive_attempts as retire_inactive_walletconnect_attempts;

pub(crate) fn principal_root_protected_object_inventory(
    localhost_root: &str,
) -> Vec<crate::auth::PrincipalRootProtectedObjectDeclarationV1> {
    let mut inventory =
        gateway_assistant::principal_root_protected_object_inventory(localhost_root);
    inventory.extend(gateway_home_agent::principal_root_protected_object_inventory(localhost_root));
    inventory
        .extend(gateway_home_system::principal_root_protected_object_inventory(localhost_root));
    inventory.extend(
        gateway_transaction_effects::principal_root_protected_object_inventory(localhost_root),
    );
    inventory
}

pub(in crate::api) use gateway_home_runtime::capsule_icon_variants;
pub(super) use gateway_home_runtime::{viewer_object_shell_description, viewer_object_shell_title};
pub(in crate::api) use gateway_home_system::profile_readiness_for_principal;
use gateway_home_system::*;
pub(crate) use gateway_home_system::{
    authorize_home_engine_preparation_cancellation, authorize_home_service_engine,
    authorize_home_service_exit, carrier_source_is_contact_of, sync_runtime_services_mailboxes,
};
use gateway_home_terminal::*;
pub(crate) use gateway_home_token::home_launch_auth_data_dir;
#[cfg(test)]
pub(super) use gateway_home_token::home_session_cookie_name;
#[cfg(test)]
pub(crate) use gateway_home_token::set_test_home_launch_auth_data_dir;
pub(super) use gateway_home_token::HomeLaunchTokenContext;
pub(crate) use gateway_home_token::RuntimeWalletAuthority;
pub(super) use gateway_home_token::{
    home_browser_origin, home_launch_token_header, home_session_clear_cookie_header,
    home_session_cookie_header_for_token, issue_home_launch_token_for_auth_grant,
    issue_home_projection_launch_token_with_context, require_app_runtime_wallet_authority,
    require_carried_home_launch_token, require_home_launch_token,
    require_home_launch_token_binding, require_home_launch_token_context,
    require_home_launch_token_for_any_app_context, require_home_launch_token_for_any_context,
    require_home_projection_launch_token_context, require_home_runtime_wallet_authority,
    require_home_token, require_home_token_context, require_home_viewer_launch_token_context,
    require_internal_shell_launch_grant_for_any_context,
    require_internal_shell_runtime_wallet_authority, require_runtime_wallet_authority,
    runtime_wallet_authority, HomeLaunchContext, RequiredHomeLaunchToken,
};
use gateway_home_update::*;

#[cfg(test)]
#[allow(unused_imports)]
pub(super) use gateway_home_system_ai_provider::{
    clear_hosted_ai_validate_doubles, install_openrouter_models_double,
    install_venice_validate_double, OpenRouterModelsDouble, VeniceAuthDouble,
};

#[cfg(test)]
pub(in crate::api) use gateway_home_token::{
    issue_expired_home_launch_token_with_context, issue_home_launch_token,
    issue_home_launch_token_with_context, local_home_launch_token_context, uuid_like_token,
};
use gateway_home_wallet_connector::*;
use gateway_inbox::*;
use gateway_inspect_actions::*;
use gateway_marketplace::*;
use gateway_marketplace_buy::*;
pub(crate) use gateway_marketplace_buy::{
    runtime_custody_buy_offer_via_gateway, RuntimeMarketBuyRefusal,
};
use gateway_marketplace_directory::*;
use gateway_marketplace_listing::*;
use gateway_origin::*;
use gateway_passkey_step_up::*;
#[cfg(test)]
pub(crate) use gateway_passkey_step_up::{
    advance_passkey_step_up_clock_for_test, consumed_passkey_step_up_count_for_test,
    issue_passkey_step_up_token_at_for_test, issue_passkey_step_up_token_for_test,
};
pub(super) use gateway_passkey_step_up::{
    consume_or_recover_passkey_step_up_effect, consume_passkey_step_up_token,
    consume_passkey_step_up_token_with_approver, require_hosted_step_up_launch,
};
use gateway_provider_proxy::*;
pub(crate) use gateway_provider_proxy::{
    bus_model_provider_request, creator_publish_continuation_completed,
    place_runtime_custody_listing_copies, resolve_runtime_custody_creator_publish_binding,
    runtime_custody_buy_via_gateway, runtime_custody_download_owned_copy_via_gateway,
    runtime_custody_publish_object_via_gateway, runtime_custody_publish_via_gateway,
    ResolvedProtectedContentMintReceipt, ResolvedProtectedContentVerifiedListing,
};
#[cfg(test)]
pub(crate) use gateway_provider_proxy::{
    runtime_custody_publish_creator_tail_for_test, runtime_custody_resume_creator_tail_for_test,
};
use gateway_public_ipfs::*;
use gateway_room::*;
pub(crate) use gateway_room::{
    cookie_value_from_headers, request_uses_tls, set_browser_session_cookie_header,
};
pub(crate) use gateway_server::advertised_gateway_urls;
pub use gateway_server::start_gateway_server;
pub(crate) use gateway_server::start_gateway_server_with_collaboration_context;
pub(crate) use gateway_server::start_gateway_server_with_ready;
pub use gateway_server::GatewayCollaborationContext;
use gateway_site::*;
pub(super) use gateway_site::{content_type, validate_file_path};
use gateway_transaction_effects::*;
use gateway_wallet::*;
pub(crate) use gateway_wallet::{
    ensure_wallet_connector_configured, ensure_wallet_connector_configured_async,
};

/// A capsule this Home does not offer is absent everywhere: not served, not
/// launchable and not in the catalog. Services is hidden until sharing moves
/// into People; WalletConnect waits for an operator-pinned config.
// Async callers yield while synchronous inventory reads verify pinned assets.
pub(crate) async fn blocking_capsule_inventory<T: Send + 'static>(
    read: impl FnOnce() -> T + Send + 'static,
) -> T {
    tokio::task::spawn_blocking(read)
        .await
        .expect("capsule inventory worker failed")
}

pub(crate) async fn capsule_is_offered_async(data_dir: &std::path::Path, name: &str) -> bool {
    capsule_visibility_policy(data_dir, name)
        && ensure_wallet_connector_configured_async(data_dir, name)
            .await
            .is_ok()
}

pub(crate) fn capsule_is_offered(data_dir: &std::path::Path, name: &str) -> bool {
    capsule_visibility_policy(data_dir, name)
        && ensure_wallet_connector_configured(data_dir, name).is_ok()
}

fn capsule_visibility_policy(data_dir: &std::path::Path, name: &str) -> bool {
    if name == SERVICES_CAPSULE_ID {
        return false;
    }
    if name != CUSTODY_CAPSULE_ID {
        return true;
    }
    let wci_operated = crate::host_trust::host_trusted(data_dir);
    let pool_installed = match crate::custody_pool_setup::pool_installed(data_dir) {
        Ok(installed) => installed,
        Err(error) => {
            tracing::warn!(
                error = %format!("{error:#}"),
                "Custody installation state is unreadable; keeping Custody visible"
            );
            return true;
        }
    };
    let pool_served =
        match crate::protected_content_config::served_custody_pool_configured_read_only(data_dir) {
            Ok(served) => served,
            Err(error) => {
                tracing::warn!(
                    error = %format!("{error:#}"),
                    "Custody served-pool state is unreadable; keeping Custody visible"
                );
                return true;
            }
        };
    let operator_enabled = std::env::var("ELASTOS_CUSTODY_UI")
        .ok()
        .is_some_and(|value| {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "enabled"
            )
        });
    custody_capsule_visible(wci_operated, pool_installed, pool_served, operator_enabled)
}

fn custody_capsule_visible(
    wci_operated: bool,
    pool_installed: bool,
    pool_served: bool,
    operator_enabled: bool,
) -> bool {
    wci_operated || pool_installed || pool_served || operator_enabled
}
pub(super) use gateway_wallet_adapter::RuntimeWalletAdapter;

/// Largest single file the gateway serves or Library accepts (100 MiB). Gateway
/// reads ask the local store for at most this, below the transfer ceiling.
const MAX_GATEWAY_FILE_SIZE: usize = 100 * 1024 * 1024;
const _: () = assert!(MAX_GATEWAY_FILE_SIZE <= elastos_common::MAX_WHOLE_CONTENT_BYTES);
const LIBRARY_UPLOAD_CHUNK_MAX_BYTES: usize = 768 * 1024;
const BROWSER_FILE_UPLOAD_BYTES: usize = 16 * 1024 * 1024;
const BROWSER_INPUT_BODY_MAX_BYTES: usize = (BROWSER_FILE_UPLOAD_BYTES.div_ceil(3) * 4) + 64 * 1024;
const GATEWAY_VERSION: &str = env!("ELASTOS_VERSION");
const MANAGED_WALLET_CHAIN_NAMESPACES: &[&str] = &[
    "eip155:20",
    "eip155:8453",
    "bip122:000000000019d6689c085ae165831e93",
];
const WALLET_APPROVAL_REQUEST_TTL_SECS: u64 = 10 * 60;
const WALLET_PRICE_CACHE_TTL_SECS: u64 = 90;
const WALLET_PRICE_API_URL: &str = "https://api.coingecko.com/api/v3/simple/price";
const WALLET_PRICE_SOURCE_ENV: &str = "ELASTOS_WALLET_PRICE_SOURCE";
const WALLET_PRICE_HTTP_APPROVED_ENV: &str = "ELASTOS_WALLET_PRICE_HTTP_APPROVED";
const WALLET_PRICE_POLICY_SCHEMA: &str = "elastos.wallet.price-policy/v1";
const WALLET_PRICE_POLICY_ROOT: &str = "localhost://Local/Shared/System/Wallet";
const WALLET_PRICE_POLICY_FILE: &str = "price-policy.json";
const WALLET_PRICE_HTTP_REQUEST_ID: &str = "wallet-prices";
const WALLET_PRICE_HTTP_APPROVE_ACTION_ID: &str = "wallet-price-http-approve:coingecko";
const WALLET_PRICE_HTTP_DENY_ACTION_PREFIX: &str = "wallet-price-http-deny:";

// Channel discovery for the creator page. The directory is an INDEX, never an
// authority: it says which channels a creator is likely to want offered, and
// the chain decides whether a mint on the chosen one is permitted. It is
// therefore allowed to be absent, stale or wrong without blocking a mint --
// the picker keeps the configured channel and a typed address either way.
//
// Deliberately its own policy, request and actions rather than the wallet's:
// approving market prices must not silently approve a second external service.
const CREATOR_CHANNELS_CACHE_TTL_SECS: u64 = 5 * 60;
const CREATOR_CHANNELS_SOURCE_ENV: &str = "ELASTOS_CREATOR_CHANNELS_SOURCE";
/// The GraphQL index of on-chain state this Home reads.
///
/// Named for what it is rather than for the first question asked of it or for
/// whoever runs it today: the channel list is one query at this endpoint, and
/// anything else this Runtime later reads about chain state is the same
/// address. Creator and Marketplace share its read-only public-directory
/// grant; wallet, signing and write authority stay separate.
///
/// It indexes ONE chain, so a Home minting somewhere else must point this at
/// that chain's index; the default is the one this deployment settles on.
const ONCHAIN_GRAPHQL_URL_ENV: &str = "ELASTOS_ONCHAIN_GRAPHQL_URL";
const ONCHAIN_GRAPHQL_DEFAULT_URL: &str = "https://base.ela.city/api/2.0/graphql";
const CREATOR_CHANNELS_HTTP_APPROVED_ENV: &str = "ELASTOS_CREATOR_CHANNELS_HTTP_APPROVED";
const PUBLIC_DIRECTORY_POLICY_SCHEMA: &str = "elastos.public-directory-policy/v1";
const PUBLIC_DIRECTORY_POLICY_ROOT: &str = "localhost://Local/Shared/System/Catalog";
const PUBLIC_DIRECTORY_POLICY_FILE: &str = "public-directory-policy.json";
const CREATOR_CHANNELS_LEGACY_POLICY_SCHEMA: &str = "elastos.creator.channel-directory-policy/v1";
const CREATOR_CHANNELS_LEGACY_POLICY_ROOT: &str = "localhost://Local/Shared/System/Creator";
const CREATOR_CHANNELS_LEGACY_POLICY_FILE: &str = "channel-directory-policy.json";
const CREATOR_CHANNELS_HTTP_REQUEST_ID: &str = "creator-channels";
const CREATOR_CHANNELS_HTTP_APPROVE_ACTION_ID: &str =
    "creator-channels-http-approve:onchain-graphql";
const CREATOR_CHANNELS_HTTP_DENY_ACTION_PREFIX: &str = "creator-channels-http-deny:";

// The Marketplace reads the same index the Creator's picker reads, to list
// the channels that publish protected items. Either surface may request the
// shared read-only directory grant; their requests and audit streams remain
// distinct.
const MARKETPLACE_DIRECTORY_CACHE_TTL_SECS: u64 = 5 * 60;
const MARKETPLACE_DIRECTORY_SOURCE_ENV: &str = "ELASTOS_MARKETPLACE_DIRECTORY_SOURCE";
const MARKETPLACE_DIRECTORY_HTTP_APPROVED_ENV: &str = "ELASTOS_MARKETPLACE_DIRECTORY_HTTP_APPROVED";
const MARKETPLACE_DIRECTORY_LEGACY_POLICY_SCHEMA: &str = "elastos.marketplace.directory-policy/v1";
const MARKETPLACE_DIRECTORY_LEGACY_POLICY_ROOT: &str =
    "localhost://Local/Shared/System/Marketplace";
const MARKETPLACE_DIRECTORY_LEGACY_POLICY_FILE: &str = "market-directory-policy.json";
const MARKETPLACE_DIRECTORY_HTTP_REQUEST_ID: &str = "marketplace-directory";
const MARKETPLACE_DIRECTORY_HTTP_APPROVE_ACTION_ID: &str =
    "marketplace-directory-http-approve:onchain-graphql";
const MARKETPLACE_DIRECTORY_HTTP_DENY_ACTION_PREFIX: &str = "marketplace-directory-http-deny:";
pub(crate) const HOME_LAUNCH_TRUSTED_SIGNER_DID_ENV: &str =
    "ELASTOS_HOME_LAUNCH_TRUSTED_SIGNER_DID";
pub(crate) const HOME_LAUNCH_TRUSTED_AUTH_DATA_DIR_ENV: &str =
    "ELASTOS_HOME_LAUNCH_TRUSTED_AUTH_DATA_DIR";
pub const HOME_CLI_AUTH_CONTEXT_PRINCIPAL_ID_ENV: &str =
    "ELASTOS_HOME_CLI_AUTH_CONTEXT_PRINCIPAL_ID";
pub const HOME_CLI_AUTH_CONTEXT_SESSION_ID_ENV: &str = "ELASTOS_HOME_CLI_AUTH_CONTEXT_SESSION_ID";
pub const HOME_CLI_AUTH_CONTEXT_PROOF_BINDING_ID_ENV: &str =
    "ELASTOS_HOME_CLI_AUTH_CONTEXT_PROOF_BINDING_ID";
pub const HOME_CLI_AUTH_CONTEXT_GRANT_ID_ENV: &str = "ELASTOS_HOME_CLI_AUTH_CONTEXT_GRANT_ID";
pub const HOME_CLI_GATEWAY_API_URL_ENV: &str = "ELASTOS_HOME_CLI_GATEWAY_API_URL";
const WALLET_PRICE_IDS: &[(&str, &str)] = &[
    ("BTC", "bitcoin"),
    ("ETH", "ethereum"),
    ("ELA", "elastos"),
    ("USDC", "usd-coin"),
    ("USDT", "tether"),
];
pub(crate) const ROOM_SESSION_COOKIE: &str = "room-session";
pub(crate) const BROWSER_SESSION_COOKIE: &str = "browser-session";
pub(crate) const HOME_SESSION_COOKIE: &str = "home-session";
const HOME_LAUNCH_TOKEN_DOMAIN: &str = "elastos.home.launch.v4";
const HOME_LAUNCH_TOKEN_TTL_SECS: u64 = 12 * 60 * 60;
const HOME_BROWSER_STATE_SCHEMA: &str = "elastos.home.browser-state/v1";
const HOME_BROWSER_STATE_MAX_BYTES: usize = 64 * 1024;
const DOCUMENTS_CAPSULE_ID: &str = "documents";
const LIBRARY_CAPSULE_ID: &str = "library";
const CREATOR_CAPSULE_ID: &str = "creator";
const MARKETPLACE_CAPSULE_ID: &str = "marketplace";
const INBOX_CAPSULE_ID: &str = "inbox";
const PEOPLE_CAPSULE_ID: &str = "people";
const CUSTODY_CAPSULE_ID: &str = "custody";

/// Announce this Home's people from the Runtime. See
/// `gateway_collaboration_presence::publish_runtime_owned_presence`.
pub async fn publish_runtime_owned_presence(
    data_dir: &std::path::Path,
    port: &crate::collaboration_presence::CollaborationPresenceProductPort,
    now: u64,
) -> anyhow::Result<usize> {
    gateway_collaboration_presence::publish_runtime_owned_presence(data_dir, port, now).await
}

pub fn capsule_catalog_snapshot(data_dir: &std::path::Path) -> serde_json::Value {
    serde_json::to_value(gateway_capsule_catalog::capsule_catalog_summary(data_dir)).unwrap_or_else(
        |_| serde_json::json!({ "schema": "elastos.capsules.catalog/v1", "capsules": [] }),
    )
}

pub fn capsule_interface_registry_snapshot(data_dir: &std::path::Path) -> serde_json::Value {
    serde_json::to_value(gateway_capsule_catalog::capsule_interface_registry_summary(
        data_dir,
    ))
    .unwrap_or_else(
        |_| serde_json::json!({ "schema": "elastos.capsules.interfaces/v1", "interfaces": [] }),
    )
}

pub fn capsule_affordance_static_executable(
    method: &elastos_common::CapsuleAffordanceDescriptor,
) -> bool {
    gateway_capsule_catalog::capsule_affordance_static_executable(method)
}

pub fn home_services_snapshot(data_dir: &std::path::Path) -> serde_json::Value {
    serde_json::to_value(gateway_home_runtime::home_state(data_dir).services)
        .unwrap_or_else(|_| serde_json::json!({ "schema": "elastos.runtime.services/v1" }))
}

pub fn home_targets_snapshot(data_dir: &std::path::Path) -> serde_json::Value {
    serde_json::to_value(gateway_home_runtime::home_targets(data_dir))
        .unwrap_or_else(|_| serde_json::json!([]))
}

pub fn home_active_shell_snapshot(data_dir: &std::path::Path) -> anyhow::Result<serde_json::Value> {
    gateway_home_system::home_active_shell_snapshot_value(data_dir, None)
}

pub fn issue_local_runtime_home_launch_token(
    data_dir: &std::path::Path,
    app: &str,
) -> anyhow::Result<String> {
    gateway_home_token::issue_local_runtime_home_launch_token(data_dir, app)
}

fn gateway_owned_home_cli_launch_context_from_env(
    data_dir: &std::path::Path,
) -> anyhow::Result<Option<HomeLaunchTokenContext>> {
    if std::env::var_os(crate::runtime_control::GATEWAY_OWNED_HOME_TERMINAL_ENV).as_deref()
        != Some(OsStr::new("1"))
    {
        return Ok(None);
    }
    let required_env = |key: &str| -> anyhow::Result<String> {
        std::env::var(key)
            .ok()
            .map(|value| value.trim().to_string())
            .filter(|value| !value.is_empty())
            .ok_or_else(|| anyhow::anyhow!("{key} is missing"))
    };
    let proof_binding_id = std::env::var(HOME_CLI_AUTH_CONTEXT_PROOF_BINDING_ID_ENV).ok();
    Ok(Some(home_launch_token_context_from_parts(
        data_dir,
        &required_env(HOME_CLI_AUTH_CONTEXT_PRINCIPAL_ID_ENV)?,
        &required_env(HOME_CLI_AUTH_CONTEXT_SESSION_ID_ENV)?,
        proof_binding_id.as_deref(),
        &required_env(HOME_CLI_AUTH_CONTEXT_GRANT_ID_ENV)?,
    )?))
}

pub fn gateway_owned_home_cli_authority_available(data_dir: &std::path::Path) -> bool {
    gateway_owned_home_cli_launch_context_from_env(data_dir)
        .ok()
        .flatten()
        .is_some()
}

pub fn issue_gateway_owned_home_cli_launch_token(
    data_dir: &std::path::Path,
    app: &str,
) -> anyhow::Result<Option<String>> {
    let Some(context) = gateway_owned_home_cli_launch_context_from_env(data_dir)? else {
        return Ok(None);
    };
    let app = app.trim();
    if app.is_empty() {
        anyhow::bail!("home launch token context is incomplete");
    }
    Ok(Some(
        gateway_home_token::issue_home_projection_launch_token_with_context(
            data_dir, app, app, &context,
        )?,
    ))
}

pub fn gateway_owned_home_cli_active_shell_snapshot(
    data_dir: &std::path::Path,
) -> anyhow::Result<Option<serde_json::Value>> {
    let Some(context) = gateway_owned_home_cli_launch_context_from_env(data_dir)? else {
        return Ok(None);
    };
    Ok(Some(gateway_home_system::home_active_shell_snapshot_value(
        data_dir,
        Some(&context),
    )?))
}

fn home_launch_token_context_from_parts(
    data_dir: &std::path::Path,
    principal_id: &str,
    session_id: &str,
    proof_binding_id: Option<&str>,
    grant_id: &str,
) -> anyhow::Result<HomeLaunchTokenContext> {
    let principal_id = principal_id.trim();
    let session_id = session_id.trim();
    let grant_id = grant_id.trim();
    if principal_id.is_empty() || session_id.is_empty() || grant_id.is_empty() {
        anyhow::bail!("home launch token context is incomplete");
    }
    let proof_binding_id = proof_binding_id
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(ToOwned::to_owned);
    if let Some(proof_binding_id) = proof_binding_id.as_deref() {
        let auth_data_dir = gateway_home_token::home_launch_auth_data_dir(data_dir);
        let grant = crate::auth::load_active_session_grant(&auth_data_dir, session_id, now_ts())?;
        if grant.principal_id != principal_id
            || grant.proof_binding_id != proof_binding_id
            || grant.grant_id != grant_id
        {
            anyhow::bail!("home launch token authority context mismatch");
        }
    }
    Ok(HomeLaunchTokenContext {
        principal_id: principal_id.to_string(),
        session_id: session_id.to_string(),
        proof_binding_id,
        grant_id: grant_id.to_string(),
    })
}
const BROWSER_CAPSULE_ID: &str = "browser";
const SERVICES_CAPSULE_ID: &str = "services";
pub(crate) const SYSTEM_CAPSULE_ID: &str = "system";
const SYSTEM_ROUTE: &str = "/apps/system/";
const CHAT_ROOM_CAPSULE_ID: &str = "chat-room";
pub(crate) const WALLET_METAMASK_CAPSULE_ID: &str = "wallet-metamask";
pub(crate) const WALLET_CAPSULE_ID: &str = "wallet";
pub(crate) const WALLET_UNISAT_CAPSULE_ID: &str = "wallet-unisat";
pub(crate) const WALLET_WALLETCONNECT_CAPSULE_ID: &str = "wallet-walletconnect";
const WALLET_CONNECTOR_CAPSULE_IDS: &[&str] = &[
    WALLET_METAMASK_CAPSULE_ID,
    WALLET_UNISAT_CAPSULE_ID,
    WALLET_WALLETCONNECT_CAPSULE_ID,
];
pub(crate) const HOME_CAPSULE_ID: &str = "home";
pub(crate) const HOME_GUI_SHELL_ID: &str = "home-gui";
pub(crate) const HOME_CLI_SHELL_ID: &str = "home-cli";
pub(super) const HOME_ROUTE: &str = "/home/";
pub(crate) const WALLETCONNECT_CONFIG_SCHEMA: &str = "elastos.walletconnect.connector/v1";
pub(crate) const WALLETCONNECT_CONFIG_PATH: &str =
    "ElastOS/SystemServices/WalletConnect/config.json";
pub(crate) const WALLETCONNECT_SDK_PATH: &str =
    "capsules/wallet-walletconnect/vendor/reown-appkit.js";
pub(crate) const WALLETCONNECT_SDK_PACKAGE: &str = "@walletconnect/ethereum-provider";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WalletConnectConnectorConfig {
    schema: String,
    project_id: String,
    sdk_package: String,
    sdk_version: String,
    sdk_sha256: String,
}

static WALLET_PRICE_CACHE: OnceLock<tokio::sync::Mutex<Option<WalletPriceCache>>> = OnceLock::new();

#[derive(Debug, Clone)]
struct WalletPriceCache {
    as_of: u64,
    prices: BTreeMap<String, WalletPriceQuote>,
}

#[derive(Debug, Clone, Serialize)]
struct WalletPriceQuote {
    usd: f64,
    #[serde(rename = "change24h")]
    change_24h: f64,
}

#[derive(Debug, Serialize)]
struct WalletPricesResponse {
    #[serde(rename = "asOf")]
    as_of: u64,
    stale: bool,
    unavailable: bool,
    prices: BTreeMap<String, WalletPriceQuote>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
}

/// One channel a creator may mint on, as the directory reports it.
///
/// Everything here is display: a reader decides what to show, never what is
/// permitted. `address` is the only field the mint itself uses, and it is
/// checked on chain before anything is signed.
#[derive(Debug, Clone, Serialize)]
struct CreatorChannelEntry {
    address: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    name: String,
    /// True for the channel this Runtime is configured to mint on, which is
    /// offered whether or not the directory knows about it.
    configured: bool,
}

#[derive(Debug, Serialize)]
struct CreatorChannelsResponse {
    #[serde(rename = "asOf")]
    as_of: u64,
    stale: bool,
    /// The directory could not be read. The picker still works: it keeps the
    /// configured channel and a typed address.
    unavailable: bool,
    /// The directory has not been approved for external HTTP yet, so the page
    /// can offer the approval rather than reporting a failure.
    #[serde(rename = "needsApproval")]
    needs_approval: bool,
    channels: Vec<CreatorChannelEntry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    note: Option<String>,
    /// Why there was nobody to ask the directory about, as a stable code the
    /// page turns into the one step that fixes it. Approving the directory
    /// fixes none of these, so `needs_approval` is never set with it.
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<&'static str>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WalletPricePolicy {
    schema: String,
    source: String,
    external_http_approved: bool,
    approved_by_principal_id: String,
    approved_at: u64,
}

#[derive(Clone)]
pub struct GatewayState {
    pub(crate) browser_internet: Arc<BrowserInternetService>,
    pub(crate) walletconnect: Arc<gateway_walletconnect::WalletConnectService>,
    pub(crate) carrier_endpoint: Option<iroh::Endpoint>,
    pub provider_registry: Option<Arc<ProviderRegistry>>,
    pub(crate) collaboration_chat_product_port:
        Option<crate::collaboration_product::CollaborationChatProductPort>,
    pub(crate) collaboration_presence_product_port:
        Option<crate::collaboration_presence::CollaborationPresenceProductPort>,
    pub(crate) collaboration_discovery_service:
        Option<crate::collaboration_discovery_runtime::CollaborationDiscoveryService>,
    pub identity_manager: Arc<OnceLock<Arc<tokio::sync::Mutex<IdentityManager>>>>,
    pub cache_dir: PathBuf,
    /// Runtime data directory backing rooted Publisher/Edge/MyWebSite state.
    pub data_dir: PathBuf,
}

#[derive(Clone)]
struct TrustedGatewayApiUrl(Arc<str>);

pub(crate) fn is_trusted_home_shell_id(name: &str) -> bool {
    matches!(name, HOME_GUI_SHELL_ID | HOME_CLI_SHELL_ID)
}

impl GatewayState {
    pub(crate) fn identity_manager(
        &self,
    ) -> anyhow::Result<Arc<tokio::sync::Mutex<IdentityManager>>> {
        if let Some(manager) = self.identity_manager.get() {
            return Ok(manager.clone());
        }

        let manager = Arc::new(tokio::sync::Mutex::new(IdentityManager::new(
            self.data_dir.clone(),
        )?));
        if self.identity_manager.set(manager.clone()).is_ok() {
            return Ok(manager);
        }
        self.identity_manager
            .get()
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("passkey identity manager unavailable"))
    }
}

pub fn gateway_router(state: GatewayState) -> Router {
    gateway_router_with_api_url(state, "http://localhost".to_string())
}

fn apply_capsule_cors_headers(headers: &mut HeaderMap, origin: &HeaderValue) {
    headers.insert(
        axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
        origin.clone(),
    );
    headers.append(
        axum::http::header::VARY,
        HeaderValue::from_static(
            "Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
        ),
    );
}

fn gateway_router_with_api_url(state: GatewayState, gateway_api_url: String) -> Router {
    let public_viewer_config =
        crate::protected_content_config::load_public_web_viewer_config(&state.data_dir)
            .unwrap_or_else(|error| {
                tracing::warn!(
                    error = ?error,
                    "public web viewer configuration failed closed"
                );
                gateway_public_web_viewer::PublicWebViewerConfig::default()
            });
    let public_viewer_backend: Arc<dyn gateway_public_web_viewer::PublicWebViewerBackend> =
        Arc::new(
            gateway_public_web_viewer_backend::GatewayPublicWebViewerBackend::new(
                state.data_dir.clone(),
                state.provider_registry.clone(),
            ),
        );
    let public_viewer =
        gateway_public_web_viewer::router(public_viewer_config, public_viewer_backend.clone())
            .unwrap_or_else(|error| {
                tracing::warn!(error = ?error, "public web viewer failed closed");
                gateway_public_web_viewer::router(
                    gateway_public_web_viewer::PublicWebViewerConfig::default(),
                    public_viewer_backend,
                )
                .expect("the safe-off public web viewer configuration is valid")
            });
    gateway_router_with_public_viewer(state, gateway_api_url, public_viewer)
}

fn gateway_router_with_public_viewer(
    state: GatewayState,
    gateway_api_url: String,
    public_viewer: Router,
) -> Router {
    let frontdoor = gateway_frontdoor::GatewayFrontDoor::load(&state.data_dir, &gateway_api_url)
        .unwrap_or_default();
    let admission_state = state.clone();
    let user_content = Router::new()
        .route("/", get(serve_public_root))
        .route("/s/:cid", get(redirect_cid_root))
        .route("/s/:cid/", get(serve_cid_root))
        .route("/s/:cid/*path", get(serve_cid_file))
        .route("/content/:cid", get(serve_ipfs_cid_root))
        // A file inside a CID bundle, read by this Home's own app with its token.
        .route("/content/:cid/*path", get(serve_cid_file))
        // IPFS-compatible paths so install.sh can use this gateway like ipfs.io.
        .route("/ipfs/:cid", get(serve_ipfs_cid_root))
        .route("/ipfs/:cid/", get(serve_cid_root))
        .route("/ipfs/:cid/*path", get(serve_cid_file))
        .route("/*path", get(serve_public_site_path))
        .layer(axum::middleware::map_response(sandbox_content_response));

    let home_router = Router::new()
        .merge(user_content)
        .route(
            "/api/apps/browser/internet",
            get(gateway_browser_internet::summary).post(gateway_browser_internet::action),
        )
        .route("/healthz", get(healthz))
        .route(
            "/api/auth/evm/challenge",
            post(super::auth_gateway::evm_challenge),
        )
        .route(
            "/api/auth/evm/verify",
            post(super::auth_gateway::evm_verify),
        )
        .route(
            "/api/auth/btc/challenge",
            post(super::auth_gateway::btc_challenge),
        )
        .route(
            "/api/auth/btc/verify",
            post(super::auth_gateway::btc_verify),
        )
        .route(
            "/api/auth/sessions/:session_id/revoke",
            post(super::auth_gateway::revoke_session),
        )
        .route(
            "/api/auth/sessions/sign-out",
            post(super::auth_gateway::sign_out_session),
        )
        .route(
            "/api/auth/sessions/refresh",
            post(super::auth_gateway::refresh_session),
        )
        .route(
            "/api/auth/passkey/status",
            get(super::auth_gateway::passkey_status),
        )
        .route("/api/auth/passkeys", get(super::auth_gateway::passkey_list))
        .route(
            "/api/auth/recovery/status",
            get(super::auth_gateway::recovery_status),
        )
        .route(
            "/api/auth/recovery/full-export",
            post(super::auth_gateway::full_recovery_bundle_export),
        )
        .merge(
            Router::new()
                .route(
                    "/api/auth/recovery/full-import",
                    post(super::auth_gateway::full_recovery_bundle_import_upload),
                )
                .route(
                    "/api/auth/owner-recovery/complete",
                    post(super::auth_gateway::owner_recovery_complete_upload),
                )
                .layer(DefaultBodyLimit::max(
                    super::auth_gateway::MAX_RECOVERY_KIT_REQUEST_BYTES,
                ))
                .layer(Extension(Arc::new(tokio::sync::Semaphore::new(2)))),
        )
        .route(
            "/api/auth/passkeys/:proof_binding_id/revoke",
            post(super::auth_gateway::passkey_revoke),
        )
        .route(
            "/api/auth/passkeys/:proof_binding_id/promote-admin",
            post(super::auth_gateway::passkey_promote_admin),
        )
        .route(
            "/api/auth/passkeys/:proof_binding_id/demote-guest",
            post(super::auth_gateway::passkey_demote_guest),
        )
        .route(
            "/api/auth/passkey/register/begin",
            post(super::auth_gateway::passkey_register_begin)
                .layer(DefaultBodyLimit::max(96 * 1024)),
        )
        .route(
            "/api/auth/passkey/register/complete",
            post(super::auth_gateway::passkey_register_complete)
                .layer(DefaultBodyLimit::max(96 * 1024)),
        )
        .route(
            "/api/auth/passkey/add/begin",
            post(super::auth_gateway::passkey_add_begin).layer(DefaultBodyLimit::max(96 * 1024)),
        )
        .route(
            "/api/auth/passkey/add/complete",
            post(super::auth_gateway::passkey_add_complete).layer(DefaultBodyLimit::max(96 * 1024)),
        )
        .route(
            "/api/auth/owner-recovery/begin",
            post(super::auth_gateway::owner_recovery_begin),
        )
        .route(
            "/api/auth/passkey/authenticate/begin",
            post(super::auth_gateway::passkey_authenticate_begin),
        )
        .route(
            "/api/auth/passkey/authenticate/cancel",
            post(super::auth_gateway::passkey_authenticate_cancel),
        )
        .route(
            "/api/auth/passkey/authenticate/complete",
            post(super::auth_gateway::passkey_authenticate_complete)
                .layer(DefaultBodyLimit::max(96 * 1024)),
        )
        .route(
            "/api/auth/wallet-methods",
            get(gateway_wallet_signin::list).layer(DefaultBodyLimit::max(96 * 1024)),
        )
        .route(
            "/api/auth/wallet-methods/begin",
            post(gateway_wallet_signin::method_begin).layer(DefaultBodyLimit::max(96 * 1024)),
        )
        .route(
            "/api/auth/wallet-methods/complete",
            post(gateway_wallet_signin::method_complete).layer(DefaultBodyLimit::max(96 * 1024)),
        )
        .route(
            "/api/auth/wallet/signin/begin",
            post(gateway_wallet_signin::signin_begin).layer(DefaultBodyLimit::max(96 * 1024)),
        )
        .route(
            "/api/auth/wallet/signin/select",
            post(gateway_wallet_signin::select).layer(DefaultBodyLimit::max(96 * 1024)),
        )
        .route(
            "/api/auth/wallet/signin/complete",
            post(gateway_wallet_signin::signin_complete).layer(DefaultBodyLimit::max(96 * 1024)),
        )
        .route(
            "/api/auth/wallet/cancel",
            post(gateway_wallet_signin::cancel).layer(DefaultBodyLimit::max(96 * 1024)),
        )
        .route(
            "/api/auth/passkey-step-up/begin",
            post(passkey_step_up_begin).layer(DefaultBodyLimit::max(96 * 1024)),
        )
        .route(
            "/api/auth/passkey-step-up/complete",
            post(passkey_step_up_complete).layer(DefaultBodyLimit::max(96 * 1024)),
        )
        .route(
            "/api/auth/passkey-step-up/cancel",
            post(passkey_step_up_cancel).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/api/browser/session/request",
            post(super::browser_sessions::browser_session_request),
        )
        .route(
            "/api/browser/session/request/:request_id",
            get(super::browser_sessions::browser_session_request_status),
        )
        .route(
            "/api/provider/object/events/stream",
            get(gateway_library_events_stream),
        )
        .route(
            "/api/provider/object/download/raw",
            get(gateway_library_download),
        )
        .route(
            "/api/provider/object/upload",
            put(gateway_library_upload).layer(DefaultBodyLimit::max(MAX_GATEWAY_FILE_SIZE)),
        )
        .route(
            "/api/provider/object/upload/start",
            post(gateway_library_upload_start),
        )
        .route(
            "/api/provider/object/upload/:upload_id/chunk",
            put(gateway_library_upload_chunk)
                .layer(DefaultBodyLimit::max(LIBRARY_UPLOAD_CHUNK_MAX_BYTES)),
        )
        .route(
            "/api/provider/object/upload/:upload_id/finish",
            post(gateway_library_upload_finish),
        )
        .route(
            "/api/provider/object/upload/:upload_id",
            delete(gateway_library_upload_cancel),
        )
        .route("/api/provider/:scheme/:op", post(gateway_provider_proxy))
        .route("/release.json", get(serve_release_manifest))
        .route("/release-head.json", get(serve_release_head))
        .route("/install.sh", get(serve_install_script))
        .route(
            "/.well-known/elastos/site-head.json",
            get(serve_site_head_document),
        )
        .route(
            "/.well-known/elastos/carrier-bootstrap.json",
            get(gateway_carrier_bootstrap),
        )
        .route("/api/carrier/bootstrap", get(gateway_carrier_bootstrap))
        .route(
            "/api/apps/chat-room/contacts/request",
            post(chat_room_contact_request),
        )
        .route(
            "/api/apps/chat-room/contacts/profile-id",
            post(chat_room_contact_profile_id),
        )
        .route(
            "/api/apps/chat-room/community-presence/request",
            post(chat_room_community_presence_request),
        )
        .route("/artifacts/*path", get(serve_artifact_file))
        .route(
            "/api/apps/assistant/workspace",
            get(gateway_assistant::assistant_workspace_get)
                .put(gateway_assistant::assistant_workspace_put)
                .layer(DefaultBodyLimit::max(
                    gateway_assistant::ASSISTANT_WORKSPACE_MAX_BYTES,
                )),
        )
        .route(
            "/api/apps/assistant/workspace-v2",
            get(gateway_assistant_workspace_v2::get)
                .put(gateway_assistant_workspace_v2::put)
                .layer(DefaultBodyLimit::max(
                    gateway_assistant_workspace_v2::MAX_BYTES,
                )),
        )
        .route(
            "/api/apps/home-agent/workspace",
            get(gateway_home_agent::home_agent_workspace_get)
                .put(gateway_home_agent::home_agent_workspace_put)
                .layer(DefaultBodyLimit::max(
                    gateway_home_agent::HOME_AGENT_WORKSPACE_MAX_BYTES,
                )),
        )
        .route(
            "/api/apps/system/summary",
            get(system_summary)
                .post(system_update_apply)
                .layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/api/apps/system/update-background",
            post(gateway_update_notice::set_background).layer(DefaultBodyLimit::max(1024)),
        )
        .route(
            "/api/apps/system/update-channel",
            post(system_source_switch_channel).layer(DefaultBodyLimit::max(8 * 1024)),
        )
        .route(
            "/api/apps/system/appearance/preferences",
            post(system_appearance_preferences_update),
        )
        .route(
            "/api/apps/system/appearance/background-image",
            post(system_background_image_update)
                .delete(system_background_image_reset)
                .layer(DefaultBodyLimit::max(
                    HOME_BACKGROUND_IMAGE_TRANSPORT_MAX_BYTES,
                )),
        )
        .route(
            "/api/apps/system/appearance/background-overlay",
            post(system_background_overlay_update),
        )
        .route(
            "/api/apps/system/access/guest-registration",
            post(system_guest_registration_update),
        )
        .route(
            "/api/apps/system/community",
            get(system_community_membership_get).post(system_community_membership_update),
        )
        .route(
            "/api/apps/system/community/presence",
            get(system_community_presence_get).post(system_community_presence_update),
        )
        .route(
            "/api/apps/system/ai-provider",
            get(gateway_home_system_ai_provider::system_ai_provider_get)
                .post(gateway_home_system_ai_provider::system_ai_provider_save)
                .delete(gateway_home_system_ai_provider::system_ai_provider_delete),
        )
        .route(
            "/api/apps/system/ai-provider/validate",
            post(gateway_home_system_ai_provider::system_ai_provider_validate),
        )
        .route(
            "/api/apps/system/ai-provider/staged",
            delete(gateway_home_system_ai_provider::system_ai_provider_discard_staged),
        )
        .route(
            "/api/apps/system/approval-lens/revoke",
            post(gateway_home_system_ai_provider::system_approval_lens_revoke),
        )
        .route(
            "/api/apps/system/ai-provider/share",
            post(gateway_home_system_ai_provider::system_ai_provider_share),
        )
        .route(
            "/api/apps/system/wallet/approvals",
            get(system_wallet_approvals),
        )
        .route(
            "/api/apps/system/wallet/managed",
            post(system_wallet_managed_create),
        )
        .route(
            "/api/apps/system/wallet/default",
            post(system_wallet_default_update),
        )
        .route(
            "/api/apps/system/wallet/approvals/:request_id/reject",
            post(system_wallet_approval_reject),
        )
        .route(
            "/api/apps/system/wallet/approvals/:request_id/approve",
            post(system_wallet_approval_approve),
        )
        .route("/api/apps/wallet/wallet/summary", get(wallet_app_summary))
        .route("/api/apps/wallet/wallet/inventory", get(wallet_inventory))
        .route("/api/wallet/prices", get(wallet_prices))
        .route(
            "/api/apps/wallet-walletconnect/internet",
            get(gateway_walletconnect::internet).post(gateway_walletconnect::internet),
        )
        .route(
            "/api/apps/wallet-walletconnect/storage",
            get(gateway_walletconnect::storage)
                .post(gateway_walletconnect::storage)
                .delete(gateway_walletconnect::storage),
        )
        .route(
            "/api/apps/wallet-walletconnect/relay",
            get(gateway_walletconnect::relay),
        )
        .route(
            "/api/apps/wallet-walletconnect/relay-admission",
            post(gateway_walletconnect::admission),
        )
        .route("/api/creator/channels", get(creator_channels))
        .route(
            "/api/protected-content/default-pool/connect",
            post(protected_content_default_pool_connect),
        )
        .route("/api/wallet/qr", post(wallet_receive_qr))
        .route(
            "/api/apps/wallet/wallet/managed",
            post(wallet_app_managed_create),
        )
        .route(
            "/api/apps/wallet/wallet/default",
            post(wallet_app_default_update),
        )
        .route(
            "/api/apps/wallet/wallet/accounts/:account_id",
            delete(wallet_app_account_delete).put(wallet_app_account_rename),
        )
        .route(
            "/api/apps/wallet/wallet/accounts/:account_id/recovery-key",
            post(wallet_app_account_recovery_key),
        )
        .route(
            "/api/apps/wallet/wallet/accounts/import-recovery-key",
            post(wallet_app_account_import_recovery_key),
        )
        .route(
            "/api/apps/wallet/wallet/approvals/:request_id/reject",
            post(wallet_app_approval_reject),
        )
        .route(
            "/api/apps/wallet/wallet/approvals/:request_id/approve",
            post(wallet_app_external_approval_approve),
        )
        .route(
            "/api/apps/wallet/wallet/approvals/:request_id/complete",
            post(wallet_app_external_approval_complete),
        )
        .route(
            "/api/apps/wallet/wallet/managed-approvals/:request_id/approve",
            post(wallet_app_managed_approval_approve),
        )
        .route(
            "/api/apps/wallet/wallet/send",
            post(wallet_app_send_transaction),
        )
        .route(
            "/api/apps/browser/summary",
            get(gateway_browser::browser_app_summary),
        )
        .route(
            "/api/apps/browser/open",
            post(gateway_browser::browser_app_open),
        )
        .route(
            "/api/apps/browser/open/:open_id",
            get(gateway_browser::browser_app_open_status),
        )
        .route(
            "/api/apps/browser/profile/reset",
            post(gateway_browser::browser_app_profile_reset),
        )
        .route(
            "/api/apps/browser/pages/:page_id/status",
            get(gateway_browser::browser_app_page_status),
        )
        .route(
            "/api/apps/browser/pages/:page_id/diagnostics",
            get(gateway_browser::browser_app_page_diagnostics),
        )
        .route(
            "/api/apps/browser/pages/:page_id/inspect",
            get(gateway_browser::browser_app_page_inspection_capabilities)
                .post(gateway_browser::browser_app_page_inspect),
        )
        .route(
            "/api/apps/browser/pages/:page_id/operator-requests",
            get(gateway_browser::gateway_browser_operator::pending_admissions)
                .post(gateway_browser::gateway_browser_operator::request_admission),
        )
        .route(
            "/api/apps/browser/pages/:page_id/operator-requests/:id",
            get(gateway_browser::gateway_browser_operator::admission_status)
                .post(gateway_browser::gateway_browser_operator::approve_admission)
                .delete(gateway_browser::gateway_browser_operator::revoke_admission),
        )
        .route(
            "/api/apps/browser/pages/:page_id/operator-requests/:id/inspect",
            post(gateway_browser::gateway_browser_operator::operator_inspect)
                .layer(DefaultBodyLimit::max(8192)),
        )
        .route(
            "/api/apps/browser/pages/:page_id/operator-requests/:id/detach",
            post(gateway_browser::gateway_browser_operator::detach_operator),
        )
        .route(
            "/api/apps/browser/pages/:page_id/heartbeat",
            post(gateway_browser::browser_app_page_heartbeat),
        )
        .route(
            "/api/apps/browser/pages/:page_id/input",
            post(gateway_browser::browser_app_page_input)
                .layer(DefaultBodyLimit::max(BROWSER_INPUT_BODY_MAX_BYTES)),
        )
        .route(
            "/api/apps/browser/pages/:page_id/close",
            post(gateway_browser::browser_app_page_close),
        )
        .route(
            "/api/apps/browser/pages/:page_id/webrtc",
            post(gateway_browser::browser_app_page_webrtc),
        )
        .route(
            "/api/apps/browser/wallet/request-accounts",
            post(gateway_browser::browser_app_wallet_request_accounts)
                .options(gateway_browser::browser_app_wallet_cors_preflight),
        )
        .route(
            "/api/apps/browser/wallet/request-signature",
            post(gateway_browser::browser_app_wallet_request_signature)
                .options(gateway_browser::browser_app_wallet_cors_preflight),
        )
        .route(
            "/api/apps/browser/wallet/bridge",
            get(gateway_browser::browser_app_wallet_bridge)
                .options(gateway_browser::browser_app_wallet_cors_preflight),
        )
        .route(
            "/api/apps/browser/wallet/request-transaction",
            post(gateway_browser::browser_app_wallet_request_transaction)
                .options(gateway_browser::browser_app_wallet_cors_preflight),
        )
        .route(
            "/api/apps/browser/wallet/read",
            post(gateway_browser::browser_app_wallet_read)
                .options(gateway_browser::browser_app_wallet_cors_preflight),
        )
        .route(
            "/api/apps/browser/wallet/broadcast-transaction",
            post(gateway_browser::browser_app_wallet_broadcast_transaction)
                .options(gateway_browser::browser_app_wallet_cors_preflight),
        )
        .route(
            "/api/apps/browser/wallet/approvals/:request_id",
            get(gateway_browser::browser_app_wallet_approval_status)
                .options(gateway_browser::browser_app_wallet_cors_preflight),
        )
        .route(
            "/api/apps/home/wallet-connector/evm/link/challenge",
            post(home_wallet_connector_evm_link_challenge),
        )
        .route(
            "/api/apps/home/wallet-connector/evm/link/verify",
            post(home_wallet_connector_evm_link_verify),
        )
        .route(
            "/api/apps/home/wallet-connector/bitcoin/link/challenge",
            post(home_wallet_connector_bitcoin_link_challenge),
        )
        .route(
            "/api/apps/home/wallet-connector/bitcoin/link/verify",
            post(home_wallet_connector_bitcoin_link_verify),
        )
        .route(
            "/api/apps/home/wallet-connector/approvals/:request_id/handoff",
            post(home_wallet_connector_approval_handoff),
        )
        .route(
            "/api/apps/home/wallet-connector/approvals/:request_id/complete",
            post(home_wallet_connector_approval_complete),
        )
        .route(
            "/api/apps/:wallet_connector/wallet/approvals",
            get(wallet_connector_approvals),
        )
        .route(
            "/api/apps/:wallet_connector/wallet/config",
            get(wallet_connector_config),
        )
        .route(
            "/api/apps/:wallet_connector/wallet/accounts",
            get(wallet_connector_accounts),
        )
        .route(
            "/api/apps/:wallet_connector/wallet/approvals/:request_id/approve",
            post(wallet_connector_approval_approve),
        )
        .route(
            "/api/apps/:wallet_connector/wallet/approvals/:request_id/complete",
            post(wallet_connector_approval_complete),
        )
        .route(
            "/api/apps/home/appearance/preferences",
            post(home_appearance_preferences_update),
        )
        .route("/api/apps/home/summary", get(home_summary))
        .route("/api/apps/home/events", get(home_events))
        .route("/api/apps/home/events/stream", get(home_events_stream))
        .route(
            "/api/apps/home/state",
            get(home_browser_state_get).post(home_browser_state_update),
        )
        .route(
            "/api/apps/home/active-shell",
            get(home_active_shell_get).post(home_active_shell_update),
        )
        .route(
            "/api/apps/home/appearance/background-image",
            get(home_background_image),
        )
        .route("/api/apps/home/runtime/ensure", post(home_runtime_ensure))
        .route(
            "/api/apps/home/launch",
            post(|state, headers, input| async move {
                home_launch(state, headers, input, &crate::setup::detect_platform()).await
            }),
        )
        .route("/api/apps/home/external-link", post(home_external_link))
        .route(
            "/api/apps/home/shared-content/check",
            post(home_shared_content_check),
        )
        .route(
            "/api/apps/home/shared-content/get",
            post(home_shared_content_get),
        )
        .route(
            "/api/apps/home-cli/terminal/contract",
            get(home_cli_terminal_contract),
        )
        .route(
            "/api/apps/home-cli/terminal/sessions",
            post(home_cli_terminal_start),
        )
        .route(
            "/api/apps/home-cli/terminal/sessions/:session_id/events",
            get(home_cli_terminal_events),
        )
        .route(
            "/api/apps/home-cli/terminal/sessions/:session_id/input",
            get(home_cli_terminal_input_socket),
        )
        .route(
            "/api/apps/home-cli/terminal/sessions/:session_id/resize",
            post(home_cli_terminal_resize),
        )
        .route(
            "/api/apps/home-cli/terminal/sessions/:session_id/intent",
            post(home_cli_terminal_intent)
                .layer(DefaultBodyLimit::max(HOME_TERMINAL_INTENT_MAX_BYTES)),
        )
        .route(
            "/api/apps/home-cli/terminal/sessions/:session_id/close",
            post(home_cli_terminal_close),
        )
        .route(
            "/api/esp/initialize",
            get(esp_descriptor).post(esp_initialize),
        )
        .route("/api/capsules/catalog", get(capsule_catalog))
        .route("/api/capsules/interfaces", get(capsule_interfaces))
        .route("/api/capsules/contracts/audit", get(capsule_contract_audit))
        .route(
            "/api/capsules/interfaces/invoke",
            post(capsule_interface_invoke).layer(Extension(
                gateway_capsule_catalog::ModelPreparationOwner::default(),
            )),
        )
        .route("/api/apps/marketplace/catalog", get(marketplace_catalog))
        .route("/api/apps/marketplace/channels", get(marketplace_channels))
        .route(
            "/api/apps/marketplace/items",
            get(marketplace_catalog_items),
        )
        .route("/api/apps/marketplace/listing", post(marketplace_listing))
        .route(
            "/api/apps/marketplace/pay-tokens",
            get(marketplace_pay_tokens),
        )
        .route(
            "/api/apps/marketplace/channel-access",
            post(marketplace_channel_access),
        )
        // Reachable only with a Services token, which Home stops issuing while
        // Services is hidden (0.8.0; see capsule_is_offered). The share and
        // request backend stays: Inbox approval, grant use and revocation run on
        // it, its tests set up grants through these routes, and the 0.8.1 People
        // rework reuses it.
        .route("/api/apps/services/summary", get(services_summary))
        .route("/api/apps/services/offers", post(services_offer_update))
        .route("/api/apps/inbox/summary", get(inbox_summary))
        .route("/api/apps/inbox/actions", post(inbox_action))
        .route("/api/apps/people/summary", get(people_summary))
        .route("/api/apps/people/discovery", post(people_discovery_update))
        .route(
            "/api/apps/people/discovery/refresh",
            post(people_discovery_refresh),
        )
        .route(
            "/api/apps/people/discovery/requests",
            post(people_discovery_request_create),
        )
        .route(
            "/api/apps/chat-room/presence",
            post(chat_room_presence_heartbeat),
        )
        .route(
            "/api/apps/people/presence",
            get(people_collaboration_presence),
        )
        .route("/api/apps/people/profile", post(people_profile_update))
        .route(
            "/api/apps/people/contacts/remove",
            post(people_contact_remove),
        )
        .route(
            "/api/apps/people/contacts/request",
            post(people_contact_request_create),
        )
        .route(crate::custody_surface::ROUTE_SUMMARY, get(custody_summary))
        .route(
            crate::custody_surface::ROUTE_SIGNING_KEY,
            post(custody_signing_key_create),
        )
        .route(
            crate::custody_surface::ROUTE_NODE_CARDS_READ,
            post(custody_node_card_read),
        )
        .route(
            crate::custody_surface::ROUTE_NODE_CARDS_FETCH,
            post(custody_node_card_fetch),
        )
        .route(
            crate::custody_surface::ROUTE_LOCAL_NODE,
            post(custody_local_node_include).delete(custody_local_node_remove),
        )
        .route(
            crate::custody_surface::ROUTE_POOL_CHECK,
            post(custody_pool_check),
        )
        .route(
            crate::custody_surface::ROUTE_POOL,
            get(custody_pool_read).post(custody_pool_install),
        )
        .route(
            crate::custody_surface::ROUTE_POOL_VERIFY,
            post(custody_pool_verify),
        )
        .route(
            crate::custody_surface::ROUTE_POOL_ROLLOVER_PREPARE,
            post(custody_rollover_prepare),
        )
        .route(
            crate::custody_surface::ROUTE_POOL_ROLLOVER_CONSENT,
            post(custody_rollover_consent),
        )
        .route(
            crate::custody_surface::ROUTE_POOL_NOTIFY,
            post(custody_pool_notify),
        )
        .route(
            crate::custody_surface::ROUTE_POOL_HEALTH,
            get(custody_pool_health),
        )
        .route(
            crate::custody_surface::ROUTE_POOL_MEMBER_REGISTER,
            post(custody_member_register),
        )
        .route(
            crate::custody_surface::ROUTE_OFFER,
            get(custody_offer_read).post(custody_offer_set),
        )
        .route(
            crate::custody_surface::ROUTE_NODES_FIND,
            post(custody_nodes_find),
        )
        .route(
            crate::custody_surface::ROUTE_NODE_REQUESTS,
            post(custody_node_request_send),
        )
        .route(
            crate::custody_surface::ROUTE_MESSAGES_ENABLE,
            post(custody_messages_enable),
        )
        .route(
            crate::custody_surface::ROUTE_POOLS_KNOWN,
            get(custody_known_pools_read).post(custody_known_pool_add),
        )
        .route(
            crate::custody_surface::ROUTE_POOLS_SERVED,
            get(custody_served_pools_read),
        )
        .route(
            crate::custody_surface::ROUTE_POOL_SERVED,
            delete(custody_served_pool_remove),
        )
        .route(
            crate::custody_surface::ROUTE_POOL_SERVED_PUBLISHER,
            post(custody_served_pool_confirm_publisher),
        )
        .route(
            crate::custody_surface::ROUTE_PUBLIC_IPFS,
            get(creator_public_ipfs_read),
        )
        .route("/api/apps/creator/recovery", get(creator_recovery_status))
        .route("/api/apps/chat-room/summary", get(chat_room_summary))
        .route(
            "/api/apps/chat-room/direct/conversations",
            get(chat_direct_conversations),
        )
        .route(
            "/api/apps/chat-room/direct/conversations/:conversation_id/messages",
            get(chat_direct_conversation_messages),
        )
        .route(
            "/api/apps/chat-room/direct/messages/send",
            post(chat_direct_message_send),
        )
        .route(
            "/api/apps/chat-room/requests/:request_id/approve",
            post(chat_room_request_approve),
        )
        .route(
            "/api/apps/chat-room/requests/:request_id/deny",
            post(chat_room_request_deny),
        )
        .route(
            "/api/apps/chat-room/guests/:session_id/kick",
            post(chat_room_guest_kick),
        )
        .route(
            "/api/apps/chat-room/access-policy",
            post(chat_room_access_policy_update),
        )
        .route(
            "/api/apps/chat-room/members/invite",
            post(chat_room_member_invite),
        )
        .route(
            "/api/apps/chat-room/members/remove",
            post(chat_room_member_remove),
        )
        .route(
            "/api/apps/chat-room/invites/revoke",
            post(chat_room_invite_revoke),
        )
        .route(
            "/api/apps/chat-room/invites/create-link",
            post(chat_room_join_invite_create),
        )
        .route(
            "/api/apps/chat-room/invites/claim",
            post(chat_room_join_invite_claim),
        )
        .route(
            "/api/apps/chat-room/invites/acceptance",
            post(chat_room_join_invite_acceptance),
        )
        .route(
            "/api/apps/chat-room/invites/join",
            post(chat_room_join_invite_join),
        )
        .route(
            "/api/apps/chat-room/session/start",
            post(chat_room_session_start),
        )
        .route(
            "/api/apps/chat-room/session/leave",
            post(room_service_session_leave),
        )
        .route("/api/apps/chat-room/poll", post(room_service_poll))
        .route(
            "/api/apps/chat-room/objects/send",
            post(room_service_objects_send),
        )
        .route(
            "/api/apps/chat-room/attach-library",
            post(chat_room_attach_library),
        )
        .route(
            "/api/apps/chat-room/upload/start",
            post(room_service_upload_start),
        )
        .route(
            "/api/apps/chat-room/upload/:upload_id/chunk",
            post(room_service_upload_chunk),
        )
        .route(
            "/api/apps/chat-room/upload/:upload_id/finish",
            post(room_service_upload_finish),
        )
        .route(
            "/api/apps/chat-room/attachments/:attachment_id",
            get(room_service_attachment_get),
        )
        .route(
            "/api/viewers/:viewer/library",
            get(super::viewer_gateway::viewer_library_summary),
        )
        .route(
            "/api/viewers/:viewer/content/:capsule",
            get(super::viewer_gateway::viewer_content),
        )
        .route(
            "/api/viewers/:viewer/library-object",
            get(super::viewer_gateway::viewer_library_object_get)
                .post(super::viewer_gateway::viewer_library_object_post)
                .put(super::viewer_gateway::viewer_library_object_put),
        )
        .route(
            "/api/viewers/:viewer/library-roots",
            get(super::viewer_gateway::viewer_library_roots_get),
        )
        .route(
            "/api/viewers/:viewer/storage/:capsule/:scope/:name",
            get(super::viewer_gateway::viewer_storage_get)
                .put(super::viewer_gateway::viewer_storage_put),
        )
        .route("/home", get(super::browser_capsules::redirect_home_root))
        .route(HOME_ROUTE, get(super::browser_capsules::serve_home_index))
        .route(
            "/home/*path",
            get(super::browser_capsules::serve_home_asset),
        )
        .route(
            "/apps/home",
            get(super::browser_capsules::redirect_home_root),
        )
        .route(
            "/apps/home/",
            get(super::browser_capsules::redirect_home_root),
        )
        .route(
            "/apps/:app",
            get(super::browser_capsules::serve_browser_app_root),
        )
        .route(
            "/apps/:app/",
            get(super::browser_capsules::serve_browser_app_index),
        )
        .route(
            "/apps/:app/*path",
            get(super::browser_capsules::serve_browser_app_asset),
        )
        .with_state(state.clone())
        .layer(Extension(TrustedGatewayApiUrl(Arc::from(gateway_api_url))))
        .layer(Extension(ReleaseReadGate::new()))
        .layer(axum::middleware::from_fn(refuse_content_api_resources))
        .layer(axum::middleware::from_fn_with_state(
            admission_state,
            gateway_frontdoor::gateway_admission,
        ))
        .layer(Extension(frontdoor));

    Router::new()
        .nest("/public/viewer", public_viewer)
        .merge(home_router)
        // Terminal policy also gates browser preflight before its early response.
        .layer(axum::middleware::from_fn_with_state(
            state.data_dir.clone(),
            home_cli_terminal_access,
        ))
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

const LANDING_PAGE_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="color-scheme" content="light dark" />
  <title>ElastOS Home</title>
  <style>
    body { margin: 0; min-height: 100vh; display: grid; place-items: center; padding: 1.5rem; box-sizing: border-box; font-family: system-ui, sans-serif; line-height: 1.5; background: #ffffff; color: #1a1a1a; }
    main { max-width: 32rem; }
    h1 { font-size: 1.5rem; margin: 0 0 0.5rem; }
    a { color: #0b57d0; }
    @media (prefers-color-scheme: dark) {
      body { background: #121212; color: #ececec; }
      a { color: #8ab4f8; }
    }
  </style>
</head>
<body>
  <main>
    <h1>ElastOS Home</h1>
    <p>This is an ElastOS Home. No public website is available here.</p>
    <p><a href="https://elastos.elacitylabs.com/">About ElastOS</a></p>
  </main>
</body>
</html>
"#;

async fn landing_page() -> Html<String> {
    Html(LANDING_PAGE_HTML.to_string())
}

include!("gateway_models.rs");

pub(in crate::api::gateway) fn load_existing_gateway_runtime_did(
    data_dir: &std::path::Path,
) -> Option<String> {
    if let Some(did) = std::env::var_os(HOME_LAUNCH_TRUSTED_SIGNER_DID_ENV)
        .and_then(|value| value.into_string().ok())
        .map(|value| value.trim().to_string())
        .filter(|value| !value.is_empty())
    {
        return Some(did);
    }

    elastos_identity::load_existing_did(data_dir)
        .ok()
        .map(|(_signing_key, did)| did)
        .filter(|did| !did.trim().is_empty())
}

#[derive(Debug, Clone, Deserialize)]
struct GatewayRuntimeCoords {
    api_url: String,
    attach_secret: String,
}

#[derive(Debug, Deserialize)]
struct GatewayAttachResponse {
    token: String,
}

fn load_home_runtime_coords(data_dir: &std::path::Path) -> Option<GatewayRuntimeCoords> {
    let path = crate::runtime_control::home_runtime_coord_path(data_dir);
    let bytes = std::fs::read(path).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// The text a caller receives in place of an error text that names a local
/// file path. The full error goes to the Runtime log.
const GATEWAY_INTERNAL_ERROR_TEXT: &str =
    "request failed on this Runtime; the Runtime log has the cause";

/// An error's text for the caller: its own sentence, unless that names an
/// absolute local path (`library::hides_a_local_path`), in which case the
/// fixed sentence, and the full error goes to the Runtime log.
pub(super) fn gateway_error_text(what: &str, err: &anyhow::Error) -> String {
    gateway_shown_text(what, err.to_string(), err)
}

/// `text` as a caller may see it: unchanged, unless it names an absolute
/// local path, in which case the fixed sentence (and `err` goes to the log).
pub(super) fn gateway_shown_text(what: &str, text: String, err: &anyhow::Error) -> String {
    if crate::library::hides_a_local_path(&text) || crate::library::is_raw_fault(err) {
        tracing::warn!("{what} request failed: {err:#}");
        format!("{what} {GATEWAY_INTERNAL_ERROR_TEXT}")
    } else {
        text
    }
}

fn gateway_internal_error(err: anyhow::Error) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::INTERNAL_SERVER_ERROR,
        Json(serde_json::json!({ "error": gateway_error_text("gateway", &err) })),
    )
}

fn gateway_provider_error_response(scheme: &str, err: anyhow::Error) -> Response {
    let (status, text) = gateway_provider_error_tuple(scheme, err);
    (status, text).into_response()
}

fn gateway_provider_error_tuple(scheme: &str, err: anyhow::Error) -> (StatusCode, String) {
    (
        gateway_provider_error_status(scheme, &err),
        gateway_error_text(scheme, &err),
    )
}

fn gateway_provider_error_status(scheme: &str, err: &anyhow::Error) -> StatusCode {
    let text = err.to_string();
    let unavailable = format!("{scheme} provider unavailable");
    let forbidden = text.contains("home launch token")
        || text.contains("not allowlisted")
        || text.contains("No Browser Exit backend allows host")
        || text.contains("policy blocked")
        || text.contains("private host blocked")
        || text.contains("private IP blocked")
        || text.contains("private network");
    if forbidden {
        StatusCode::FORBIDDEN
    } else if text.contains(&unavailable) {
        StatusCode::SERVICE_UNAVAILABLE
    } else if text.contains("not found") {
        StatusCode::NOT_FOUND
    } else if err.is::<crate::library::LibraryArchiveTooLarge>()
        || text.contains("invalid")
        || text.contains("empty")
        || text.contains("must not")
        || text.contains("missing")
    {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    }
}

/// The answer for a save refused because the person's record is kept on
/// another Runtime and this one holds no protection for their root. A save may
/// put its own context on top of the refusal, so the whole chain is searched.
pub(super) fn protected_record_kept_elsewhere_response(err: &anyhow::Error) -> Option<Response> {
    err.chain()
        .find(|cause| cause.is::<crate::auth::ProtectedRecordKeptElsewhere>())
        .map(|cause| (StatusCode::FORBIDDEN, cause.to_string()).into_response())
}

fn inbox_error_response(err: anyhow::Error) -> Response {
    if let Some(response) = gateway_walletconnect::consent_conflict_response(&err) {
        return response;
    }
    if let Some(response) = protected_record_kept_elsewhere_response(&err) {
        return response;
    }
    let profile_required = gateway_home_system::profile_required_message(&err);
    let text = profile_required
        .map(str::to_string)
        .unwrap_or_else(|| err.to_string());
    let shown = gateway_shown_text("inbox", text.clone(), &err);
    let status = if text.contains("home launch token")
        || text.contains("admin passkey required")
        || text.contains("fresh passkey")
        || text.contains("passkey step-up")
        || text.contains("auth session is not active")
        || text.contains("auth session not found")
        || text.contains("belongs to a different principal")
    {
        StatusCode::FORBIDDEN
    } else if profile_required.is_some()
        || text == crate::collaboration_release_network::COMMUNITY_LEFT_DETAIL
    {
        StatusCode::CONFLICT
    } else if text.contains("service access request delivery failed") {
        StatusCode::SERVICE_UNAVAILABLE
    } else if text.contains("unknown inbox action")
        || text.contains("Open Wallet")
        || text.contains("is not pending")
        || text.contains("cannot be rejected")
        || text.contains("is no longer pending")
        || text.contains("changed before Inbox approval")
        || text.contains("service access request")
    {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    (status, shown).into_response()
}

fn system_error_response(err: anyhow::Error) -> Response {
    if let Some(response) = gateway_walletconnect::consent_conflict_response(&err) {
        return response;
    }
    if let Some(response) = protected_record_kept_elsewhere_response(&err) {
        return response;
    }
    if let Some(text) = gateway_home_system::home_appearance_preference_request_message(&err) {
        return (StatusCode::BAD_REQUEST, text.to_string()).into_response();
    }
    if let Some(text) = gateway_home_system_ai_provider::ai_provider_request_message(&err) {
        return (StatusCode::BAD_REQUEST, text.to_string()).into_response();
    }
    let text = err.to_string();
    let status = if text.contains("home launch token")
        || text.contains("admin passkey required")
        || text.contains("proof-bound passkey session required")
        || text.contains("fresh passkey")
        || text.contains("passkey step-up")
    {
        StatusCode::FORBIDDEN
    } else if text.contains("model retirement pending")
        || text.contains("model activation pending")
        || text.contains("selection_unavailable")
    {
        StatusCode::CONFLICT
    } else if text.contains("nickname must")
        || text.contains("missing")
        || text.contains("background image")
        || text.contains("wallet connector")
        || text.contains("WalletConnect connector")
        || text.contains("approval method")
        || text.contains("built-in wallet request")
        || text.contains("share terms")
        || text.contains("hosted connection is required")
    {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    (status, gateway_error_text("system", &err)).into_response()
}

fn home_error_response(err: anyhow::Error) -> Response {
    if let Some(response) = protected_record_kept_elsewhere_response(&err) {
        return response;
    }
    let profile_required = gateway_home_system::profile_required_message(&err);
    let appearance_request = gateway_home_system::home_appearance_preference_request_message(&err);
    let text = profile_required
        .map(str::to_string)
        .or_else(|| appearance_request.map(str::to_string))
        .unwrap_or_else(|| err.to_string());
    let shown = gateway_shown_text("home", text.clone(), &err);
    if text.contains("home launch token") || text.contains("gateway identity") {
        return (StatusCode::FORBIDDEN, shown).into_response();
    }
    if text.contains("admin passkey required") {
        return (StatusCode::FORBIDDEN, shown).into_response();
    }
    if text.contains("share terms") || text.contains("hosted connection is required") {
        return (StatusCode::BAD_REQUEST, shown).into_response();
    }
    if profile_required.is_some()
        || text == crate::collaboration_release_network::COMMUNITY_LEFT_DETAIL
    {
        return (StatusCode::CONFLICT, shown).into_response();
    }
    if appearance_request.is_some() {
        return (StatusCode::BAD_REQUEST, shown).into_response();
    }
    let status = if text.contains("service access request delivery failed: service offer")
        || text.contains("service access request delivery failed: only Browser Exit")
    {
        StatusCode::BAD_REQUEST
    } else if text.contains("people discovery delivery failed")
        || text.contains("service access request delivery failed")
    {
        StatusCode::SERVICE_UNAVAILABLE
    } else if text.contains("service access request")
        || text.contains("service offer")
        || text.contains("provider grant")
        || text.contains("configured remote Exit grants")
    {
        StatusCode::BAD_REQUEST
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    (status, shown).into_response()
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod buyer_gateway_policy_tests {
    use super::*;

    struct CustodyUiEnvRestore(Option<std::ffi::OsString>);

    impl CustodyUiEnvRestore {
        fn clear() -> Self {
            let previous = std::env::var_os("ELASTOS_CUSTODY_UI");
            std::env::remove_var("ELASTOS_CUSTODY_UI");
            Self(previous)
        }
    }

    impl Drop for CustodyUiEnvRestore {
        fn drop(&mut self) {
            if let Some(previous) = self.0.take() {
                std::env::set_var("ELASTOS_CUSTODY_UI", previous);
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn custody_capsule_visibility_matches_home_ownership() {
        let _custody_ui = CustodyUiEnvRestore::clear();
        assert!(!custody_capsule_visible(false, false, false, false));
        assert!(custody_capsule_visible(true, false, false, false));
        assert!(custody_capsule_visible(false, true, false, false));
        assert!(custody_capsule_visible(false, false, true, false));
        assert!(custody_capsule_visible(false, false, false, true));

        let data_dir = tempfile::tempdir().unwrap();
        assert!(!capsule_is_offered(data_dir.path(), "custody"));
        for capsule in ["creator", "elacity-player", "elacity-reader"] {
            assert!(capsule_is_offered(data_dir.path(), capsule));
        }

        let corrupt = tempfile::tempdir().unwrap();
        let protected = corrupt.path().join("protected-content");
        std::fs::create_dir(&protected).unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&protected, std::fs::Permissions::from_mode(0o700)).unwrap();
        let served = protected.join(crate::custody_consent::SERVED_POOLS_FILE);
        std::fs::write(&served, b"{not-json").unwrap();
        std::fs::set_permissions(&served, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(
            capsule_is_offered(corrupt.path(), "custody"),
            "corrupt custody state must keep Custody visible for repair"
        );

        let legacy_grants = tempfile::tempdir().unwrap();
        let protected = legacy_grants.path().join("protected-content");
        std::fs::create_dir(&protected).unwrap();
        std::fs::set_permissions(&protected, std::fs::Permissions::from_mode(0o700)).unwrap();
        let served = protected.join(crate::custody_consent::SERVED_POOLS_FILE);
        std::fs::write(
            &served,
            br#"{"schema":"elastos.protected-content.custody-served-pools/v2","entries":{},"replica_grant_owners":["did:example:legacy-owner"]}"#,
        )
        .unwrap();
        std::fs::set_permissions(&served, std::fs::Permissions::from_mode(0o600)).unwrap();
        let before = std::fs::read(&served).unwrap();
        assert!(!capsule_is_offered(legacy_grants.path(), "custody"));
        assert_eq!(
            std::fs::read(&served).unwrap(),
            before,
            "a visibility read must not migrate legacy replica grants"
        );

        let unreadable = tempfile::tempdir().unwrap();
        let data_file = unreadable.path().join("data-file");
        std::fs::write(&data_file, b"not a data directory").unwrap();
        assert!(
            capsule_is_offered(&data_file, "custody"),
            "unreadable installation state must keep Custody visible for repair"
        );
    }
}

#[cfg(test)]
mod public_web_viewer_gateway_tests {
    use super::*;

    use axum::body::{to_bytes, Body};
    use axum::http::{Method, Request};
    use k256::ecdsa::SigningKey;
    use serde_json::{json, Value};
    use sha3::Keccak256;
    use tower::ServiceExt as _;

    const ORIGIN: &str = "https://base.ela.city";
    const MINT: &str = "1111111111111111111111111111111111111111111111111111111111111111";

    fn test_state(data_dir: &FsPath) -> GatewayState {
        GatewayState {
            provider_registry: None,
            collaboration_chat_product_port: None,
            collaboration_presence_product_port: None,
            carrier_endpoint: None,
            collaboration_discovery_service: None,
            browser_internet: Default::default(),
            walletconnect: Default::default(),
            identity_manager: Arc::new(OnceLock::new()),
            cache_dir: data_dir.to_path_buf(),
            data_dir: data_dir.to_path_buf(),
        }
    }

    fn wallet_key(byte: u8) -> (SigningKey, String) {
        let key = SigningKey::from_bytes((&[byte; 32]).into()).unwrap();
        let point = key.verifying_key().to_encoded_point(false);
        let wallet = format!(
            "0x{}",
            hex::encode(&Keccak256::digest(&point.as_bytes()[1..])[12..])
        );
        (key, wallet)
    }

    fn sign(key: &SigningKey, message: &str) -> String {
        let hash = elastos_runtime::auth::ethereum_signed_message_hash(message.as_bytes());
        let (signature, recovery_id) = key.sign_prehash_recoverable(&hash).unwrap();
        let mut bytes = signature.to_bytes().to_vec();
        bytes.push(recovery_id.to_byte() + 27);
        format!("0x{}", hex::encode(bytes))
    }

    fn request(method: Method, uri: &str, origin: Option<&str>, body: Value) -> Request<Body> {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", "localhost:61180");
        if let Some(origin) = origin {
            request = request.header("origin", origin);
        }
        request
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap()))
            .unwrap()
    }

    async fn json_body(response: Response) -> Value {
        let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    #[tokio::test]
    async fn safe_off_mount_is_hidden_and_home_health_is_unchanged() {
        let data = tempfile::tempdir().unwrap();
        let app = gateway_router_with_api_url(
            test_state(data.path()),
            "http://localhost:61180".to_string(),
        );
        for (method, path) in [
            (Method::GET, "/public/viewer/health"),
            (Method::POST, "/public/viewer/siwe/challenge"),
            (Method::POST, "/public/viewer/custody/prepare"),
        ] {
            let response = app
                .clone()
                .oneshot(request(method, path, None, json!({})))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
            assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
        }
        let health = app
            .oneshot(request(Method::GET, "/healthz", None, json!({})))
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn custody_routes_bypass_only_viewer_admission_and_close_revokes_reads() {
        let data = tempfile::tempdir().unwrap();
        let config = gateway_public_web_viewer::PublicWebViewerConfig {
            enabled: true,
            allowed_web_origins: vec![ORIGIN.to_string()],
            ..gateway_public_web_viewer::PublicWebViewerConfig::default()
        };
        let backend = gateway_public_web_viewer::tests::MockBackend::new(true);
        let public_viewer = gateway_public_web_viewer::router(config, backend).unwrap();
        let app = gateway_router_with_public_viewer(
            test_state(data.path()),
            "http://localhost:61180".to_string(),
            public_viewer,
        );
        let (key, wallet) = wallet_key(24);

        let health = app
            .clone()
            .oneshot(request(
                Method::GET,
                "/public/viewer/health",
                Some(ORIGIN),
                json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(health.status(), StatusCode::OK);

        let evil = app
            .clone()
            .oneshot(request(
                Method::POST,
                "/public/viewer/custody/prepare",
                Some("https://evil.example"),
                json!({ "wallet": wallet, "mint_id": MINT }),
            ))
            .await
            .unwrap();
        assert_eq!(evil.status(), StatusCode::FORBIDDEN);

        let prepared = app
            .clone()
            .oneshot(request(
                Method::POST,
                "/public/viewer/custody/prepare",
                Some(ORIGIN),
                json!({ "wallet": wallet, "mint_id": MINT }),
            ))
            .await
            .unwrap();
        assert_eq!(prepared.status(), StatusCode::OK);
        let prepared = json_body(prepared).await;
        let signing_message = prepared["signing_message"].as_str().unwrap();
        let opened = app
            .clone()
            .oneshot(request(
                Method::POST,
                "/public/viewer/custody/open",
                Some(ORIGIN),
                json!({
                    "prepare_id": prepared["prepare_id"],
                    "signature": sign(&key, signing_message),
                }),
            ))
            .await
            .unwrap();
        assert_eq!(opened.status(), StatusCode::OK);
        let opened = json_body(opened).await;
        let token = opened["token"].as_str().unwrap();

        let object = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/public/viewer/object/{MINT}/2"))
                    .header("host", "localhost:61180")
                    .header("origin", ORIGIN)
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(object.status(), StatusCode::OK);
        assert_eq!(object.headers()[CACHE_CONTROL], "no-store");
        assert_eq!(object.headers()["x-content-type-options"], "nosniff");
        assert_eq!(to_bytes(object.into_body(), 64).await.unwrap(), "chunk-2");

        let media = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/public/viewer/media/{MINT}?part=init"))
                    .header("host", "localhost:61180")
                    .header("origin", ORIGIN)
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .header(RANGE, "bytes=1-3")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(media.status(), StatusCode::PARTIAL_CONTENT);
        assert_eq!(media.headers()[CONTENT_RANGE], "bytes 1-3/8");
        assert_eq!(to_bytes(media.into_body(), 64).await.unwrap(), "bcd");

        let home_cross_origin = app
            .clone()
            .oneshot(request(
                Method::GET,
                "/api/apps/marketplace/catalog",
                Some(ORIGIN),
                json!({}),
            ))
            .await
            .unwrap();
        assert_eq!(home_cross_origin.status(), StatusCode::FORBIDDEN);

        let close = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/public/viewer/custody/close")
                    .header("host", "localhost:61180")
                    .header("origin", ORIGIN)
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(close.status(), StatusCode::NO_CONTENT);
        let revoked = app
            .oneshot(
                Request::builder()
                    .uri(format!("/public/viewer/object/{MINT}/2"))
                    .header("host", "localhost:61180")
                    .header("origin", ORIGIN)
                    .header(AUTHORIZATION, format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED);
    }
}

#[cfg(test)]
#[path = "gateway_browser_tests.rs"]
mod gateway_browser_tests;
#[cfg(test)]
#[path = "gateway_tests/mod.rs"]
mod gateway_tests;
