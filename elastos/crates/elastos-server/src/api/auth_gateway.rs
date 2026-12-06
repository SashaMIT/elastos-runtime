//! Browser-host adapter for runtime proof-bound authentication.

#[path = "auth_passkey_limits.rs"]
mod passkey_limits;
pub(in crate::api) use passkey_limits::admit_passkey_begin;

use std::collections::BTreeMap;
use std::net::{IpAddr, SocketAddr};

use aes_gcm::{aead::AeadInPlace, Aes256Gcm, KeyInit, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use axum::extract::{ConnectInfo, FromRequest, Path, Query, Request, State};
use axum::http::{header::SET_COOKIE, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::{Extension, Json};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use elastos_identity::{
    AuthenticationResponse, CreationOptions, RegistrationResponse, RequestOptions, StoredCredential,
};
use elastos_runtime::auth::{
    ethereum_signed_message_hash, normalize_evm_address, validate_evm_address, AuthChallengeV1,
    AuthSessionGrantV1, DidRecoveryProofV1, PasskeyWebAuthnBinding, PrincipalRootCryptoProfileV1,
    PrincipalRootProtectionV1, PrincipalRootProtectorEnvelopeV1, PrincipalRootProtectorKind,
    PrincipalRootProtectorV1, PrincipalRootRecoveryArchiveV1, PrincipalRootRecoveryStatusV1,
    ProofBinding, ProofBindingKind, RecoveryKitV1, RuntimeAuditEventV1,
};
use elastos_wallet_contract::{
    Erc1271ProofEvidenceV1, ManagedRecoveryKeyEntryV1, ManagedRecoverySetV1, PublicNetwork,
    WalletProviderOperationV2, WalletResultV2,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::gateway::{
    consume_passkey_step_up_token, home_session_cookie_header_for_token,
    is_wallet_connector_capsule_id, issue_home_launch_token_for_auth_grant,
    require_home_launch_token_binding, require_runtime_wallet_authority, runtime_wallet_authority,
    GatewayState, RuntimeWalletAdapter, RuntimeWalletAuthority, HOME_CAPSULE_ID, HOME_ROUTE,
    WALLET_WALLETCONNECT_CAPSULE_ID,
};

use crate::auth::AUTH_SESSION_TTL_SECS;
pub(crate) const RECOVERY_KIT_FILE_LIMIT_NOTICE: &str =
    "Recovery Kit exceeds the available file size limit.";
const RECOVERY_DESCRIPTOR_SCHEMA: &str = "elastos.principal.root-descriptor/v1";
const FULL_RECOVERY_BUNDLE_SCHEMA: &str = "elastos.full-recovery-bundle/v1";
const FULL_RECOVERY_PEOPLE_IDENTITY_SCHEMA: &str = "elastos.people.recovery-identity/v1";
const FULL_RECOVERY_BUNDLE_EXPORT_REQUEST_SCHEMA: &str =
    "elastos.full-recovery-bundle.export.request/v1";
const FULL_RECOVERY_BUNDLE_IMPORT_REQUEST_SCHEMA: &str =
    "elastos.full-recovery-bundle.import.request/v1";
const FULL_RECOVERY_BUNDLE_IMPORT_STEP_UP_INTENT_SCHEMA: &str =
    "elastos.full-recovery-bundle.import.step-up-intent/v1";
const FULL_RECOVERY_BUNDLE_PACKAGE_SCHEMA: &str = "elastos.full-recovery-bundle.package/v1";
const FULL_RECOVERY_BUNDLE_IMPORT_RESPONSE_SCHEMA: &str =
    "elastos.full-recovery-bundle.import.response/v2";
const FULL_RECOVERY_BUNDLE_AAD_DOMAIN: &str = "elastos.full-recovery-bundle.package.v1";
const FULL_RECOVERY_BUNDLE_KDF_PARAMS: &str = "m=19456,t=2,p=1,len=32";
const FULL_RECOVERY_BUNDLE_SEMANTIC_DIGEST_DOMAIN: &[u8] =
    b"elastos.full-recovery-bundle.semantic.v1";
const WALLET_RESTORE_COMPLETE: &str = "complete";
const WALLET_RESTORE_INCOMPLETE: &str = "incomplete";
const WALLET_RESTORE_REASON_NONE: &str = "none";
const WALLET_RESTORE_REASON_PROVIDER_UNAVAILABLE: &str = "wallet_provider_unavailable";
const WALLET_RESTORE_REASON_PROVIDER_INVALID_RESPONSE: &str = "wallet_provider_invalid_response";
const WALLET_RESTORE_REASON_PROVIDER_REJECTED: &str = "wallet_provider_rejected";
const WALLET_RESTORE_REASON_AUTHORITY_INVALID: &str = "wallet_authority_invalid";
const RUNTIME_AUDIT_COMPLETE: &str = "complete";
const RUNTIME_AUDIT_INCOMPLETE: &str = "incomplete";
const RUNTIME_AUDIT_REASON_NONE: &str = "none";
const RUNTIME_AUDIT_REASON_UNAVAILABLE: &str = "runtime_audit_unavailable";
const RECOVERY_TERMINAL_RETRY_HEADER: &str = "x-elastos-recovery-terminal";
const MAX_RECOVERY_TERMINAL_RETRY_BYTES: usize = 16 * 1024;

// 4,096 normal Creator wraps occupy about 18 MiB in a password-protected kit.
// The file budget includes two-space JSON formatting and all other kit sections.
// Both request envelopes also carry proof, password, and principal or ceremony fields.
pub(crate) const MAX_RECOVERY_KIT_FILE_BYTES: usize = 32 * 1024 * 1024;
pub(crate) const MAX_RECOVERY_KIT_REQUEST_BYTES: usize = MAX_RECOVERY_KIT_FILE_BYTES + 1024 * 1024;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvmChallengeRequest {
    pub address: String,
    pub chain_id: u64,
}

#[derive(Debug, Serialize)]
pub struct EvmChallengeResponse {
    pub schema: String,
    pub challenge_id: String,
    pub message: String,
    pub expires_at: u64,
    pub resources: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvmVerifyRequest {
    pub message: String,
    pub signature: String,
    #[serde(default)]
    pub wallet_peer_name: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct EvmVerifyResponse {
    pub schema: String,
    pub principal_id: String,
    pub proof_binding_id: String,
    pub session_id: String,
    pub expires_at: u64,
    pub app_token: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BtcChallengeRequest {
    pub address: String,
    #[serde(default = "default_btc_network")]
    pub network: String,
}

#[derive(Debug, Serialize)]
pub struct BtcChallengeResponse {
    pub schema: String,
    pub challenge_id: String,
    pub message: String,
    pub expires_at: u64,
    pub network: String,
    pub address: String,
    pub resources: Vec<String>,
    pub proof_type: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BtcVerifyRequest {
    pub message: String,
    pub signature: String,
    #[serde(default)]
    pub signature_type: Option<String>,
    #[serde(default)]
    pub public_key: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct BtcVerifyResponse {
    pub schema: String,
    pub principal_id: String,
    pub proof_binding_id: String,
    pub session_id: String,
    pub expires_at: u64,
    pub app_token: String,
}

fn default_btc_network() -> String {
    "bitcoin".to_string()
}

#[derive(Debug, Serialize)]
pub struct AuthRevokeResponse {
    pub status: String,
    pub session_id: String,
}

#[derive(Debug, Serialize)]
pub struct PasskeyStatusResponse {
    pub registered: bool,
    pub owner_setup_pending: bool,
    pub guest_registration_enabled: bool,
    pub wallet_signin_available: bool,
    pub walletconnect_signin_available: bool,
    pub wallet_signin_connectors: Vec<&'static str>,
    pub wallet_signin_relay_notice: Option<&'static str>,
}

#[derive(Debug, Serialize)]
pub struct PasskeyListResponse {
    pub schema: String,
    pub passkeys: Vec<PasskeyView>,
}

#[derive(Debug, Serialize)]
pub struct PasskeyView {
    pub proof_binding_id: String,
    pub principal_id: String,
    pub display_name: String,
    pub added_from: Option<String>,
    pub role: String,
    pub localhost_root: String,
    pub rp_id: String,
    pub sign_count: u32,
    pub created_at: u64,
    pub last_used_at: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<u64>,
    pub current: bool,
}

#[derive(Debug, Serialize)]
pub struct PasskeyRevokeResponse {
    pub status: String,
    pub proof_binding_id: String,
    pub revoked_at: u64,
}

#[derive(Debug, Serialize)]
pub struct PasskeyPromoteResponse {
    pub status: String,
    pub proof_binding_id: String,
    pub role: String,
    pub promoted_at: u64,
}

#[derive(Debug, Serialize)]
pub struct PasskeyDemoteResponse {
    pub status: String,
    pub proof_binding_id: String,
    pub role: String,
    pub demoted_at: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct RecoveryKitImportResponse {
    pub schema: String,
    pub principal_id: String,
    pub localhost_root: String,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_principal_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_localhost_root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub home_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub system_token: Option<String>,
}

#[derive(Debug, Clone)]
struct RecoveryKitMaterialImport {
    principal_id: String,
    localhost_root: String,
    kit: RecoveryKitV1,
    did_recovery_proof: Option<DidRecoveryProofV1>,
    reassign_to_current_principal: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FullRecoveryBundleExportRequest {
    #[serde(default)]
    pub profile_display_name: Option<String>,
    pub schema: String,
    pub principal_id: String,
    pub localhost_root: String,
    #[serde(default)]
    pub label: Option<String>,
    pub step_up_token: String,
    #[serde(default)]
    pub download_password: Option<String>,
    #[serde(default)]
    pub save_to_home: bool,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FullRecoveryBundleImportRequest {
    pub schema: String,
    pub principal_id: String,
    pub localhost_root: String,
    #[serde(default)]
    pub bundle: Option<Value>,
    #[serde(default)]
    pub package: Option<Value>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub reassign_to_current_principal: bool,
    #[serde(default)]
    pub did_recovery_proof: Option<DidRecoveryProofV1>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_profile: bool,
}

#[derive(Debug, Serialize)]
struct FullRecoveryWalletRestoreOutcomeV2 {
    status: &'static str,
    expected_count: usize,
    imported_count: usize,
    reason_code: &'static str,
}

#[derive(Debug, Serialize)]
struct FullRecoveryRuntimeAuditOutcomeV2 {
    status: &'static str,
    reason_code: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_token: Option<String>,
}

#[derive(Debug, Serialize)]
struct FullRecoveryBundleImportResponseV2 {
    schema: &'static str,
    principal_id: String,
    localhost_root: String,
    status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_principal_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous_localhost_root: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    home_token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    system_token: Option<String>,
    wallet_restore: FullRecoveryWalletRestoreOutcomeV2,
    #[serde(skip_serializing_if = "Option::is_none")]
    people_identity_restore: Option<FullRecoveryPeopleIdentityOutcomeV1>,
    runtime_audit: FullRecoveryRuntimeAuditOutcomeV2,
}

/// What happened to the People identity carried by a Full Recovery Bundle.
/// `restored`: the Profile signing seed (and any contact store) is back and
/// the current device is authorized by the recovered chain — accepted
/// contacts survive. `absent`: the bundle predates identity recovery or the
/// account never saved a Profile. `incomplete`: the root recovered but the
/// identity did not; the response says so instead of claiming a complete
/// restore.
#[derive(Debug, Clone, Serialize)]
struct FullRecoveryPeopleIdentityOutcomeV1 {
    status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    profile_did: Option<String>,
    rebound_device: bool,
    contact_store_restored: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct PasskeyBeginResponse<T> {
    pub schema: String,
    pub ceremony_id: String,
    pub options: T,
    #[serde(skip)]
    guest_client_cookie: Option<HeaderValue>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyRegisterBeginRequest {
    pub(crate) intent: Option<crate::auth::PasskeyEnrollmentIntent>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyRegisterCompleteRequest {
    pub ceremony_id: String,
    pub response: Option<RegistrationResponse>,
    pub(crate) intent: Option<crate::auth::PasskeyEnrollmentIntent>,
    #[serde(default, deserialize_with = "reject_registration_name_field")]
    pub display_name: Option<String>,
    #[serde(default, deserialize_with = "reject_registration_name_field")]
    pub profile_display_name: Option<String>,
}

fn reject_registration_name_field<'de, D>(_: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Err(serde::de::Error::custom(
        "Use the enrollment intent for account setup",
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyAuthenticateCompleteRequest {
    pub ceremony_id: String,
    pub response: AuthenticationResponse,
}

#[derive(Debug, Serialize)]
pub struct PasskeyVerifyResponse {
    pub schema: String,
    pub principal_id: String,
    pub proof_binding_id: String,
    pub session_id: String,
    pub expires_at: u64,
    pub home_token: String,
    pub system_token: String,
    pub profile_readiness: super::gateway::ProfileReadinessSummary,
}

#[derive(Debug, Serialize)]
pub struct AuthSessionRefreshResponse {
    pub schema: String,
    pub principal_id: String,
    pub proof_binding_id: String,
    pub session_id: String,
    pub expires_at: u64,
    pub home_token: String,
    pub system_token: String,
}

pub async fn evm_challenge(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(input): Json<EvmChallengeRequest>,
) -> Response {
    match evm_challenge_inner(&state, &headers, input).await {
        Ok(response) => Json(response).into_response(),
        Err(err) => auth_error_response(err),
    }
}

pub async fn evm_verify(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(input): Json<EvmVerifyRequest>,
) -> Response {
    match evm_verify_inner(&state, &headers, input).await {
        Ok(response) => Json(response).into_response(),
        Err(err) => auth_error_response(err),
    }
}

pub async fn btc_challenge(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(input): Json<BtcChallengeRequest>,
) -> Response {
    match btc_challenge_inner(&state, &headers, input).await {
        Ok(response) => Json(response).into_response(),
        Err(err) => auth_error_response(err),
    }
}

pub async fn btc_verify(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(input): Json<BtcVerifyRequest>,
) -> Response {
    match btc_verify_inner(&state, &headers, input).await {
        Ok(response) => Json(response).into_response(),
        Err(err) => auth_error_response(err),
    }
}

pub async fn passkey_status(State(state): State<GatewayState>) -> Response {
    let manager = match state.identity_manager() {
        Ok(manager) => manager,
        Err(err) => return auth_error_response(err),
    };
    let manager = manager.lock().await;
    let (wallet_signin_available, walletconnect_signin_available, wallet_signin_connectors) =
        crate::auth::wallet_signin::availability(&super::gateway::home_launch_auth_data_dir(
            &state.data_dir,
        ))
        .unwrap_or((false, false, Vec::new()));
    Json(PasskeyStatusResponse {
        registered: manager.status().registered,
        wallet_signin_available,
        walletconnect_signin_available,
        wallet_signin_connectors,
        wallet_signin_relay_notice: walletconnect_signin_available
            .then_some(crate::auth::wallet_signin::RELAY_NOTICE),
        owner_setup_pending: match crate::auth::owner_setup_pending(&state.data_dir) {
            Ok(pending) => pending,
            Err(err) => return auth_error_response(err),
        },
        guest_registration_enabled: crate::auth::guest_registration_enabled(&state.data_dir)
            .unwrap_or(false),
    })
    .into_response()
}

pub async fn passkey_list(State(state): State<GatewayState>, headers: HeaderMap) -> Response {
    match passkey_list_inner(&state, &headers).await {
        Ok(response) => Json(response).into_response(),
        Err(err) => auth_error_response(err),
    }
}

#[derive(Default, Deserialize)]
pub struct RecoveryStatusQuery {
    #[serde(default)]
    include_local_archive: bool,
}

pub async fn recovery_status(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Query(query): Query<RecoveryStatusQuery>,
) -> Response {
    match recovery_status_inner(&state, &headers).await {
        Ok(response) if query.include_local_archive => {
            let mut status = json!(response);
            status["local_archive_export_available"] = json!(
                crate::recovery_kit_transfer::export_available(&state.data_dir)
            );
            Json(status).into_response()
        }
        Ok(response) => Json(response).into_response(),
        Err(err) => auth_error_response(err),
    }
}

pub async fn full_recovery_bundle_export(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(input): Json<FullRecoveryBundleExportRequest>,
) -> Response {
    if let Some(name) = &input.profile_display_name {
        if let Err(error) = crate::collaboration_profile_authority::clean_profile_display_name(name)
        {
            return (
                StatusCode::BAD_REQUEST,
                format!("Invalid Profile name: {error}"),
            )
                .into_response();
        }
    }
    match full_recovery_bundle_export_inner(&state, &headers, input).await {
        Ok(value) => Json(value).into_response(),
        Err(err) => principal_root_migration_required_response(&err)
            .unwrap_or_else(|| auth_error_response(err)),
    }
}

// Hold the permit through validation and restore. Time out only the upload so a
// slow client releases its slot without interrupting a committed recovery.
async fn read_recovery_upload<T: FromRequest<()>>(
    request: Request,
    slots: &tokio::sync::Semaphore,
) -> Result<(T, tokio::sync::SemaphorePermit<'_>), Response> {
    if request
        .headers()
        .get(axum::http::header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|length| length > MAX_RECOVERY_KIT_REQUEST_BYTES as u64)
    {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            "Recovery Kit request is too large.",
        )
            .into_response());
    }
    let permit = slots.try_acquire().map_err(|_| {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "Recovery is busy. Try again shortly.",
        )
            .into_response()
    })?;
    let input = tokio::time::timeout(
        std::time::Duration::from_secs(120),
        T::from_request(request, &()),
    )
    .await
    .map_err(|_| {
        (
            StatusCode::REQUEST_TIMEOUT,
            "Recovery Kit upload timed out.",
        )
            .into_response()
    })?
    .map_err(IntoResponse::into_response)?;
    Ok((input, permit))
}

pub(super) async fn full_recovery_bundle_import_upload(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Extension(slots): Extension<std::sync::Arc<tokio::sync::Semaphore>>,
    request: Request,
) -> Response {
    if let Err(err) = require_full_recovery_import_launch(&state, &headers) {
        return auth_error_response(err);
    }
    let (body, _permit) = match read_recovery_upload(request, &slots).await {
        Ok(upload) => upload,
        Err(response) => return response,
    };
    full_recovery_bundle_import(State(state), headers, body).await
}

pub async fn full_recovery_bundle_import(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if !request_has_json_content_type(&headers) {
        return (
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "full recovery bundle import requires JSON",
        )
            .into_response();
    }
    let input = match serde_json::from_slice::<FullRecoveryBundleImportRequest>(&body) {
        Ok(input) => input,
        Err(_) => {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                "invalid full recovery bundle import request",
            )
                .into_response()
        }
    };
    let intent = full_recovery_bundle_import_intent(&body);
    drop(body);
    match full_recovery_bundle_import_inner(&state, &headers, input, &intent).await {
        Ok(response) => {
            let home_token = response
                .get("home_token")
                .and_then(Value::as_str)
                .map(str::to_string);
            let mut http_response = Json(response).into_response();
            if let Some(home_token) = home_token {
                let secure = super::gateway::request_uses_tls(&headers);
                if let Ok(cookie) =
                    home_session_cookie_header_for_token(&headers, &home_token, secure)
                {
                    http_response.headers_mut().append(SET_COOKIE, cookie);
                }
            }
            http_response
        }
        Err(err) => principal_root_migration_required_response(&err)
            .unwrap_or_else(|| auth_error_response(err)),
    }
}

fn request_has_json_content_type(headers: &HeaderMap) -> bool {
    let Some(content_type) = headers
        .get("content-type")
        .and_then(|header| header.to_str().ok())
    else {
        return false;
    };
    let media_type = content_type.split(';').next().unwrap_or_default().trim();
    let Some((kind, subtype)) = media_type.split_once('/') else {
        return false;
    };
    let kind = kind.trim();
    let subtype = subtype.trim();
    kind.eq_ignore_ascii_case("application")
        && !subtype.contains('/')
        && (subtype.eq_ignore_ascii_case("json")
            || subtype
                .to_ascii_lowercase()
                .strip_suffix("+json")
                .is_some_and(|prefix| !prefix.is_empty()))
}

fn principal_root_migration_required_response(err: &anyhow::Error) -> Option<Response> {
    err.downcast_ref::<crate::auth::PrincipalRootMigrationRequiredV1>()
        .map(|outcome| (StatusCode::CONFLICT, Json(outcome.clone())).into_response())
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyRevokeRequest {
    #[serde(default)]
    remove_account: bool,
    #[serde(default)]
    account_id: Option<String>,
}

pub async fn passkey_revoke(
    State(state): State<GatewayState>,
    Path(proof_binding_id): Path<String>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    if body.len() > 96 * 1024 {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    let input = if body.is_empty() {
        PasskeyRevokeRequest::default()
    } else {
        if !headers
            .get("content-type")
            .and_then(|h| h.to_str().ok())
            .is_some_and(|h| h.starts_with("application/json"))
        {
            return (
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "account removal requires JSON",
            )
                .into_response();
        }
        match serde_json::from_slice::<PasskeyRevokeRequest>(&body) {
            Ok(input) => input,
            Err(_) => {
                return (
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "invalid passkey removal request",
                )
                    .into_response()
            }
        }
    };
    match passkey_revoke_scoped_inner(&state, &headers, proof_binding_id, input).await {
        Ok((response, clear_current_cookie)) => {
            let mut http_response = Json(response).into_response();
            if clear_current_cookie {
                let secure = super::gateway::request_uses_tls(&headers);
                if let Ok(cookie) =
                    super::gateway::home_session_clear_cookie_header(&headers, secure)
                {
                    http_response.headers_mut().append(SET_COOKIE, cookie);
                }
            }
            http_response
        }
        Err(err) => auth_error_response(err),
    }
}

pub async fn passkey_promote_admin(
    State(state): State<GatewayState>,
    Path(proof_binding_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    match passkey_promote_admin_inner(&state, &headers, proof_binding_id).await {
        Ok(response) => Json(response).into_response(),
        Err(err) => auth_error_response(err),
    }
}

pub async fn passkey_demote_guest(
    State(state): State<GatewayState>,
    Path(proof_binding_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    match passkey_demote_guest_inner(&state, &headers, proof_binding_id).await {
        Ok(response) => Json(response).into_response(),
        Err(err) => auth_error_response(err),
    }
}

pub async fn refresh_session(State(state): State<GatewayState>, headers: HeaderMap) -> Response {
    match refresh_session_inner(&state, &headers) {
        Ok(response) => {
            let secure = super::gateway::request_uses_tls(&headers);
            let cookie =
                home_session_cookie_header_for_token(&headers, &response.home_token, secure);
            let mut http_response = Json(response).into_response();
            if let Ok(cookie) = cookie {
                http_response.headers_mut().append(SET_COOKIE, cookie);
            }
            http_response
        }
        Err(err) => auth_error_response(err),
    }
}

pub async fn passkey_register_begin(
    State(state): State<GatewayState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    mut headers: HeaderMap,
    Json(input): Json<PasskeyRegisterBeginRequest>,
) -> Response {
    if input.intent.is_none() {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            "Enrollment intent is required",
        )
            .into_response();
    }
    if let Some(crate::auth::PasskeyEnrollmentIntent::Create { public_name }) =
        input.intent.as_ref()
    {
        let valid_name = crate::auth::validate_owner_enrollment_intent(input.intent.as_ref())
            .is_ok()
            && crate::collaboration_profile_authority::clean_profile_display_name(public_name)
                .is_ok();
        if !valid_name {
            return (
                StatusCode::UNPROCESSABLE_ENTITY,
                "Choose a public display name",
            )
                .into_response();
        }
    }
    let local_first_owner = local_first_owner_registration(&headers, peer.map(|peer| peer.0));
    if let Err(err) = prepare_owner_claim(&mut headers, local_first_owner) {
        return auth_error_response(err);
    }
    let intent = input.intent;
    match passkey_register_begin_inner(&state, &headers, local_first_owner, intent.as_ref()).await {
        Ok(mut response) => {
            let guest_cookie = response.guest_client_cookie.take();
            let mut response = Json(response).into_response();
            if let Some(cookie) = guest_cookie {
                response.headers_mut().append(SET_COOKIE, cookie);
                response
            } else {
                with_owner_claim_cookie(&headers, response)
            }
        }
        Err(err) => auth_error_response(err),
    }
}

pub async fn passkey_register_complete(
    State(state): State<GatewayState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
    Json(input): Json<PasskeyRegisterCompleteRequest>,
) -> Response {
    if input.intent.is_none()
        || input.display_name.is_some()
        || input.profile_display_name.is_some()
    {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            "Use the enrollment intent for account setup",
        )
            .into_response();
    }
    let local_first_owner = local_first_owner_registration(&headers, peer.map(|peer| peer.0));
    match passkey_register_complete_inner(&state, &headers, input, local_first_owner).await {
        Ok(response) => passkey_verified_response(&headers, response),
        Err(err) => auth_error_response(err),
    }
}

pub async fn passkey_authenticate_begin(
    State(state): State<GatewayState>,
    peer: Option<ConnectInfo<SocketAddr>>,
    headers: HeaderMap,
) -> Response {
    match passkey_authenticate_begin_for_peer(&state, &headers, peer.map(|p| p.0.ip())).await {
        Ok(response) => Json(response).into_response(),
        Err(err) => auth_error_response(err),
    }
}

pub async fn passkey_authenticate_complete(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(input): Json<PasskeyAuthenticateCompleteRequest>,
) -> Response {
    match passkey_authenticate_complete_inner(&state, &headers, input).await {
        Ok(response) => passkey_verified_response(&headers, response),
        Err(err) => auth_error_response(err),
    }
}

/// Step-up operation and exact intent a passkey add consumes: the same fresh
/// approval System updates use.
const PASSKEY_ADD_OPERATION: &str = "auth.passkey.add";
const PASSKEY_ADD_INTENT_SCHEMA: &str = "elastos.auth.passkey.add.intent/v1";
const PASSKEY_ADD_BEGIN_REQUEST_SCHEMA: &str = "elastos.auth.passkey.add.begin.request/v1";
const PASSKEY_ADD_COMPLETE_REQUEST_SCHEMA: &str = "elastos.auth.passkey.add.complete.request/v1";
const PASSKEY_ADD_RESULT_SCHEMA: &str = "elastos.auth.passkey.add.result/v1";

fn passkey_add_intent() -> Value {
    json!({ "schema": PASSKEY_ADD_INTENT_SCHEMA })
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyAddBeginRequest {
    schema: String,
    /// The System launch Home carries for this request, as in step-up.
    app_token: String,
    step_up_token: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyAddCompleteRequest {
    schema: String,
    app_token: String,
    ceremony_id: String,
    response: RegistrationResponse,
}

#[derive(Debug, Serialize)]
pub struct PasskeyAddResponse {
    schema: String,
    proof_binding_id: String,
    role: String,
}

pub async fn passkey_add_begin(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(input): Json<PasskeyAddBeginRequest>,
) -> Response {
    match passkey_add_begin_inner(&state, &headers, input).await {
        Ok(response) => Json(response).into_response(),
        Err(err) => auth_error_response(err),
    }
}

pub async fn passkey_add_complete(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(input): Json<PasskeyAddCompleteRequest>,
) -> Response {
    match passkey_add_complete_inner(&state, &headers, input).await {
        Ok(response) => Json(response).into_response(),
        Err(err) => auth_error_response(err),
    }
}

/// Home signs the request with its session; the carried System launch must be
/// the one Home hosts for that same session and passkey. Only an admin (an
/// owner of this Home) adds passkeys; guests are refused before any approval
/// is spent.
fn require_passkey_add_launch(
    state: &GatewayState,
    headers: &HeaderMap,
    app_token: &str,
) -> anyhow::Result<(
    super::gateway::RequiredHomeLaunchToken,
    crate::auth::PrincipalRecord,
)> {
    let host_context = super::gateway::require_home_token_context(&state.data_dir, headers)?;
    let launch = super::gateway::require_carried_home_launch_token(
        &state.data_dir,
        app_token,
        &[super::gateway::SYSTEM_CAPSULE_ID],
    )?;
    super::gateway::require_hosted_step_up_launch(&host_context, &launch)?;
    let principal = account_passkey_for_context(state, &launch.context)?;
    if !crate::auth::is_admin(&principal) {
        anyhow::bail!("admin passkey required to add a passkey");
    }
    Ok((launch, principal))
}

async fn passkey_add_begin_inner(
    state: &GatewayState,
    headers: &HeaderMap,
    input: PasskeyAddBeginRequest,
) -> anyhow::Result<PasskeyBeginResponse<Option<CreationOptions>>> {
    if input.schema != PASSKEY_ADD_BEGIN_REQUEST_SCHEMA {
        anyhow::bail!("unsupported passkey add request schema");
    }
    let (launch, mut principal) = require_passkey_add_launch(state, headers, &input.app_token)?;
    let rp = super::handlers::identity::derive_rp(headers)?;
    let approving_passkey = super::gateway::consume_passkey_step_up_token_with_approver(
        &state.data_dir,
        &input.step_up_token,
        &launch,
        180,
        PASSKEY_ADD_OPERATION,
        &passkey_add_intent(),
    )?;
    let auth_data_dir = super::gateway::home_launch_auth_data_dir(&state.data_dir);
    if launch
        .context
        .proof_binding_id
        .as_deref()
        .is_some_and(|id| id.starts_with("proof:signin-wallet:"))
    {
        principal =
            crate::auth::load_principal_for_proof_binding(&auth_data_dir, &approving_passkey)?;
    }
    anyhow::ensure!(
        principal.principal_id == launch.context.principal_id
            && principal
                .proof_binding
                .passkey
                .as_ref()
                .is_some_and(|p| p.rp_id == rp.id),
        "passkey add relying party mismatch"
    );
    let proof_binding_id = principal.proof_binding_id.as_str();
    let ceremony_id = format!("passkey:add:{}", random_hex(16));
    let manager = state.identity_manager()?;
    let mut manager = manager.lock().await;
    let mut options = crate::auth::begin_passkey_add(
        &mut manager,
        &crate::auth::PasskeyAddClient {
            origin: &rp.origin,
            rp_id: &rp.id,
            principal_id: &principal.principal_id,
            proof_binding_id,
            session_id: &launch.context.session_id,
        },
        &ceremony_id,
    )?;
    // Picker text follows the name Home currently shows. A missing or damaged
    // Profile affects only this label, so the stored account name remains usable.
    let profile = crate::collaboration_profile_authority::load_profile_authority(
        &state.data_dir,
        &principal.principal_id,
        &principal.localhost_root,
    )
    .ok()
    .flatten();
    let account_name = profile
        .as_ref()
        .map(|profile| profile.document().display_name.as_str())
        .unwrap_or(&principal.display_name);
    crate::auth::name_passkey_registration(&mut options, account_name, &rp.origin)?;
    if launch
        .context
        .proof_binding_id
        .as_deref()
        .is_some_and(|id| id.starts_with("proof:signin-wallet:"))
    {
        let actor = crate::auth::load_active_session_grant(
            &auth_data_dir,
            &launch.context.session_id,
            crate::auth::now_ts(),
        )?;
        crate::auth::wallet_signin::remember_passkey_add(
            &auth_data_dir,
            &ceremony_id,
            &actor,
            proof_binding_id,
        )?;
    }
    Ok(PasskeyBeginResponse {
        schema: "elastos.auth.passkey.add.begin/v1".into(),
        ceremony_id,
        options: Some(options),
        guest_client_cookie: None,
    })
}

async fn passkey_add_complete_inner(
    state: &GatewayState,
    headers: &HeaderMap,
    input: PasskeyAddCompleteRequest,
) -> anyhow::Result<PasskeyAddResponse> {
    if input.schema != PASSKEY_ADD_COMPLETE_REQUEST_SCHEMA {
        anyhow::bail!("unsupported passkey add request schema");
    }
    let (launch, mut principal) = require_passkey_add_launch(state, headers, &input.app_token)?;
    let rp = super::handlers::identity::derive_rp(headers)?;
    let auth_data_dir = super::gateway::home_launch_auth_data_dir(&state.data_dir);
    if launch
        .context
        .proof_binding_id
        .as_deref()
        .is_some_and(|id| id.starts_with("proof:signin-wallet:"))
    {
        let actor = crate::auth::load_active_session_grant(
            &auth_data_dir,
            &launch.context.session_id,
            crate::auth::now_ts(),
        )?;
        principal = crate::auth::wallet_signin::passkey_add_approver(
            &auth_data_dir,
            &input.ceremony_id,
            &actor,
        )?;
    }

    let manager = state.identity_manager()?;
    let mut manager = manager.lock().await;
    let added = crate::auth::complete_passkey_add(
        &auth_data_dir,
        &mut manager,
        &crate::auth::PasskeyAddClient {
            origin: &rp.origin,
            rp_id: &rp.id,
            principal_id: &principal.principal_id,
            proof_binding_id: &principal.proof_binding_id,
            session_id: &launch.context.session_id,
        },
        &input.ceremony_id,
        &input.response,
    )?;
    super::gateway::retire_inactive_walletconnect_attempts(state).await?;
    record_passkey_added_from(
        &state.data_dir,
        headers,
        &added.proof_binding_id,
        Some(&input.response),
    );
    Ok(PasskeyAddResponse {
        schema: PASSKEY_ADD_RESULT_SCHEMA.into(),
        proof_binding_id: added.proof_binding_id,
        role: principal_role_label(added.role).into(),
    })
}

const OWNER_RECOVERY_HEADER: &str = "x-elastos-owner-recovery";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerRecoveryCompleteRequest {
    pub ceremony_id: String,
    pub response: RegistrationResponse,
    #[serde(default)]
    pub bundle: Option<Value>,
    #[serde(default)]
    pub package: Option<Value>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub require_profile: bool,
}

fn owner_recovery_code(headers: &HeaderMap) -> anyhow::Result<zeroize::Zeroizing<String>> {
    let code = headers
        .get(OWNER_RECOVERY_HEADER)
        .and_then(|value| value.to_str().ok())
        .map(str::trim)
        .filter(|value| !value.is_empty() && value.len() <= 128)
        .ok_or(crate::auth::OwnerEnrollmentDenied)?;
    Ok(zeroize::Zeroizing::new(code.to_string()))
}

/// Sign-in screen: start a passkey for an operator-armed owner recovery.
pub async fn owner_recovery_begin(
    State(state): State<GatewayState>,
    headers: HeaderMap,
) -> Response {
    match owner_recovery_begin_inner(&state, &headers).await {
        Ok(response) => Json(response).into_response(),
        Err(err) => auth_error_response(err),
    }
}

async fn owner_recovery_begin_inner(
    state: &GatewayState,
    headers: &HeaderMap,
) -> anyhow::Result<PasskeyBeginResponse<CreationOptions>> {
    let ceremony_id = format!("passkey:owner-recovery:{}", random_hex(16));
    let rp = super::handlers::identity::derive_rp(headers)?;
    let code = owner_recovery_code(headers)?;
    let manager = state.identity_manager()?;
    let mut manager = manager.lock().await;
    let options = crate::auth::begin_owner_recovery(
        &state.data_dir,
        &mut manager,
        &crate::auth::OwnerRecoveryClient {
            origin: &rp.origin,
            rp_id: &rp.id,
            code: &code,
        },
        &ceremony_id,
    )?;
    Ok(PasskeyBeginResponse {
        schema: "elastos.auth.passkey.register.begin/v1".into(),
        ceremony_id,
        options,
        guest_client_cookie: None,
    })
}

pub(super) async fn owner_recovery_complete_upload(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Extension(slots): Extension<std::sync::Arc<tokio::sync::Semaphore>>,
    request: Request,
) -> Response {
    if let Err(err) = check_owner_recovery_upload(&state, &headers) {
        return auth_error_response(err);
    }
    let (input, _permit) = match read_recovery_upload(request, &slots).await {
        Ok(upload) => upload,
        Err(response) => return response,
    };
    owner_recovery_complete(State(state), headers, input).await
}

fn check_owner_recovery_upload(state: &GatewayState, headers: &HeaderMap) -> anyhow::Result<()> {
    let rp = super::handlers::identity::derive_rp(headers)?;
    let code = owner_recovery_code(headers)?;
    crate::auth::check_owner_recovery_code(
        &state.data_dir,
        &crate::auth::OwnerRecoveryClient {
            origin: &rp.origin,
            rp_id: &rp.id,
            code: &code,
        },
    )
}

/// Sign-in screen: bind the new passkey to the admin's Recovery Kit.
pub async fn owner_recovery_complete(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(input): Json<OwnerRecoveryCompleteRequest>,
) -> Response {
    match owner_recovery_complete_inner(&state, &headers, input).await {
        Ok(response) => passkey_verified_response(&headers, response),
        Err(err) => auth_error_response(err),
    }
}

async fn owner_recovery_complete_inner(
    state: &GatewayState,
    headers: &HeaderMap,
    input: OwnerRecoveryCompleteRequest,
) -> anyhow::Result<PasskeyVerifyResponse> {
    let rp = super::handlers::identity::derive_rp(headers)?;
    let code = owner_recovery_code(headers)?;
    let client = crate::auth::OwnerRecoveryClient {
        origin: &rp.origin,
        rp_id: &rp.id,
        code: &code,
    };
    // Armed, unexpired and the right code before any password or Kit work.
    crate::auth::check_owner_recovery_code(&state.data_dir, &client)?;
    let local = import_uses_local_archive(input.bundle.as_ref(), input.package.as_ref());
    let data_dir = state.data_dir.clone();
    let read_kit = move || {
        let (bundle, transfer) = full_recovery_bundle_from_parts(
            &data_dir,
            input.bundle,
            input.package,
            input.password.as_deref(),
        )?;
        let kit = owner_recovery_kit_before_registration(
            &data_dir,
            &bundle,
            input.require_profile,
            transfer.as_ref().map_or(
                MAX_RECOVERY_KIT_FILE_BYTES,
                crate::recovery_kit_transfer::TransferPermit::file_budget,
            ),
        )?;
        Ok((kit, transfer))
    };
    let (kit, _transfer) = if local {
        tokio::task::spawn_blocking(read_kit).await?
    } else {
        read_kit()
    }
    .map_err(|err: anyhow::Error| {
        if err.is::<RecoveryProfileRequired>() || err.is::<elastos_common::NotEnoughFreeSpace>() {
            err
        } else {
            crate::auth::OwnerEnrollmentDenied.into()
        }
    })?;
    let manager = state.identity_manager()?;
    let mut manager = manager.lock().await;
    let grant = crate::auth::complete_owner_recovery(
        &state.data_dir,
        &mut manager,
        &client,
        &input.ceremony_id,
        &input.response,
        &kit,
    )?;
    super::gateway::retire_inactive_walletconnect_attempts(state).await?;
    record_passkey_added_from(
        &state.data_dir,
        headers,
        &grant.proof_binding_id,
        Some(&input.response),
    );
    drop(manager);
    passkey_response_for_grant(state, grant)
}

// Owner sign-in changes the credential. Check the same kit, Wallet set,
// Profile and creator records that System will restore with its own approval.
fn owner_recovery_kit_before_registration(
    data_dir: &std::path::Path,
    bundle: &Value,
    require_profile: bool,
    file_budget: usize,
) -> anyhow::Result<RecoveryKitV1> {
    validate_full_recovery_bundle(bundle)?;
    let kit = RecoveryKitV1::deserialize(&bundle["data_kit"])?;
    crate::auth::require_person_recovery_kit(&kit)?;
    crate::auth::verify_recovery_kit_material(&kit)?;
    managed_recovery_set_from_full_bundle(bundle)?;
    preflight_recovery_profile(bundle, require_profile)?;
    let prepared = crate::protected_content_runtime::prepare_creator_recovery_wraps_with_budget(
        bundle,
        &kit,
        file_budget,
    )?;
    crate::protected_content_runtime::preflight_creator_recovery_wraps(data_dir, &prepared)?;
    Ok(kit)
}

#[derive(Debug)]
struct RecoveryProfileRequired;

impl std::fmt::Display for RecoveryProfileRequired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Home recovery requires a Recovery Kit with a verified Profile.")
    }
}

impl std::error::Error for RecoveryProfileRequired {}

fn preflight_recovery_profile(bundle: &Value, required: bool) -> anyhow::Result<()> {
    let Some(identity) = bundle.get("people_identity") else {
        anyhow::ensure!(!required, RecoveryProfileRequired);
        return Ok(());
    };
    let result = validate_recovery_profile_and_contacts(identity);
    if required {
        result.map_err(|_| RecoveryProfileRequired.into())
    } else {
        result
    }
}

fn validate_recovery_profile_and_contacts(identity: &Value) -> anyhow::Result<()> {
    let profile = full_bundle_people_profile(identity)?;
    let (_, verified) =
        crate::collaboration_profile_authority::validated_profile_authority_for_recovery(profile)?;
    let profile_did = &verified.document().profile_did;
    if let Some(contacts) = identity.get("contact_store_state") {
        crate::collaboration_contact_store::validated_contact_store_bytes_for_recovery(
            contacts,
            profile_did,
        )?;
    }
    if let Some(contacts) = identity.get("profile_contact_store_state") {
        crate::collaboration_contact_store::validated_profile_contact_store_bytes_for_recovery(
            contacts,
            profile_did,
        )?;
    }
    Ok(())
}

pub async fn revoke_session(
    State(state): State<GatewayState>,
    Path(session_id): Path<String>,
    headers: HeaderMap,
) -> Response {
    let context = match require_auth_home_or_system_context(&state, &headers) {
        Ok(context) => context,
        Err(err) => return auth_error_response(err),
    };
    let now = crate::auth::now_ts();
    let auth_data_dir = super::gateway::home_launch_auth_data_dir(&state.data_dir);
    let target = match crate::auth::load_active_session_grant(&auth_data_dir, &session_id, now) {
        Ok(target) => target,
        Err(err) => return auth_error_response(err),
    };
    let actor = match require_active_principal_for_context(&state, &context) {
        Ok(actor) => actor,
        Err(err) => return auth_error_response(err),
    };
    if target.session_id != context.session_id && !crate::auth::is_admin(&actor) {
        return auth_error_response(anyhow::anyhow!(
            "admin authority required to revoke another auth session"
        ));
    }

    match crate::auth::revoke_session_grant_approved(&auth_data_dir, &session_id, now, || {
        if session_id != context.session_id {
            let current_actor = require_active_principal_for_context(&state, &context)?;
            anyhow::ensure!(
                crate::auth::is_admin(&current_actor),
                "admin authority required to revoke another auth session"
            );
            wallet_session_approval(
                &state,
                &headers,
                &context,
                "auth.session.revoke",
                &json!({"session_id":session_id}),
            )?;
        }
        Ok(())
    }) {
        Ok(()) => {
            if auth_data_dir != state.data_dir {
                let _ = crate::auth::revoke_session_grant(&state.data_dir, &session_id, now);
            }
            let _ = crate::auth::append_audit_event(
                &auth_data_dir,
                audit_event(AuditEventInput {
                    event_type: "auth.session.revoked",
                    principal_id: Some(actor.principal_id),
                    proof_binding_id: context.proof_binding_id,
                    session_id: Some(session_id.clone()),
                    result: "ok",
                    reason: "session revoked",
                    occurred_at: now,
                    ..AuditEventInput::default()
                }),
            );
            if let Err(err) = super::gateway::retire_inactive_walletconnect_attempts(&state).await {
                return auth_error_response(err);
            }
            Json(AuthRevokeResponse {
                status: "revoked".to_string(),
                session_id,
            })
            .into_response()
        }
        Err(err) => auth_error_response(err),
    }
}

pub async fn sign_out_session(State(state): State<GatewayState>, headers: HeaderMap) -> Response {
    let secure = super::gateway::request_uses_tls(&headers);
    let mut http_response = match sign_out_session_inner(&state, &headers) {
        Ok(response) => {
            match super::gateway::retire_inactive_walletconnect_attempts(&state).await {
                Ok(()) => Json(response).into_response(),
                Err(err) => auth_error_response(err),
            }
        }
        Err(err) => auth_error_response(err),
    };
    if let Ok(cookie) = super::gateway::home_session_clear_cookie_header(&headers, secure) {
        http_response.headers_mut().append(SET_COOKIE, cookie);
    }
    http_response
}

fn sign_out_session_inner(
    state: &GatewayState,
    headers: &HeaderMap,
) -> anyhow::Result<AuthRevokeResponse> {
    let context = super::gateway::require_home_token_context(&state.data_dir, headers)?;
    let now = crate::auth::now_ts();
    let auth_data_dir = super::gateway::home_launch_auth_data_dir(&state.data_dir);
    crate::auth::revoke_session_grant(&auth_data_dir, &context.session_id, now)?;
    if auth_data_dir != state.data_dir {
        let _ = crate::auth::revoke_session_grant(&state.data_dir, &context.session_id, now);
    }
    let _ = crate::auth::append_audit_event(
        &auth_data_dir,
        audit_event(AuditEventInput {
            event_type: "auth.session.signed_out",
            principal_id: Some(context.principal_id),
            proof_binding_id: context.proof_binding_id,
            session_id: Some(context.session_id.clone()),
            result: "ok",
            reason: "home browser session signed out",
            occurred_at: now,
            ..AuditEventInput::default()
        }),
    );
    Ok(AuthRevokeResponse {
        status: "signed_out".to_string(),
        session_id: context.session_id,
    })
}

// Keep only a short description, rather than storing the full user agent.
// This describes where registration ran, not where a synced passkey is saved.
fn passkey_added_from(headers: &HeaderMap) -> Option<String> {
    let ua = headers.get(axum::http::header::USER_AGENT)?.to_str().ok()?;
    let browser = if ua.contains("Edg/") || ua.contains("EdgiOS/") || ua.contains("EdgA/") {
        "Edge"
    } else if ua.contains("OPR/") || ua.contains("OPiOS/") {
        "Opera"
    } else if ua.contains("Firefox/") || ua.contains("FxiOS/") {
        "Firefox"
    } else if ua.contains("Chrome/") || ua.contains("CriOS/") {
        "Chrome"
    } else if ua.contains("Safari/") {
        "Safari"
    } else {
        "Browser"
    };
    let device = if ua.contains("iPhone") {
        Some("iPhone")
    } else if ua.contains("iPad") {
        Some("iPad")
    } else if ua.contains("Android") {
        Some("Android")
    } else if ua.contains("Windows") {
        Some("Windows")
    } else if ua.contains("Macintosh") || ua.contains("Mac OS X") {
        Some("Mac or iPad")
    } else if ua.contains("Linux") {
        Some("Linux")
    } else {
        None
    };
    if browser == "Browser" && device.is_none() {
        return None;
    }
    Some(device.map_or_else(|| browser.into(), |device| format!("{browser} on {device}")))
}

fn passkey_registration_hint(
    headers: &HeaderMap,
    response: Option<&RegistrationResponse>,
) -> Option<String> {
    let browser = passkey_added_from(headers);
    let saved = response.and_then(|response| {
        // Transports describe supported access paths. Platform attachment
        // identifies a local ceremony even when hybrid access is supported.
        if response.authenticator_attachment.as_deref() != Some("platform")
            && response
                .response
                .transports
                .iter()
                .any(|value| value == "hybrid")
        {
            Some("Saved on a phone or tablet")
        } else if let Some(provider) = response.passkey_provider() {
            Some(provider)
        } else if response.authenticator_attachment.as_deref() == Some("platform") {
            Some("Device passkey")
        } else if response.authenticator_attachment.as_deref() == Some("cross-platform") {
            Some("Another device or security key")
        } else {
            None
        }
    });
    match (saved, browser) {
        (Some(saved), Some(browser)) => Some(format!("{saved} (added from {browser})")),
        (Some(saved), None) => Some(saved.into()),
        (None, Some(browser)) => Some(format!("Added from {browser}")),
        (None, None) => None,
    }
}

pub(crate) fn record_passkey_added_from(
    data_dir: &std::path::Path,
    headers: &HeaderMap,
    proof_binding_id: &str,
    response: Option<&RegistrationResponse>,
) {
    if crate::auth::set_passkey_added_from(
        data_dir,
        proof_binding_id,
        passkey_registration_hint(headers, response).as_deref(),
    )
    .is_err()
    {
        // Registration and its session are already saved. This display hint
        // cannot turn their success into a failed registration response.
        tracing::warn!("Passkey registered; its display label could not be saved");
    }
}

async fn passkey_list_inner(
    state: &GatewayState,
    headers: &HeaderMap,
) -> anyhow::Result<PasskeyListResponse> {
    let context = require_auth_home_or_system_context(state, headers)?;
    let current_proof_binding_id = context.proof_binding_id.as_deref();
    let actor = require_active_principal_for_context(state, &context)?;
    let actor_is_admin = crate::auth::is_admin(&actor);

    let principals = crate::auth::list_passkey_principals(&state.data_dir)?;
    let principals_by_proof: BTreeMap<_, _> = principals
        .iter()
        .map(|record| (record.proof_binding_id.as_str(), record))
        .collect();
    let manager = state.identity_manager()?;
    let manager = manager.lock().await;
    let credentials = manager
        .credentials()
        .into_iter()
        .filter(|credential| {
            actor_is_admin
                || principals_by_proof
                    .get(passkey_proof_binding_id(credential).as_str())
                    .is_some_and(|principal| principal.principal_id == actor.principal_id)
        })
        .collect::<Vec<_>>();
    drop(manager);
    let mut passkeys = Vec::with_capacity(credentials.len());
    for credential in credentials {
        let proof_binding_id = passkey_proof_binding_id(&credential);
        // A credential whose auth write never landed (an interrupted add or
        // enrollment) has no account and cannot sign in; it is not listed.
        let Some(principal) = principals_by_proof.get(proof_binding_id.as_str()) else {
            continue;
        };
        let passkey = principal
            .proof_binding
            .passkey
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("proof binding is not a passkey"))?;
        passkeys.push(PasskeyView {
            proof_binding_id: proof_binding_id.clone(),
            principal_id: principal.principal_id.clone(),
            display_name: principal.display_name.clone(),
            added_from: principal.passkey_added_from.clone(),
            role: principal_role_label(principal.role).to_string(),
            localhost_root: principal.localhost_root.clone(),
            rp_id: credential.rp_id,
            sign_count: credential.sign_count,
            created_at: passkey.created_at,
            last_used_at: passkey.last_used_at,
            revoked_at: passkey.revoked_at,
            current: current_proof_binding_id == Some(proof_binding_id.as_str()),
        });
    }
    Ok(PasskeyListResponse {
        schema: "elastos.auth.passkeys/v1".to_string(),
        passkeys,
    })
}

pub(in crate::api) fn wallet_action_approval(
    state: &GatewayState,
    launch: &super::gateway::RequiredHomeLaunchToken,
    token: Option<&str>,
    operation: &str,
    request: &Value,
) -> anyhow::Result<Option<String>> {
    if launch
        .context
        .proof_binding_id
        .as_deref()
        .is_some_and(|id| id.starts_with("proof:signin-wallet:"))
    {
        return super::gateway::consume_passkey_step_up_token_with_approver(
            &state.data_dir,
            token.unwrap_or_default(),
            launch,
            180,
            operation,
            request,
        )
        .map(Some);
    }
    Ok(None)
}

pub(in crate::api) fn wallet_session_approval(
    state: &GatewayState,
    headers: &HeaderMap,
    context: &super::gateway::HomeLaunchTokenContext,
    operation: &str,
    request: &Value,
) -> anyhow::Result<()> {
    if matches!(
        operation,
        "auth.account.promote" | "auth.account.demote" | "auth.account.guest-registration"
    ) {
        let current_actor = require_active_principal_for_context(state, context)?;
        anyhow::ensure!(
            crate::auth::is_admin(&current_actor),
            "admin passkey required for account administration"
        );
    }
    if context
        .proof_binding_id
        .as_deref()
        .is_some_and(|id| id.starts_with("proof:signin-wallet:"))
    {
        let launch = require_home_launch_token_binding(
            &state.data_dir,
            headers,
            &[HOME_CAPSULE_ID, super::gateway::SYSTEM_CAPSULE_ID],
        )?;
        let token = headers
            .get("x-elastos-step-up-token")
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default();
        consume_passkey_step_up_token(&state.data_dir, token, &launch, 180, operation, request)?;
    }
    Ok(())
}
fn account_passkey_for_context(
    state: &GatewayState,
    context: &super::gateway::HomeLaunchTokenContext,
) -> anyhow::Result<crate::auth::PrincipalRecord> {
    let principal = require_active_principal_for_context(state, context)?;
    if principal.proof_binding.passkey.is_some() {
        return Ok(principal);
    }
    anyhow::ensure!(
        principal
            .proof_binding_id
            .starts_with("proof:signin-wallet:"),
        "passkey account required"
    );
    crate::auth::active_passkey_principals(&super::gateway::home_launch_auth_data_dir(
        &state.data_dir,
    ))?
    .into_iter()
    .find(|p| p.principal_id == principal.principal_id)
    .ok_or_else(|| anyhow::anyhow!("account passkey unavailable"))
}

#[cfg(test)]
async fn passkey_revoke_inner(
    state: &GatewayState,
    headers: &HeaderMap,
    proof_binding_id: String,
) -> anyhow::Result<(PasskeyRevokeResponse, bool)> {
    passkey_revoke_scoped_inner(
        state,
        headers,
        proof_binding_id,
        PasskeyRevokeRequest::default(),
    )
    .await
}

async fn passkey_revoke_scoped_inner(
    state: &GatewayState,
    headers: &HeaderMap,
    proof_binding_id: String,
    request: PasskeyRevokeRequest,
) -> anyhow::Result<(PasskeyRevokeResponse, bool)> {
    let context = require_auth_home_or_system_context(state, headers)?;
    validate_passkey_proof_binding_id(&proof_binding_id)?;
    let target = crate::auth::load_principal_for_proof_binding(&state.data_dir, &proof_binding_id)?;
    let account_id = request
        .account_id
        .as_deref()
        .unwrap_or(&target.principal_id);
    anyhow::ensure!(
        account_id == target.principal_id
            && (!request.remove_account || request.account_id.is_some()),
        "explicit account removal intent required"
    );
    let actor = account_passkey_for_context(state, &context)?;
    let actor_proof_binding_id = actor.proof_binding_id.as_str();
    // The identity lock serializes every credential-store change with the one
    // auth write that checks and revokes.
    let manager = state.identity_manager()?;
    let mut manager = manager.lock().await;
    let removed_credentials: Vec<_> = crate::auth::list_passkey_principals(&state.data_dir)?
        .into_iter()
        .filter(|p| {
            if request.remove_account {
                p.principal_id == account_id
            } else {
                p.proof_binding_id == proof_binding_id
            }
        })
        .filter_map(|p| p.proof_binding.passkey.map(|k| k.credential_id))
        .collect();
    let now = crate::auth::now_ts();
    crate::auth::revoke_passkey_for_actor_approved(
        &state.data_dir,
        &context.principal_id,
        actor_proof_binding_id,
        crate::auth::PasskeyRemovalTarget {
            proof_binding_id: &proof_binding_id,
            account_id,
            remove_account: request.remove_account,
        },
        now,
        || {
            if request.remove_account {
                let launch = require_home_launch_token_binding(
                    &state.data_dir,
                    headers,
                    &[HOME_CAPSULE_ID, super::gateway::SYSTEM_CAPSULE_ID],
                )?;
                let token = headers
                    .get("x-elastos-step-up-token")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default();
                consume_passkey_step_up_token(
                    &state.data_dir,
                    token,
                    &launch,
                    180,
                    "auth.account.remove",
                    &json!({"proof_binding_id":proof_binding_id,"account_id":account_id,"remove_account":true}),
                )
            } else {
                wallet_session_approval(
                    state,
                    headers,
                    &context,
                    "auth.passkey.remove",
                    &json!({"proof_binding_id":proof_binding_id}),
                )
            }
        },
    )?;
    super::gateway::retire_inactive_walletconnect_attempts(state).await?;
    // The credential follows the committed revocation; when an earlier
    // attempt already removed it, there is nothing left to do.
    for credential in manager.credentials() {
        if removed_credentials.contains(&credential.credential_id) {
            manager.revoke_credential(&credential.credential_id)?;
        }
    }
    drop(manager);
    let actor = context.principal_id.clone();
    crate::auth::append_audit_event(
        &state.data_dir,
        audit_event(AuditEventInput {
            event_type: "auth.passkey.revoked",
            principal_id: Some(actor),
            proof_binding_id: Some(proof_binding_id.clone()),
            session_id: Some(context.session_id.clone()),
            result: "ok",
            reason: "passkey credential revoked",
            occurred_at: now,
            ..AuditEventInput::default()
        }),
    )?;

    let clear_current_cookie = (request.remove_account && context.principal_id == account_id)
        || context.proof_binding_id.as_deref() == Some(proof_binding_id.as_str());
    Ok((
        PasskeyRevokeResponse {
            status: "revoked".to_string(),
            proof_binding_id,
            revoked_at: now,
        },
        clear_current_cookie,
    ))
}

async fn passkey_promote_admin_inner(
    state: &GatewayState,
    headers: &HeaderMap,
    proof_binding_id: String,
) -> anyhow::Result<PasskeyPromoteResponse> {
    let context = require_auth_home_or_system_context(state, headers)?;
    validate_passkey_proof_binding_id(&proof_binding_id)?;
    let actor = require_active_principal_for_context(state, &context)?;
    if !crate::auth::is_admin(&actor) {
        anyhow::bail!("admin passkey required to promote a guest passkey");
    }
    let target = crate::auth::load_principal_for_proof_binding(&state.data_dir, &proof_binding_id)?;
    crate::auth::ensure_proof_binding_not_revoked(&target)?;
    if target.proof_binding.passkey.is_none() {
        anyhow::bail!("proof binding is not a passkey");
    }
    if crate::auth::is_admin(&target) {
        anyhow::bail!("passkey is already admin");
    }

    let now = crate::auth::now_ts();
    let promoted = crate::auth::promote_passkey_to_admin_approved(
        &state.data_dir,
        &proof_binding_id,
        now,
        || {
            wallet_session_approval(
                state,
                headers,
                &context,
                "auth.account.promote",
                &json!({"proof_binding_id":proof_binding_id}),
            )
        },
    )?;
    super::gateway::retire_inactive_walletconnect_attempts(state).await?;
    crate::auth::append_audit_event(
        &state.data_dir,
        audit_event(AuditEventInput {
            event_type: "auth.passkey.promoted",
            principal_id: Some(actor.principal_id),
            proof_binding_id: Some(promoted.proof_binding_id.clone()),
            session_id: Some(context.session_id.clone()),
            result: "ok",
            reason: "guest passkey promoted to admin",
            occurred_at: now,
            ..AuditEventInput::default()
        }),
    )?;

    Ok(PasskeyPromoteResponse {
        status: "promoted".to_string(),
        proof_binding_id,
        role: principal_role_label(promoted.role).to_string(),
        promoted_at: now,
    })
}

async fn passkey_demote_guest_inner(
    state: &GatewayState,
    headers: &HeaderMap,
    proof_binding_id: String,
) -> anyhow::Result<PasskeyDemoteResponse> {
    let context = require_auth_home_or_system_context(state, headers)?;
    validate_passkey_proof_binding_id(&proof_binding_id)?;
    let actor = require_active_principal_for_context(state, &context)?;
    if !crate::auth::is_admin(&actor) {
        anyhow::bail!("admin passkey required to demote another admin passkey");
    }
    let target = crate::auth::load_principal_for_proof_binding(&state.data_dir, &proof_binding_id)?;
    if actor.principal_id == target.principal_id {
        anyhow::bail!("admin passkey cannot demote itself");
    }
    crate::auth::ensure_proof_binding_not_revoked(&target)?;
    if target.proof_binding.passkey.is_none() {
        anyhow::bail!("proof binding is not a passkey");
    }
    if !crate::auth::is_admin(&target) {
        anyhow::bail!("passkey is already guest");
    }

    let now = crate::auth::now_ts();
    let demoted = crate::auth::demote_passkey_to_guest_approved(
        &state.data_dir,
        &proof_binding_id,
        now,
        || {
            wallet_session_approval(
                state,
                headers,
                &context,
                "auth.account.demote",
                &json!({"proof_binding_id":proof_binding_id}),
            )
        },
    )?;
    super::gateway::retire_inactive_walletconnect_attempts(state).await?;
    crate::auth::append_audit_event(
        &state.data_dir,
        audit_event(AuditEventInput {
            event_type: "auth.passkey.demoted",
            principal_id: Some(actor.principal_id),
            proof_binding_id: Some(demoted.proof_binding_id.clone()),
            session_id: Some(context.session_id.clone()),
            result: "ok",
            reason: "admin passkey demoted to guest",
            occurred_at: now,
            ..AuditEventInput::default()
        }),
    )?;

    Ok(PasskeyDemoteResponse {
        status: "demoted".to_string(),
        proof_binding_id,
        role: principal_role_label(demoted.role).to_string(),
        demoted_at: now,
    })
}

async fn recovery_status_inner(
    state: &GatewayState,
    headers: &HeaderMap,
) -> anyhow::Result<PrincipalRootRecoveryStatusV1> {
    let context = require_auth_home_or_system_context(state, headers)?;
    principal_root_recovery_status_for_context(state, &context)
}

pub(in crate::api) fn principal_root_recovery_status_for_context(
    state: &GatewayState,
    context: &super::gateway::HomeLaunchTokenContext,
) -> anyhow::Result<PrincipalRootRecoveryStatusV1> {
    let principal = require_active_principal_for_context(state, context)?;
    principal_root_recovery_status_for_verified_principal(
        &state.data_dir,
        &principal.principal_id,
        &principal.localhost_root,
    )
}

pub(in crate::api) fn principal_root_recovery_status_for_verified_principal(
    data_dir: &std::path::Path,
    principal_id: &str,
    localhost_root: &str,
) -> anyhow::Result<PrincipalRootRecoveryStatusV1> {
    let protected_object_inventory =
        principal_root_protected_object_inventory(data_dir, localhost_root);
    let inspection = crate::auth::inspect_declarative_principal_root_protection(
        data_dir,
        principal_id,
        localhost_root,
        &protected_object_inventory,
    )?;
    let objects_needing_attention_count = inspection.notices.len();
    let objects_needing_attention = inspection
        .notices
        .iter()
        .take(MAX_RECOVERY_STATUS_ATTENTION_OBJECTS)
        .map(
            |notice| elastos_runtime::auth::PrincipalRootObjectAttentionV1 {
                path: notice.path.clone(),
                problem: notice.damage.code().to_string(),
                action: notice.sentence(),
            },
        )
        .collect::<Vec<_>>();
    let Some(protection) = inspection.protection else {
        let mut status = PrincipalRootRecoveryStatusV1::unprotected(
            principal_id.to_string(),
            localhost_root.to_string(),
        );
        if !inspection.plaintext.is_empty() {
            status
                .required_actions
                .insert(0, "migrate_declared_plaintext_objects".to_string());
        }
        if inspection.pending_journal {
            status
                .required_actions
                .insert(0, "finish_interrupted_principal_root_migration".to_string());
        }
        status.objects_needing_attention = objects_needing_attention;
        status.objects_needing_attention_count = objects_needing_attention_count;
        return Ok(status);
    };
    // Header-level only: contents are authenticated when each file is opened.
    let root_encrypted = inspection.plaintext.is_empty()
        && inspection.notices.is_empty()
        && !inspection.pending_journal
        && inspection.encrypted_object_count == inspection.declared_object_count;
    let protection_configured = !protection.protectors.is_empty();
    let recovery_configured = protection
        .protectors
        .iter()
        .any(|protector| protector.verified_at.is_some());
    let recovery_download_available = recovery_archive_from_protection(&protection).is_some();
    let mut required_actions = Vec::new();
    if inspection.pending_journal {
        required_actions.push("finish_interrupted_principal_root_migration".to_string());
    }
    if !inspection.plaintext.is_empty() {
        required_actions.push("migrate_declared_plaintext_objects".to_string());
    }
    if !recovery_configured {
        required_actions.push("verify_recovery_before_public_guest_hosting".to_string());
    }
    if !protection_covers_current_profile(data_dir, principal_id, localhost_root, &protection)? {
        required_actions.push("download_recovery_kit_with_profile".to_string());
    }
    Ok(PrincipalRootRecoveryStatusV1 {
        schema: elastos_runtime::auth::PRINCIPAL_ROOT_RECOVERY_STATUS_SCHEMA.to_string(),
        principal_id: principal_id.to_string(),
        localhost_root: localhost_root.to_string(),
        root_encrypted,
        recovery_configured,
        recovery_download_available,
        protection_configured,
        required_actions,
        crypto: protection.crypto,
        objects_needing_attention,
        objects_needing_attention_count,
    })
}

/// Whether a protector's Recovery Kit covers the root's current Profile. A
/// root without a Profile has nothing left to cover.
fn protection_covers_current_profile(
    data_dir: &std::path::Path,
    principal_id: &str,
    localhost_root: &str,
    protection: &elastos_runtime::auth::PrincipalRootProtectionV1,
) -> anyhow::Result<bool> {
    let Some(profile) = crate::collaboration_profile_authority::load_profile_authority(
        data_dir,
        principal_id,
        localhost_root,
    )?
    else {
        return Ok(true);
    };
    Ok(protection.protectors.iter().any(|protector| {
        protector
            .profile_coverage
            .as_ref()
            .is_some_and(|coverage| coverage.profile_did == profile.document().profile_did)
    }))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::api) enum PrincipalRootRecoveryReadiness {
    Ready,
    KitOutdated,
    KitMissing,
}

/// The periodic Home stream and the identity summary project Recovery
/// readiness without a walk. They read the protection record and, once a
/// kit is verified and a Profile exists, its authority file
/// (`profile-authority.json`, a protected object decrypted under the root
/// key); they open no other protected object. The explicit Recovery status
/// scans the folders.
pub(in crate::api) fn principal_root_recovery_readiness_for_verified_principal(
    data_dir: &std::path::Path,
    principal_id: &str,
    localhost_root: &str,
) -> anyhow::Result<PrincipalRootRecoveryReadiness> {
    let Some(protection) =
        crate::auth::load_principal_root_protection(data_dir, principal_id, localhost_root)?
    else {
        return Ok(PrincipalRootRecoveryReadiness::KitMissing);
    };
    let recovery_configured = protection
        .protectors
        .iter()
        .any(|protector| protector.verified_at.is_some());
    if !recovery_configured {
        return Ok(PrincipalRootRecoveryReadiness::KitMissing);
    }
    if protection_covers_current_profile(data_dir, principal_id, localhost_root, &protection)? {
        Ok(PrincipalRootRecoveryReadiness::Ready)
    } else {
        Ok(PrincipalRootRecoveryReadiness::KitOutdated)
    }
}

/// Start and update readiness. Returns the notices for damaged files, which
/// do not stop Home; callers print them with
/// [`principal_root_notice_lines`].
pub fn verify_configured_principal_roots_ready(
    data_dir: &std::path::Path,
) -> anyhow::Result<Vec<String>> {
    let declarations = configured_principal_root_upgrade_declarations(data_dir)?;
    crate::auth::verify_declared_principal_roots_ready(data_dir, &declarations)
}

const MAX_RECOVERY_STATUS_ATTENTION_OBJECTS: usize = 20;
const MAX_PRINTED_PRINCIPAL_ROOT_NOTICES: usize = 20;

/// At most 20 notices, then one "and N more" line.
pub fn principal_root_notice_lines(notices: &[String]) -> Vec<String> {
    let mut lines: Vec<String> = notices
        .iter()
        .take(MAX_PRINTED_PRINCIPAL_ROOT_NOTICES)
        .cloned()
        .collect();
    if notices.len() > MAX_PRINTED_PRINCIPAL_ROOT_NOTICES {
        lines.push(format!(
            "and {} more",
            notices.len() - MAX_PRINTED_PRINCIPAL_ROOT_NOTICES
        ));
    }
    lines
}

/// Caller first proves the exact installed Home generation is ready and holds
/// the installation writer throughout that proof and cleanup.
pub(crate) fn finalize_configured_principal_root_migrations_with_writer(
    data_dir: &std::path::Path,
    binary: &std::path::Path,
    writer: &crate::install_transaction::InstallationGuard,
) -> anyhow::Result<usize> {
    let declarations = configured_principal_root_upgrade_declarations(data_dir)?;
    crate::auth::finalize_declared_principal_root_migrations(
        data_dir,
        &declarations,
        binary,
        writer,
    )
}

pub fn migrate_configured_principal_roots_offline(
    data_dir: &std::path::Path,
    backup_dir: &std::path::Path,
) -> anyhow::Result<crate::auth::PrincipalRootUpgradeReceiptV1> {
    crate::auth::migrate_declared_principal_roots_offline(data_dir, backup_dir, || {
        configured_principal_root_upgrade_declarations(data_dir)
    })
}

pub(crate) fn migrate_configured_principal_roots_for_update(
    data_dir: &std::path::Path,
    backup_dir: &std::path::Path,
    activation: &crate::install_transaction::SupportActivation<'_>,
) -> anyhow::Result<crate::auth::PrincipalRootUpgradeReceiptV1> {
    crate::auth::migrate_declared_principal_roots_for_update(
        data_dir,
        backup_dir,
        || configured_principal_root_upgrade_declarations(data_dir),
        activation,
    )
}

fn configured_principal_root_upgrade_declarations(
    data_dir: &std::path::Path,
) -> anyhow::Result<Vec<crate::auth::PrincipalRootUpgradeDeclarationV1>> {
    let mut protections = crate::auth::load_auth_state(data_dir)?.principal_root_protections;
    protections.sort_by(|left, right| {
        (&left.principal_id, &left.localhost_root)
            .cmp(&(&right.principal_id, &right.localhost_root))
    });
    Ok(protections
        .into_iter()
        .map(
            |protection| crate::auth::PrincipalRootUpgradeDeclarationV1 {
                inventory: principal_root_protected_object_inventory(
                    data_dir,
                    &protection.localhost_root,
                ),
                principal_id: protection.principal_id,
                localhost_root: protection.localhost_root,
            },
        )
        .collect())
}

pub(crate) fn principal_root_protected_object_inventory(
    data_dir: &std::path::Path,
    localhost_root: &str,
) -> Vec<crate::auth::PrincipalRootProtectedObjectDeclarationV1> {
    let mut inventory = crate::documents::principal_root_protected_object_inventory(localhost_root);
    inventory.extend(crate::library::principal_root_protected_object_inventory(
        localhost_root,
    ));
    inventory.extend(super::gateway::principal_root_protected_object_inventory(
        localhost_root,
    ));
    inventory.extend(
        super::viewer_gateway::principal_root_protected_object_inventory(data_dir, localhost_root),
    );
    // BrowserProfiles are VM lifecycle artifacts, and provider logs are
    // provider-internal state. Neither is a principal-root protected object.
    inventory.sort();
    inventory.dedup();
    inventory
}

pub(in crate::api) fn initialize_local_profile(
    state: &GatewayState,
    principal: &crate::auth::PrincipalRecord,
    session_id: &str,
    display_name: &str,
) -> anyhow::Result<()> {
    crate::collaboration_profile_authority::require_profile_authority_passkey_binding(
        &state.data_dir,
        &principal.principal_id,
        Some(&principal.proof_binding_id),
    )?;
    if crate::collaboration_profile_authority::load_profile_authority(
        &state.data_dir,
        &principal.principal_id,
        &principal.localhost_root,
    )?
    .is_some()
    {
        return Ok(());
    }
    crate::collaboration_profile_authority::validate_profile_authority_update(
        &state.data_dir,
        display_name,
        None,
    )?;
    {
        let inventory =
            principal_root_protected_object_inventory(&state.data_dir, &principal.localhost_root);
        let activation = crate::auth::begin_declarative_principal_root_protection_activation_migrating_plaintext(
            &state.data_dir, &principal.principal_id, &principal.localhost_root, &inventory,
        )?;
        if crate::auth::load_principal_root_protection(
            &state.data_dir,
            &principal.principal_id,
            &principal.localhost_root,
        )?
        .is_none()
        {
            recovery_kit_get_or_create_for_principal(
                state,
                session_id,
                principal,
                None,
                RecoveryKitDelivery::RetainedUnseen,
                crate::auth::now_ts(),
            )?;
        }
        if !activation.plaintext_objects.is_empty() {
            let migrated = crate::auth::migrate_principal_root_plaintext_objects_under_activation(
                &activation.guard,
                &state.data_dir,
                &principal.principal_id,
                &principal.localhost_root,
                activation.plaintext_objects.clone(),
            )?;
            crate::auth::append_audit_event(
                &state.data_dir,
                audit_event(AuditEventInput {
                    event_type: "auth.principal_root.plaintext_migrated",
                    principal_id: Some(principal.principal_id.clone()),
                    proof_binding_id: Some(principal.proof_binding_id.clone()),
                    session_id: Some(session_id.to_string()),
                    result: "ok",
                    reason: "declared plaintext objects migrated during Profile setup",
                    occurred_at: crate::auth::now_ts(),
                    ..AuditEventInput::default()
                }),
            )?;
            tracing::info!(
                object_count = migrated.object_count,
                "declared objects migrated during Profile setup"
            );
        }
    }
    #[cfg(test)]
    local_profile_setup_test_fault(&state.data_dir, "after-root")?;
    crate::collaboration_profile_authority::ensure_initial_profile_authority(
        &state.data_dir,
        &principal.principal_id,
        &principal.localhost_root,
        &principal.proof_binding_id,
        display_name,
        crate::auth::now_ts(),
    )?;
    #[cfg(test)]
    local_profile_setup_test_fault(&state.data_dir, "after-profile")?;
    Ok(())
}

#[cfg(test)]
thread_local! {
    static LOCAL_PROFILE_SETUP_FAULT: std::cell::RefCell<Option<(std::path::PathBuf, &'static str)>> = const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn local_profile_setup_test_fault(data_dir: &std::path::Path, point: &str) -> anyhow::Result<()> {
    LOCAL_PROFILE_SETUP_FAULT.with(|slot| {
        let mut fault = slot.borrow_mut();
        if fault
            .as_ref()
            .is_some_and(|(path, selected)| path == data_dir && *selected == point)
        {
            *fault = None;
            anyhow::bail!("injected local Profile setup failure");
        }
        Ok(())
    })
}

/// Kit export was refused after its approval was used. Names the reason and
/// tells the person a fresh approval follows.
#[derive(Debug)]
pub(in crate::api) struct RecoveryKitPreparationRefused {
    notice: String,
}

impl RecoveryKitPreparationRefused {
    fn from_activation_error(err: anyhow::Error) -> anyhow::Error {
        let text = err.to_string();
        let notice = text
            .strip_prefix(crate::auth::PROTECTED_PRINCIPAL_ROOT_OBJECT_DAMAGED)
            .and_then(|rest| rest.strip_prefix(": "))
            .unwrap_or(&text)
            .trim_end_matches('.')
            .to_string();
        Self { notice }.into()
    }
}

impl std::fmt::Display for RecoveryKitPreparationRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "Home could not prepare your Recovery Kit: {}. After that, select Download Recovery \
             Kit again; you will approve with your passkey again.",
            self.notice
        )
    }
}

impl std::error::Error for RecoveryKitPreparationRefused {}

#[cfg(test)]
static FULL_RECOVERY_SCAN_DELAY_HOOKS: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>>,
> = std::sync::LazyLock::new(Default::default);

/// Test hook: the next export scan for `data_dir` takes longer than the
/// approval's lifetime (the step-up validation clock moves 200 s on).
#[cfg(test)]
pub(in crate::api) fn delay_next_full_recovery_scan_for_test(data_dir: &std::path::Path) {
    FULL_RECOVERY_SCAN_DELAY_HOOKS
        .lock()
        .unwrap()
        .insert(data_dir.to_path_buf());
}

#[cfg(test)]
fn run_full_recovery_scan_delay_test_hook(data_dir: &std::path::Path) {
    if FULL_RECOVERY_SCAN_DELAY_HOOKS
        .lock()
        .unwrap()
        .remove(data_dir)
    {
        super::gateway::advance_passkey_step_up_clock_for_test(data_dir, 200);
    }
}

fn consume_full_recovery_export_approval(
    state: &GatewayState,
    launch: &super::gateway::RequiredHomeLaunchToken,
    input: &FullRecoveryBundleExportRequest,
) -> anyhow::Result<()> {
    let mut intent = serde_json::json!({
        "principal_id": input.principal_id,
        "localhost_root": input.localhost_root,
        "label": input.label,
        "download_password": input.download_password,
    });
    if let Some(name) = &input.profile_display_name {
        intent["profile_display_name"] = json!(name);
    }
    if input.save_to_home {
        intent["save_to_home"] = json!(true);
    }
    // The approval is validated and consumed before the scan, so a scan of
    // any length cannot outlive it. A refusal after this point costs one
    // more passkey approval: nothing was written yet, and the used approval
    // cannot be replayed.
    consume_passkey_step_up_token(
        &state.data_dir,
        &input.step_up_token,
        launch,
        180,
        "auth.full-recovery-bundle.export",
        &intent,
    )?;
    Ok(())
}

/// The activation guard stays inside this synchronous part of an approved export.
fn full_recovery_bundle_establish_kit(
    state: &GatewayState,
    context: &super::gateway::HomeLaunchTokenContext,
    principal: &crate::auth::PrincipalRecord,
    input: &FullRecoveryBundleExportRequest,
    now: u64,
) -> anyhow::Result<RecoveryKitV1> {
    let protected_object_inventory =
        principal_root_protected_object_inventory(&state.data_dir, &principal.localhost_root);
    let protection_activation =
        crate::auth::begin_declarative_principal_root_protection_activation_migrating_plaintext(
            &state.data_dir,
            &principal.principal_id,
            &principal.localhost_root,
            &protected_object_inventory,
        )
        .map_err(RecoveryKitPreparationRefused::from_activation_error)?;
    #[cfg(test)]
    run_full_recovery_scan_delay_test_hook(&state.data_dir);
    let kit = recovery_kit_get_or_create_for_principal(
        state,
        &context.session_id,
        principal,
        input.label.as_deref(),
        RecoveryKitDelivery::RetainedUnseen,
        now,
    )?;
    if !protection_activation.plaintext_objects.is_empty() {
        let migrated = crate::auth::migrate_principal_root_plaintext_objects_under_activation(
            &protection_activation.guard,
            &state.data_dir,
            &principal.principal_id,
            &principal.localhost_root,
            protection_activation.plaintext_objects.clone(),
        )?;
        let _ = crate::auth::append_audit_event(
            &state.data_dir,
            audit_event(AuditEventInput {
                event_type: "auth.principal_root.plaintext_migrated",
                principal_id: Some(principal.principal_id.clone()),
                proof_binding_id: Some(principal.proof_binding_id.clone()),
                session_id: Some(context.session_id.clone()),
                result: "ok",
                reason: "declared plaintext objects migrated during recovery-kit activation",
                occurred_at: now,
                ..AuditEventInput::default()
            }),
        );
        tracing::info!(
            principal_id = %principal.principal_id,
            object_count = migrated.object_count,
            "migrated declared plaintext principal-root objects during recovery activation"
        );
    }
    Ok(kit)
}

async fn full_recovery_bundle_export_inner(
    state: &GatewayState,
    headers: &HeaderMap,
    input: FullRecoveryBundleExportRequest,
) -> anyhow::Result<Value> {
    if input.schema != FULL_RECOVERY_BUNDLE_EXPORT_REQUEST_SCHEMA {
        anyhow::bail!("unsupported full recovery bundle export request schema");
    }
    let launch = require_home_launch_token_binding(
        &state.data_dir,
        headers,
        &[HOME_CAPSULE_ID, super::gateway::SYSTEM_CAPSULE_ID],
    )?;
    if launch.context.proof_binding_id.is_none() {
        anyhow::bail!("missing proof-bound auth session");
    }
    let wallet_authority = runtime_wallet_authority(&launch)?;
    let context = launch.context.clone();
    let principal = require_active_principal_for_context(state, &context)?;
    if input.principal_id != principal.principal_id
        || input.localhost_root != principal.localhost_root
    {
        return fail_recovery_kit_request(
            state,
            &context,
            &principal,
            "auth.full_recovery_bundle.export.rejected",
            "full recovery bundle principal binding mismatch",
        );
    }

    let now = crate::auth::now_ts();
    consume_full_recovery_export_approval(state, &launch, &input)?;
    let transfer = input
        .save_to_home
        .then(|| crate::recovery_kit_transfer::begin_export(&state.data_dir))
        .transpose()
        .map_err(RecoveryKitPreparationRefused::from_activation_error)?;
    let local = transfer.is_some();
    let state = state.clone();
    let job = async move {
        full_recovery_bundle_export_approved(
            &state,
            &context,
            &principal,
            input,
            now,
            wallet_authority,
            transfer,
        )
        .await
    };
    if local {
        run_local_archive_job(job).await
    } else {
        job.await
    }
}

async fn full_recovery_bundle_export_approved(
    state: &GatewayState,
    context: &super::gateway::HomeLaunchTokenContext,
    principal: &crate::auth::PrincipalRecord,
    input: FullRecoveryBundleExportRequest,
    now: u64,
    wallet_authority: RuntimeWalletAuthority,
    transfer: Option<crate::recovery_kit_transfer::TransferPermit>,
) -> anyhow::Result<Value> {
    let kit = full_recovery_bundle_establish_kit(state, context, principal, &input, now)?;
    let file_budget = transfer.as_ref().map_or(
        MAX_RECOVERY_KIT_FILE_BYTES,
        crate::recovery_kit_transfer::TransferPermit::file_budget,
    );
    if let Some(name) = &input.profile_display_name {
        crate::collaboration_profile_authority::ensure_initial_profile_authority(
            &state.data_dir,
            &principal.principal_id,
            &principal.localhost_root,
            &principal.proof_binding_id,
            name,
            now,
        )?;
    }
    let wallet_recovery_set = export_managed_recovery_set(state, &wallet_authority).await?;
    let wallet_recovery_keys = full_bundle_wallet_recovery_keys(wallet_recovery_set)?;
    let wallet_recovery_key_count = wallet_recovery_keys.len();
    let creator_recovery_wraps =
        crate::protected_content_runtime::export_creator_recovery_wraps_with_budget(
            &state.data_dir,
            &principal.principal_id,
            file_budget,
        )
        .map_err(RecoveryKitPreparationRefused::from_activation_error)?;
    let creator_recovery_wrap_count = creator_recovery_wraps.len();
    let people_identity = people_identity_for_full_bundle(
        &state.data_dir,
        &principal.principal_id,
        &principal.localhost_root,
    )?;
    let people_identity_included = people_identity.is_some();
    // This identity comes from the verified bundle being returned, not a later
    // Profile read or the caller's proposed name.
    let profile_coverage = people_identity
        .as_ref()
        .map(|identity| {
            let profile_did = identity
                .pointer("/profile_authority_bundle/signed_profile/payload/profile_did")
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("verified recovery Profile identity is missing"))?;
            Ok::<_, anyhow::Error>(elastos_runtime::auth::RecoveryProfileCoverageV1 {
                profile_did: profile_did.to_string(),
                exported_at: now,
            })
        })
        .transpose()?;
    let mut bundle = json!({
        "schema": FULL_RECOVERY_BUNDLE_SCHEMA,
        "bundle_id": format!("bundle:{}", random_hex(16)),
        "principal_id": principal.principal_id.clone(),
        "localhost_root": principal.localhost_root.clone(),
        "data_kit": kit,
        "wallet_recovery_keys": wallet_recovery_keys,
        "included": {
            "data_kit": true,
            "wallet_recovery_key_count": wallet_recovery_key_count,
            "creator_recovery_wrap_count": creator_recovery_wrap_count,
            "people_identity": people_identity_included
        },
        "created_at": now,
        "instructions": [
            "Keep this Recovery Kit private and offline. It restores the included keys and any saved Profile and contacts. Keep copies of your files elsewhere.",
            "To use it on a Home you cannot sign in to, use the recovery option on Home's sign-in screen. When signed in, choose Import Recovery Kit in System."
        ]
    });
    bundle["creator_recovery_wraps"] = Value::Array(creator_recovery_wraps);
    if let Some(people_identity) = people_identity {
        bundle
            .as_object_mut()
            .expect("full recovery bundle is an object")
            .insert("people_identity".to_string(), people_identity);
    }
    let value = match input
        .download_password
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        Some(password) => {
            // The package carries the compact AES ciphertext and its 16-byte tag
            // as unpadded base64. Bound that allocation before encryption.
            let mut budget = RecoveryKitByteBudget(file_budget);
            serde_json::to_writer(&mut budget, &bundle)
                .map_err(|err| RecoveryKitPreparationRefused::from_activation_error(err.into()))?;
            let ciphertext_size = (file_budget - budget.0)
                .checked_add(16)
                .and_then(|size| base64::encoded_len(size, false));
            if ciphertext_size.is_none_or(|size| size > file_budget) {
                return Err(RecoveryKitPreparationRefused::from_activation_error(
                    anyhow::anyhow!(RECOVERY_KIT_FILE_LIMIT_NOTICE),
                ));
            }
            let package = password_protected_full_recovery_bundle(&bundle, password)?;
            drop(bundle);
            package
        }
        None => bundle,
    };
    let (value, event_type, reason) = if let Some(permit) = transfer.as_ref() {
        tokio::task::yield_now().await;
        let receipt = crate::recovery_kit_transfer::save_export(&state.data_dir, &value, permit)
            .map_err(RecoveryKitPreparationRefused::from_activation_error)?;
        (
            receipt,
            "auth.full_recovery_bundle.saved_locally",
            "full recovery bundle saved on Home after fresh passkey verification",
        )
    } else {
        ensure_recovery_kit_file_fits(&value)
            .map_err(RecoveryKitPreparationRefused::from_activation_error)?;
        (
            value,
            "auth.full_recovery_bundle.exported",
            "full recovery bundle downloaded after fresh passkey verification",
        )
    };
    crate::auth::append_audit_event(
        &state.data_dir,
        audit_event(AuditEventInput {
            event_type,
            principal_id: Some(context.principal_id.clone()),
            proof_binding_id: context.proof_binding_id.clone(),
            session_id: Some(context.session_id.clone()),
            result: "ok",
            reason,
            occurred_at: now,
            ..AuditEventInput::default()
        }),
    )?;
    if !input.save_to_home {
        crate::auth::mark_recovery_kit_handed_to_person(
            &state.data_dir,
            &kit,
            profile_coverage,
            now,
        )?;
    }
    Ok(value)
}

fn require_full_recovery_import_launch(
    state: &GatewayState,
    headers: &HeaderMap,
) -> anyhow::Result<super::gateway::RequiredHomeLaunchToken> {
    let launch = require_home_launch_token_binding(
        &state.data_dir,
        headers,
        &[HOME_CAPSULE_ID, super::gateway::SYSTEM_CAPSULE_ID],
    )?;
    if launch.context.proof_binding_id.is_none() {
        anyhow::bail!("missing proof-bound auth session");
    }
    Ok(launch)
}

async fn full_recovery_bundle_import_inner(
    state: &GatewayState,
    headers: &HeaderMap,
    input: FullRecoveryBundleImportRequest,
    step_up_intent: &Value,
) -> anyhow::Result<Value> {
    if input.schema != FULL_RECOVERY_BUNDLE_IMPORT_REQUEST_SCHEMA {
        anyhow::bail!("unsupported full recovery bundle import request schema");
    }
    let launch = require_full_recovery_import_launch(state, headers)?;
    let context = launch.context.clone();
    if input.reassign_to_current_principal {
        let principal = require_active_passkey_principal_for_context(state, &context)?;
        anyhow::ensure!(
            crate::auth::is_admin(&principal),
            "admin passkey required for full recovery bundle reassignment"
        );
    }
    let step_up_token = headers
        .get("x-elastos-step-up-token")
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    consume_passkey_step_up_token(
        &state.data_dir,
        step_up_token,
        &launch,
        180,
        "auth.full-recovery-bundle.import",
        step_up_intent,
    )?;
    let local = import_uses_local_archive(input.bundle.as_ref(), input.package.as_ref());
    let state = state.clone();
    let headers = headers.clone();
    let job =
        async move { full_recovery_bundle_import_approved(&state, &headers, input, launch).await };
    if local {
        run_local_archive_job(job).await
    } else {
        job.await
    }
}

async fn full_recovery_bundle_import_approved(
    state: &GatewayState,
    headers: &HeaderMap,
    input: FullRecoveryBundleImportRequest,
    launch: super::gateway::RequiredHomeLaunchToken,
) -> anyhow::Result<Value> {
    let context = &launch.context;
    let verified_actor = launch.launch_context.executable_actor.clone();
    let pre_recovery_wallet_authority = runtime_wallet_authority(&launch)?;
    let (mut bundle, transfer) = full_recovery_bundle_from_parts(
        &state.data_dir,
        input.bundle,
        input.package,
        input.password.as_deref(),
    )?;
    let file_budget = transfer.as_ref().map_or(
        MAX_RECOVERY_KIT_FILE_BYTES,
        crate::recovery_kit_transfer::TransferPermit::file_budget,
    );
    validate_full_recovery_bundle(&bundle)?;
    if input.require_profile {
        preflight_recovery_profile(&bundle, true)?;
    }
    let recovery_set = managed_recovery_set_from_full_bundle(&bundle)?;
    let data_kit: RecoveryKitV1 = serde_json::from_value(
        bundle
            .get("data_kit")
            .cloned()
            .ok_or_else(|| anyhow::anyhow!("full recovery bundle missing data_kit"))?,
    )?;
    crate::auth::require_person_recovery_kit(&data_kit)?;
    crate::auth::verify_recovery_kit_material(&data_kit)?;
    let bundle_sha256 = full_recovery_bundle_semantic_digest(&mut bundle)?;
    let bundle_id = bundle
        .get("bundle_id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("full recovery bundle missing bundle_id"))?;
    let bundle_principal = bundle
        .get("principal_id")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("full recovery bundle missing principal_id"))?;
    let bundle_root = bundle
        .get("localhost_root")
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("full recovery bundle missing localhost_root"))?;
    if !input.reassign_to_current_principal
        && (input.principal_id != bundle_principal || input.localhost_root != bundle_root)
    {
        anyhow::bail!(
            "full recovery bundle account/root binding mismatch; use account recovery to attach it"
        );
    }
    let creator_recovery_wraps =
        crate::protected_content_runtime::prepare_creator_recovery_wraps_with_budget(
            &bundle,
            &data_kit,
            file_budget,
        )?;
    if transfer.is_some() {
        // Honor a disconnect after validation, before committing any restore.
        tokio::task::yield_now().await;
    }
    let expected_wallet_count = recovery_set.keys.len();
    let completed_audit_id = |attempt: Option<(Option<&str>, &str)>| {
        full_recovery_outcome_audit_id(
            bundle_id,
            bundle_principal,
            WALLET_RESTORE_COMPLETE,
            WALLET_RESTORE_REASON_NONE,
            expected_wallet_count,
            expected_wallet_count,
            &bundle_sha256,
            attempt,
        )
    };
    if let Some(terminal_event) = recovery_terminal_retry_event(&state.data_dir, headers)? {
        if input.reassign_to_current_principal {
            // The reassignment already committed; this retry only records its
            // signed outcome. It may name the reassigned root, never another one.
            let principal = require_active_passkey_principal_for_context(state, context)?;
            if principal.principal_id != bundle_principal || principal.localhost_root != bundle_root
            {
                anyhow::bail!("Recovery terminal retry principal/root binding mismatch");
            }
        }
        validate_recovery_terminal_retry_event(
            &terminal_event,
            &completed_audit_id(Some((
                context.proof_binding_id.as_deref(),
                &context.session_id,
            ))),
            bundle_principal,
            context.proof_binding_id.as_deref(),
            &context.session_id,
            expected_wallet_count,
            &bundle_sha256,
        )?;
        let audit_result = crate::auth::append_signed_full_recovery_outcome_audit_event(
            &state.data_dir,
            terminal_event.clone(),
        );
        let runtime_audit = match audit_result {
            Ok(()) => FullRecoveryRuntimeAuditOutcomeV2 {
                status: RUNTIME_AUDIT_COMPLETE,
                reason_code: RUNTIME_AUDIT_REASON_NONE,
                retry_token: None,
            },
            Err(_) => FullRecoveryRuntimeAuditOutcomeV2 {
                status: RUNTIME_AUDIT_INCOMPLETE,
                reason_code: RUNTIME_AUDIT_REASON_UNAVAILABLE,
                retry_token: Some(encode_recovery_terminal_retry_event(&terminal_event)?),
            },
        };
        return Ok(serde_json::to_value(FullRecoveryBundleImportResponseV2 {
            schema: FULL_RECOVERY_BUNDLE_IMPORT_RESPONSE_SCHEMA,
            principal_id: bundle_principal.to_string(),
            localhost_root: bundle_root.to_string(),
            status: "imported".to_string(),
            previous_principal_id: None,
            previous_localhost_root: None,
            home_token: None,
            system_token: None,
            wallet_restore: FullRecoveryWalletRestoreOutcomeV2 {
                status: WALLET_RESTORE_COMPLETE,
                expected_count: expected_wallet_count,
                imported_count: expected_wallet_count,
                reason_code: WALLET_RESTORE_REASON_NONE,
            },
            people_identity_restore: Some(recorded_people_identity_restore(
                &state.data_dir,
                &bundle,
                bundle_principal,
                bundle_root,
            )),
            runtime_audit,
        })?);
    }
    if !input.reassign_to_current_principal {
        if let Some(completed_event) =
            crate::auth::find_signed_full_recovery_outcome_audit_event(&state.data_dir, |event| {
                // Outcomes recorded before ids bound the attempt keep their v1 id.
                event.event_id == completed_audit_id(None)
                    || event.event_id
                        == completed_audit_id(Some((
                            event.proof_binding_id.as_deref(),
                            event.session_id.as_deref().unwrap_or_default(),
                        )))
            })?
        {
            let principal = require_active_passkey_principal_for_context(state, context)?;
            if principal.principal_id != input.principal_id
                || principal.localhost_root != input.localhost_root
            {
                anyhow::bail!("completed recovery principal/root binding mismatch");
            }
            // The signed local receipt records the original session. A later
            // authenticated session can read its result without repeating import.
            validate_completed_recovery_outcome(
                &completed_event,
                &completed_event.event_id,
                bundle_principal,
                expected_wallet_count,
                &bundle_sha256,
            )?;
            return Ok(serde_json::to_value(FullRecoveryBundleImportResponseV2 {
                schema: FULL_RECOVERY_BUNDLE_IMPORT_RESPONSE_SCHEMA,
                principal_id: bundle_principal.to_string(),
                localhost_root: bundle_root.to_string(),
                status: "imported".to_string(),
                previous_principal_id: None,
                previous_localhost_root: None,
                home_token: None,
                system_token: None,
                wallet_restore: FullRecoveryWalletRestoreOutcomeV2 {
                    status: WALLET_RESTORE_COMPLETE,
                    expected_count: expected_wallet_count,
                    imported_count: expected_wallet_count,
                    reason_code: WALLET_RESTORE_REASON_NONE,
                },
                people_identity_restore: Some(recorded_people_identity_restore(
                    &state.data_dir,
                    &bundle,
                    bundle_principal,
                    bundle_root,
                )),
                runtime_audit: FullRecoveryRuntimeAuditOutcomeV2 {
                    status: RUNTIME_AUDIT_COMPLETE,
                    reason_code: RUNTIME_AUDIT_REASON_NONE,
                    retry_token: None,
                },
            })?);
        }
    }
    if transfer.is_some() {
        crate::protected_content_runtime::preflight_creator_recovery_wraps(
            &state.data_dir,
            &creator_recovery_wraps,
        )?;
    }
    let recovery_response = recovery_kit_import_inner_with_creator_recovery_wraps(
        state,
        headers,
        RecoveryKitMaterialImport {
            principal_id: input.principal_id,
            localhost_root: input.localhost_root,
            kit: data_kit,
            did_recovery_proof: input.did_recovery_proof,
            reassign_to_current_principal: input.reassign_to_current_principal,
        },
        Some(creator_recovery_wraps),
        Some(crate::auth::RuntimePrincipalRole::Admin),
    )
    .await?;
    let restored_proof_binding_id = context
        .proof_binding_id
        .clone()
        .ok_or_else(|| anyhow::anyhow!("missing proof-bound auth session"))?;
    let people_identity_restore = restore_people_identity_and_contexts(
        state,
        &bundle,
        &recovery_response.principal_id,
        &recovery_response.localhost_root,
        &restored_proof_binding_id,
    )
    .await;
    let wallet_authority = if recovery_response.status == "reassigned" {
        replacement_wallet_authority(
            &state.data_dir,
            headers,
            &verified_actor,
            context.proof_binding_id.as_deref(),
            &recovery_response,
        )
    } else {
        Ok(pre_recovery_wallet_authority)
    };
    let (wallet_restore, audit_proof_binding_id, audit_session_id) = match wallet_authority {
        Ok(authority) => {
            let audit_proof_binding_id = authority
                .verified_context()
                .proof_binding_id()
                .map(ToString::to_string);
            let audit_session_id = authority.verified_context().session_id().to_string();
            let wallet_restore =
                restore_managed_recovery_set(state, &authority, recovery_set).await;
            (wallet_restore, audit_proof_binding_id, audit_session_id)
        }
        Err(_) => (
            incomplete_wallet_restore(
                expected_wallet_count,
                WALLET_RESTORE_REASON_AUTHORITY_INVALID,
            ),
            context.proof_binding_id.clone(),
            context.session_id.clone(),
        ),
    };
    let (event_type, result) = if wallet_restore.status == WALLET_RESTORE_COMPLETE
        && people_identity_restore.status != "incomplete"
    {
        ("auth.full_recovery_bundle.imported", "ok")
    } else {
        ("auth.full_recovery_bundle.import_incomplete", "incomplete")
    };
    let audit_reason = full_recovery_outcome_audit_reason(
        &recovery_response.status,
        wallet_restore.status,
        wallet_restore.reason_code,
        wallet_restore.expected_count,
        wallet_restore.imported_count,
        &bundle_sha256,
    );
    let mut outcome_event = audit_event(AuditEventInput {
        event_type,
        principal_id: Some(recovery_response.principal_id.clone()),
        proof_binding_id: audit_proof_binding_id,
        session_id: Some(audit_session_id),
        result,
        reason: &audit_reason,
        occurred_at: crate::auth::now_ts(),
        ..AuditEventInput::default()
    });
    outcome_event.event_id = full_recovery_outcome_audit_id(
        bundle_id,
        &recovery_response.principal_id,
        wallet_restore.status,
        wallet_restore.reason_code,
        wallet_restore.expected_count,
        wallet_restore.imported_count,
        &bundle_sha256,
        Some((
            outcome_event.proof_binding_id.as_deref(),
            outcome_event.session_id.as_deref().unwrap_or_default(),
        )),
    );
    #[cfg(test)]
    let signed_outcome_event = crate::auth::consume_recovery_reassignment_test_fault(
        &state.data_dir,
        crate::auth::RecoveryReassignmentTestFault::PostCommitOutcomeSign,
    )
    .and_then(|()| crate::auth::sign_audit_event(&state.data_dir, outcome_event));
    #[cfg(not(test))]
    let signed_outcome_event = crate::auth::sign_audit_event(&state.data_dir, outcome_event);
    let runtime_audit = match signed_outcome_event {
        Ok(signed_outcome_event) => {
            #[cfg(test)]
            let audit_result = crate::auth::consume_recovery_reassignment_test_fault(
                &state.data_dir,
                crate::auth::RecoveryReassignmentTestFault::PostCommitOutcomeAudit,
            )
            .and_then(|()| {
                crate::auth::append_signed_full_recovery_outcome_audit_event(
                    &state.data_dir,
                    signed_outcome_event.clone(),
                )
            });
            #[cfg(not(test))]
            let audit_result = crate::auth::append_signed_full_recovery_outcome_audit_event(
                &state.data_dir,
                signed_outcome_event.clone(),
            );
            match audit_result {
                Ok(()) => FullRecoveryRuntimeAuditOutcomeV2 {
                    status: RUNTIME_AUDIT_COMPLETE,
                    reason_code: RUNTIME_AUDIT_REASON_NONE,
                    retry_token: None,
                },
                Err(_) => FullRecoveryRuntimeAuditOutcomeV2 {
                    status: RUNTIME_AUDIT_INCOMPLETE,
                    reason_code: RUNTIME_AUDIT_REASON_UNAVAILABLE,
                    retry_token: (wallet_restore.status == WALLET_RESTORE_COMPLETE)
                        .then(|| encode_recovery_terminal_retry_event(&signed_outcome_event))
                        .transpose()?,
                },
            }
        }
        Err(_) => FullRecoveryRuntimeAuditOutcomeV2 {
            status: RUNTIME_AUDIT_INCOMPLETE,
            reason_code: RUNTIME_AUDIT_REASON_UNAVAILABLE,
            retry_token: None,
        },
    };
    Ok(serde_json::to_value(FullRecoveryBundleImportResponseV2 {
        schema: FULL_RECOVERY_BUNDLE_IMPORT_RESPONSE_SCHEMA,
        principal_id: recovery_response.principal_id,
        localhost_root: recovery_response.localhost_root,
        status: recovery_response.status,
        previous_principal_id: recovery_response.previous_principal_id,
        previous_localhost_root: recovery_response.previous_localhost_root,
        home_token: recovery_response.home_token,
        system_token: recovery_response.system_token,
        wallet_restore,
        people_identity_restore: Some(people_identity_restore),
        runtime_audit,
    })?)
}

pub(crate) fn full_recovery_bundle_import_intent(body: &[u8]) -> Value {
    json!({
        "schema": FULL_RECOVERY_BUNDLE_IMPORT_STEP_UP_INTENT_SCHEMA,
        "request_sha256": format!("sha256:{}", hex::encode(Sha256::digest(body))),
    })
}

fn import_uses_local_archive(bundle: Option<&Value>, package: Option<&Value>) -> bool {
    bundle
        .or(package)
        .is_some_and(crate::recovery_kit_transfer::is_reference)
}

// The v1 archive requires whole-message verification and a synchronous auth
// transaction. Run those on a blocking thread. Provider awaits still use the
// same runtime. Dropping the request cancels at an await boundary; an atomic
// filesystem/auth commit that has already started runs to completion.
async fn run_local_archive_job<T: Send + 'static>(
    job: impl std::future::Future<Output = anyhow::Result<T>> + Send + 'static,
) -> anyhow::Result<T> {
    let (request, disconnected) = tokio::sync::oneshot::channel::<()>();
    let runtime = tokio::runtime::Handle::current();
    let worker = tokio::task::spawn_blocking(move || {
        runtime.block_on(async {
            tokio::select! {
                biased;
                _ = disconnected => anyhow::bail!("Recovery Kit request disconnected."),
                result = job => result,
            }
        })
    });
    let result = worker.await?;
    drop(request);
    result
}

// Only call after consuming the import's exact-body approval or checking the
// operator's active owner-recovery code. Hold the permit until recovery ends.
fn full_recovery_bundle_from_parts(
    data_dir: &std::path::Path,
    bundle: Option<Value>,
    package: Option<Value>,
    password: Option<&str>,
) -> anyhow::Result<(Value, Option<crate::recovery_kit_transfer::TransferPermit>)> {
    let (doc, kind) = match (bundle, package) {
        (Some(bundle), None) => (bundle, "bundle"),
        (None, Some(package)) => (package, "package"),
        _ => anyhow::bail!("import exactly one full recovery bundle or package"),
    };
    let (doc, permit) = if crate::recovery_kit_transfer::is_reference(&doc) {
        anyhow::ensure!(
            doc.get("kind").and_then(Value::as_str) == Some(kind),
            "Recovery Kit reference kind does not match the selected file"
        );
        let (doc, permit) = crate::recovery_kit_transfer::open_reference(data_dir, &doc)?;
        (doc, Some(permit))
    } else {
        serde_json::to_writer(RecoveryKitByteBudget(MAX_RECOVERY_KIT_FILE_BYTES), &doc)?;
        (doc, None)
    };
    if kind == "bundle" {
        return Ok((doc, permit));
    }
    let password = password
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| anyhow::anyhow!("full recovery bundle password is required"))?;
    let bundle = full_recovery_bundle_from_password_package(&doc, password)?;
    Ok((bundle, permit))
}

/// Did this Recovery Kit reach the person, or was it only minted so their
/// root could be protected? A protector records `verified_at` to mean
/// someone holds the phrase off this machine. Protecting a root on their
/// behalf is worth doing — it is what makes a Profile possible — but it
/// proves nothing about what they hold, and recording it as verified would
/// tell them, and the guest-hosting gate, that recovery is handled when
/// nobody has ever seen the phrase.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RecoveryKitDelivery {
    HandedToPerson,
    RetainedUnseen,
}

fn recovery_kit_get_or_create_for_principal(
    state: &GatewayState,
    session_id: &str,
    principal: &crate::auth::PrincipalRecord,
    label: Option<&str>,
    delivery: RecoveryKitDelivery,
    now: u64,
) -> anyhow::Result<RecoveryKitV1> {
    if let Some(protection) = crate::auth::load_principal_root_protection(
        &state.data_dir,
        &principal.principal_id,
        &principal.localhost_root,
    )? {
        if let Some(archive) = recovery_archive_from_protection(&protection) {
            let kit = crate::auth::recovery_kit_from_archive(&state.data_dir, archive)?;
            crate::auth::verify_recovery_kit_material(&kit)?;
            if kit.principal_id != principal.principal_id
                || kit.localhost_root != principal.localhost_root
            {
                anyhow::bail!("recovery kit archive principal binding mismatch");
            }
            return Ok(kit);
        }
    }
    let kit =
        create_recovery_kit_for_principal(&principal.principal_id, &principal.localhost_root, now)?;
    let archive = crate::auth::recovery_archive_from_kit(&state.data_dir, &kit)?;
    let protection = protection_from_recovery_kit(&kit, label, delivery, now, Some(archive))?;
    crate::auth::store_principal_root_protection(&state.data_dir, protection)?;
    crate::auth::append_audit_event(
        &state.data_dir,
        audit_event(AuditEventInput {
            event_type: "auth.recovery_kit.created",
            principal_id: Some(principal.principal_id.clone()),
            proof_binding_id: Some(principal.proof_binding_id.clone()),
            session_id: Some(session_id.to_string()),
            result: "ok",
            reason: "principal recovery material retained locally",
            occurred_at: now,
            ..AuditEventInput::default()
        }),
    )?;
    Ok(kit)
}

/// The People identity a Full Recovery Bundle carries: the decrypted profile
/// authority bundle (signing seed, retained revision ring, signed head) plus
/// the signed contact-store state when one exists. `None` when this account
/// has no saved Profile — a contact store without its Profile would be
/// unusable, so it never travels alone.
fn people_identity_for_full_bundle(
    data_dir: &std::path::Path,
    principal_id: &str,
    localhost_root: &str,
) -> anyhow::Result<Option<Value>> {
    let Some(profile_authority_bundle) =
        crate::collaboration_profile_authority::export_profile_authority_bundle_for_recovery(
            data_dir,
            principal_id,
            localhost_root,
        )?
    else {
        return Ok(None);
    };
    let mut people_identity = json!({
        "schema": FULL_RECOVERY_PEOPLE_IDENTITY_SCHEMA,
        "profile_authority_bundle": profile_authority_bundle,
    });
    if let Some(contact_store_state) =
        crate::collaboration_contact_store::export_contact_store_state_for_recovery(
            data_dir,
            principal_id,
            localhost_root,
        )?
    {
        people_identity
            .as_object_mut()
            .expect("people identity is an object")
            .insert("contact_store_state".to_string(), contact_store_state);
    }
    // Contacts added by DID live in a sibling file; it travels beside the v1
    // state so a recovered Home keeps them.
    if let Some(profile_contact_store_state) =
        crate::collaboration_contact_store::export_profile_contact_store_state_for_recovery(
            data_dir,
            principal_id,
            localhost_root,
        )?
    {
        people_identity
            .as_object_mut()
            .expect("people identity is an object")
            .insert(
                "profile_contact_store_state".to_string(),
                profile_contact_store_state,
            );
    }
    Ok(Some(people_identity))
}

/// Restores the People identity, then makes the restored Profile the head in
/// memory. A Home with no collaboration service has no cached Profile to
/// rebuild. When the rebuild fails, the outcome does not claim success.
async fn restore_people_identity_and_contexts(
    state: &GatewayState,
    bundle: &Value,
    principal_id: &str,
    localhost_root: &str,
    proof_binding_id: &str,
) -> FullRecoveryPeopleIdentityOutcomeV1 {
    let Some(service) = state.collaboration_discovery_service.clone() else {
        return restore_people_identity_from_full_bundle(
            &state.data_dir,
            bundle,
            principal_id,
            localhost_root,
            proof_binding_id,
        );
    };
    let outcome = service
        .with_owner_profile_recovery(
            &state.data_dir,
            principal_id,
            localhost_root,
            proof_binding_id,
            || {
                let outcome = restore_people_identity_from_full_bundle(
                    &state.data_dir,
                    bundle,
                    principal_id,
                    localhost_root,
                    proof_binding_id,
                );
                let reconcile = outcome.status == "restored";
                (outcome, reconcile)
            },
        )
        .await;
    match outcome {
        Ok(outcome) => outcome,
        Err(err) => FullRecoveryPeopleIdentityOutcomeV1 {
            status: "incomplete",
            profile_did: None,
            rebound_device: false,
            contact_store_restored: false,
            reason: Some(format!("{err:#}")),
        },
    }
}

/// Restores the People identity after the root itself recovered: writes the
/// profile authority bundle and contact store back under the restored
/// protected root, then — when the recovered head does not authorize this
/// machine's device — signs the next revision through the normal Profile
/// authority path so the existing update-delivery chain announces the new
/// device to every accepted contact. Failure never claims completeness: the
/// outcome says exactly what happened.
fn restore_people_identity_from_full_bundle(
    data_dir: &std::path::Path,
    bundle: &Value,
    principal_id: &str,
    localhost_root: &str,
    proof_binding_id: &str,
) -> FullRecoveryPeopleIdentityOutcomeV1 {
    let Some(people_identity) = bundle.get("people_identity") else {
        return FullRecoveryPeopleIdentityOutcomeV1 {
            status: "absent",
            profile_did: None,
            rebound_device: false,
            contact_store_restored: false,
            reason: None,
        };
    };
    match restore_people_identity_inner(
        data_dir,
        people_identity,
        principal_id,
        localhost_root,
        proof_binding_id,
    ) {
        Ok(outcome) => outcome,
        Err(err) => FullRecoveryPeopleIdentityOutcomeV1 {
            status: "incomplete",
            profile_did: None,
            rebound_device: false,
            contact_store_restored: false,
            reason: Some(format!("{err:#}")),
        },
    }
}

/// Reports, without writing, the People identity an earlier attempt of this
/// recovery restored. A signed complete outcome only exists when that restore
/// did not fail, and re-applying the Kit's Profile could roll back a newer
/// revision, so a retry reads the restored Profile instead.
fn recorded_people_identity_restore(
    data_dir: &std::path::Path,
    bundle: &Value,
    principal_id: &str,
    localhost_root: &str,
) -> FullRecoveryPeopleIdentityOutcomeV1 {
    let Some(people_identity) = bundle.get("people_identity") else {
        return FullRecoveryPeopleIdentityOutcomeV1 {
            status: "absent",
            profile_did: None,
            rebound_device: false,
            contact_store_restored: false,
            reason: None,
        };
    };
    match crate::collaboration_profile_authority::load_profile_authority(
        data_dir,
        principal_id,
        localhost_root,
    ) {
        Ok(Some(profile)) => FullRecoveryPeopleIdentityOutcomeV1 {
            status: "restored",
            profile_did: Some(profile.document().profile_did.clone()),
            rebound_device: false,
            contact_store_restored: people_identity.get("contact_store_state").is_some(),
            reason: None,
        },
        Ok(None) => FullRecoveryPeopleIdentityOutcomeV1 {
            status: "incomplete",
            profile_did: None,
            rebound_device: false,
            contact_store_restored: false,
            reason: Some("restored Profile authority not found".to_string()),
        },
        Err(err) => FullRecoveryPeopleIdentityOutcomeV1 {
            status: "incomplete",
            profile_did: None,
            rebound_device: false,
            contact_store_restored: false,
            reason: Some(format!("{err:#}")),
        },
    }
}

fn full_bundle_people_profile(people_identity: &Value) -> anyhow::Result<&Value> {
    if people_identity.get("schema").and_then(Value::as_str)
        != Some(FULL_RECOVERY_PEOPLE_IDENTITY_SCHEMA)
    {
        anyhow::bail!("unsupported People identity schema in full recovery bundle");
    }
    people_identity
        .get("profile_authority_bundle")
        .ok_or_else(|| anyhow::anyhow!("People identity missing profile authority bundle"))
}

fn restore_people_identity_inner(
    data_dir: &std::path::Path,
    people_identity: &Value,
    principal_id: &str,
    localhost_root: &str,
    proof_binding_id: &str,
) -> anyhow::Result<FullRecoveryPeopleIdentityOutcomeV1> {
    let profile_bundle = full_bundle_people_profile(people_identity)?;
    let restored =
        crate::collaboration_profile_authority::restore_profile_authority_bundle_for_recovery(
            data_dir,
            principal_id,
            localhost_root,
            profile_bundle,
        )?;
    let profile_did = restored.document().profile_did.clone();
    let contact_store_restored = match people_identity.get("contact_store_state") {
        Some(state) => {
            crate::collaboration_contact_store::restore_contact_store_state_for_recovery(
                data_dir,
                principal_id,
                localhost_root,
                state,
                &profile_did,
            )?;
            true
        }
        None => false,
    };
    if let Some(state) = people_identity.get("profile_contact_store_state") {
        crate::collaboration_contact_store::restore_profile_contact_store_state_for_recovery(
            data_dir,
            principal_id,
            localhost_root,
            state,
            &profile_did,
        )?;
    }
    let (_, device_did) = elastos_identity::load_or_create_did(data_dir)?;
    let rebound_device = if restored.authorizes_endpoint(&device_did) {
        false
    } else {
        let head = restored.document();
        crate::collaboration_profile_authority::update_profile_authority(
            data_dir,
            principal_id,
            localhost_root,
            proof_binding_id,
            &head.display_name,
            head.handle.as_deref(),
            crate::auth::now_ts(),
        )?;
        true
    };
    Ok(FullRecoveryPeopleIdentityOutcomeV1 {
        status: "restored",
        profile_did: Some(profile_did),
        rebound_device,
        contact_store_restored,
        reason: None,
    })
}

async fn export_managed_recovery_set(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
) -> anyhow::Result<ManagedRecoverySetV1> {
    let registry = state
        .provider_registry
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("wallet provider unavailable"))?;
    let response = RuntimeWalletAdapter::new(registry, authority)
        .invoke(WalletProviderOperationV2::ExportManagedRecoverySet {})
        .await?;
    let data = match response.result {
        WalletResultV2::Ok { data } => data,
        WalletResultV2::Error { message, .. } => anyhow::bail!(message),
    };
    let recovery_set: ManagedRecoverySetV1 = serde_json::from_value(data)
        .map_err(|err| anyhow::anyhow!("invalid managed recovery set response: {err}"))?;
    recovery_set
        .validate()
        .map_err(|err| anyhow::anyhow!("invalid managed recovery set response: {err}"))?;
    Ok(recovery_set)
}

fn full_bundle_wallet_recovery_keys(
    recovery_set: ManagedRecoverySetV1,
) -> anyhow::Result<Vec<Value>> {
    recovery_set
        .keys
        .into_iter()
        .map(|entry| {
            let mut recovery_key = entry.recovery_key;
            let object = recovery_key
                .as_object_mut()
                .ok_or_else(|| anyhow::anyhow!("managed recovery key must be an object"))?;
            object.insert("account_id".to_string(), json!(entry.account_id));
            if let Some(label) = entry.label {
                object.insert("label".to_string(), json!(label));
            }
            Ok(recovery_key)
        })
        .collect()
}

fn managed_recovery_set_from_full_bundle(bundle: &Value) -> anyhow::Result<ManagedRecoverySetV1> {
    let keys = bundle
        .get("wallet_recovery_keys")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            anyhow::anyhow!("full recovery bundle wallet_recovery_keys must be an array")
        })?
        .iter()
        .map(|value| {
            let object = value.as_object().ok_or_else(|| {
                anyhow::anyhow!("full recovery bundle Wallet recovery key must be an object")
            })?;
            let account_id = object
                .get("account_id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    anyhow::anyhow!("full recovery bundle Wallet recovery key missing account_id")
                })?
                .to_string();
            let label = match object.get("label") {
                None | Some(Value::Null) => None,
                Some(Value::String(label)) => Some(label.clone()),
                Some(_) => {
                    anyhow::bail!("full recovery bundle Wallet recovery key label must be text")
                }
            };
            let mut recovery_key = value.clone();
            recovery_key
                .as_object_mut()
                .expect("Wallet recovery key object checked above")
                .remove("label");
            Ok(ManagedRecoveryKeyEntryV1 {
                account_id,
                recovery_key,
                label,
            })
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    ManagedRecoverySetV1::new(keys).map_err(|err| {
        anyhow::anyhow!("invalid managed recovery set in full recovery bundle: {err}")
    })
}

fn replacement_wallet_authority(
    data_dir: &std::path::Path,
    request_headers: &HeaderMap,
    verified_actor: &str,
    expected_proof_binding_id: Option<&str>,
    recovery_response: &RecoveryKitImportResponse,
) -> anyhow::Result<RuntimeWalletAuthority> {
    let token = match verified_actor {
        HOME_CAPSULE_ID => recovery_response.home_token.as_deref(),
        super::gateway::SYSTEM_CAPSULE_ID => recovery_response.system_token.as_deref(),
        _ => None,
    }
    .ok_or_else(|| anyhow::anyhow!("recovery response missing replacement shell token"))?;
    let mut headers = request_headers.clone();
    headers.insert("x-elastos-home-token", HeaderValue::from_str(token)?);
    let authority = require_runtime_wallet_authority(data_dir, &headers, &[verified_actor])?;
    let verified = authority.verified_context();
    if verified.actor() != verified_actor
        || verified.principal_id() != recovery_response.principal_id
        || verified.proof_binding_id() != expected_proof_binding_id
    {
        anyhow::bail!("replacement shell token Wallet authority binding mismatch");
    }
    Ok(authority)
}

async fn restore_managed_recovery_set(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    recovery_set: ManagedRecoverySetV1,
) -> FullRecoveryWalletRestoreOutcomeV2 {
    let expected_count = recovery_set.keys.len();
    let Some(registry) = state.provider_registry.as_ref() else {
        return incomplete_wallet_restore(
            expected_count,
            WALLET_RESTORE_REASON_PROVIDER_UNAVAILABLE,
        );
    };
    let response = match RuntimeWalletAdapter::new(registry, authority)
        .invoke(WalletProviderOperationV2::ImportManagedRecoverySet { recovery_set })
        .await
    {
        Ok(response) => response,
        Err(err) => {
            let reason_code = if wallet_adapter_error_is_invalid_response(&err) {
                WALLET_RESTORE_REASON_PROVIDER_INVALID_RESPONSE
            } else {
                WALLET_RESTORE_REASON_PROVIDER_UNAVAILABLE
            };
            return incomplete_wallet_restore(expected_count, reason_code);
        }
    };
    let data = match response.result {
        WalletResultV2::Ok { data } => data,
        WalletResultV2::Error { .. } => {
            return incomplete_wallet_restore(
                expected_count,
                WALLET_RESTORE_REASON_PROVIDER_REJECTED,
            )
        }
    };
    let response_is_complete = data.get("imported").and_then(Value::as_bool) == Some(true)
        && data.get("account_count").and_then(Value::as_u64) == u64::try_from(expected_count).ok()
        && data
            .get("accounts")
            .and_then(Value::as_array)
            .is_some_and(|accounts| accounts.len() == expected_count);
    if !response_is_complete {
        return incomplete_wallet_restore(
            expected_count,
            WALLET_RESTORE_REASON_PROVIDER_INVALID_RESPONSE,
        );
    }
    FullRecoveryWalletRestoreOutcomeV2 {
        status: WALLET_RESTORE_COMPLETE,
        expected_count,
        imported_count: expected_count,
        reason_code: WALLET_RESTORE_REASON_NONE,
    }
}

fn incomplete_wallet_restore(
    expected_count: usize,
    reason_code: &'static str,
) -> FullRecoveryWalletRestoreOutcomeV2 {
    FullRecoveryWalletRestoreOutcomeV2 {
        status: WALLET_RESTORE_INCOMPLETE,
        expected_count,
        imported_count: 0,
        reason_code,
    }
}

fn wallet_adapter_error_is_invalid_response(err: &anyhow::Error) -> bool {
    let message = err.to_string();
    message.contains("response is missing")
        || message.contains("invalid Wallet provider v2 response")
}

/// One id per recovery attempt (`attempt` = its proof binding and session): the
/// same Kit may be recovered again on this Home (lost passkey), and each attempt
/// gets its own signed outcome instead of colliding with an earlier one.
/// `None` gives the v1 id that outcomes recorded before ids bound the attempt
/// carry.
#[allow(clippy::too_many_arguments)]
pub(in crate::api) fn full_recovery_outcome_audit_id(
    bundle_id: &str,
    principal_id: &str,
    wallet_status: &str,
    reason_code: &str,
    expected_count: usize,
    imported_count: usize,
    bundle_sha256: &str,
    attempt: Option<(Option<&str>, &str)>,
) -> String {
    let mut digest = Sha256::new();
    digest.update(match attempt {
        Some(_) => b"elastos.full-recovery-bundle.outcome-audit.v2",
        None => b"elastos.full-recovery-bundle.outcome-audit.v1",
    });
    let expected_count = expected_count.to_string();
    let imported_count = imported_count.to_string();
    for value in [
        bundle_id.as_bytes(),
        principal_id.as_bytes(),
        wallet_status.as_bytes(),
        reason_code.as_bytes(),
        expected_count.as_bytes(),
        imported_count.as_bytes(),
        bundle_sha256.as_bytes(),
    ] {
        digest.update([0]);
        digest.update(value);
    }
    if let Some((proof_binding_id, session_id)) = attempt {
        for value in [proof_binding_id.unwrap_or_default(), session_id] {
            digest.update([0]);
            digest.update(value.as_bytes());
        }
    }
    format!("audit:full-recovery:{}", hex::encode(digest.finalize()))
}

fn full_recovery_bundle_semantic_digest(bundle: &mut Value) -> anyhow::Result<String> {
    bundle.sort_all_objects();
    let mut digest = Sha256::new();
    digest.update(FULL_RECOVERY_BUNDLE_SEMANTIC_DIGEST_DOMAIN);
    digest.update([0]);
    serde_json::to_writer(&mut digest, bundle)?;
    Ok(format!("sha256:{}", hex::encode(digest.finalize())))
}

fn full_recovery_outcome_audit_reason(
    root_status: &str,
    wallet_status: &str,
    reason_code: &str,
    expected_count: usize,
    imported_count: usize,
    bundle_sha256: &str,
) -> String {
    format!(
        "full recovery bundle root {root_status} and Wallet restore {wallet_status}; reason_code={reason_code}; expected_count={expected_count}; imported_count={imported_count}; bundle_sha256={bundle_sha256}"
    )
}

fn encode_recovery_terminal_retry_event(event: &RuntimeAuditEventV1) -> anyhow::Result<String> {
    let bytes = serde_json::to_vec(event)?;
    if bytes.len() > MAX_RECOVERY_TERMINAL_RETRY_BYTES {
        anyhow::bail!("Recovery terminal retry evidence is too large");
    }
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn recovery_terminal_retry_event(
    data_dir: &std::path::Path,
    headers: &HeaderMap,
) -> anyhow::Result<Option<RuntimeAuditEventV1>> {
    let Some(value) = headers.get(RECOVERY_TERMINAL_RETRY_HEADER) else {
        return Ok(None);
    };
    let encoded = value
        .to_str()
        .map_err(|_| anyhow::anyhow!("invalid Recovery terminal retry header"))?;
    if encoded.is_empty() || encoded.len() > MAX_RECOVERY_TERMINAL_RETRY_BYTES * 2 {
        anyhow::bail!("invalid Recovery terminal retry header size");
    }
    let bytes = URL_SAFE_NO_PAD
        .decode(encoded)
        .map_err(|_| anyhow::anyhow!("invalid Recovery terminal retry encoding"))?;
    if bytes.len() > MAX_RECOVERY_TERMINAL_RETRY_BYTES {
        anyhow::bail!("Recovery terminal retry evidence is too large");
    }
    let event: RuntimeAuditEventV1 = serde_json::from_slice(&bytes)
        .map_err(|_| anyhow::anyhow!("invalid Recovery terminal retry evidence"))?;
    crate::auth::verify_signed_full_recovery_outcome_audit_event(data_dir, &event)?;
    Ok(Some(event))
}

fn validate_recovery_terminal_retry_event(
    event: &RuntimeAuditEventV1,
    expected_event_id: &str,
    principal_id: &str,
    proof_binding_id: Option<&str>,
    session_id: &str,
    expected_wallet_count: usize,
    bundle_sha256: &str,
) -> anyhow::Result<()> {
    validate_completed_recovery_outcome(
        event,
        expected_event_id,
        principal_id,
        expected_wallet_count,
        bundle_sha256,
    )?;
    if event.proof_binding_id.as_deref() != proof_binding_id
        || event.session_id.as_deref() != Some(session_id)
    {
        anyhow::bail!("Recovery terminal retry evidence binding mismatch");
    }
    Ok(())
}

fn validate_completed_recovery_outcome(
    event: &RuntimeAuditEventV1,
    expected_event_id: &str,
    principal_id: &str,
    expected_wallet_count: usize,
    bundle_sha256: &str,
) -> anyhow::Result<()> {
    let reason_matches = ["imported", "reassigned"].iter().any(|root_status| {
        event.reason
            == full_recovery_outcome_audit_reason(
                root_status,
                WALLET_RESTORE_COMPLETE,
                WALLET_RESTORE_REASON_NONE,
                expected_wallet_count,
                expected_wallet_count,
                bundle_sha256,
            )
    });
    if event.event_id != expected_event_id
        || event.schema != RuntimeAuditEventV1::SCHEMA
        || event.event_type != "auth.full_recovery_bundle.imported"
        || event.principal_id.as_deref() != Some(principal_id)
        || event.challenge_id.is_some()
        || event.capsule_id.is_some()
        || event.result != "ok"
        || !reason_matches
    {
        anyhow::bail!("Recovery terminal retry evidence binding mismatch");
    }
    Ok(())
}

struct RecoveryKitByteBudget(usize);

impl std::io::Write for RecoveryKitByteBudget {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0 = self
            .0
            .checked_sub(bytes.len())
            .ok_or_else(|| std::io::Error::other(RECOVERY_KIT_FILE_LIMIT_NOTICE))?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

// Match JSON.stringify(kit, null, 2) in the download UI without allocating
// another complete formatted copy of a file that may contain secret material.
pub(in crate::api) fn ensure_recovery_kit_file_fits(kit: &Value) -> anyhow::Result<()> {
    serde_json::to_writer_pretty(RecoveryKitByteBudget(MAX_RECOVERY_KIT_FILE_BYTES), kit)?;
    Ok(())
}

fn password_protected_full_recovery_bundle(
    bundle: &Value,
    password: &str,
) -> anyhow::Result<Value> {
    validate_full_recovery_bundle(bundle)?;
    let mut salt = [0u8; 32];
    let mut nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let principal_id = full_bundle_str(bundle, "principal_id")?;
    let localhost_root = full_bundle_str(bundle, "localhost_root")?;
    let bundle_id = full_bundle_str(bundle, "bundle_id")?;
    let created_at = bundle
        .get("created_at")
        .and_then(Value::as_u64)
        .ok_or_else(|| anyhow::anyhow!("full recovery bundle missing created_at"))?;
    let key =
        derive_full_recovery_bundle_key(password, &salt, principal_id, localhost_root, bundle_id)?;
    let mut bytes = zeroize::Zeroizing::new(serde_json::to_vec(bundle)?);
    let cipher = Aes256Gcm::new_from_slice(&key)?;
    cipher
        .encrypt_in_place(
            Nonce::from_slice(&nonce),
            full_recovery_bundle_aad(principal_id, localhost_root, bundle_id).as_bytes(),
            &mut *bytes,
        )
        .map_err(|_| anyhow::anyhow!("full recovery bundle encryption failed"))?;
    let mut package = json!({
        "schema": FULL_RECOVERY_BUNDLE_PACKAGE_SCHEMA,
        "principal_id": principal_id,
        "localhost_root": localhost_root,
        "bundle_id": bundle_id,
        "created_at": created_at,
        // Display-only coverage from the exact verified bundle we encrypted.
        // Recovery import continues to trust only the decrypted inner bundle.
        "included": {
            "people_identity": bundle.pointer("/included/people_identity")
                .and_then(Value::as_bool).unwrap_or(false)
        },
        "protection": {
            "cipher": "aes-256-gcm",
            "kdf": "argon2id",
            "kdf_params": FULL_RECOVERY_BUNDLE_KDF_PARAMS,
            "salt": URL_SAFE_NO_PAD.encode(salt),
            "nonce": URL_SAFE_NO_PAD.encode(nonce)
        }
    });
    package["protection"]["encrypted_full_recovery_bundle"] =
        Value::String(URL_SAFE_NO_PAD.encode(&*bytes));
    Ok(package)
}

fn full_recovery_bundle_from_password_package(
    package: &Value,
    password: &str,
) -> anyhow::Result<Value> {
    if package.get("schema").and_then(Value::as_str) != Some(FULL_RECOVERY_BUNDLE_PACKAGE_SCHEMA) {
        anyhow::bail!("unsupported full recovery bundle package schema");
    }
    let principal_id = full_bundle_str(package, "principal_id")?;
    let localhost_root = full_bundle_str(package, "localhost_root")?;
    let bundle_id = full_bundle_str(package, "bundle_id")?;
    let protection = package
        .get("protection")
        .ok_or_else(|| anyhow::anyhow!("full recovery bundle package missing protection"))?;
    if protection.get("cipher").and_then(Value::as_str) != Some("aes-256-gcm") {
        anyhow::bail!("unsupported full recovery bundle package cipher");
    }
    if protection.get("kdf").and_then(Value::as_str) != Some("argon2id") {
        anyhow::bail!("unsupported full recovery bundle package kdf");
    }
    let salt = decode_package_field::<32>(protection, "salt")?;
    let nonce = decode_package_field::<12>(protection, "nonce")?;
    let mut bytes = zeroize::Zeroizing::new(
        URL_SAFE_NO_PAD
            .decode(full_bundle_str(
                protection,
                "encrypted_full_recovery_bundle",
            )?)
            .map_err(|_| anyhow::anyhow!("invalid encrypted full recovery bundle"))?,
    );
    let key =
        derive_full_recovery_bundle_key(password, &salt, principal_id, localhost_root, bundle_id)?;
    let cipher = Aes256Gcm::new_from_slice(&key)?;
    cipher
        .decrypt_in_place(
            Nonce::from_slice(&nonce),
            full_recovery_bundle_aad(principal_id, localhost_root, bundle_id).as_bytes(),
            &mut *bytes,
        )
        .map_err(|_| anyhow::anyhow!("invalid full recovery bundle password or ciphertext"))?;
    let bundle: Value = serde_json::from_slice(&bytes)?;
    if full_bundle_str(&bundle, "principal_id")? != principal_id
        || full_bundle_str(&bundle, "localhost_root")? != localhost_root
        || full_bundle_str(&bundle, "bundle_id")? != bundle_id
    {
        anyhow::bail!("full recovery bundle package binding mismatch");
    }
    Ok(bundle)
}

fn validate_full_recovery_bundle(bundle: &Value) -> anyhow::Result<()> {
    if bundle.get("schema").and_then(Value::as_str) != Some(FULL_RECOVERY_BUNDLE_SCHEMA) {
        anyhow::bail!("unsupported full recovery bundle schema");
    }
    let principal_id = full_bundle_str(bundle, "principal_id")?;
    let localhost_root = full_bundle_str(bundle, "localhost_root")?;
    let bundle_id = full_bundle_str(bundle, "bundle_id")?;
    if !bundle_id.starts_with("bundle:") {
        anyhow::bail!("full recovery bundle id must start with bundle:");
    }
    let kit = bundle
        .get("data_kit")
        .ok_or_else(|| anyhow::anyhow!("full recovery bundle missing data_kit"))?;
    if kit.get("schema").and_then(Value::as_str) != Some(elastos_runtime::auth::RECOVERY_KIT_SCHEMA)
    {
        anyhow::bail!("full recovery bundle data_kit must be a Recovery Kit");
    }
    if kit.get("principal_id").and_then(Value::as_str) != Some(principal_id)
        || kit.get("localhost_root").and_then(Value::as_str) != Some(localhost_root)
    {
        anyhow::bail!("full recovery bundle data_kit binding mismatch");
    }
    if !bundle
        .get("wallet_recovery_keys")
        .map(Value::is_array)
        .unwrap_or(false)
    {
        anyhow::bail!("full recovery bundle wallet_recovery_keys must be an array");
    }
    Ok(())
}

fn derive_full_recovery_bundle_key(
    password: &str,
    salt: &[u8],
    principal_id: &str,
    localhost_root: &str,
    bundle_id: &str,
) -> anyhow::Result<[u8; 32]> {
    let params = Params::new(19 * 1024, 2, 1, Some(32))
        .map_err(|err| anyhow::anyhow!("invalid full recovery bundle KDF params: {err}"))?;
    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; 32];
    let input = format!("{principal_id}:{localhost_root}:{bundle_id}:{password}");
    argon2
        .hash_password_into(input.as_bytes(), salt, &mut key)
        .map_err(|err| anyhow::anyhow!("full recovery bundle key derivation failed: {err}"))?;
    Ok(key)
}

fn full_recovery_bundle_aad(principal_id: &str, localhost_root: &str, bundle_id: &str) -> String {
    format!("{FULL_RECOVERY_BUNDLE_AAD_DOMAIN}\n{principal_id}\n{localhost_root}\n{bundle_id}")
}

fn full_bundle_str<'a>(value: &'a Value, field: &str) -> anyhow::Result<&'a str> {
    value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| anyhow::anyhow!("full recovery bundle missing {field}"))
}

fn decode_package_field<const N: usize>(value: &Value, field: &str) -> anyhow::Result<[u8; N]> {
    let mut decoded = [0; N];
    let size = URL_SAFE_NO_PAD
        .decode_slice(full_bundle_str(value, field)?, &mut decoded)
        .map_err(|_| anyhow::anyhow!("full recovery bundle package invalid {field}"))?;
    anyhow::ensure!(
        size == N,
        "full recovery bundle package {field} must be {N} bytes"
    );
    Ok(decoded)
}

#[cfg(test)]
async fn recovery_kit_import_inner(
    state: &GatewayState,
    headers: &HeaderMap,
    input: RecoveryKitMaterialImport,
) -> anyhow::Result<RecoveryKitImportResponse> {
    recovery_kit_import_inner_with_creator_recovery_wraps(state, headers, input, None, None).await
}

async fn recovery_kit_import_inner_with_creator_recovery_wraps(
    state: &GatewayState,
    headers: &HeaderMap,
    input: RecoveryKitMaterialImport,
    mut creator_recovery_wraps: Option<
        crate::protected_content_runtime::PreparedCreatorRecoveryWraps,
    >,
    required_reassignment_role: Option<crate::auth::RuntimePrincipalRole>,
) -> anyhow::Result<RecoveryKitImportResponse> {
    let context = require_auth_home_or_system_context(state, headers)?;
    let principal = require_active_passkey_principal_for_context(state, &context)?;
    if input.reassign_to_current_principal
        && required_reassignment_role.is_some_and(|required| principal.role != required)
    {
        return fail_recovery_kit_request(
            state,
            &context,
            &principal,
            "auth.recovery_kit.import.rejected",
            "admin passkey required for full recovery bundle reassignment",
        );
    }
    crate::auth::require_person_recovery_kit(&input.kit)?;
    if input.principal_id != principal.principal_id
        || input.localhost_root != principal.localhost_root
    {
        return fail_recovery_kit_request(
            state,
            &context,
            &principal,
            "auth.recovery_kit.import.rejected",
            "recovery request principal binding mismatch",
        );
    }
    let kit = input.kit;
    if !input.reassign_to_current_principal
        && (kit.principal_id != input.principal_id || kit.localhost_root != input.localhost_root)
    {
        return fail_recovery_kit_request(
            state,
            &context,
            &principal,
            "auth.recovery_kit.import.rejected",
            "recovery kit principal binding mismatch",
        );
    }
    if let Err(err) = crate::auth::verify_recovery_kit_material(&kit) {
        return fail_recovery_kit_request(
            state,
            &context,
            &principal,
            "auth.recovery_kit.import.rejected",
            format!("invalid recovery kit: {err}"),
        );
    }
    if input.reassign_to_current_principal
        && kit.localhost_root != crate::auth::principal_localhost_root(&kit.principal_id)
    {
        return fail_recovery_kit_request(
            state,
            &context,
            &principal,
            "auth.recovery_kit.import.rejected",
            "recovered principal root is not canonical for the recovered principal",
        );
    }
    // Prove the Kit against this Home before any key material or protection
    // activation is written, so a refused reassignment leaves nothing behind.
    if input.reassign_to_current_principal {
        if let Err(err) = crate::auth::ensure_recovered_root_reassignable(
            &state.data_dir,
            &principal.proof_binding_id,
            &kit.principal_id,
            &kit.localhost_root,
            &kit.data_key_id,
        ) {
            return fail_recovery_kit_request(
                state,
                &context,
                &principal,
                "auth.recovery_kit.import.rejected",
                format!("recovery root reassignment failed: {err}"),
            );
        }
    }
    let now = crate::auth::now_ts();
    let candidate_data_key = crate::auth::recovery_kit_data_key(&kit)?;
    let mut protection = protection_from_recovery_kit(
        &kit,
        Some("Imported Recovery Kit"),
        RecoveryKitDelivery::HandedToPerson,
        now,
        None,
    )?;
    let previous_principal_id = principal.principal_id.clone();
    let previous_localhost_root = principal.localhost_root.clone();
    let verified_did_recovery_protector = match input.did_recovery_proof.as_ref() {
        Some(proof) => match verify_did_recovery_import_proof(state, &kit, proof, now).await {
            Ok(protector) => Some(protector),
            Err(err) => {
                return fail_recovery_kit_request(
                    state,
                    &context,
                    &principal,
                    "auth.recovery_kit.import.rejected",
                    format!("DID recovery proof verification failed: {err}"),
                );
            }
        },
        None => None,
    };
    // Keep the root activation lock inside the synchronous commit boundary.
    let response = (|| -> anyhow::Result<RecoveryKitImportResponse> {
        let protected_object_inventory =
            principal_root_protected_object_inventory(&state.data_dir, &kit.localhost_root);
        let protection_activation =
            crate::auth::begin_declarative_principal_root_protection_activation_with_candidate(
                &state.data_dir,
                &protection,
                &candidate_data_key,
                &protected_object_inventory,
            )?;
        if let Some(protector) = verified_did_recovery_protector {
            protection.protectors.push(protector);
        }
        if input.reassign_to_current_principal {
            let proof_binding_id = principal.proof_binding_id.clone();
            let grant = AuthSessionGrantV1 {
                schema: AuthSessionGrantV1::SCHEMA.to_string(),
                grant_id: format!("grant:{}", random_hex(16)),
                session_id: format!("auth:{}", random_hex(16)),
                principal_id: kit.principal_id.clone(),
                proof_binding_id: proof_binding_id.clone(),
                issued_at: now,
                expires_at: now.saturating_add(AUTH_SESSION_TTL_SECS),
                apps: vec![
                    HOME_CAPSULE_ID.to_string(),
                    super::gateway::SYSTEM_CAPSULE_ID.to_string(),
                ],
            };
            #[cfg(test)]
            crate::auth::consume_recovery_reassignment_test_fault(
                &state.data_dir,
                crate::auth::RecoveryReassignmentTestFault::TokenPreparation,
            )?;
            let home_token =
                issue_home_launch_token_for_auth_grant(&state.data_dir, HOME_CAPSULE_ID, &grant)?;
            let system_token = issue_home_launch_token_for_auth_grant(
                &state.data_dir,
                super::gateway::SYSTEM_CAPSULE_ID,
                &grant,
            )?;
            let signed_audit_event = crate::auth::sign_audit_event(
                &state.data_dir,
                audit_event(AuditEventInput {
                    event_type: "auth.recovery_kit.reassigned",
                    principal_id: Some(kit.principal_id.clone()),
                    proof_binding_id: Some(proof_binding_id.clone()),
                    session_id: Some(grant.session_id.clone()),
                    result: "ok",
                    reason:
                        "principal root reassigned from verified Recovery Kit and session reissued",
                    occurred_at: now,
                    ..AuditEventInput::default()
                }),
            )?;
            let reassignment = crate::auth::RecoveredRootReassignment {
                proof_binding_id,
                authorizing_session_id: context.session_id.clone(),
                authorizing_grant_id: context.grant_id.clone(),
                expected_principal_id: principal.principal_id.clone(),
                expected_localhost_root: principal.localhost_root.clone(),
                expected_role: principal.role,
                recovered_principal_id: kit.principal_id.clone(),
                recovered_localhost_root: kit.localhost_root.clone(),
                protection,
                kit: kit.clone(),
                replacement_grant: grant,
                signed_audit_event,
                updated_at: now,
            };
            let committed = match creator_recovery_wraps.take() {
                Some(prepared) => {
                    crate::auth::commit_recovered_root_reassignment_with_creator_recovery_wraps(
                        &state.data_dir,
                        &protection_activation,
                        reassignment,
                        prepared,
                    )
                }
                None => crate::auth::commit_recovered_root_reassignment(
                    &state.data_dir,
                    &protection_activation,
                    reassignment,
                ),
            };
            let principal = match committed {
                Ok(principal) => principal,
                Err(err) => {
                    let reason = format!("recovery root reassignment failed: {err}");
                    audit_recovery_kit_rejection(
                        state,
                        &context,
                        &principal,
                        "auth.recovery_kit.import.rejected",
                        &reason,
                    )?;
                    return Err(err.context(reason));
                }
            };
            return Ok(RecoveryKitImportResponse {
                schema: "elastos.recovery-kit.import.response/v1".to_string(),
                principal_id: principal.principal_id,
                localhost_root: principal.localhost_root,
                status: "reassigned".to_string(),
                previous_principal_id: Some(previous_principal_id),
                previous_localhost_root: Some(previous_localhost_root),
                home_token: Some(home_token),
                system_token: Some(system_token),
            });
        }

        crate::auth::commit_current_root_recovery(
            &state.data_dir,
            &protection_activation,
            protection,
            &kit,
            creator_recovery_wraps.take(),
            &context.grant_id,
            audit_event(AuditEventInput {
                event_type: "auth.recovery_kit.imported",
                principal_id: Some(principal.principal_id.clone()),
                proof_binding_id: Some(principal.proof_binding_id.clone()),
                session_id: Some(context.session_id.clone()),
                result: "ok",
                reason: "principal recovery kit imported and verified",
                occurred_at: now,
                ..AuditEventInput::default()
            }),
        )?;
        Ok(RecoveryKitImportResponse {
            schema: "elastos.recovery-kit.import.response/v1".to_string(),
            principal_id: principal.principal_id,
            localhost_root: principal.localhost_root,
            status: "imported".to_string(),
            previous_principal_id: None,
            previous_localhost_root: None,
            home_token: None,
            system_token: None,
        })
    })()?;
    if let Err(error) = super::gateway::retire_inactive_walletconnect_attempts(state).await {
        tracing::warn!(
            %error,
            "WalletConnect cleanup requires retry after Recovery Kit import"
        );
    }
    Ok(response)
}

fn create_recovery_kit_for_principal(
    principal_id: &str,
    localhost_root: &str,
    created_at: u64,
) -> anyhow::Result<RecoveryKitV1> {
    let mut data_key = [0u8; 32];
    let mut salt = [0u8; 32];
    let mut wrap_nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut data_key);
    rand::rngs::OsRng.fill_bytes(&mut salt);
    rand::rngs::OsRng.fill_bytes(&mut wrap_nonce);
    let recovery_phrase = random_recovery_phrase();
    let crypto = PrincipalRootCryptoProfileV1 {
        recovery_kdf: "hkdf-sha256".to_string(),
        ..PrincipalRootCryptoProfileV1::default()
    };
    let wrapping_key = crate::auth::derive_recovery_wrapping_key(
        &recovery_phrase,
        &salt,
        principal_id,
        localhost_root,
    )?;
    let wrapped_data_key =
        crate::auth::encrypt_aes256_gcm_bytes(&wrapping_key, &wrap_nonce, &data_key)?;
    let data_key_id = crate::auth::principal_data_key_id(&data_key);
    let descriptor = json!({
        "schema": RECOVERY_DESCRIPTOR_SCHEMA,
        "principal_id": principal_id,
        "localhost_root": localhost_root,
        "data_key_id": data_key_id,
        "created_at": created_at,
    });
    let mut descriptor_nonce = [0u8; 12];
    rand::rngs::OsRng.fill_bytes(&mut descriptor_nonce);
    let descriptor_bytes = serde_json::to_vec(&descriptor)?;
    let descriptor_ciphertext =
        crate::auth::encrypt_aes256_gcm_bytes(&data_key, &descriptor_nonce, &descriptor_bytes)?;
    let encrypted_root_descriptor = format!(
        "aes-256-gcm:v1:{}:{}",
        crate::auth::b64_url(&descriptor_nonce),
        descriptor_ciphertext
    );
    let kit_id = format!(
        "kit:{}",
        hex::encode(
            &Sha256::digest(
                format!(
                    "{principal_id}:{localhost_root}:{created_at}:{}",
                    crate::auth::b64_url(&salt)
                )
                .as_bytes()
            )[..16]
        )
    );
    let protector_id = format!(
        "protector:recovery:{}",
        hex::encode(&Sha256::digest(format!("{kit_id}:{data_key_id}").as_bytes())[..16])
    );
    Ok(RecoveryKitV1 {
        schema: elastos_runtime::auth::RECOVERY_KIT_SCHEMA.to_string(),
        kit_id,
        protector_id,
        principal_id: principal_id.to_string(),
        localhost_root: localhost_root.to_string(),
        data_key_id,
        recovery_phrase,
        salt: crate::auth::b64_url(&salt),
        nonce: crate::auth::b64_url(&wrap_nonce),
        wrapped_data_key,
        encrypted_root_descriptor,
        crypto,
        created_at,
        instructions: vec![
            "Keep this Recovery Kit private and offline. It restores access to encrypted files that you kept separately.".to_string(),
            "To use it on a Home you cannot sign in to, use the recovery option on Home's sign-in screen. When signed in, choose Import Recovery Kit in System.".to_string(),
        ],
    })
}

fn protection_from_recovery_kit(
    kit: &RecoveryKitV1,
    label: Option<&str>,
    delivery: RecoveryKitDelivery,
    now: u64,
    archive: Option<PrincipalRootRecoveryArchiveV1>,
) -> anyhow::Result<PrincipalRootProtectionV1> {
    crate::auth::verify_recovery_kit_material(kit)?;
    let label = label
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .unwrap_or("Recovery Kit")
        .to_string();
    Ok(PrincipalRootProtectionV1 {
        schema: elastos_runtime::auth::PRINCIPAL_ROOT_PROTECTION_SCHEMA.to_string(),
        principal_id: kit.principal_id.clone(),
        localhost_root: kit.localhost_root.clone(),
        data_key_id: kit.data_key_id.clone(),
        crypto: kit.crypto.clone(),
        protectors: vec![PrincipalRootProtectorV1 {
            profile_coverage: None,
            protector_id: kit.protector_id.clone(),
            kind: PrincipalRootProtectorKind::RecoveryKit,
            label,
            subject: None,
            created_at: kit.created_at,
            // Verified means someone holds this off the machine. Only the
            // export path can say that.
            verified_at: match delivery {
                RecoveryKitDelivery::HandedToPerson => Some(now),
                RecoveryKitDelivery::RetainedUnseen => None,
            },
            envelope: Some(PrincipalRootProtectorEnvelopeV1 {
                cipher: kit.crypto.cipher.clone(),
                kdf: kit.crypto.recovery_kdf.clone(),
                salt: kit.salt.clone(),
                nonce: kit.nonce.clone(),
                wrapped_data_key: kit.wrapped_data_key.clone(),
            }),
            archive,
        }],
        created_at: kit.created_at,
        updated_at: now,
    })
}

async fn verify_did_recovery_import_proof(
    state: &GatewayState,
    kit: &RecoveryKitV1,
    proof: &DidRecoveryProofV1,
    now: u64,
) -> anyhow::Result<PrincipalRootProtectorV1> {
    elastos_runtime::auth::validate_did_recovery_proof(proof).map_err(anyhow::Error::msg)?;
    if proof.principal_id != kit.principal_id
        || proof.localhost_root != kit.localhost_root
        || proof.data_key_id != kit.data_key_id
    {
        anyhow::bail!("proof binding does not match the recovered root");
    }

    let existing = crate::auth::load_principal_root_protection(
        &state.data_dir,
        &kit.principal_id,
        &kit.localhost_root,
    )?
    .ok_or_else(|| anyhow::anyhow!("no existing DID recovery protector for recovered root"))?;
    if existing.data_key_id != kit.data_key_id {
        anyhow::bail!("existing root protection uses a different data key");
    }
    let Some(mut protector) = existing
        .protectors
        .iter()
        .find(|protector| {
            protector.kind == PrincipalRootProtectorKind::DidRecovery
                && protector.protector_id == proof.protector_id
                && protector.subject.as_deref() == Some(proof.did.as_str())
        })
        .cloned()
    else {
        anyhow::bail!("DID recovery proof does not match a configured protector");
    };
    if protector.envelope.is_none() {
        anyhow::bail!("DID recovery protector has no encrypted data-key envelope");
    }

    let data = provider_data(
        state,
        "did",
        json!({
            "op": "verify_did_recovery",
            "did": proof.did.as_str(),
            "principal_id": proof.principal_id.as_str(),
            "localhost_root": proof.localhost_root.as_str(),
            "protector_id": proof.protector_id.as_str(),
            "data_key_id": proof.data_key_id.as_str(),
            "nonce": proof.nonce.as_str(),
            "issued_at": proof.issued_at,
            "expires_at": proof.expires_at,
            "signature": proof.signature.as_str(),
        }),
    )
    .await?;
    if data.get("schema").and_then(|value| value.as_str()) != Some("elastos.did.recovery-proof/v1")
    {
        anyhow::bail!("DID provider returned an unsupported recovery proof schema");
    }
    if data.get("valid").and_then(|value| value.as_bool()) != Some(true) {
        anyhow::bail!("DID provider rejected the recovery proof");
    }
    for (field, expected) in [
        ("did", proof.did.as_str()),
        ("principal_id", proof.principal_id.as_str()),
        ("localhost_root", proof.localhost_root.as_str()),
        ("protector_id", proof.protector_id.as_str()),
        ("data_key_id", proof.data_key_id.as_str()),
    ] {
        if data.get(field).and_then(|value| value.as_str()) != Some(expected) {
            anyhow::bail!("DID provider response changed the {field} binding");
        }
    }

    protector.verified_at = Some(now);
    protector.archive = None;
    Ok(protector)
}

fn recovery_archive_from_protection(
    protection: &PrincipalRootProtectionV1,
) -> Option<&PrincipalRootRecoveryArchiveV1> {
    protection
        .protectors
        .iter()
        .find(|protector| protector.kind == PrincipalRootProtectorKind::RecoveryKit)
        .and_then(|protector| protector.archive.as_ref())
}

fn random_recovery_phrase() -> String {
    let mut bytes = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
        .as_bytes()
        .chunks(4)
        .map(|chunk| std::str::from_utf8(chunk).unwrap_or_default().to_string())
        .collect::<Vec<_>>()
        .join("-")
}

fn fail_recovery_kit_request<T>(
    state: &GatewayState,
    context: &super::gateway::HomeLaunchTokenContext,
    principal: &crate::auth::PrincipalRecord,
    event_type: &str,
    reason: impl Into<String>,
) -> anyhow::Result<T> {
    let reason = reason.into();
    audit_recovery_kit_rejection(state, context, principal, event_type, &reason)?;
    anyhow::bail!("{reason}")
}

fn audit_recovery_kit_rejection(
    state: &GatewayState,
    context: &super::gateway::HomeLaunchTokenContext,
    principal: &crate::auth::PrincipalRecord,
    event_type: &str,
    reason: &str,
) -> anyhow::Result<()> {
    crate::auth::append_audit_event(
        &state.data_dir,
        audit_event(AuditEventInput {
            event_type,
            principal_id: Some(principal.principal_id.clone()),
            proof_binding_id: Some(principal.proof_binding_id.clone()),
            session_id: Some(context.session_id.clone()),
            result: "denied",
            reason,
            occurred_at: crate::auth::now_ts(),
            ..AuditEventInput::default()
        }),
    )?;
    Ok(())
}

fn require_active_principal_for_context(
    state: &GatewayState,
    context: &super::gateway::HomeLaunchTokenContext,
) -> anyhow::Result<crate::auth::PrincipalRecord> {
    let proof_binding_id = context
        .proof_binding_id
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("missing proof-bound auth session"))?;
    let principal = crate::auth::load_principal_for_proof_binding(
        &super::gateway::home_launch_auth_data_dir(&state.data_dir),
        proof_binding_id,
    )?;
    crate::auth::ensure_proof_binding_not_revoked(&principal)?;
    if principal.principal_id != context.principal_id {
        anyhow::bail!("auth session principal mismatch");
    }
    Ok(principal)
}

fn require_active_passkey_principal_for_context(
    state: &GatewayState,
    context: &super::gateway::HomeLaunchTokenContext,
) -> anyhow::Result<crate::auth::PrincipalRecord> {
    let principal = require_active_principal_for_context(state, context)?;
    if principal.proof_binding.passkey.is_none() {
        anyhow::bail!("passkey authority required for recovery kit operations");
    }
    Ok(principal)
}

fn refresh_session_inner(
    state: &GatewayState,
    headers: &HeaderMap,
) -> anyhow::Result<AuthSessionRefreshResponse> {
    let context = super::gateway::require_home_token_context(&state.data_dir, headers)?;
    let proof_binding_id = context
        .proof_binding_id
        .clone()
        .ok_or_else(|| anyhow::anyhow!("missing proof-bound auth session"))?;
    let now = crate::auth::now_ts();
    let auth_data_dir = super::gateway::home_launch_auth_data_dir(&state.data_dir);
    let previous =
        crate::auth::load_active_session_grant(&auth_data_dir, &context.session_id, now)?;
    let principal =
        crate::auth::load_principal_for_proof_binding(&auth_data_dir, &proof_binding_id)?;
    crate::auth::ensure_proof_binding_not_revoked(&principal)?;
    if previous.principal_id != context.principal_id
        || previous.proof_binding_id != proof_binding_id
        || previous.grant_id != context.grant_id
    {
        anyhow::bail!("home launch token authority context mismatch");
    }
    let grant = AuthSessionGrantV1 {
        schema: AuthSessionGrantV1::SCHEMA.to_string(),
        grant_id: previous.grant_id.clone(),
        session_id: previous.session_id.clone(),
        principal_id: previous.principal_id.clone(),
        proof_binding_id: previous.proof_binding_id.clone(),
        issued_at: previous.issued_at,
        expires_at: now.saturating_add(AUTH_SESSION_TTL_SECS),
        apps: previous.apps,
    };
    crate::auth::renew_session_grant_with_audit(
        &auth_data_dir,
        grant.clone(),
        audit_event(AuditEventInput {
            event_type: "auth.session.refreshed",
            principal_id: Some(grant.principal_id.clone()),
            proof_binding_id: Some(grant.proof_binding_id.clone()),
            session_id: Some(grant.session_id.clone()),
            result: "ok",
            reason: "proof-bound session refreshed",
            occurred_at: now,
            ..AuditEventInput::default()
        }),
    )?;
    if auth_data_dir != state.data_dir {
        let _ = crate::auth::renew_session_grant(&state.data_dir, grant.clone());
    }
    let home_token =
        issue_home_launch_token_for_auth_grant(&state.data_dir, HOME_CAPSULE_ID, &grant)?;
    let system_token = issue_home_launch_token_for_auth_grant(
        &state.data_dir,
        super::gateway::SYSTEM_CAPSULE_ID,
        &grant,
    )?;
    Ok(AuthSessionRefreshResponse {
        schema: "elastos.auth.session.refresh/v1".to_string(),
        principal_id: grant.principal_id,
        proof_binding_id: grant.proof_binding_id,
        session_id: grant.session_id,
        expires_at: grant.expires_at,
        home_token,
        system_token,
    })
}

fn require_auth_home_or_system_context(
    state: &GatewayState,
    headers: &HeaderMap,
) -> anyhow::Result<super::gateway::HomeLaunchTokenContext> {
    let context = super::gateway::require_home_launch_token_for_any_context(
        &state.data_dir,
        headers,
        &[HOME_CAPSULE_ID, super::gateway::SYSTEM_CAPSULE_ID],
    )?;
    if context.proof_binding_id.is_none() {
        anyhow::bail!("missing proof-bound auth session");
    }
    Ok(context)
}

pub(in crate::api) struct WalletLinkContext {
    app: String,
    context: super::gateway::HomeLaunchTokenContext,
    authority: RuntimeWalletAuthority,
}

#[derive(Debug)]
struct WalletConnectorBridgeRequired;

impl std::fmt::Display for WalletConnectorBridgeRequired {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Wallet linking requires the trusted Home wallet connector bridge")
    }
}

impl std::error::Error for WalletConnectorBridgeRequired {}

async fn require_wallet_link_context(
    state: &GatewayState,
    headers: &HeaderMap,
) -> anyhow::Result<WalletLinkContext> {
    let authority =
        super::gateway::walletconnect_connector_launch_authority(&state.data_dir, headers)
            .map_err(|_| anyhow::Error::new(WalletConnectorBridgeRequired))?;
    verified_wallet_link_context(state, WALLET_WALLETCONNECT_CAPSULE_ID, authority).await
}

pub(in crate::api) async fn verified_wallet_link_context(
    state: &GatewayState,
    app: &str,
    authority: RuntimeWalletAuthority,
) -> anyhow::Result<WalletLinkContext> {
    if !is_wallet_connector_capsule_id(app) {
        anyhow::bail!("wallet linking requires a dedicated wallet connector capsule");
    }
    let verified = authority.verified_context();
    if verified.actor() != app {
        anyhow::bail!("wallet connector launch actor mismatch");
    }
    let context = super::gateway::HomeLaunchTokenContext {
        principal_id: verified.principal_id().to_string(),
        session_id: verified.session_id().to_string(),
        proof_binding_id: verified.proof_binding_id().map(ToString::to_string),
        grant_id: verified.grant_id().to_string(),
    };
    super::gateway::ensure_wallet_connector_configured_async(&state.data_dir, app).await?;
    if context.proof_binding_id.is_none() {
        anyhow::bail!("missing proof-bound auth session");
    }
    Ok(WalletLinkContext {
        app: app.to_string(),
        context,
        authority,
    })
}

async fn wallet_link_provider_data(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    operation: WalletProviderOperationV2,
) -> anyhow::Result<Value> {
    match wallet_link_provider_result(state, authority, operation).await? {
        WalletResultV2::Ok { data } => Ok(data),
        WalletResultV2::Error { message, .. } => anyhow::bail!(message),
    }
}

async fn wallet_link_provider_result(
    state: &GatewayState,
    authority: &RuntimeWalletAuthority,
    operation: WalletProviderOperationV2,
) -> anyhow::Result<WalletResultV2> {
    let registry = state
        .provider_registry
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("wallet provider unavailable"))?;
    Ok(RuntimeWalletAdapter::new(registry, authority)
        .invoke(operation)
        .await?
        .result)
}

fn validate_passkey_proof_binding_id(proof_binding_id: &str) -> anyhow::Result<()> {
    if !proof_binding_id.starts_with("proof:passkey:")
        || proof_binding_id.len() > 256
        || proof_binding_id
            .chars()
            .any(|ch| ch == '/' || ch.is_ascii_control() || ch.is_ascii_whitespace())
    {
        anyhow::bail!("invalid passkey proof binding id");
    }
    Ok(())
}

pub(crate) fn principal_role_label(role: crate::auth::RuntimePrincipalRole) -> &'static str {
    match role {
        crate::auth::RuntimePrincipalRole::Admin => "admin",
        crate::auth::RuntimePrincipalRole::Guest => "guest",
    }
}

async fn passkey_register_begin_inner(
    state: &GatewayState,
    headers: &HeaderMap,
    local_first_owner: bool,
    intent: Option<&crate::auth::PasskeyEnrollmentIntent>,
) -> anyhow::Result<PasskeyBeginResponse<Option<CreationOptions>>> {
    let ceremony_id = format!("passkey:register:{}", random_hex(16));
    let rp = super::handlers::identity::derive_rp(headers)?;
    let manager = state.identity_manager()?;
    let mut manager = manager.lock().await;
    let claimant = owner_claim(headers)?.unwrap_or_default();
    if let Some((ceremony_id, options)) = crate::auth::begin_owner_enrollment_with_intent(
        &state.data_dir,
        &mut manager,
        &crate::auth::OwnerAdmission {
            origin: &rp.origin,
            rp_id: &rp.id,
            claimant: &claimant,
            loopback: local_first_owner,
        },
        &ceremony_id,
        intent,
        crate::auth::now_ts(),
    )? {
        return Ok(PasskeyBeginResponse {
            schema: "elastos.auth.passkey.register.begin/v1".into(),
            ceremony_id,
            options,
            guest_client_cookie: None,
        });
    }
    drop(manager);
    require_passkey_registration_allowed(state)?;
    let manager = state.identity_manager()?;
    let mut manager = manager.lock().await;
    let (options, guest_client_cookie) = if let Some(intent) = intent {
        if !local_first_owner && !rp.origin.starts_with("https://") {
            return Err(crate::auth::OwnerEnrollmentDenied.into());
        }
        // Guest admission above is separate from remote first-owner admission.
        // This client claim has its own cookie namespace and no operator meaning.
        let claim = guest_registration_client_claim(headers, &rp.origin)?
            .unwrap_or_else(|| zeroize::Zeroizing::new(crate::auth::random_secret_hex()));
        let options = crate::auth::begin_guest_registration(
            &state.data_dir,
            &mut manager,
            &crate::auth::GuestRegistrationClient {
                origin: &rp.origin,
                rp_id: &rp.id,
                client_claim: &claim,
            },
            &ceremony_id,
            intent,
        )?;
        let mut cookie = HeaderValue::from_str(&format!(
            "{}={}; Path=/; HttpOnly; SameSite=Strict{}",
            guest_registration_cookie_name(&rp.origin),
            claim.as_str(),
            if rp.origin.starts_with("https://") {
                "; Secure"
            } else {
                ""
            },
        ))?;
        cookie.set_sensitive(true);
        (options, Some(cookie))
    } else {
        let mut options = manager.begin_principal_registration(&ceremony_id, &rp.id, &rp.origin)?;
        crate::auth::name_passkey_registration(&mut options, "Guest", &rp.origin)?;
        (options, None)
    };
    Ok(PasskeyBeginResponse {
        schema: "elastos.auth.passkey.register.begin/v1".to_string(),
        ceremony_id,
        options: Some(options),
        guest_client_cookie,
    })
}

async fn passkey_register_complete_inner(
    state: &GatewayState,
    headers: &HeaderMap,
    input: PasskeyRegisterCompleteRequest,
    local_first_owner: bool,
) -> anyhow::Result<PasskeyVerifyResponse> {
    let rp = super::handlers::identity::derive_rp(headers)?;
    let manager = state.identity_manager()?;
    let mut manager = manager.lock().await;
    let claimant = owner_claim(headers)?.unwrap_or_default();
    if let Some(name) = &input.profile_display_name {
        crate::collaboration_profile_authority::validate_profile_authority_update(
            &state.data_dir,
            name,
            None,
        )?;
    }
    if let Some(grant) = crate::auth::complete_owner_enrollment_with_intent(
        &state.data_dir,
        &mut manager,
        &crate::auth::OwnerAdmission {
            origin: &rp.origin,
            rp_id: &rp.id,
            claimant: &claimant,
            loopback: local_first_owner,
        },
        &input.ceremony_id,
        input.response.as_ref(),
        crate::auth::OwnerEnrollmentCompletion {
            intent: input.intent.as_ref(),
            names: crate::auth::OwnerEnrollmentNames {
                display_name: input.display_name.as_deref(),
                profile_display_name: input.profile_display_name.as_deref(),
            },
        },
        crate::auth::now_ts(),
    )? {
        drop(manager);
        record_passkey_added_from(
            &state.data_dir,
            headers,
            &grant.proof_binding_id,
            input.response.as_ref(),
        );
        return passkey_response_for_grant(state, grant);
    }
    drop(manager);
    require_passkey_registration_allowed(state)?;
    let manager = state.identity_manager()?;
    let mut manager = manager.lock().await;
    if let Some(intent) = &input.intent {
        let claim = guest_registration_client_claim(headers, &rp.origin)?
            .ok_or(crate::auth::OwnerEnrollmentDenied)?;
        let grant = crate::auth::complete_guest_registration(
            &state.data_dir,
            &mut manager,
            &crate::auth::GuestRegistrationClient {
                origin: &rp.origin,
                rp_id: &rp.id,
                client_claim: &claim,
            },
            &input.ceremony_id,
            input
                .response
                .as_ref()
                .ok_or(crate::auth::OwnerEnrollmentDenied)?,
            intent,
        )?;
        drop(manager);
        record_passkey_added_from(
            &state.data_dir,
            headers,
            &grant.proof_binding_id,
            input.response.as_ref(),
        );
        return passkey_response_for_grant(state, grant);
    }
    let outcome = manager.complete_registration(
        &input.ceremony_id,
        input
            .response
            .as_ref()
            .ok_or(crate::auth::OwnerEnrollmentDenied)?,
        &rp.id,
        &rp.origin,
    )?;
    let credential = outcome.credential.clone();
    let origin = outcome.origin.clone();
    let user_verified = outcome.user_verified;
    drop(manager);
    let grant = crate::auth::grant_passkey_session(
        &state.data_dir,
        crate::auth::PasskeySessionRequest {
            credential: &credential,
            origin: &origin,
            user_verified,
            display_name: input.display_name.as_deref(),
            reason: "passkey registration verified and session granted",
            profile_display_name: input.profile_display_name.as_deref(),
            purpose: crate::auth::PasskeySessionPurpose::GuestRegistration,
        },
    )?;
    record_passkey_added_from(
        &state.data_dir,
        headers,
        &grant.proof_binding_id,
        input.response.as_ref(),
    );
    passkey_response_for_grant(state, grant)
}

fn passkey_cancel_binding(headers: &HeaderMap, secret: &str) -> anyhow::Result<[u8; 32]> {
    anyhow::ensure!(
        secret.len() == 64 && secret.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid browser secret"
    );
    let rp = super::handlers::identity::derive_rp(headers)?;
    Ok(Sha256::digest(format!("{}:{secret}", rp.origin).as_bytes()).into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PasskeyCancelRequest {
    ceremony_id: String,
    browser_secret: String,
}

pub async fn passkey_authenticate_cancel(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    Json(input): Json<PasskeyCancelRequest>,
) -> Response {
    let result = async {
        let binding = passkey_cancel_binding(&headers, &input.browser_secret)?;
        state
            .identity_manager()?
            .lock()
            .await
            .cancel_authentication_owned(&input.ceremony_id, binding)?;
        Ok::<_, anyhow::Error>(json!({"status":"cancelled"}))
    }
    .await;
    match result {
        Ok(value) => Json(value).into_response(),
        Err(_) => (StatusCode::FORBIDDEN, "Passkey cancellation refused").into_response(),
    }
}

async fn passkey_authenticate_begin_for_peer(
    state: &GatewayState,
    headers: &HeaderMap,
    peer: Option<IpAddr>,
) -> anyhow::Result<PasskeyBeginResponse<RequestOptions>> {
    let ceremony_id = format!("passkey:authenticate:{}", random_hex(16));
    let rp = super::handlers::identity::derive_rp(headers)?;
    let manager = state.identity_manager()?;
    let mut manager = manager.lock().await;
    let binding = headers
        .get("x-elastos-passkey-secret")
        .map(|value| passkey_cancel_binding(headers, value.to_str()?))
        .transpose()?;
    let options = manager.begin_authentication_for_peer(&ceremony_id, &rp.id, peer, binding)?;
    Ok(PasskeyBeginResponse {
        schema: "elastos.auth.passkey.authenticate.begin/v1".to_string(),
        ceremony_id,
        options,
        guest_client_cookie: None,
    })
}

async fn passkey_authenticate_complete_inner(
    state: &GatewayState,
    headers: &HeaderMap,
    input: PasskeyAuthenticateCompleteRequest,
) -> anyhow::Result<PasskeyVerifyResponse> {
    let rp = super::handlers::identity::derive_rp(headers)?;
    let manager = state.identity_manager()?;
    let mut manager = manager.lock().await;
    let outcome =
        manager.complete_authentication(&input.ceremony_id, &input.response, &rp.id, &rp.origin)?;
    let credential = outcome.credential.clone();
    let origin = outcome.origin.clone();
    let user_verified = outcome.user_verified;
    drop(manager);
    issue_named_passkey_session_grant(
        state,
        &outcome.user_id,
        &credential,
        &origin,
        user_verified,
        "passkey authentication verified and session granted",
        None,
    )
}

#[derive(Debug)]
enum PasskeyRegistrationDenied {
    GuestRegistrationDisabled,
}

impl std::fmt::Display for PasskeyRegistrationDenied {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::GuestRegistrationDisabled => "guest passkey registration is disabled",
        })
    }
}

impl std::error::Error for PasskeyRegistrationDenied {}

fn require_passkey_registration_allowed(state: &GatewayState) -> anyhow::Result<()> {
    if crate::auth::guest_registration_enabled(&state.data_dir)?
        && crate::auth::active_admin_passkey_principal_count(&state.data_dir)? > 0
    {
        return Ok(());
    }
    Err(PasskeyRegistrationDenied::GuestRegistrationDisabled.into())
}

pub(in crate::api) fn local_first_owner_registration(
    headers: &HeaderMap,
    peer: Option<SocketAddr>,
) -> bool {
    let Some(peer) = peer else {
        return false;
    };
    if !peer.ip().is_loopback() || forwarded_client_is_remote(headers) {
        return false;
    }
    super::handlers::identity::derive_rp(headers)
        .map(|rp| loopback_host(&rp.id))
        .unwrap_or(false)
}

const OWNER_CLAIM_HEADER: &str = "x-elastos-owner-enrollment";

fn guest_registration_cookie_name(origin: &str) -> &'static str {
    if origin.starts_with("https://") {
        "__Host-elastos-guest-registration"
    } else {
        "elastos-guest-registration"
    }
}

fn guest_registration_client_claim(
    headers: &HeaderMap,
    origin: &str,
) -> anyhow::Result<Option<zeroize::Zeroizing<String>>> {
    let name = guest_registration_cookie_name(origin);
    let cookies = headers.get_all(axum::http::header::COOKIE);
    let mut claims = cookies
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(';'))
        .filter_map(|cookie| cookie.trim().split_once('='))
        .filter(|(key, _)| *key == name);
    let Some((_, claim)) = claims.next() else {
        return Ok(None);
    };
    if claims.next().is_some()
        || claim.len() != 64
        || !claim
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    {
        return Err(crate::auth::OwnerEnrollmentDenied.into());
    }
    Ok(Some(zeroize::Zeroizing::new(claim.to_string())))
}

pub(in crate::api) fn owner_claim(
    headers: &HeaderMap,
) -> anyhow::Result<Option<zeroize::Zeroizing<String>>> {
    let public = super::handlers::identity::derive_rp(headers)?
        .origin
        .starts_with("https://");
    let cookie_name = if public {
        "__Host-elastos-owner-claim="
    } else {
        "elastos-owner-claim="
    };
    let value = if let Some(header) = headers.get(OWNER_CLAIM_HEADER) {
        Some(
            header
                .to_str()
                .map_err(|_| crate::auth::OwnerEnrollmentDenied)?,
        )
    } else {
        headers
            .get(axum::http::header::COOKIE)
            .and_then(|header| header.to_str().ok())
            .and_then(|cookies| {
                cookies
                    .split(';')
                    .find_map(|cookie| cookie.trim().strip_prefix(cookie_name))
            })
    };
    value
        .map(|value| {
            if value.len() != 64
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                return Err(crate::auth::OwnerEnrollmentDenied.into());
            }
            Ok(zeroize::Zeroizing::new(value.to_string()))
        })
        .transpose()
}

pub(in crate::api) fn prepare_owner_claim(
    headers: &mut HeaderMap,
    loopback: bool,
) -> anyhow::Result<()> {
    let claim = owner_claim(headers)?
        .or_else(|| loopback.then(|| zeroize::Zeroizing::new(crate::auth::random_secret_hex())));
    if let Some(claim) = claim {
        headers.insert(OWNER_CLAIM_HEADER, HeaderValue::from_str(&claim)?);
    }
    Ok(())
}

pub(in crate::api) fn with_owner_claim_cookie(
    headers: &HeaderMap,
    mut response: Response,
) -> Response {
    if let Ok(Some(claim)) = owner_claim(headers) {
        let public = super::handlers::identity::derive_rp(headers)
            .is_ok_and(|rp| rp.origin.starts_with("https://"));
        let name = if public {
            "__Host-elastos-owner-claim"
        } else {
            "elastos-owner-claim"
        };
        let cookie = format!(
            "{name}={}; Path=/; HttpOnly; SameSite=Strict{}",
            claim.as_str(),
            if public { "; Secure" } else { "" }
        );
        if let Ok(cookie) = HeaderValue::from_str(&cookie) {
            response.headers_mut().append(SET_COOKIE, cookie);
        }
    }
    response
}

fn forwarded_client_is_remote(headers: &HeaderMap) -> bool {
    if let Some(value) = headers.get("x-forwarded-for") {
        let Ok(value) = value.to_str() else {
            return true;
        };
        return value
            .split(',')
            .map(str::trim)
            .any(|value| parse_forwarded_ip(value).is_none_or(|ip| !ip.is_loopback()));
    }
    let Some(value) = headers.get("forwarded") else {
        return false;
    };
    let Ok(value) = value.to_str() else {
        return true;
    };
    let mut found = false;
    for field in value.split(',').flat_map(|entry| entry.split(';')) {
        let Some(value) = field.trim().strip_prefix("for=") else {
            continue;
        };
        found = true;
        if parse_forwarded_ip(value).is_none_or(|ip| !ip.is_loopback()) {
            return true;
        }
    }
    !found
}

fn parse_forwarded_ip(value: &str) -> Option<IpAddr> {
    let value = value.trim_matches('"');
    value
        .parse::<IpAddr>()
        .ok()
        .or_else(|| value.parse::<SocketAddr>().ok().map(|addr| addr.ip()))
}

fn loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host == "::1"
        || host
            .parse::<IpAddr>()
            .is_ok_and(|address| address.is_loopback())
}

async fn evm_challenge_inner(
    state: &GatewayState,
    headers: &HeaderMap,
    input: EvmChallengeRequest,
) -> anyhow::Result<EvmChallengeResponse> {
    let link = require_wallet_link_context(state, headers).await?;
    evm_challenge_for_wallet_link(state, headers, input, link).await
}

pub(in crate::api) async fn evm_challenge_for_wallet_link(
    state: &GatewayState,
    headers: &HeaderMap,
    input: EvmChallengeRequest,
    link: WalletLinkContext,
) -> anyhow::Result<EvmChallengeResponse> {
    let WalletLinkContext {
        context, authority, ..
    } = link;
    validate_evm_address(&input.address).map_err(anyhow::Error::msg)?;
    if input.chain_id == 0 {
        anyhow::bail!("chain_id must be non-zero");
    }

    let now = crate::auth::now_ts();
    let request_authority = request_domain(headers)?;
    let scheme = request_scheme(&request_authority);
    let origin = format!("{scheme}://{request_authority}");
    let uri = format!("{origin}{HOME_ROUTE}");
    let resources = vec![
        "elastos://wallet/account/link".to_string(),
        format!("elastos://principal/{}", context.principal_id),
    ];
    let data = wallet_link_provider_data(
        state,
        &authority,
        WalletProviderOperationV2::Challenge {
            domain: origin,
            uri,
            address: input.address,
            chain_id: input.chain_id,
            resources,
        },
    )
    .await?;
    let challenge_id = required_string(&data, "challenge_id")?;
    let message = required_string(&data, "message")?;
    let expires_at = required_u64(&data, "expires_at")?;
    let resources = required_string_array(&data, "resources")?;
    crate::auth::append_audit_event(
        &state.data_dir,
        audit_event(AuditEventInput {
            event_type: "auth.challenge.created",
            principal_id: Some(context.principal_id),
            session_id: Some(context.session_id),
            challenge_id: Some(challenge_id.clone()),
            result: "ok",
            reason: "EVM wallet-link challenge created",
            occurred_at: now,
            ..AuditEventInput::default()
        }),
    )?;
    Ok(EvmChallengeResponse {
        schema: AuthChallengeV1::SCHEMA.to_string(),
        challenge_id,
        message,
        expires_at,
        resources,
    })
}

async fn evm_verify_inner(
    state: &GatewayState,
    headers: &HeaderMap,
    input: EvmVerifyRequest,
) -> anyhow::Result<EvmVerifyResponse> {
    let link = require_wallet_link_context(state, headers).await?;
    evm_verify_for_wallet_link(state, input, link).await
}

pub(in crate::api) async fn evm_verify_for_wallet_link(
    state: &GatewayState,
    input: EvmVerifyRequest,
    link: WalletLinkContext,
) -> anyhow::Result<EvmVerifyResponse> {
    let WalletLinkContext {
        app,
        context,
        authority,
    } = link;
    elastos_wallet_contract::validate_wallet_display_fields(
        &app,
        None,
        input.wallet_peer_name.as_deref(),
    )
    .map_err(|code| anyhow::anyhow!("{code}: invalid wallet display metadata"))?;
    let session_proof_binding_id = context
        .proof_binding_id
        .clone()
        .ok_or_else(|| anyhow::anyhow!("missing proof-bound auth session"))?;
    let parsed =
        elastos_runtime::auth::parse_siwe_message(&input.message).map_err(anyhow::Error::msg)?;
    let challenge_id = parsed
        .resources
        .iter()
        .find_map(|resource| resource.strip_prefix("elastos://auth/challenge/"))
        .ok_or_else(|| anyhow::anyhow!("SIWE proof missing challenge resource"))?
        .to_string();
    let now = crate::auth::now_ts();
    let data = match wallet_link_provider_result(
        state,
        &authority,
        WalletProviderOperationV2::VerifyProof {
            message: input.message.clone(),
            signature: input.signature.clone(),
        },
    )
    .await?
    {
        WalletResultV2::Ok { data } => data,
        WalletResultV2::Error { code, message } if code == "invalid_proof" => {
            let network = network_id_for_eip155_chain_id(parsed.chain_id)
                .ok_or_else(|| anyhow::anyhow!("ERC-1271 verification requires a configured chain-provider network for eip155:{}", parsed.chain_id))?;
            let message_hash = format!(
                "0x{}",
                hex::encode(ethereum_signed_message_hash(input.message.as_bytes()))
            );
            let erc1271_proof = chain_provider_data(
                state,
                json!({
                    "op": "erc1271_is_valid_signature",
                    "network": network,
                    "contract": &parsed.address,
                    "message_hash": message_hash,
                    "signature": &input.signature,
                }),
            )
            .await
            .map_err(|chain_err| {
                anyhow::anyhow!(
                    "Wallet EOA proof failed ({message}); ERC-1271 verification failed ({chain_err})"
                )
            })?;
            let evidence = erc1271_wallet_evidence(network, erc1271_proof)?;
            wallet_link_provider_data(
                state,
                &authority,
                WalletProviderOperationV2::VerifyContractProof {
                    message: input.message.clone(),
                    signature: input.signature.clone(),
                    evidence,
                },
            )
            .await?
        }
        WalletResultV2::Error { code, message } => {
            anyhow::bail!("Wallet proof rejected ({code}): {message}")
        }
    };
    let proof_binding_id = required_string(&data, "proof_binding_id")?;
    let chain_namespace = required_string(&data, "chain_namespace")?;
    let address = required_string(&data, "address")?;
    let proof_type = required_string(&data, "proof_type")?;
    if proof_type != "siwe" && proof_type != "siwe_erc1271" {
        anyhow::bail!("unsupported wallet proof type");
    }
    let chain_id = chain_namespace
        .strip_prefix("eip155:")
        .ok_or_else(|| anyhow::anyhow!("unsupported wallet proof namespace"))?
        .parse::<u64>()?;
    if chain_id != parsed.chain_id || normalize_evm_address(&address) != parsed.address {
        anyhow::bail!("wallet proof response does not match SIWE message");
    }
    let binding = ProofBinding::evm_account(chain_id, &address, now);
    if binding.id() != proof_binding_id {
        anyhow::bail!("wallet proof binding mismatch");
    }
    if !parsed
        .resources
        .iter()
        .any(|resource| resource == &format!("elastos://principal/{}", context.principal_id))
    {
        anyhow::bail!("wallet proof is not bound to this runtime principal");
    }

    let session =
        crate::auth::load_active_session_grant(&state.data_dir, &context.session_id, now)?;
    if session.principal_id != context.principal_id
        || session.proof_binding_id != session_proof_binding_id
        || session.grant_id != context.grant_id
    {
        anyhow::bail!("home launch token authority context mismatch");
    }
    let session_principal =
        crate::auth::load_principal_for_proof_binding(&state.data_dir, &session_proof_binding_id)?;
    crate::auth::ensure_proof_binding_not_revoked(&session_principal)?;
    let principal = crate::auth::upsert_principal_for_binding_as_role(
        &state.data_dir,
        binding,
        context.principal_id.clone(),
        session_principal.role,
        now,
    )?;
    crate::auth::ensure_proof_binding_not_revoked(&principal)?;
    let _ = wallet_connector_id_for_wallet_link(&app)?;
    wallet_link_provider_data(
        state,
        &authority,
        WalletProviderOperationV2::LinkVerifiedAccount {
            proof_binding_id: principal.proof_binding_id.clone(),
            chain_namespace,
            address,
            proof_type: proof_type.clone(),
            label: None,

            provider_id: None,
            wallet_peer_name: input.wallet_peer_name.clone(),
        },
    )
    .await?;
    crate::auth::append_audit_event(
        &state.data_dir,
        audit_event(AuditEventInput {
            event_type: "auth.wallet.linked",
            principal_id: Some(context.principal_id.clone()),
            proof_binding_id: Some(principal.proof_binding_id.clone()),
            session_id: Some(context.session_id.clone()),
            challenge_id: Some(challenge_id),
            result: "ok",
            reason: if proof_type == "siwe_erc1271" {
                "EVM SIWE ERC-1271 proof verified and wallet linked"
            } else {
                "EVM SIWE proof verified and wallet linked"
            },
            occurred_at: now,
            ..AuditEventInput::default()
        }),
    )?;

    let app_token = super::gateway::issue_home_projection_launch_token_with_context(
        &state.data_dir,
        &app,
        &app,
        &super::gateway::HomeLaunchTokenContext {
            principal_id: session.principal_id.clone(),
            session_id: session.session_id.clone(),
            proof_binding_id: Some(session.proof_binding_id.clone()),
            grant_id: session.grant_id.clone(),
        },
    )?;
    Ok(EvmVerifyResponse {
        schema: "elastos.auth.evm.verify/v1".to_string(),
        principal_id: principal.principal_id,
        proof_binding_id: principal.proof_binding_id,
        session_id: session.session_id,
        expires_at: session.expires_at,
        app_token,
    })
}

async fn btc_challenge_inner(
    state: &GatewayState,
    headers: &HeaderMap,
    input: BtcChallengeRequest,
) -> anyhow::Result<BtcChallengeResponse> {
    let link = require_wallet_link_context(state, headers).await?;
    btc_challenge_for_wallet_link(state, headers, input, link).await
}

pub(in crate::api) async fn btc_challenge_for_wallet_link(
    state: &GatewayState,
    headers: &HeaderMap,
    input: BtcChallengeRequest,
    link: WalletLinkContext,
) -> anyhow::Result<BtcChallengeResponse> {
    let WalletLinkContext {
        context, authority, ..
    } = link;
    let now = crate::auth::now_ts();
    let domain = request_domain(headers)?;
    let scheme = request_scheme(&domain);
    let uri = format!("{scheme}://{domain}{HOME_ROUTE}");
    let resources = vec![
        "elastos://wallet/account/link".to_string(),
        format!("elastos://principal/{}", context.principal_id),
    ];
    let data = wallet_link_provider_data(
        state,
        &authority,
        WalletProviderOperationV2::BitcoinChallenge {
            domain,
            uri,
            address: input.address,
            network: PublicNetwork::new(input.network)?,
            resources,
        },
    )
    .await?;
    let challenge_id = required_string(&data, "challenge_id")?;
    let message = required_string(&data, "message")?;
    let expires_at = required_u64(&data, "expires_at")?;
    let network = required_string(&data, "network")?;
    let address = required_string(&data, "address")?;
    let resources = required_string_array(&data, "resources")?;
    let proof_type = required_string(&data, "proof_type")?;
    if proof_type != "bip322_simple" && proof_type != "bitcoin_signed_message" {
        anyhow::bail!("unsupported Bitcoin wallet proof type");
    }
    crate::auth::append_audit_event(
        &state.data_dir,
        audit_event(AuditEventInput {
            event_type: "auth.challenge.created",
            principal_id: Some(context.principal_id),
            session_id: Some(context.session_id),
            challenge_id: Some(challenge_id.clone()),
            result: "ok",
            reason: "Bitcoin BIP-322 wallet-link challenge created",
            occurred_at: now,
            ..AuditEventInput::default()
        }),
    )?;
    Ok(BtcChallengeResponse {
        schema: "elastos.wallet.bitcoin_challenge/v1".to_string(),
        challenge_id,
        message,
        expires_at,
        network,
        address,
        resources,
        proof_type,
    })
}

async fn btc_verify_inner(
    state: &GatewayState,
    headers: &HeaderMap,
    input: BtcVerifyRequest,
) -> anyhow::Result<BtcVerifyResponse> {
    let link = require_wallet_link_context(state, headers).await?;
    btc_verify_for_wallet_link(state, input, link).await
}

pub(in crate::api) async fn btc_verify_for_wallet_link(
    state: &GatewayState,
    input: BtcVerifyRequest,
    link: WalletLinkContext,
) -> anyhow::Result<BtcVerifyResponse> {
    let WalletLinkContext {
        app,
        context,
        authority,
    } = link;
    let session_proof_binding_id = context
        .proof_binding_id
        .clone()
        .ok_or_else(|| anyhow::anyhow!("missing proof-bound auth session"))?;
    let challenge_id = bitcoin_challenge_id_from_message(&input.message)?;
    let now = crate::auth::now_ts();
    let data = wallet_link_provider_data(
        state,
        &authority,
        WalletProviderOperationV2::VerifyBip322Proof {
            message: input.message.clone(),
            signature: input.signature,
            signature_type: input
                .signature_type
                .unwrap_or_else(|| "bip322_simple".to_string()),
            public_key: input.public_key,
        },
    )
    .await?;
    let proof_binding_id = required_string(&data, "proof_binding_id")?;
    let chain_namespace = required_string(&data, "chain_namespace")?;
    let address = required_string(&data, "address")?;
    let proof_type = required_string(&data, "proof_type")?;
    if proof_type != "bip322_simple" && proof_type != "bitcoin_signed_message" {
        anyhow::bail!("unsupported Bitcoin wallet proof type");
    }
    if !chain_namespace.starts_with("bip122:") {
        anyhow::bail!("unsupported Bitcoin wallet proof namespace");
    }
    let subject = format!(
        "{}:{}",
        chain_namespace.trim_start_matches("bip122:"),
        address
    );
    let binding = ProofBinding {
        kind: ProofBindingKind::BtcAddress,
        subject,
        chain_id: None,
        verified_at: now,
        passkey: None,
    };
    if binding.id() != proof_binding_id {
        anyhow::bail!("Bitcoin wallet proof binding mismatch");
    }
    if !bitcoin_message_has_resource(
        &input.message,
        &format!("elastos://principal/{}", context.principal_id),
    ) {
        anyhow::bail!("Bitcoin wallet proof is not bound to this runtime principal");
    }

    let session =
        crate::auth::load_active_session_grant(&state.data_dir, &context.session_id, now)?;
    if session.principal_id != context.principal_id
        || session.proof_binding_id != session_proof_binding_id
        || session.grant_id != context.grant_id
    {
        anyhow::bail!("home launch token authority context mismatch");
    }
    let session_principal =
        crate::auth::load_principal_for_proof_binding(&state.data_dir, &session_proof_binding_id)?;
    crate::auth::ensure_proof_binding_not_revoked(&session_principal)?;
    let principal = crate::auth::upsert_principal_for_binding_as_role(
        &state.data_dir,
        binding,
        context.principal_id.clone(),
        session_principal.role,
        now,
    )?;
    crate::auth::ensure_proof_binding_not_revoked(&principal)?;
    let _ = wallet_connector_id_for_wallet_link(&app)?;
    wallet_link_provider_data(
        state,
        &authority,
        WalletProviderOperationV2::LinkVerifiedAccount {
            proof_binding_id: principal.proof_binding_id.clone(),
            chain_namespace,
            address,
            proof_type,
            label: None,

            provider_id: None,
            wallet_peer_name: None,
        },
    )
    .await?;
    crate::auth::append_audit_event(
        &state.data_dir,
        audit_event(AuditEventInput {
            event_type: "auth.wallet.linked",
            principal_id: Some(context.principal_id.clone()),
            proof_binding_id: Some(principal.proof_binding_id.clone()),
            session_id: Some(context.session_id.clone()),
            challenge_id: Some(challenge_id),
            result: "ok",
            reason: "Bitcoin wallet proof verified and wallet linked",
            occurred_at: now,
            ..AuditEventInput::default()
        }),
    )?;

    let app_token = super::gateway::issue_home_projection_launch_token_with_context(
        &state.data_dir,
        &app,
        &app,
        &super::gateway::HomeLaunchTokenContext {
            principal_id: session.principal_id.clone(),
            session_id: session.session_id.clone(),
            proof_binding_id: Some(session.proof_binding_id.clone()),
            grant_id: session.grant_id.clone(),
        },
    )?;
    Ok(BtcVerifyResponse {
        schema: "elastos.auth.btc.verify/v1".to_string(),
        principal_id: principal.principal_id,
        proof_binding_id: principal.proof_binding_id,
        session_id: session.session_id,
        expires_at: session.expires_at,
        app_token,
    })
}

fn bitcoin_challenge_id_from_message(message: &str) -> anyhow::Result<String> {
    message
        .lines()
        .find_map(|line| {
            line.trim()
                .strip_prefix("- elastos://auth/bitcoin-challenge/")
        })
        .map(str::to_string)
        .ok_or_else(|| anyhow::anyhow!("BIP-322 proof missing challenge resource"))
}

fn bitcoin_message_has_resource(message: &str, resource: &str) -> bool {
    let expected = format!("- {resource}");
    message.lines().any(|line| line.trim() == expected)
}

fn wallet_connector_id_for_wallet_link(app: &str) -> anyhow::Result<&str> {
    if is_wallet_connector_capsule_id(app) {
        return Ok(app);
    }
    anyhow::bail!("wallet linking requires a dedicated wallet connector capsule")
}

async fn chain_provider_data(state: &GatewayState, request: Value) -> anyhow::Result<Value> {
    provider_data(state, "chain", request).await
}

async fn provider_data(
    state: &GatewayState,
    scheme: &str,
    request: Value,
) -> anyhow::Result<Value> {
    let registry = state
        .provider_registry
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("{scheme} provider unavailable"))?;
    let response = registry.send_raw(scheme, &request).await?;
    match response.get("status").and_then(|value| value.as_str()) {
        Some("ok") => Ok(response.get("data").cloned().unwrap_or(Value::Null)),
        Some("error") => {
            let message = response
                .get("message")
                .and_then(|value| value.as_str())
                .unwrap_or("provider returned an error");
            anyhow::bail!("{message}");
        }
        _ => anyhow::bail!("{scheme} provider returned malformed response"),
    }
}

fn network_id_for_eip155_chain_id(chain_id: u64) -> Option<&'static str> {
    match chain_id {
        20 => Some("esc-mainnet"),
        8453 => Some("base-mainnet"),
        _ => None,
    }
}

fn erc1271_wallet_evidence(
    expected_network: &str,
    mut data: Value,
) -> anyhow::Result<Erc1271ProofEvidenceV1> {
    if data
        .get("network")
        .and_then(|network| network.get("id"))
        .and_then(Value::as_str)
        != Some(expected_network)
    {
        anyhow::bail!("ERC-1271 proof network mismatch");
    }
    data["network"] = Value::String(expected_network.to_string());
    serde_json::from_value(data)
        .map_err(|err| anyhow::anyhow!("invalid ERC-1271 proof evidence: {err}"))
}

fn required_string(data: &Value, field: &str) -> anyhow::Result<String> {
    data.get(field)
        .and_then(|value| value.as_str())
        .map(ToString::to_string)
        .ok_or_else(|| anyhow::anyhow!("wallet provider response missing {field}"))
}

fn required_u64(data: &Value, field: &str) -> anyhow::Result<u64> {
    data.get(field)
        .and_then(|value| value.as_u64())
        .ok_or_else(|| anyhow::anyhow!("wallet provider response missing {field}"))
}

fn required_string_array(data: &Value, field: &str) -> anyhow::Result<Vec<String>> {
    let values = data
        .get(field)
        .and_then(|value| value.as_array())
        .ok_or_else(|| anyhow::anyhow!("wallet provider response missing {field}"))?;
    values
        .iter()
        .map(|value| {
            value
                .as_str()
                .map(ToString::to_string)
                .ok_or_else(|| anyhow::anyhow!("wallet provider response has invalid {field}"))
        })
        .collect()
}

#[cfg(test)]
fn issue_passkey_session_grant(
    state: &GatewayState,
    user_id: &str,
    credential: &StoredCredential,
    origin: &str,
    user_verified: bool,
    reason: &str,
) -> anyhow::Result<PasskeyVerifyResponse> {
    issue_named_passkey_session_grant(
        state,
        user_id,
        credential,
        origin,
        user_verified,
        reason,
        None,
    )
}

fn issue_named_passkey_session_grant(
    state: &GatewayState,
    _user_id: &str,
    credential: &StoredCredential,
    origin: &str,
    user_verified: bool,
    reason: &str,
    display_name: Option<&str>,
) -> anyhow::Result<PasskeyVerifyResponse> {
    let grant = crate::auth::grant_passkey_session(
        &state.data_dir,
        crate::auth::PasskeySessionRequest {
            credential,
            origin,
            user_verified,
            reason,
            display_name,
            purpose: crate::auth::PasskeySessionPurpose::SignIn,
            profile_display_name: None,
        },
    )?;
    passkey_response_for_grant(state, grant)
}

fn passkey_response_for_grant(
    state: &GatewayState,
    grant: AuthSessionGrantV1,
) -> anyhow::Result<PasskeyVerifyResponse> {
    let principal =
        crate::auth::load_principal_for_proof_binding(&state.data_dir, &grant.proof_binding_id)?;
    if let Some(name) = crate::auth::confirmed_initial_profile_name(&state.data_dir, &grant)? {
        initialize_local_profile(state, &principal, &grant.session_id, &name)?;
    }
    let home_token =
        issue_home_launch_token_for_auth_grant(&state.data_dir, HOME_CAPSULE_ID, &grant)?;
    let system_token = issue_home_launch_token_for_auth_grant(
        &state.data_dir,
        super::gateway::SYSTEM_CAPSULE_ID,
        &grant,
    )?;
    let profile_readiness = super::gateway::profile_readiness_for_principal(
        &state.data_dir,
        &principal.principal_id,
        &principal.localhost_root,
    )
    .readiness;
    Ok(PasskeyVerifyResponse {
        schema: "elastos.auth.passkey.verify/v2".to_string(),
        principal_id: principal.principal_id,
        proof_binding_id: principal.proof_binding_id,
        session_id: grant.session_id,
        expires_at: grant.expires_at,
        home_token,
        system_token,
        profile_readiness,
    })
}

fn passkey_proof_binding_id(credential: &StoredCredential) -> String {
    ProofBinding::passkey_webauthn(PasskeyWebAuthnBinding {
        credential_id: credential.credential_id.clone(),
        public_key: credential.public_key.clone(),
        sign_count: credential.sign_count,
        user_verified: true,
        origin: String::new(),
        rp_id: credential.rp_id.clone(),
        created_at: 0,
        last_used_at: 0,
        revoked_at: None,
    })
    .id()
}

fn passkey_verified_response(headers: &HeaderMap, response: PasskeyVerifyResponse) -> Response {
    let secure = super::gateway::request_uses_tls(headers);
    let cookie = home_session_cookie_header_for_token(headers, &response.home_token, secure);
    let mut http_response = Json(response).into_response();
    if let Ok(cookie) = cookie {
        http_response.headers_mut().append(SET_COOKIE, cookie);
    }
    http_response
}

pub(in crate::api) fn auth_error_response(err: anyhow::Error) -> Response {
    if err.is::<RecoveryProfileRequired>() {
        return (StatusCode::UNPROCESSABLE_ENTITY, err.to_string()).into_response();
    }
    if err.is::<elastos_common::NotEnoughFreeSpace>() {
        return (StatusCode::INSUFFICIENT_STORAGE, err.to_string()).into_response();
    }
    if let Some(capacity) = err.downcast_ref::<crate::auth::GuestRegistrationCapacityExceeded>() {
        let mut response = (StatusCode::TOO_MANY_REQUESTS, capacity.to_string()).into_response();
        if let Some(seconds) = capacity.retry_after_secs {
            response.headers_mut().insert(
                "retry-after",
                seconds.to_string().parse().expect("numeric retry time"),
            );
        }
        return response;
    }
    if err.is::<elastos_identity::webauthn::CeremonyCapacityExceeded>() {
        return (
            StatusCode::TOO_MANY_REQUESTS,
            [("retry-after", "60")],
            "Passkey sign-in is busy. Try again shortly.",
        )
            .into_response();
    }
    if err.is::<RecoveryKitPreparationRefused>()
        || err.is::<crate::auth::LastAdminPasskeyRemovalDenied>()
        || err.is::<crate::auth::LastAccountMethodRemovalDenied>()
    {
        return (StatusCode::CONFLICT, err.to_string()).into_response();
    }
    let text = err.to_string();
    let status = if err.is::<PasskeyRegistrationDenied>()
        || err.is::<crate::auth::OwnerEnrollmentDenied>()
        || err.is::<WalletConnectorBridgeRequired>()
        || text.contains("missing")
        || text.contains("invalid")
        || text.contains("expired")
        || text.contains("mismatch")
        || text.contains("does not match")
        || text.contains("not authorized")
        || text.contains("unsupported")
        || text.contains("unavailable")
        || text.contains("not configured")
        || text.contains("consumed")
        || text.contains("already been used")
        || text.contains("disabled")
        || text.contains("not found")
        || text.contains("not active")
        || text.contains("not a passkey")
        || text.contains("not bound")
        || text.contains("required")
        || text.contains("conflicting")
    {
        StatusCode::FORBIDDEN
    } else {
        StatusCode::INTERNAL_SERVER_ERROR
    };
    (status, text).into_response()
}

#[derive(Debug, Default)]
struct AuditEventInput<'a> {
    event_type: &'a str,
    principal_id: Option<String>,
    proof_binding_id: Option<String>,
    session_id: Option<String>,
    challenge_id: Option<String>,
    capsule_id: Option<String>,
    result: &'a str,
    reason: &'a str,
    occurred_at: u64,
}

fn audit_event(input: AuditEventInput<'_>) -> RuntimeAuditEventV1 {
    RuntimeAuditEventV1 {
        schema: RuntimeAuditEventV1::SCHEMA.to_string(),
        event_id: format!("audit:{}", random_hex(16)),
        event_type: input.event_type.to_string(),
        principal_id: input.principal_id,
        proof_binding_id: input.proof_binding_id,
        session_id: input.session_id,
        challenge_id: input.challenge_id,
        capsule_id: input.capsule_id,
        result: input.result.to_string(),
        reason: input.reason.to_string(),
        occurred_at: input.occurred_at,
        signer_did: None,
        signature: None,
    }
}

fn request_domain(headers: &HeaderMap) -> anyhow::Result<String> {
    let value = headers
        .get("host")
        .and_then(|value| value.to_str().ok())
        .map(clean_host_header)
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| "localhost".to_string());
    clean_domain(value)
}

fn clean_host_header(value: &str) -> String {
    value
        .trim()
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/')
        .to_string()
}

fn clean_domain(value: String) -> anyhow::Result<String> {
    let value = clean_host_header(&value);
    if value.is_empty()
        || value.contains('/')
        || value.contains('@')
        || value
            .chars()
            .any(|ch| ch.is_ascii_control() || ch.is_ascii_whitespace())
    {
        anyhow::bail!("invalid SIWE domain");
    }
    Ok(value)
}

fn request_scheme(domain: &str) -> &'static str {
    if is_local_authority(domain) {
        "http"
    } else {
        "https"
    }
}

fn is_local_authority(domain: &str) -> bool {
    let host = domain
        .strip_prefix('[')
        .and_then(|value| value.split_once(']').map(|(host, _)| host))
        .unwrap_or_else(|| domain.split(':').next().unwrap_or(domain))
        .to_ascii_lowercase();
    host == "localhost" || host == "::1" || host.starts_with("127.")
}

fn random_hex(bytes_len: usize) -> String {
    let mut bytes = vec![0u8; bytes_len];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;
    #[cfg(unix)]
    use elastos_protected_content_contracts::{CanonicalContract, CreatorRecoveryWrapV1, Digest32};
    #[cfg(unix)]
    use elastos_protected_content_runtime::{RuntimeMintDraft, RuntimeMintJournal};
    use elastos_runtime::provider::{Provider, ProviderError, ResourceRequest, ResourceResponse};
    #[cfg(unix)]
    use elastos_wallet_contract::{
        WalletProviderRequestV2, WalletProviderResponseV2, WALLET_BUS_OPERATION,
    };
    use std::sync::Arc;

    #[cfg(unix)]
    struct EmptyRecoveryWalletProvider;

    #[cfg(unix)]
    #[async_trait::async_trait]
    impl Provider for EmptyRecoveryWalletProvider {
        async fn handle(
            &self,
            _request: ResourceRequest,
        ) -> Result<ResourceResponse, ProviderError> {
            Err(ProviderError::Provider(
                "test Wallet provider only supports raw requests".into(),
            ))
        }

        fn schemes(&self) -> Vec<&'static str> {
            vec!["wallet"]
        }

        fn name(&self) -> &'static str {
            "empty-recovery-wallet-provider"
        }

        async fn send_raw(
            &self,
            request: &serde_json::Value,
        ) -> Result<serde_json::Value, ProviderError> {
            if request.get("op").and_then(Value::as_str) != Some(WALLET_BUS_OPERATION) {
                return Err(ProviderError::Provider(
                    "expected a Wallet Bus recovery request".into(),
                ));
            }
            let request = request
                .get("request")
                .ok_or_else(|| ProviderError::Provider("missing Wallet Bus request".into()))?;
            let request = WalletProviderRequestV2::decode_at(
                &serde_json::to_vec(request)
                    .map_err(|error| ProviderError::Provider(error.to_string()))?,
                crate::auth::now_ts(),
            )
            .map_err(|error| ProviderError::Provider(error.to_string()))?;
            let data = match &request.operation {
                WalletProviderOperationV2::ExportManagedRecoverySet {} => json!({
                    "schema": "elastos.wallet.managed-recovery-set/v1",
                    "keys": [],
                }),
                WalletProviderOperationV2::ImportManagedRecoverySet { recovery_set }
                    if recovery_set.keys.is_empty() =>
                {
                    json!({
                        "imported": true,
                        "account_count": 0,
                        "accounts": [],
                    })
                }
                _ => {
                    return Err(ProviderError::Provider(
                        "expected empty managed recovery-set operation".into(),
                    ))
                }
            };
            Ok(json!({
                "status": "ok",
                "data": WalletProviderResponseV2::for_request(
                    &request,
                    WalletResultV2::Ok { data },
                ),
            }))
        }
    }

    #[cfg(unix)]
    fn seed_creator_recovery_sidecar_for_export(
        data_dir: &std::path::Path,
        principal_id: &str,
        localhost_root: &str,
    ) -> (Digest32, CreatorRecoveryWrapV1) {
        use std::os::unix::fs::PermissionsExt as _;

        let protection = crate::auth::store_test_principal_root_protection(data_dir, principal_id);
        let kit = crate::auth::recovery_kit_from_archive(
            data_dir,
            protection.protectors[0].archive.as_ref().unwrap(),
        )
        .unwrap();
        assert_eq!(kit.localhost_root, localhost_root);
        let data_key = zeroize::Zeroizing::new(crate::auth::recovery_kit_data_key(&kit).unwrap());
        let recovery_public_key =
            elastos_protected_content_custody::derive_creator_recovery_public_key(
                &data_key,
                principal_id,
                localhost_root,
            )
            .unwrap();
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
            &recovery_public_key,
        )
        .unwrap();
        let template =
            crate::protected_content_runtime::tests::mint_draft_for_composition_journal_test();
        let draft = RuntimeMintDraft::new_from_identity(
            template.content_identity().clone(),
            template.content_access_id(),
            template.key_envelope().clone(),
            template.policy().clone(),
            commitment,
            template.threshold(),
            template.nodes().to_vec(),
        )
        .unwrap();
        let mint_id = draft.mint_id();
        RuntimeMintJournal::new(data_dir.join("protected-content/runtime-mint"))
            .persist_bound(&draft)
            .unwrap();

        let sidecar_root = data_dir.join("protected-content/creator-recovery-wraps");
        std::fs::create_dir_all(&sidecar_root).unwrap();
        std::fs::set_permissions(&sidecar_root, std::fs::Permissions::from_mode(0o700)).unwrap();
        let sidecar = sidecar_root.join(format!("{}.bin", hex::encode(mint_id.as_bytes())));
        std::fs::write(&sidecar, wrap.canonical_bytes().unwrap()).unwrap();
        std::fs::set_permissions(&sidecar, std::fs::Permissions::from_mode(0o600)).unwrap();
        (mint_id, wrap)
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn full_recovery_export_handler_includes_encrypted_creator_recovery_wrap() {
        let temp = tempfile::tempdir().unwrap();
        let owner = passkey_add_account(
            temp.path(),
            "creator-recovery-export",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let (mint_id, expected_wrap) = seed_creator_recovery_sidecar_for_export(
            temp.path(),
            &owner.principal_id,
            &owner.localhost_root,
        );
        let registry = Arc::new(elastos_runtime::provider::ProviderRegistry::new());
        registry
            .register_sub_provider("wallet", Arc::new(EmptyRecoveryWalletProvider))
            .await
            .unwrap();
        let mut state = test_gateway_state(temp.path());
        state.provider_registry = Some(registry);
        let intent = json!({
            "principal_id": owner.principal_id.clone(),
            "localhost_root": owner.localhost_root.clone(),
            "label": "Creator recovery export",
            "download_password": null,
        });
        let step_up_token = super::super::gateway::issue_passkey_step_up_token_for_test(
            temp.path(),
            &owner.system_token,
            super::super::gateway::SYSTEM_CAPSULE_ID,
            "auth.full-recovery-bundle.export",
            &intent,
        )
        .unwrap();
        let bundle = full_recovery_bundle_export_inner(
            &state,
            &home_token_headers(&owner.system_token),
            FullRecoveryBundleExportRequest {
                profile_display_name: None,
                schema: FULL_RECOVERY_BUNDLE_EXPORT_REQUEST_SCHEMA.to_string(),
                principal_id: owner.principal_id,
                localhost_root: owner.localhost_root,
                label: Some("Creator recovery export".to_string()),
                step_up_token,
                download_password: None,
                save_to_home: false,
            },
        )
        .await
        .unwrap();

        let entries = bundle["creator_recovery_wraps"].as_array().unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(bundle["included"]["creator_recovery_wrap_count"], 1);
        let entry = entries[0].as_object().unwrap();
        assert_eq!(entry.len(), 2);
        assert_eq!(entry["mint_id"], hex::encode(mint_id.as_bytes()));
        let canonical = URL_SAFE_NO_PAD
            .decode(entry["canonical_creator_recovery_wrap"].as_str().unwrap())
            .unwrap();
        assert_eq!(canonical, expected_wrap.canonical_bytes().unwrap());
        let exported_wrap = CreatorRecoveryWrapV1::from_canonical_bytes(&canonical).unwrap();
        assert_eq!(exported_wrap, expected_wrap);
        let recorded = RuntimeMintJournal::new(temp.path().join("protected-content/runtime-mint"))
            .load(mint_id)
            .unwrap();
        assert_eq!(
            exported_wrap.envelope_commitment(),
            recorded.draft().content_key_commitment()
        );
        assert!(!exported_wrap.encrypted_backup_cek().is_empty());
        let serialized = serde_json::to_string(&bundle).unwrap();
        for plaintext_marker in [
            "ContentEncryptionKeyV1",
            "content_encryption_key",
            "content_key_bytes",
            "plaintext_cek",
        ] {
            assert!(!serialized.contains(plaintext_marker));
            assert!(!canonical
                .windows(plaintext_marker.len())
                .any(|window| window == plaintext_marker.as_bytes()));
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn full_recovery_import_conflict_preserves_authority_and_reexport_round_trips() {
        use std::os::unix::fs::PermissionsExt as _;

        let source = tempfile::tempdir().unwrap();
        let owner = passkey_add_account(
            source.path(),
            "creator-recovery-round-trip-source",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let (mint_id, expected_wrap) = seed_creator_recovery_sidecar_for_export(
            source.path(),
            &owner.principal_id,
            &owner.localhost_root,
        );
        let source_registry = Arc::new(elastos_runtime::provider::ProviderRegistry::new());
        source_registry
            .register_sub_provider("wallet", Arc::new(EmptyRecoveryWalletProvider))
            .await
            .unwrap();
        let mut source_state = test_gateway_state(source.path());
        source_state.provider_registry = Some(source_registry);
        let export_intent = json!({
            "principal_id": owner.principal_id.clone(),
            "localhost_root": owner.localhost_root.clone(),
            "label": "Creator recovery round trip",
            "download_password": null,
        });
        let export_step_up = super::super::gateway::issue_passkey_step_up_token_for_test(
            source.path(),
            &owner.system_token,
            super::super::gateway::SYSTEM_CAPSULE_ID,
            "auth.full-recovery-bundle.export",
            &export_intent,
        )
        .unwrap();
        let bundle = full_recovery_bundle_export_inner(
            &source_state,
            &home_token_headers(&owner.system_token),
            FullRecoveryBundleExportRequest {
                profile_display_name: None,
                schema: FULL_RECOVERY_BUNDLE_EXPORT_REQUEST_SCHEMA.to_string(),
                principal_id: owner.principal_id.clone(),
                localhost_root: owner.localhost_root.clone(),
                label: Some("Creator recovery round trip".to_string()),
                step_up_token: export_step_up,
                download_password: None,
                save_to_home: false,
            },
        )
        .await
        .unwrap();

        // The same-account import must reject a conflict before recording a
        // successful import or replacing this Home's existing protector.
        let current_wrap = source
            .path()
            .join("protected-content/creator-recovery-wraps")
            .join(format!("{}.bin", hex::encode(mint_id.as_bytes())));
        let prior_wrap = std::fs::read(&current_wrap).unwrap();
        crate::protected_content_runtime::write_owner_only_bytes(
            &current_wrap,
            b"conflicting wrap",
        )
        .unwrap();
        let old_protection = || {
            serde_json::to_value(
                crate::auth::load_principal_root_protection(
                    source.path(),
                    &owner.principal_id,
                    &owner.localhost_root,
                )
                .unwrap(),
            )
            .unwrap()
        };
        let success_count = || {
            crate::auth::load_auth_state(source.path())
                .unwrap()
                .audit
                .iter()
                .filter(|event| event.event_type == "auth.recovery_kit.imported")
                .count()
        };
        let protection_before = old_protection();
        let events_before = success_count();
        let current_request = FullRecoveryBundleImportRequest {
            require_profile: false,
            schema: FULL_RECOVERY_BUNDLE_IMPORT_REQUEST_SCHEMA.to_string(),
            principal_id: owner.principal_id.clone(),
            localhost_root: owner.localhost_root.clone(),
            bundle: Some(bundle.clone()),
            package: None,
            password: None,
            reassign_to_current_principal: false,
            did_recovery_proof: None,
        };
        let current_body = full_recovery_import_body(&current_request);
        let current_step_up = super::super::gateway::issue_passkey_step_up_token_for_test(
            source.path(),
            &owner.system_token,
            super::super::gateway::SYSTEM_CAPSULE_ID,
            "auth.full-recovery-bundle.import",
            &full_recovery_bundle_import_intent(&current_body),
        )
        .unwrap();
        let mut current_headers = full_recovery_import_headers(&owner.system_token);
        current_headers.insert("x-elastos-step-up-token", current_step_up.parse().unwrap());
        let refused = full_recovery_bundle_import(
            State(source_state.clone()),
            current_headers,
            axum::body::Bytes::from(current_body),
        )
        .await;
        assert_ne!(refused.status(), StatusCode::OK);
        let refusal = axum::body::to_bytes(refused.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(
            String::from_utf8_lossy(&refusal)
                .contains("creator recovery wrap conflicts with an existing mint"),
            "{}",
            String::from_utf8_lossy(&refusal)
        );
        assert_eq!(old_protection(), protection_before);
        assert_eq!(success_count(), events_before);
        assert_eq!(std::fs::read(&current_wrap).unwrap(), b"conflicting wrap");
        crate::protected_content_runtime::write_owner_only_bytes(&current_wrap, &prior_wrap)
            .unwrap();

        let destination = tempfile::tempdir().unwrap();
        let admin = passkey_add_account(
            destination.path(),
            "creator-recovery-round-trip-destination",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let destination_registry = Arc::new(elastos_runtime::provider::ProviderRegistry::new());
        destination_registry
            .register_sub_provider("wallet", Arc::new(EmptyRecoveryWalletProvider))
            .await
            .unwrap();
        let mut destination_state = test_gateway_state(destination.path());
        destination_state.provider_registry = Some(destination_registry);
        let original_context = super::super::gateway::require_home_launch_token_context(
            destination.path(),
            &home_token_headers(&admin.system_token),
            super::super::gateway::SYSTEM_CAPSULE_ID,
        )
        .unwrap();
        let original_proof_binding_id = original_context.proof_binding_id.clone().unwrap();
        let original_principal = crate::auth::load_principal_for_proof_binding(
            destination.path(),
            &original_proof_binding_id,
        )
        .unwrap();
        let root = destination
            .path()
            .join("protected-content/creator-recovery-wraps");
        let path = root.join(format!("{}.bin", hex::encode(mint_id.as_bytes())));
        crate::protected_content_runtime::write_owner_only_bytes(
            &path,
            b"conflicting creator recovery sidecar",
        )
        .unwrap();
        let request = FullRecoveryBundleImportRequest {
            require_profile: false,
            schema: FULL_RECOVERY_BUNDLE_IMPORT_REQUEST_SCHEMA.to_string(),
            principal_id: admin.principal_id.clone(),
            localhost_root: admin.localhost_root.clone(),
            bundle: Some(bundle),
            package: None,
            password: None,
            reassign_to_current_principal: true,
            did_recovery_proof: None,
        };
        let body = full_recovery_import_body(&request);
        let intent = full_recovery_bundle_import_intent(&body);
        let first_step_up = super::super::gateway::issue_passkey_step_up_token_for_test(
            destination.path(),
            &admin.system_token,
            super::super::gateway::SYSTEM_CAPSULE_ID,
            "auth.full-recovery-bundle.import",
            &intent,
        )
        .unwrap();
        let mut first_headers = full_recovery_import_headers(&admin.system_token);
        first_headers.insert("x-elastos-step-up-token", first_step_up.parse().unwrap());
        let first_response = full_recovery_bundle_import(
            State(destination_state.clone()),
            first_headers,
            axum::body::Bytes::from(body.clone()),
        )
        .await;
        let first_status = first_response.status();
        let first_body = axum::body::to_bytes(first_response.into_body(), 1 << 20)
            .await
            .unwrap();
        assert_ne!(first_status, StatusCode::OK);
        assert!(
            String::from_utf8_lossy(&first_body)
                .contains("creator recovery wrap conflicts with an existing mint"),
            "{}",
            String::from_utf8_lossy(&first_body),
        );
        assert_eq!(
            std::fs::read(&path).unwrap(),
            b"conflicting creator recovery sidecar"
        );
        assert_eq!(
            serde_json::to_value(
                crate::auth::load_principal_for_proof_binding(
                    destination.path(),
                    &original_proof_binding_id,
                )
                .unwrap()
            )
            .unwrap(),
            serde_json::to_value(&original_principal).unwrap()
        );
        assert!(crate::auth::is_auth_session_active(
            destination.path(),
            &original_context.session_id,
            crate::auth::now_ts(),
        )
        .unwrap());
        super::super::gateway::require_home_launch_token_context(
            destination.path(),
            &home_token_headers(&admin.system_token),
            super::super::gateway::SYSTEM_CAPSULE_ID,
        )
        .expect("the destination System grant must survive a sidecar conflict");
        assert!(!crate::auth::load_auth_state(destination.path())
            .unwrap()
            .audit
            .iter()
            .any(|event| {
                event.event_type == "auth.recovery_kit.reassigned" && event.result == "ok"
            }));

        std::fs::remove_file(&path).unwrap();
        let retry_step_up = super::super::gateway::issue_passkey_step_up_token_for_test(
            destination.path(),
            &admin.system_token,
            super::super::gateway::SYSTEM_CAPSULE_ID,
            "auth.full-recovery-bundle.import",
            &intent,
        )
        .unwrap();
        let mut retry_headers = full_recovery_import_headers(&admin.system_token);
        retry_headers.insert("x-elastos-step-up-token", retry_step_up.parse().unwrap());
        crate::auth::inject_recovery_reassignment_test_fault(
            destination.path(),
            crate::auth::RecoveryReassignmentTestFault::PostCommitOutcomeSign,
        );
        let response = full_recovery_bundle_import(
            State(destination_state.clone()),
            retry_headers,
            axum::body::Bytes::from(body),
        )
        .await;
        let status = response.status();
        let response_body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        assert_eq!(
            status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&response_body)
        );
        let response_value = serde_json::from_slice::<Value>(&response_body).unwrap();
        assert_eq!(response_value["status"], "reassigned");
        assert_eq!(
            response_value["runtime_audit"]["status"],
            RUNTIME_AUDIT_INCOMPLETE
        );
        assert_eq!(
            response_value["runtime_audit"]["reason_code"],
            RUNTIME_AUDIT_REASON_UNAVAILABLE
        );
        assert!(!crate::auth::is_auth_session_active(
            destination.path(),
            &original_context.session_id,
            crate::auth::now_ts(),
        )
        .unwrap());

        assert_eq!(
            crate::protected_content_runtime::load_creator_recovery_wrap(
                destination.path(),
                mint_id,
            )
            .unwrap(),
            Some(expected_wrap.clone())
        );
        assert_eq!(
            std::fs::metadata(root).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o600
        );

        assert!(matches!(
            RuntimeMintJournal::new(destination.path().join("protected-content/runtime-mint"))
                .load(mint_id),
            Err(elastos_protected_content_runtime::RuntimeMintJournalError::NotFound)
        ));
        let recovered_principal_id = response_value["principal_id"].as_str().unwrap();
        let recovered_localhost_root = response_value["localhost_root"].as_str().unwrap();
        let recovered_home_token = response_value["home_token"].as_str().unwrap();
        let recovered_system_token = response_value["system_token"].as_str().unwrap();
        super::super::gateway::require_home_launch_token_context(
            destination.path(),
            &home_token_headers(recovered_home_token),
            HOME_CAPSULE_ID,
        )
        .expect("post-commit audit signing failure must preserve the replacement Home grant");
        super::super::gateway::require_home_launch_token_context(
            destination.path(),
            &home_token_headers(recovered_system_token),
            super::super::gateway::SYSTEM_CAPSULE_ID,
        )
        .expect("post-commit audit signing failure must preserve the replacement System grant");
        let reexport_intent = json!({
            "principal_id": recovered_principal_id,
            "localhost_root": recovered_localhost_root,
            "label": "Creator recovery second generation",
            "download_password": null,
        });
        let reexport_step_up = super::super::gateway::issue_passkey_step_up_token_for_test(
            destination.path(),
            recovered_system_token,
            super::super::gateway::SYSTEM_CAPSULE_ID,
            "auth.full-recovery-bundle.export",
            &reexport_intent,
        )
        .unwrap();
        let second_generation_bundle = full_recovery_bundle_export_inner(
            &destination_state,
            &home_token_headers(recovered_system_token),
            FullRecoveryBundleExportRequest {
                profile_display_name: None,
                schema: FULL_RECOVERY_BUNDLE_EXPORT_REQUEST_SCHEMA.to_string(),
                principal_id: recovered_principal_id.to_string(),
                localhost_root: recovered_localhost_root.to_string(),
                label: Some("Creator recovery second generation".to_string()),
                step_up_token: reexport_step_up,
                download_password: None,
                save_to_home: false,
            },
        )
        .await
        .unwrap();
        let reexported = second_generation_bundle["creator_recovery_wraps"]
            .as_array()
            .unwrap();
        assert_eq!(reexported.len(), 1);
        assert_eq!(reexported[0]["mint_id"], hex::encode(mint_id.as_bytes()));
        assert_eq!(
            URL_SAFE_NO_PAD
                .decode(
                    reexported[0]["canonical_creator_recovery_wrap"]
                        .as_str()
                        .unwrap(),
                )
                .unwrap(),
            expected_wrap.canonical_bytes().unwrap()
        );

        let fresh_destination = tempfile::tempdir().unwrap();
        let fresh_admin = passkey_add_account(
            fresh_destination.path(),
            "creator-recovery-second-generation-destination",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let fresh_registry = Arc::new(elastos_runtime::provider::ProviderRegistry::new());
        fresh_registry
            .register_sub_provider("wallet", Arc::new(EmptyRecoveryWalletProvider))
            .await
            .unwrap();
        let mut fresh_state = test_gateway_state(fresh_destination.path());
        fresh_state.provider_registry = Some(fresh_registry);
        let fresh_request = FullRecoveryBundleImportRequest {
            require_profile: false,
            schema: FULL_RECOVERY_BUNDLE_IMPORT_REQUEST_SCHEMA.to_string(),
            principal_id: fresh_admin.principal_id.clone(),
            localhost_root: fresh_admin.localhost_root.clone(),
            bundle: Some(second_generation_bundle),
            package: None,
            password: None,
            reassign_to_current_principal: true,
            did_recovery_proof: None,
        };
        let fresh_body = full_recovery_import_body(&fresh_request);
        let fresh_intent = full_recovery_bundle_import_intent(&fresh_body);
        let fresh_step_up = super::super::gateway::issue_passkey_step_up_token_for_test(
            fresh_destination.path(),
            &fresh_admin.system_token,
            super::super::gateway::SYSTEM_CAPSULE_ID,
            "auth.full-recovery-bundle.import",
            &fresh_intent,
        )
        .unwrap();
        let mut fresh_headers = full_recovery_import_headers(&fresh_admin.system_token);
        fresh_headers.insert("x-elastos-step-up-token", fresh_step_up.parse().unwrap());
        let fresh_response = full_recovery_bundle_import(
            State(fresh_state),
            fresh_headers,
            axum::body::Bytes::from(fresh_body),
        )
        .await;
        let fresh_status = fresh_response.status();
        let fresh_response_body = axum::body::to_bytes(fresh_response.into_body(), 1 << 20)
            .await
            .unwrap();
        assert_eq!(
            fresh_status,
            StatusCode::OK,
            "{}",
            String::from_utf8_lossy(&fresh_response_body)
        );
        assert_eq!(
            crate::protected_content_runtime::load_creator_recovery_wrap(
                fresh_destination.path(),
                mint_id,
            )
            .unwrap(),
            Some(expected_wrap)
        );
    }

    #[cfg(unix)]
    #[test]
    fn creator_recovery_wrap_import_is_optional_and_rejects_bad_entries_before_write() {
        let source = tempfile::tempdir().unwrap();
        let principal_id = "person:creator-recovery-import-validation";
        let localhost_root = crate::auth::principal_localhost_root(principal_id);
        let (mint_id, expected_wrap) =
            seed_creator_recovery_sidecar_for_export(source.path(), principal_id, &localhost_root);
        let protection = crate::auth::load_principal_root_protection(
            source.path(),
            principal_id,
            &localhost_root,
        )
        .unwrap()
        .unwrap();
        let kit = crate::auth::recovery_kit_from_archive(
            source.path(),
            protection.protectors[0].archive.as_ref().unwrap(),
        )
        .unwrap();
        let canonical = expected_wrap.canonical_bytes().unwrap();
        let valid_entry = json!({
            "mint_id": hex::encode(mint_id.as_bytes()),
            "canonical_creator_recovery_wrap": URL_SAFE_NO_PAD.encode(canonical),
        });

        for bundle in [
            json!({"schema": FULL_RECOVERY_BUNDLE_SCHEMA}),
            json!({
                "schema": FULL_RECOVERY_BUNDLE_SCHEMA,
                "creator_recovery_wraps": [],
            }),
        ] {
            let destination = tempfile::tempdir().unwrap();
            let prepared =
                crate::protected_content_runtime::prepare_creator_recovery_wraps_from_bundle(
                    &bundle, &kit,
                )
                .unwrap();
            crate::protected_content_runtime::restore_prepared_creator_recovery_wraps(
                destination.path(),
                prepared,
            )
            .unwrap();
            assert!(!destination
                .path()
                .join("protected-content/creator-recovery-wraps")
                .exists());
        }

        let destination = tempfile::tempdir().unwrap();
        for bad_entry in [
            json!({
                "mint_id": "../creator-recovery-wraps/escape.bin",
                "canonical_creator_recovery_wrap": valid_entry["canonical_creator_recovery_wrap"],
            }),
            json!({
                "mint_id": valid_entry["mint_id"],
                "canonical_creator_recovery_wrap": "A".repeat(32 * 1024),
            }),
            json!({
                "mint_id": valid_entry["mint_id"],
                "canonical_creator_recovery_wrap": "not-base64!",
            }),
        ] {
            let bundle = json!({"creator_recovery_wraps": [bad_entry]});
            assert!(
                crate::protected_content_runtime::prepare_creator_recovery_wraps_from_bundle(
                    &bundle, &kit,
                )
                .is_err()
            );
            assert!(!destination
                .path()
                .join("protected-content/creator-recovery-wraps")
                .exists());
        }
    }

    fn full_recovery_import_authorization_request(
        account: &PasskeyAddAccount,
        reassign_to_current_principal: bool,
    ) -> FullRecoveryBundleImportRequest {
        FullRecoveryBundleImportRequest {
            require_profile: false,
            schema: FULL_RECOVERY_BUNDLE_IMPORT_REQUEST_SCHEMA.to_string(),
            principal_id: account.principal_id.clone(),
            localhost_root: account.localhost_root.clone(),
            bundle: Some(json!({"schema": "unsupported-test-bundle"})),
            package: None,
            password: None,
            reassign_to_current_principal,
            did_recovery_proof: None,
        }
    }

    fn full_recovery_import_body(request: &FullRecoveryBundleImportRequest) -> Vec<u8> {
        serde_json::to_vec(request).unwrap()
    }

    fn full_recovery_import_headers(home_token: &str) -> HeaderMap {
        let mut headers = home_token_headers(home_token);
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        headers
    }

    #[test]
    fn full_recovery_import_intent_binds_exact_wire_bytes() {
        let original = br#"{"schema":"elastos.full-recovery-bundle.import.request/v1","principal_id":"person:owner","localhost_root":"localhost://owner","bundle":{"schema":"elastos.full-recovery-bundle/v1","bundle_id":"fixture","amount":100},"package":null,"password":null,"reassign_to_current_principal":false,"did_recovery_proof":null}"#;
        let reordered = br#"{"principal_id":"person:owner","schema":"elastos.full-recovery-bundle.import.request/v1","localhost_root":"localhost://owner","bundle":{"amount":100,"bundle_id":"fixture","schema":"elastos.full-recovery-bundle/v1"},"package":null,"password":null,"reassign_to_current_principal":false,"did_recovery_proof":null}"#;
        let alternate_number = br#"{"schema":"elastos.full-recovery-bundle.import.request/v1","principal_id":"person:owner","localhost_root":"localhost://owner","bundle":{"schema":"elastos.full-recovery-bundle/v1","bundle_id":"fixture","amount":1e2},"package":null,"password":null,"reassign_to_current_principal":false,"did_recovery_proof":null}"#;
        let mut trailing_space = original.to_vec();
        trailing_space.push(b' ');

        for body in [
            original.as_slice(),
            reordered.as_slice(),
            alternate_number.as_slice(),
        ] {
            serde_json::from_slice::<FullRecoveryBundleImportRequest>(body).unwrap();
        }
        serde_json::from_slice::<FullRecoveryBundleImportRequest>(&trailing_space).unwrap();

        let intent = full_recovery_bundle_import_intent(original);
        assert_ne!(intent, full_recovery_bundle_import_intent(reordered));
        assert_ne!(intent, full_recovery_bundle_import_intent(alternate_number));
        assert_ne!(intent, full_recovery_bundle_import_intent(&trailing_space));
    }

    #[test]
    fn full_recovery_import_accepts_only_json_media_types() {
        for content_type in [
            "application/json",
            "Application/JSON; Charset=UTF-8",
            "application/problem+json",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("content-type", content_type.parse().unwrap());
            assert!(request_has_json_content_type(&headers), "{content_type}");
        }
        for content_type in [
            "application/jsonp",
            "text/json",
            "application/json/extra",
            "application/+json",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("content-type", content_type.parse().unwrap());
            assert!(!request_has_json_content_type(&headers), "{content_type}");
        }
        assert!(!request_has_json_content_type(&HeaderMap::new()));
    }

    #[test]
    fn full_recovery_import_intent_matches_browser_digest_vector() {
        let body = br#"{"schema":"elastos.full-recovery-bundle.import.request/v1","principal_id":"person:owner","localhost_root":"localhost://owner","bundle":{"schema":"elastos.full-recovery-bundle/v1","bundle_id":"fixture"},"package":null,"password":null,"reassign_to_current_principal":false,"did_recovery_proof":null}"#;

        assert_eq!(
            full_recovery_bundle_import_intent(body),
            json!({
                "schema": FULL_RECOVERY_BUNDLE_IMPORT_STEP_UP_INTENT_SCHEMA,
                "request_sha256": "sha256:fd0fc10eedf101f1007c54da28c907e14ec14dc1996c28ebcf436a1041ca59d2",
            })
        );
    }

    #[test]
    fn full_recovery_import_intent_stays_small_for_large_request() {
        let temp = tempfile::tempdir().unwrap();
        let owner = passkey_add_account(
            temp.path(),
            "full-recovery-import-large-intent",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let mut request = full_recovery_import_authorization_request(&owner, true);
        request.bundle = Some(json!({
            "schema": "unsupported-test-bundle",
            "payload": "x".repeat(128 * 1024),
        }));

        let request_bytes = full_recovery_import_body(&request);
        let intent = full_recovery_bundle_import_intent(&request_bytes);
        let intent_bytes = serde_json::to_vec(&intent).unwrap();

        assert!(request_bytes.len() > 96 * 1024);
        assert!(intent_bytes.len() < 256, "{} bytes", intent_bytes.len());
        assert_eq!(intent.as_object().unwrap().len(), 2);
        assert_eq!(
            intent["request_sha256"].as_str().unwrap().len(),
            "sha256:".len() + 64
        );
    }

    #[tokio::test]
    async fn full_recovery_import_requires_exact_fresh_step_up() {
        let temp = tempfile::tempdir().unwrap();
        let owner = passkey_add_account(
            temp.path(),
            "full-recovery-import-step-up",
            crate::auth::RuntimePrincipalRole::Admin,
        );

        let missing = full_recovery_import_authorization_request(&owner, true);
        let missing_body = full_recovery_import_body(&missing);
        let response = full_recovery_bundle_import(
            State(test_gateway_state(temp.path())),
            full_recovery_import_headers(&owner.system_token),
            axum::body::Bytes::from(missing_body),
        )
        .await;
        assert!(
            matches!(
                response.status(),
                StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
            ),
            "full recovery import without fresh approval returned {}",
            response.status()
        );
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(
            String::from_utf8_lossy(&body).contains("missing passkey step-up token"),
            "{}",
            String::from_utf8_lossy(&body)
        );

        let approved = full_recovery_import_authorization_request(&owner, true);
        let approved_body = full_recovery_import_body(&approved);
        let approved_intent = full_recovery_bundle_import_intent(&approved_body);
        let wrong_operation_token = super::super::gateway::issue_passkey_step_up_token_for_test(
            temp.path(),
            &owner.system_token,
            super::super::gateway::SYSTEM_CAPSULE_ID,
            "auth.full-recovery-bundle.export",
            &approved_intent,
        )
        .unwrap();
        let mut wrong_operation_headers = full_recovery_import_headers(&owner.system_token);
        wrong_operation_headers.insert(
            "x-elastos-step-up-token",
            wrong_operation_token.parse().unwrap(),
        );
        let response = full_recovery_bundle_import(
            State(test_gateway_state(temp.path())),
            wrong_operation_headers,
            axum::body::Bytes::from(approved_body.clone()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(
            String::from_utf8_lossy(&body).contains("passkey step-up intent mismatch"),
            "{}",
            String::from_utf8_lossy(&body)
        );

        let exact_token = super::super::gateway::issue_passkey_step_up_token_for_test(
            temp.path(),
            &owner.system_token,
            super::super::gateway::SYSTEM_CAPSULE_ID,
            "auth.full-recovery-bundle.import",
            &approved_intent,
        )
        .unwrap();
        let mut substituted_body = approved_body.clone();
        substituted_body.push(b' ');
        let mut substituted_headers = full_recovery_import_headers(&owner.system_token);
        substituted_headers.insert("x-elastos-step-up-token", exact_token.parse().unwrap());
        let response = full_recovery_bundle_import(
            State(test_gateway_state(temp.path())),
            substituted_headers,
            axum::body::Bytes::from(substituted_body),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(
            String::from_utf8_lossy(&body).contains("passkey step-up intent mismatch"),
            "{}",
            String::from_utf8_lossy(&body)
        );

        let mut approved_headers = full_recovery_import_headers(&owner.system_token);
        approved_headers.insert("x-elastos-step-up-token", exact_token.parse().unwrap());
        let response = full_recovery_bundle_import(
            State(test_gateway_state(temp.path())),
            approved_headers,
            axum::body::Bytes::from(approved_body),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(
            String::from_utf8_lossy(&body).contains("unsupported full recovery bundle schema"),
            "fresh approval did not reach bundle validation: {}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(
            super::super::gateway::consumed_passkey_step_up_count_for_test(temp.path()),
            1
        );
    }

    #[tokio::test]
    async fn full_recovery_import_refuses_guest_reassignment_with_forbidden() {
        let temp = tempfile::tempdir().unwrap();
        let guest = passkey_add_account(
            temp.path(),
            "full-recovery-import-guest",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let request = full_recovery_import_authorization_request(&guest, true);
        let body = full_recovery_import_body(&request);
        let intent = full_recovery_bundle_import_intent(&body);
        let step_up_token = super::super::gateway::issue_passkey_step_up_token_for_test(
            temp.path(),
            &guest.system_token,
            super::super::gateway::SYSTEM_CAPSULE_ID,
            "auth.full-recovery-bundle.import",
            &intent,
        )
        .unwrap();
        let mut headers = full_recovery_import_headers(&guest.system_token);
        headers.insert("x-elastos-step-up-token", step_up_token.parse().unwrap());

        let response = full_recovery_bundle_import(
            State(test_gateway_state(temp.path())),
            headers,
            axum::body::Bytes::from(body),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        assert!(
            String::from_utf8_lossy(&body).contains("admin passkey required"),
            "{}",
            String::from_utf8_lossy(&body)
        );
        assert_eq!(
            super::super::gateway::consumed_passkey_step_up_count_for_test(temp.path()),
            0,
            "guest refusal must not spend the approval"
        );
    }

    #[test]
    fn password_recovery_package_preserves_exact_profile_inclusion() {
        for included in [false, true] {
            let bundle = json!({
                "schema": FULL_RECOVERY_BUNDLE_SCHEMA,
                "principal_id": "person:fixture",
                "localhost_root": "localhost://fixture",
                "bundle_id": "bundle:fixture",
                "created_at": 123,
                "data_kit": {
                    "schema": elastos_runtime::auth::RECOVERY_KIT_SCHEMA,
                    "principal_id": "person:fixture",
                    "localhost_root": "localhost://fixture"
                },
                "wallet_recovery_keys": [],
                "included": {"data_kit": true, "wallet_recovery_key_count": 0, "people_identity": included}
            });
            let package =
                password_protected_full_recovery_bundle(&bundle, "fixture password").unwrap();
            assert_eq!(package["included"], json!({"people_identity": included}));
            let restored =
                full_recovery_bundle_from_password_package(&package, "fixture password").unwrap();
            assert_eq!(restored, bundle);
            // Import trusts the decrypted content, even if outer display metadata changes.
            let mut changed = package;
            changed["included"]["people_identity"] = json!(!included);
            assert_eq!(
                full_recovery_bundle_from_password_package(&changed, "fixture password").unwrap(),
                bundle
            );
        }
    }

    #[test]
    fn full_recovery_semantic_digest_canonicalizes_objects_and_binds_nested_content() {
        let mut first: Value = serde_json::from_str(
            r#"{
                "schema":"elastos.full-recovery-bundle/v1",
                "bundle_id":"bundle:test",
                "data_kit":{"kit_id":"kit:test","crypto":{"cipher":"aes-256-gcm"}},
                "wallet_recovery_keys":[{"account_id":"wallet:test","private_key_hex":"11"}]
            }"#,
        )
        .unwrap();
        let mut reordered: Value = serde_json::from_str(
            r#"{
                "wallet_recovery_keys":[{"private_key_hex":"11","account_id":"wallet:test"}],
                "data_kit":{"crypto":{"cipher":"aes-256-gcm"},"kit_id":"kit:test"},
                "bundle_id":"bundle:test",
                "schema":"elastos.full-recovery-bundle/v1"
            }"#,
        )
        .unwrap();
        assert_eq!(
            full_recovery_bundle_semantic_digest(&mut first).unwrap(),
            full_recovery_bundle_semantic_digest(&mut reordered).unwrap()
        );

        let mut kit_substitution = reordered.clone();
        kit_substitution["data_kit"]["kit_id"] = json!("kit:substituted");
        assert_ne!(
            full_recovery_bundle_semantic_digest(&mut first).unwrap(),
            full_recovery_bundle_semantic_digest(&mut kit_substitution).unwrap()
        );

        let mut wallet_substitution = reordered;
        wallet_substitution["wallet_recovery_keys"][0]["private_key_hex"] = json!("22");
        assert_ne!(
            full_recovery_bundle_semantic_digest(&mut first).unwrap(),
            full_recovery_bundle_semantic_digest(&mut wallet_substitution).unwrap()
        );
    }

    fn test_gateway_state(data_dir: &std::path::Path) -> GatewayState {
        GatewayState {
            provider_registry: None,
            collaboration_chat_product_port: None,
            collaboration_presence_product_port: None,
            carrier_endpoint: None,
            collaboration_discovery_service: None,
            browser_internet: Default::default(),
            walletconnect: Default::default(),
            identity_manager: Arc::new(std::sync::OnceLock::new()),
            cache_dir: data_dir.to_path_buf(),
            data_dir: data_dir.to_path_buf(),
        }
    }

    #[tokio::test]
    async fn passkey_begin_flood_keeps_credentials_private_and_guest_completion_available() {
        use axum::body::{to_bytes, Body, Bytes};
        use axum::http::Request;
        use axum::routing::post;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tower::ServiceExt;

        async fn admission(
            State(state): State<GatewayState>,
            request: axum::extract::Request,
            next: axum::middleware::Next,
        ) -> Response {
            let peer = request
                .extensions()
                .get::<ConnectInfo<SocketAddr>>()
                .map(|peer| peer.0);
            if let Err(response) = admit_passkey_begin(&state.data_dir, peer, request.uri().path())
            {
                return *response;
            }
            next.run(request).await
        }

        let root = local_profile_fixture_root();
        let state = test_gateway_state(root.path());
        for credential in [test_credential(), test_credential_2()] {
            store_test_credential(root.path(), credential.clone());
            seed_test_passkey_principal(
                &state,
                &credential,
                "https://home.example",
                crate::auth::RuntimePrincipalRole::Admin,
            );
        }
        crate::auth::set_guest_registration_enabled(root.path(), true, crate::auth::now_ts())
            .unwrap();
        let app = axum::Router::new()
            .route(
                "/api/auth/passkey/register/begin",
                post(passkey_register_begin),
            )
            .route(
                "/api/auth/passkey/register/complete",
                post(passkey_register_complete),
            )
            .route(
                "/api/auth/passkey/authenticate/begin",
                post(passkey_authenticate_begin),
            )
            .route(
                "/api/auth/passkey/authenticate/complete",
                post(passkey_authenticate_complete),
            )
            .with_state(state.clone())
            .layer(axum::middleware::from_fn_with_state(
                state.clone(),
                admission,
            ))
            .layer(axum::extract::DefaultBodyLimit::max(96 * 1024));
        let make_request = |path: &str, peer: &str, cookie: &str, body: Body| {
            Request::builder()
                .method("POST")
                .uri(path)
                .header("host", "home.example")
                .header("origin", "https://home.example")
                .header("content-type", "application/json")
                .header("cookie", cookie)
                .extension(ConnectInfo(peer.parse::<SocketAddr>().unwrap()))
                .body(body)
                .unwrap()
        };
        let intent = json!({"purpose": "create", "public_name": "Guest"});
        let begin = app
            .clone()
            .oneshot(make_request(
                "/api/auth/passkey/register/begin",
                "192.0.2.2:1234",
                "",
                Body::from(json!({"intent": intent}).to_string()),
            ))
            .await
            .unwrap();
        assert_eq!(begin.status(), StatusCode::OK);
        let cookie = begin.headers()[SET_COOKIE]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_owned();
        let begin: Value =
            serde_json::from_slice(&to_bytes(begin.into_body(), 96 * 1024).await.unwrap()).unwrap();
        assert_eq!(
            begin["options"]["publicKey"]["authenticatorSelection"]["residentKey"],
            "required"
        );
        assert!(begin["options"]["publicKey"]
            .get("excludeCredentials")
            .is_none());

        for path in [
            "/api/auth/passkey/register/begin",
            "/api/auth/passkey/authenticate/begin",
        ] {
            // Without Cancel, a peer reaches its eight live challenges before
            // its separate 32-start rate budget. Registration retains four starts.
            let limit = if path.ends_with("authenticate/begin") {
                8
            } else {
                4
            };
            for attempt in 0..limit + 8 {
                let mut request = make_request(
                    path,
                    "192.0.2.1:1234",
                    "",
                    Body::from(json!({"intent": intent}).to_string()),
                );
                // Changing an untrusted forwarded address cannot select a quota.
                request.headers_mut().insert(
                    "x-forwarded-for",
                    format!("198.51.100.{attempt}").parse().unwrap(),
                );
                let response = app.clone().oneshot(request).await.unwrap();
                assert_eq!(
                    response.status(),
                    if attempt < limit {
                        StatusCode::OK
                    } else {
                        StatusCode::TOO_MANY_REQUESTS
                    }
                );
                let bytes = to_bytes(response.into_body(), 96 * 1024).await.unwrap();
                let text = String::from_utf8(bytes.to_vec()).unwrap();
                for credential in [test_credential(), test_credential_2()] {
                    assert!(!text.contains(&credential.credential_id));
                }
                if path.ends_with("authenticate/begin") && attempt < limit {
                    let body: Value = serde_json::from_str(&text).unwrap();
                    assert_eq!(body["options"]["publicKey"]["allowCredentials"], json!([]));
                }
            }
        }

        let read = Arc::new(AtomicUsize::new(0));
        let body_read = read.clone();
        let body = Body::from_stream(futures_lite::stream::unfold(
            100 * 1024 * 1024usize,
            move |remaining| {
                let read = body_read.clone();
                async move {
                    if remaining == 0 {
                        return None;
                    }
                    let count = remaining.min(64 * 1024);
                    read.fetch_add(count, Ordering::Relaxed);
                    Some((
                        Ok::<_, std::io::Error>(Bytes::from(vec![b' '; count])),
                        remaining - count,
                    ))
                }
            },
        ));
        let refused = app
            .clone()
            .oneshot(make_request(
                "/api/auth/passkey/register/begin",
                "192.0.2.1:1234",
                "",
                body,
            ))
            .await
            .unwrap();
        assert_eq!(refused.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(
            read.load(Ordering::Relaxed),
            0,
            "admission polled a refused request body"
        );

        let attestation = crate::auth::passkey_attestation_with_id_for_test(
            begin["options"]["publicKey"]["challenge"].as_str().unwrap(),
            "home.example",
            "https://home.example",
            b"rate-limit-guest",
        );
        let completion = app.oneshot(make_request(
            "/api/auth/passkey/register/complete", "192.0.2.2:1234", &cookie,
            Body::from(json!({"ceremony_id": begin["ceremony_id"], "intent": intent, "response": attestation}).to_string()),
        )).await.unwrap();
        assert_eq!(completion.status(), StatusCode::OK);
        let completed: Value =
            serde_json::from_slice(&to_bytes(completion.into_body(), 96 * 1024).await.unwrap())
                .unwrap();
        assert!(!completed["home_token"].as_str().unwrap().is_empty());
        assert!(!completed["session_id"].as_str().unwrap().is_empty());
        let auth = crate::auth::load_auth_state(root.path()).unwrap();
        assert!(auth
            .principals
            .iter()
            .any(
                |principal| principal.principal_id == completed["principal_id"]
                    && principal.role == crate::auth::RuntimePrincipalRole::Guest
            ));
    }

    #[test]
    fn challenge_capacity_returns_retryable_http_response() {
        let error = anyhow::Error::new(elastos_identity::webauthn::CeremonyCapacityExceeded)
            .context("begin refused");
        let response = auth_error_response(error);
        assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(response.headers()["retry-after"], "60");
    }

    #[tokio::test]
    async fn guest_record_capacity_has_its_own_retryable_response() {
        use axum::body::to_bytes;

        for retry_after_secs in [Some(3600), None] {
            let error = anyhow::Error::new(crate::auth::GuestRegistrationCapacityExceeded {
                retry_after_secs,
            })
            .context("registration refused");
            let response = auth_error_response(error);
            assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
            assert_eq!(
                response
                    .headers()
                    .get("retry-after")
                    .map(|value| value.to_str().unwrap()),
                retry_after_secs.map(|_| "3600")
            );
            let body = to_bytes(response.into_body(), 1024).await.unwrap();
            assert_eq!(
                std::str::from_utf8(&body).unwrap(),
                "Guest sign-up is full. Use an existing account or try again later."
            );
        }
    }

    async fn did_recovery_test_gateway_state(
        data_dir: &std::path::Path,
        did_provider_valid: bool,
    ) -> GatewayState {
        let registry = Arc::new(elastos_runtime::provider::ProviderRegistry::new());
        registry
            .register_sub_provider(
                "did",
                Arc::new(MockDidRecoveryProvider {
                    valid: did_provider_valid,
                }),
            )
            .await
            .unwrap();
        GatewayState {
            provider_registry: Some(registry),
            collaboration_chat_product_port: None,
            collaboration_presence_product_port: None,
            carrier_endpoint: None,
            collaboration_discovery_service: None,
            browser_internet: Default::default(),
            walletconnect: Default::default(),
            identity_manager: Arc::new(std::sync::OnceLock::new()),
            cache_dir: data_dir.to_path_buf(),
            data_dir: data_dir.to_path_buf(),
        }
    }

    struct MockDidRecoveryProvider {
        valid: bool,
    }

    #[async_trait::async_trait]
    impl Provider for MockDidRecoveryProvider {
        async fn handle(
            &self,
            _request: ResourceRequest,
        ) -> Result<ResourceResponse, ProviderError> {
            Err(ProviderError::Provider(
                "mock DID provider only supports raw requests".into(),
            ))
        }

        fn schemes(&self) -> Vec<&'static str> {
            vec!["elastos"]
        }

        fn name(&self) -> &'static str {
            "mock-did-recovery-provider"
        }

        async fn send_raw(
            &self,
            request: &serde_json::Value,
        ) -> Result<serde_json::Value, ProviderError> {
            if request.get("op").and_then(|value| value.as_str()) != Some("verify_did_recovery") {
                return Ok(json!({
                    "status": "error",
                    "message": "unsupported DID provider operation"
                }));
            }
            Ok(json!({
                "status": "ok",
                "data": {
                    "schema": "elastos.did.recovery-proof/v1",
                    "valid": self.valid,
                    "did": request.get("did").and_then(|value| value.as_str()).unwrap_or_default(),
                    "principal_id": request.get("principal_id").and_then(|value| value.as_str()).unwrap_or_default(),
                    "localhost_root": request.get("localhost_root").and_then(|value| value.as_str()).unwrap_or_default(),
                    "protector_id": request.get("protector_id").and_then(|value| value.as_str()).unwrap_or_default(),
                    "data_key_id": request.get("data_key_id").and_then(|value| value.as_str()).unwrap_or_default(),
                    "verified_at": 1_800_000_010u64,
                }
            }))
        }
    }

    fn test_credential() -> StoredCredential {
        StoredCredential {
            credential_id: "credential-1".to_string(),
            public_key: "public-key".to_string(),
            sign_count: 7,
            rp_id: "elastos.elacitylabs.com".to_string(),
        }
    }

    fn test_credential_2() -> StoredCredential {
        StoredCredential {
            credential_id: "credential-2".to_string(),
            public_key: "public-key-2".to_string(),
            sign_count: 11,
            rp_id: "elastos.elacitylabs.com".to_string(),
        }
    }

    fn store_test_credential(data_dir: &std::path::Path, credential: StoredCredential) {
        let mut store = elastos_identity::IdentityStore::new(data_dir).unwrap();
        store.load().unwrap();
        store.add_credential(credential);
        store.save().unwrap();
    }

    fn seed_test_passkey_principal(
        state: &GatewayState,
        credential: &StoredCredential,
        origin: &str,
        role: crate::auth::RuntimePrincipalRole,
    ) {
        let now = crate::auth::now_ts();
        let binding = ProofBinding::passkey_webauthn(PasskeyWebAuthnBinding {
            credential_id: credential.credential_id.clone(),
            public_key: credential.public_key.clone(),
            sign_count: credential.sign_count,
            user_verified: true,
            origin: origin.to_string(),
            rp_id: credential.rp_id.clone(),
            created_at: now,
            last_used_at: now,
            revoked_at: None,
        });
        let auth = crate::auth::load_auth_state(&state.data_dir).unwrap();
        assert!(auth
            .principals
            .iter()
            .all(|principal| principal.proof_binding_id != binding.id()));
        let principal_id = crate::auth::passkey_credential_principal_id(
            &credential.rp_id,
            &credential.credential_id,
        )
        .unwrap();
        crate::auth::upsert_principal_for_binding_as_role(
            &state.data_dir,
            binding,
            principal_id,
            role,
            now,
        )
        .unwrap();
    }

    #[tokio::test]
    async fn owner_enrollment_initial_profile_resumes_without_export() {
        use super::super::handlers::identity::{self, IdentityState};
        use axum::{
            body::{to_bytes, Body},
            http::Request,
            routing::post,
            Extension, Router,
        };
        use elastos_runtime::{
            primitives::audit::AuditLog,
            session::{SessionRegistry, SessionType},
        };
        use tower::ServiceExt;

        for direct in [false, true] {
            for public in [false, true] {
                let root = local_profile_fixture_root();
                let _auth_dir =
                    super::super::gateway::set_test_home_launch_auth_data_dir(root.path());
                let origin = if public {
                    "https://home.example"
                } else {
                    "http://localhost:61180"
                };
                let rp = if public { "home.example" } else { "localhost" };
                let secret = public.then(|| {
                    crate::auth::arm_owner_enrollment(root.path(), origin, rp, 300).unwrap()
                });
                let registry = Arc::new(SessionRegistry::new(Arc::new(AuditLog::new())));
                let session = registry.create_session(SessionType::Shell, None).await;
                let bearer = session.token.clone();
                let make_router = || {
                    let router = if direct {
                        Router::new()
                            .route("/begin", post(identity::register_begin))
                            .route("/complete", post(identity::register_complete))
                            .with_state(IdentityState {
                                manager: Arc::new(tokio::sync::Mutex::new(
                                    elastos_identity::IdentityManager::new(root.path().into())
                                        .unwrap(),
                                )),
                                session_registry: registry.clone(),
                                audit_log: None,
                                data_dir: root.path().into(),
                            })
                            .layer(Extension(session.clone()))
                    } else {
                        Router::new()
                            .route("/begin", post(passkey_register_begin))
                            .route("/complete", post(passkey_register_complete))
                            .with_state(test_gateway_state(root.path()))
                    };
                    let peer: SocketAddr = if public {
                        "192.0.2.1:1234"
                    } else {
                        "127.0.0.1:1234"
                    }
                    .parse()
                    .unwrap();
                    router.layer(Extension(ConnectInfo(peer)))
                };
                let request =
                    |path: &str, cookie: &str, ceremony: &str, body: serde_json::Value| {
                        Request::builder()
                        .method("POST")
                        .uri(path)
                        .header("origin", origin)
                        .header("host", rp)
                        .header(
                            "user-agent",
                            "Mozilla/5.0 (Macintosh; Intel Mac OS X) Version/18.0 Safari/605.1.15",
                        )
                        .header("content-type", "application/json")
                        .header("cookie", cookie)
                        .header("x-elastos-owner-ceremony", ceremony)
                        .body(Body::from(body.to_string()))
                        .unwrap()
                    };
                let app = make_router();
                let intent = json!({"purpose": "create", "public_name": "Shared Name"});
                let begin_body = if direct {
                    json!({})
                } else {
                    json!({"intent": intent})
                };
                let mut begin_request = request("/begin", "", "", begin_body.clone());
                if let Some(secret) = &secret {
                    begin_request
                        .headers_mut()
                        .insert(OWNER_CLAIM_HEADER, secret.as_str().parse().unwrap());
                }
                let begin = app.clone().oneshot(begin_request).await.unwrap();
                assert_eq!(begin.status(), StatusCode::OK);
                let cookie = begin.headers()[SET_COOKIE]
                    .to_str()
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap()
                    .to_string();
                let selector_header = begin
                    .headers()
                    .get("x-elastos-owner-ceremony")
                    .map(|v| v.to_str().unwrap().to_string());
                let begin: serde_json::Value =
                    serde_json::from_slice(&to_bytes(begin.into_body(), 65536).await.unwrap())
                        .unwrap();
                let ceremony = selector_header
                    .unwrap_or_else(|| begin["ceremony_id"].as_str().unwrap().to_string());
                assert_ne!(ceremony, bearer);
                assert!(ceremony.len() <= 128);
                let options = if direct { &begin } else { &begin["options"] };
                let attestation = crate::auth::owner_attestation_for_test(
                    options["publicKey"]["challenge"].as_str().unwrap(),
                    rp,
                    origin,
                );
                let body = if direct {
                    serde_json::to_value(attestation).unwrap()
                } else {
                    json!({"ceremony_id": ceremony, "response": attestation, "intent": intent})
                };
                if !direct {
                    let auth_before =
                        std::fs::read(crate::auth::auth_state_path(root.path()).unwrap()).unwrap();
                    for invalid in [String::new(), "bad/name".into(), "x".repeat(65)] {
                        let mut invalid_body = body.clone();
                        invalid_body["intent"]["public_name"] = json!(invalid);
                        let denied = app
                            .clone()
                            .oneshot(request("/complete", &cookie, &ceremony, invalid_body))
                            .await
                            .unwrap();
                        assert_ne!(denied.status(), StatusCode::OK);
                        assert_eq!(
                            std::fs::read(crate::auth::auth_state_path(root.path()).unwrap())
                                .unwrap(),
                            auth_before
                        );
                        assert!(!elastos_identity::IdentityManager::new(root.path().into())
                            .unwrap()
                            .has_credential_history());
                    }
                }
                if direct {
                    let denied = app
                        .clone()
                        .oneshot(request("/complete", &cookie, &bearer, body.clone()))
                        .await
                        .unwrap();
                    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
                    assert!(!elastos_identity::IdentityManager::new(root.path().into())
                        .unwrap()
                        .has_credential_history());
                    assert!(crate::auth::load_auth_state(root.path())
                        .unwrap()
                        .sessions
                        .is_empty());
                }
                crate::auth::fail_owner_enrollment_once_for_test(
                    root.path(),
                    crate::auth::OwnerEnrollmentTestFault::AfterCredential,
                );
                let failed = app
                    .oneshot(request("/complete", &cookie, &ceremony, body))
                    .await
                    .unwrap();
                assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
                assert!(crate::auth::owner_setup_pending(root.path()).unwrap());
                assert_eq!(
                    elastos_identity::IdentityManager::new(root.path().into())
                        .unwrap()
                        .credentials()
                        .len(),
                    1
                );
                assert!(crate::auth::load_auth_state(root.path())
                    .unwrap()
                    .principals
                    .is_empty());
                let persisted =
                    std::fs::read(crate::auth::auth_state_path(root.path()).unwrap()).unwrap();
                assert!(!String::from_utf8_lossy(&persisted).contains(&bearer));

                // New handler/IdentityManager state; no original attestation in the retry.
                let app = make_router();
                let wrong_cookie = format!(
                    "{}={}",
                    cookie.split('=').next().unwrap(),
                    crate::auth::random_secret_hex()
                );
                let denied = app
                    .clone()
                    .oneshot(request("/begin", &wrong_cookie, "", begin_body.clone()))
                    .await
                    .unwrap();
                assert_eq!(denied.status(), StatusCode::FORBIDDEN);
                assert_eq!(
                    std::fs::read(crate::auth::auth_state_path(root.path()).unwrap()).unwrap(),
                    persisted
                );
                let resumed = app
                    .clone()
                    .oneshot(request("/begin", &cookie, "", begin_body))
                    .await
                    .unwrap();
                assert_eq!(resumed.status(), StatusCode::OK);
                if direct {
                    assert_eq!(
                        resumed.headers()["x-elastos-owner-ceremony"]
                            .to_str()
                            .unwrap(),
                        ceremony
                    );
                }
                let resumed: serde_json::Value =
                    serde_json::from_slice(&to_bytes(resumed.into_body(), 65536).await.unwrap())
                        .unwrap();
                if direct {
                    assert!(resumed.is_null());
                } else {
                    assert_eq!(resumed["ceremony_id"], ceremony);
                    assert!(resumed["options"].is_null());
                }
                let completion = if direct {
                    serde_json::Value::Null
                } else {
                    json!({"ceremony_id": ceremony, "intent": intent})
                };
                let first = app
                    .clone()
                    .oneshot(request("/complete", &cookie, &ceremony, completion.clone()))
                    .await
                    .unwrap();
                assert_eq!(first.status(), StatusCode::OK);
                let first: serde_json::Value =
                    serde_json::from_slice(&to_bytes(first.into_body(), 65536).await.unwrap())
                        .unwrap();
                assert!(first["session_id"]
                    .as_str()
                    .is_some_and(|id| !id.is_empty()));
                let replay = app
                    .oneshot(request("/complete", &cookie, &ceremony, completion))
                    .await
                    .unwrap();
                assert_eq!(replay.status(), StatusCode::OK);
                let replay: serde_json::Value =
                    serde_json::from_slice(&to_bytes(replay.into_body(), 65536).await.unwrap())
                        .unwrap();
                assert!(replay["session_id"]
                    .as_str()
                    .is_some_and(|id| !id.is_empty()));
                assert_eq!(first["session_id"], replay["session_id"]);
                let auth = crate::auth::load_auth_state(root.path()).unwrap();
                let principal = &auth.principals[0];
                assert_eq!(
                    principal.passkey_added_from.as_deref(),
                    Some("Added from Safari on Mac or iPad")
                );
                let profile = crate::collaboration_profile_authority::load_profile_authority(
                    root.path(),
                    &principal.principal_id,
                    &principal.localhost_root,
                )
                .unwrap();
                if direct {
                    assert!(
                        profile.is_none(),
                        "private account labels do not create Profiles"
                    );
                } else {
                    let profile =
                        profile.expect("verified enrollment establishes the confirmed Profile");
                    assert_eq!(profile.document().display_name, "Shared Name");
                    assert_eq!(
                        profile.document().revision,
                        1,
                        "replay preserves the initial identity"
                    );
                    let protection = crate::auth::load_principal_root_protection(
                        root.path(),
                        &principal.principal_id,
                        &principal.localhost_root,
                    )
                    .unwrap()
                    .unwrap();
                    assert!(protection
                        .protectors
                        .iter()
                        .all(|p| p.verified_at.is_none() && p.profile_coverage.is_none()));
                }
                assert_eq!(
                    (auth.principals.len(), auth.sessions.len(), auth.audit.len()),
                    (1, 1, if direct { 1 } else { 2 })
                );
                assert_eq!(
                    auth.principals[0].role,
                    crate::auth::RuntimePrincipalRole::Admin
                );
                assert_eq!(
                    auth.principals[0].display_name,
                    if direct { "" } else { "Shared Name" }
                );
            }
        }
    }

    async fn assert_guest_registration_rejects_missing_admin(direct: bool, after_begin: bool) {
        use super::super::handlers::identity::{self, IdentityState};
        use axum::{
            body::{to_bytes, Body},
            http::Request,
            routing::post,
            Extension, Router,
        };
        use elastos_runtime::{
            primitives::audit::AuditLog,
            session::{SessionRegistry, SessionType},
        };
        use tower::ServiceExt;

        let root = tempfile::tempdir().unwrap();
        let state = test_gateway_state(root.path());
        store_test_credential(root.path(), test_credential());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        crate::auth::set_guest_registration_enabled(root.path(), true, crate::auth::now_ts())
            .unwrap();
        let manager = elastos_identity::IdentityManager::new(root.path().into()).unwrap();
        let registry = Arc::new(SessionRegistry::new(Arc::new(AuditLog::new())));
        registry
            .set_default_owner(manager.status().user_id.unwrap())
            .await;
        let session = registry.create_session(SessionType::Shell, None).await;
        let app = if direct {
            Router::new()
                .route("/begin", post(identity::register_begin))
                .route("/complete", post(identity::register_complete))
                .with_state(IdentityState {
                    manager: Arc::new(tokio::sync::Mutex::new(manager)),
                    session_registry: registry,
                    audit_log: None,
                    data_dir: root.path().into(),
                })
                .layer(Extension(session))
        } else {
            Router::new()
                .route("/begin", post(passkey_register_begin))
                .route("/complete", post(passkey_register_complete))
                .with_state(state)
        };
        let request = |path: &str, body: serde_json::Value, cookie: &str| {
            Request::builder()
                .method("POST")
                .uri(path)
                .header("origin", "https://elastos.elacitylabs.com")
                .header("content-type", "application/json")
                .header("cookie", cookie)
                .body(Body::from(body.to_string()))
                .unwrap()
        };
        let intent = json!({"purpose": "recover"});
        let begin_body = if direct {
            json!({})
        } else {
            json!({"intent": intent})
        };
        let mut cookie = String::new();
        let completion = if after_begin {
            let response = app
                .clone()
                .oneshot(request("/begin", begin_body.clone(), ""))
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK);
            if !direct {
                cookie = response.headers()[SET_COOKIE]
                    .to_str()
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap()
                    .to_string();
                assert!(cookie.starts_with("__Host-elastos-guest-registration="));
            }
            let begin: serde_json::Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap())
                    .unwrap();
            let options = if direct { &begin } else { &begin["options"] };
            let attestation = crate::auth::owner_attestation_for_test(
                options["publicKey"]["challenge"].as_str().unwrap(),
                "elastos.elacitylabs.com",
                "https://elastos.elacitylabs.com",
            );
            if direct {
                serde_json::to_value(attestation).unwrap()
            } else {
                json!({"ceremony_id": begin["ceremony_id"], "response": attestation, "intent": intent})
            }
        } else {
            begin_body
        };
        // Revocation occurs after the valid begin in the completion cases.
        let mut auth = crate::auth::load_auth_state(root.path()).unwrap();
        auth.principals[0]
            .proof_binding
            .passkey
            .as_mut()
            .unwrap()
            .revoked_at = Some(crate::auth::now_ts());
        crate::auth::save_auth_state(root.path(), &auth, None).unwrap();
        let auth_path = crate::auth::auth_state_path(root.path()).unwrap();
        let identity_path = root.path().join("identity/credentials.json");
        let auth_before = std::fs::read(&auth_path).unwrap();
        let identity_before = std::fs::read(&identity_path).unwrap();
        let result = app
            .oneshot(request(
                if after_begin { "/complete" } else { "/begin" },
                completion,
                &cookie,
            ))
            .await
            .unwrap();
        assert_eq!(result.status(), StatusCode::FORBIDDEN);
        assert_eq!(
            std::fs::read(auth_path).unwrap(),
            auth_before,
            "guest denial changed auth state"
        );
        assert_eq!(
            std::fs::read(identity_path).unwrap(),
            identity_before,
            "guest denial persisted an unusable credential"
        );
    }

    #[tokio::test]
    async fn guest_registration_gateway_rejects_no_live_admin_begin() {
        assert_guest_registration_rejects_missing_admin(false, false).await;
    }

    #[tokio::test]
    async fn guest_registration_gateway_rejects_no_live_admin_completion() {
        assert_guest_registration_rejects_missing_admin(false, true).await;
    }

    #[tokio::test]
    async fn guest_registration_direct_rejects_no_live_admin_begin() {
        assert_guest_registration_rejects_missing_admin(true, false).await;
    }

    #[tokio::test]
    async fn guest_registration_direct_rejects_no_live_admin_completion() {
        assert_guest_registration_rejects_missing_admin(true, true).await;
    }

    fn copy_test_auth_root(source: &std::path::Path, destination: &std::path::Path) {
        let state = crate::auth::load_auth_state(source).unwrap();
        std::fs::create_dir_all(destination.join("identity")).unwrap();
        std::fs::copy(
            source.join("identity/device.key"),
            destination.join("identity/device.key"),
        )
        .unwrap();
        crate::auth::save_auth_state(destination, &state, None).unwrap();
    }

    fn home_token_headers(token: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-elastos-home-token",
            HeaderValue::from_str(token).unwrap(),
        );
        headers.insert("host", HeaderValue::from_static("localhost:61180"));
        let payload: serde_json::Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(token)
                .expect("decode test launch token"),
        )
        .expect("parse test launch token");
        let actor = payload["payload"]["launch_context"]["executable_actor"]
            .as_str()
            .expect("test launch token actor");
        headers.insert(
            "origin",
            if actor == HOME_CAPSULE_ID {
                HeaderValue::from_static("http://localhost:61180")
            } else {
                HeaderValue::from_static("null")
            },
        );
        headers
    }

    fn home_session_cookie_headers(token: &str) -> HeaderMap {
        let mut headers = home_token_headers(token);
        headers.remove("x-elastos-home-token");
        let name = super::super::gateway::home_session_cookie_name(&headers).unwrap();
        headers.insert(
            axum::http::header::COOKIE,
            format!("{name}={token}").parse().unwrap(),
        );
        headers
    }

    #[tokio::test]
    async fn first_owner_registration_public_begin_returns_forbidden() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        let mut headers = HeaderMap::new();
        headers.insert("origin", HeaderValue::from_static("https://home.example"));
        let response = passkey_register_begin(
            State(state.clone()),
            None,
            headers,
            Json(PasskeyRegisterBeginRequest {
                intent: Some(crate::auth::PasskeyEnrollmentIntent::Recover {}),
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(
            !state
                .identity_manager()
                .unwrap()
                .lock()
                .await
                .status()
                .registered
        );
        assert_eq!(
            crate::auth::active_passkey_principal_count(temp.path()).unwrap(),
            0
        );
    }

    fn guided_owner_test_router(state: GatewayState) -> axum::Router {
        axum::Router::new()
            .route("/begin", axum::routing::post(passkey_register_begin))
            .route("/complete", axum::routing::post(passkey_register_complete))
            .with_state(state)
    }

    async fn guided_owner_http(
        app: &axum::Router,
        path: &str,
        cookie: &str,
        body: serde_json::Value,
    ) -> (StatusCode, String, serde_json::Value) {
        use tower::ServiceExt;
        let response = app
            .clone()
            .oneshot(
                axum::http::Request::builder()
                    .method("POST")
                    .uri(path)
                    .header("host", "localhost:61180")
                    .header("origin", "http://localhost:61180")
                    .header("cookie", cookie)
                    .header("content-type", "application/json")
                    .extension(ConnectInfo("127.0.0.1:1234".parse::<SocketAddr>().unwrap()))
                    .body(axum::body::Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        assert!(response.headers().get_all(SET_COOKIE).iter().count() <= 1);
        let cookie = response
            .headers()
            .get(axum::http::header::SET_COOKIE)
            .map(|value| {
                value
                    .to_str()
                    .unwrap()
                    .split(';')
                    .next()
                    .unwrap()
                    .to_string()
            })
            .unwrap_or_default();
        let bytes = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!(String::from_utf8_lossy(&bytes)));
        (status, cookie, body)
    }

    #[tokio::test]
    async fn guided_owner_http_rejects_malformed_intent_before_credentials() {
        for body in [
            json!({}),
            json!({"intent": null}),
            json!({"unexpected": true}),
            json!({"intent": {"purpose": "recover", "public_name": "Alice"}}),
            json!({"intent": {"purpose": "create"}}),
            json!({"intent": {"purpose": "unknown"}}),
            json!({"intent": {"purpose": "recover"}, "display_name": "Alice"}),
            json!({"intent": {"purpose": "recover"}, "display_name": null}),
            json!({"intent": {"purpose": "recover"}, "profile_display_name": "Alice"}),
            json!({"intent": {"purpose": "recover"}, "profile_display_name": null}),
        ] {
            let root = local_profile_fixture_root();
            let state = test_gateway_state(root.path());
            let app = guided_owner_test_router(state.clone());
            let (status, cookie, output) =
                guided_owner_http(&app, "/begin", "", body.clone()).await;
            assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}: {output}");
            assert!(
                cookie.is_empty(),
                "rejected begin issued an enrollment cookie"
            );
            assert!(state
                .identity_manager()
                .unwrap()
                .lock()
                .await
                .credentials()
                .is_empty());
            assert!(crate::auth::load_auth_state(root.path())
                .unwrap()
                .principals
                .is_empty());
        }
        for name in ["", " Alice ", "Alice\nSmith", "Person", "ElastOS Home"] {
            let root = local_profile_fixture_root();
            let state = test_gateway_state(root.path());
            let app = guided_owner_test_router(state.clone());
            let (status, _, output) = guided_owner_http(
                &app,
                "/begin",
                "",
                json!({
                    "intent": {"purpose": "create", "public_name": name}
                }),
            )
            .await;
            assert!(!status.is_success(), "accepted {name:?}: {output}");
            assert!(state
                .identity_manager()
                .unwrap()
                .lock()
                .await
                .credentials()
                .is_empty());
            assert!(crate::auth::load_auth_state(root.path())
                .unwrap()
                .principals
                .is_empty());
        }
    }

    #[tokio::test]
    async fn guided_enrollment_http_rejects_name_before_effects_then_accepts_correction() {
        for guest in [false, true] {
            let root = local_profile_fixture_root();
            let state = test_gateway_state(root.path());
            if guest {
                let credential = test_credential();
                store_test_credential(root.path(), credential.clone());
                seed_test_passkey_principal(
                    &state,
                    &credential,
                    "http://localhost:61180",
                    crate::auth::RuntimePrincipalRole::Admin,
                );
                crate::auth::set_guest_registration_enabled(
                    root.path(),
                    true,
                    crate::auth::now_ts(),
                )
                .unwrap();
            }
            let app = guided_owner_test_router(state.clone());
            let credentials_before = state.identity_manager().unwrap().lock().await.credentials();
            let auth_before = crate::auth::load_auth_state(root.path()).unwrap();
            let auth_path = crate::auth::auth_state_path(root.path()).unwrap();
            let auth_bytes_before = std::fs::read(&auth_path).ok();
            let credential_path = root.path().join("identity/credentials.json");
            let credential_bytes_before = std::fs::read(&credential_path).ok();
            for name in [
                "Person",
                "ElastOS Home",
                "ElastOS user",
                "Device deadbeef",
                "",
                " Alice ",
                "Alice/Smith",
                "Alice\nSmith",
                "Alice\u{0085}Smith",
                "Alice\u{009f}Smith",
            ] {
                let (status, cookie, output) = guided_owner_http(
                    &app,
                    "/begin",
                    "",
                    json!({"intent": {"purpose": "create", "public_name": name}}),
                )
                .await;
                assert_eq!(
                    status,
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "guest={guest}, name={name:?}: {output}"
                );
                assert!(
                    cookie.is_empty(),
                    "rejected name issued an enrollment cookie"
                );
                assert_eq!(std::fs::read(&auth_path).ok(), auth_bytes_before);
                assert_eq!(
                    std::fs::read(&credential_path).ok(),
                    credential_bytes_before
                );
                assert_eq!(
                    serde_json::to_value(crate::auth::load_auth_state(root.path()).unwrap())
                        .unwrap(),
                    serde_json::to_value(&auth_before).unwrap(),
                    "rejected name changed auth or enrollment claim state"
                );
                assert_eq!(
                    serde_json::to_value(
                        state.identity_manager().unwrap().lock().await.credentials()
                    )
                    .unwrap(),
                    serde_json::to_value(&credentials_before).unwrap()
                );
            }
            let intent = json!({"purpose": "create", "public_name": "Alice"});
            let (status, cookie, begin) =
                guided_owner_http(&app, "/begin", "", json!({"intent": intent})).await;
            assert_eq!(status, StatusCode::OK, "corrected name: {begin}");
            assert!(cookie.starts_with(if guest {
                "elastos-guest-registration="
            } else {
                "elastos-owner-claim="
            }));
            let response = crate::auth::owner_attestation_for_test(
                begin["options"]["publicKey"]["challenge"].as_str().unwrap(),
                "localhost",
                "http://localhost:61180",
            );
            let (status, _, completed) = guided_owner_http(
                &app,
                "/complete",
                &cookie,
                json!({"ceremony_id": begin["ceremony_id"], "response": response, "intent": intent}),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "corrected completion: {completed}");
            let after = crate::auth::load_auth_state(root.path()).unwrap();
            assert_eq!(after.principals.len(), auth_before.principals.len() + 1);
            assert_eq!(after.sessions.len(), 1);
            assert_eq!(
                state
                    .identity_manager()
                    .unwrap()
                    .lock()
                    .await
                    .credentials()
                    .len(),
                credentials_before.len() + 1
            );
            let principal = crate::auth::load_principal_for_proof_binding(
                root.path(),
                completed["proof_binding_id"].as_str().unwrap(),
            )
            .unwrap();
            assert_eq!(
                principal.role,
                if guest {
                    crate::auth::RuntimePrincipalRole::Guest
                } else {
                    crate::auth::RuntimePrincipalRole::Admin
                }
            );
            let profile = crate::collaboration_profile_authority::load_profile_authority(
                root.path(),
                &principal.principal_id,
                &principal.localhost_root,
            )
            .unwrap()
            .unwrap();
            assert_eq!(profile.document().display_name, "Alice");
            assert_eq!(
                principal.initial_profile_display_name.as_deref(),
                Some("Alice")
            );
        }
    }

    #[tokio::test]
    async fn guided_owner_http_rejects_missing_intent_and_legacy_names_at_completion() {
        let root = local_profile_fixture_root();
        let state = test_gateway_state(root.path());
        let app = guided_owner_test_router(state.clone());
        let intent = json!({"purpose": "create", "public_name": "Alice"});
        let (status, cookie, begin) =
            guided_owner_http(&app, "/begin", "", json!({"intent": intent})).await;
        assert_eq!(status, StatusCode::OK);
        let response = crate::auth::owner_attestation_for_test(
            begin["options"]["publicKey"]["challenge"].as_str().unwrap(),
            "localhost",
            "http://localhost:61180",
        );
        let completion =
            json!({"ceremony_id": begin["ceremony_id"], "response": response, "intent": intent});
        let auth_path = crate::auth::auth_state_path(root.path()).unwrap();
        let before = std::fs::read(&auth_path).unwrap();
        for (field, value) in [
            ("intent", None),
            ("intent", Some(serde_json::Value::Null)),
            ("display_name", Some(json!("Alice"))),
            ("display_name", Some(serde_json::Value::Null)),
            ("profile_display_name", Some(json!("Alice"))),
            ("profile_display_name", Some(serde_json::Value::Null)),
        ] {
            let mut invalid = completion.clone();
            if let Some(value) = value {
                invalid[field] = value;
            } else {
                invalid.as_object_mut().unwrap().remove(field);
            }
            let (status, new_cookie, output) =
                guided_owner_http(&app, "/complete", &cookie, invalid.clone()).await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{invalid}: {output}"
            );
            assert!(
                new_cookie.is_empty(),
                "rejected completion changed a cookie"
            );
            assert_eq!(std::fs::read(&auth_path).unwrap(), before);
            assert!(state
                .identity_manager()
                .unwrap()
                .lock()
                .await
                .credentials()
                .is_empty());
            assert!(crate::auth::load_auth_state(root.path())
                .unwrap()
                .principals
                .is_empty());
        }
    }

    #[tokio::test]
    async fn guided_owner_http_preserves_intent_and_exact_retry_after_restart() {
        for intent in [
            json!({"purpose": "create", "public_name": "Alice"}),
            json!({"purpose": "recover"}),
        ] {
            let root = local_profile_fixture_root();
            let state = test_gateway_state(root.path());
            let app = guided_owner_test_router(state.clone());
            let (status, cookie, begin) =
                guided_owner_http(&app, "/begin", "", json!({"intent": intent})).await;
            assert_eq!(status, StatusCode::OK, "{begin}");
            let response = crate::auth::owner_attestation_for_test(
                begin["options"]["publicKey"]["challenge"].as_str().unwrap(),
                "localhost",
                "http://localhost:61180",
            );
            let completion = json!({"ceremony_id": begin["ceremony_id"], "response": response, "intent": intent});
            let auth_path = crate::auth::auth_state_path(root.path()).unwrap();
            let before = std::fs::read(&auth_path).unwrap();
            let (status, _, _) = guided_owner_http(
                &app,
                "/begin",
                &cookie,
                json!({"intent": {"purpose": "create", "public_name": "Other"}}),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN);
            for replacement in [
                None,
                Some(json!({"purpose": "create", "public_name": "Other"})),
                Some(if intent["purpose"] == "create" {
                    json!({"purpose": "recover"})
                } else {
                    json!({"purpose": "create", "public_name": "Alice"})
                }),
            ] {
                let mut invalid = completion.clone();
                let expected = if replacement.is_none() {
                    StatusCode::UNPROCESSABLE_ENTITY
                } else {
                    StatusCode::FORBIDDEN
                };
                if let Some(replacement) = replacement {
                    invalid["intent"] = replacement;
                } else {
                    invalid.as_object_mut().unwrap().remove("intent");
                }
                let (status, _, output) =
                    guided_owner_http(&app, "/complete", &cookie, invalid).await;
                assert_eq!(status, expected, "{output}");
            }
            let mut invalid = completion.clone();
            invalid["unexpected"] = json!(true);
            assert_eq!(
                guided_owner_http(&app, "/complete", &cookie, invalid)
                    .await
                    .0,
                StatusCode::UNPROCESSABLE_ENTITY
            );
            let mut invalid = completion.clone();
            invalid["profile_display_name"] = json!("Injected");
            assert_eq!(
                guided_owner_http(&app, "/complete", &cookie, invalid)
                    .await
                    .0,
                StatusCode::UNPROCESSABLE_ENTITY
            );
            assert_eq!(std::fs::read(&auth_path).unwrap(), before);
            assert!(state
                .identity_manager()
                .unwrap()
                .lock()
                .await
                .credentials()
                .is_empty());

            crate::auth::fail_owner_enrollment_once_for_test(
                root.path(),
                crate::auth::OwnerEnrollmentTestFault::AfterTerminal,
            );
            assert_eq!(
                guided_owner_http(&app, "/complete", &cookie, completion.clone())
                    .await
                    .0,
                StatusCode::INTERNAL_SERVER_ERROR
            );
            drop(app);
            drop(state);
            let state = test_gateway_state(root.path());
            let app = guided_owner_test_router(state.clone());
            let (status, _, completed) =
                guided_owner_http(&app, "/complete", &cookie, completion.clone()).await;
            assert_eq!(status, StatusCode::OK, "{completed}");
            let principal = crate::auth::load_principal_for_proof_binding(
                root.path(),
                completed["proof_binding_id"].as_str().unwrap(),
            )
            .unwrap();
            let profile = crate::collaboration_profile_authority::load_profile_authority(
                root.path(),
                &principal.principal_id,
                &principal.localhost_root,
            )
            .unwrap();
            if intent["purpose"] == "create" {
                assert_eq!(profile.as_ref().unwrap().document().display_name, "Alice");
                assert_eq!(
                    principal.initial_profile_display_name.as_deref(),
                    Some("Alice")
                );
            } else {
                assert!(profile.is_none());
                assert!(principal.initial_profile_display_name.is_none());
            }
            let profile_before =
                profile.map(|value| serde_json::to_value(value.document()).unwrap());
            let mut retry = completion;
            retry.as_object_mut().unwrap().remove("response");
            let (status, _, replay) = guided_owner_http(&app, "/complete", &cookie, retry).await;
            assert_eq!(status, StatusCode::OK, "{replay}");
            assert_eq!(replay["session_id"], completed["session_id"]);
            assert_eq!(
                crate::collaboration_profile_authority::load_profile_authority(
                    root.path(),
                    &principal.principal_id,
                    &principal.localhost_root
                )
                .unwrap()
                .map(|value| serde_json::to_value(value.document()).unwrap()),
                profile_before
            );
            let auth = crate::auth::load_auth_state(root.path()).unwrap();
            assert_eq!(
                (
                    auth.principals.len(),
                    auth.sessions.len(),
                    state
                        .identity_manager()
                        .unwrap()
                        .lock()
                        .await
                        .credentials()
                        .len()
                ),
                (1, 1, 1)
            );
        }
    }

    #[tokio::test]
    async fn guided_guest_https_cookie_is_separate_from_remote_owner_authority() {
        use tower::ServiceExt;
        let root = local_profile_fixture_root();
        let state = test_gateway_state(root.path());
        let app = guided_owner_test_router(state.clone());
        let request = |cookie: &str| {
            axum::http::Request::builder()
                .method("POST")
                .uri("/begin")
                .header("host", "home.example")
                .header("origin", "https://home.example")
                .header("x-forwarded-proto", "https")
                .header("content-type", "application/json")
                .header("cookie", cookie)
                .extension(ConnectInfo("192.0.2.5:1234".parse::<SocketAddr>().unwrap()))
                .body(axum::body::Body::from(
                    json!({"intent": {"purpose": "recover"}}).to_string(),
                ))
                .unwrap()
        };
        let guest_cookie = format!("__Host-elastos-guest-registration={}", "a".repeat(64));
        let denied = app.clone().oneshot(request(&guest_cookie)).await.unwrap();
        assert_eq!(denied.status(), StatusCode::FORBIDDEN);
        assert!(denied.headers().get(SET_COOKIE).is_none());
        assert!(state
            .identity_manager()
            .unwrap()
            .lock()
            .await
            .credentials()
            .is_empty());
        let credential = test_credential();
        store_test_credential(root.path(), credential.clone());
        seed_test_passkey_principal(
            &state,
            &credential,
            "https://home.example",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        crate::auth::set_guest_registration_enabled(root.path(), true, crate::auth::now_ts())
            .unwrap();
        let allowed = app.oneshot(request("")).await.unwrap();
        assert_eq!(allowed.status(), StatusCode::OK);
        let cookies = allowed
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .collect::<Vec<_>>();
        assert_eq!(cookies.len(), 1);
        let cookie = cookies[0].to_str().unwrap();
        assert!(cookie.starts_with("__Host-elastos-guest-registration="));
        assert!(cookie.ends_with("; Path=/; HttpOnly; SameSite=Strict; Secure"));
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("home.example"));
        headers.insert("origin", HeaderValue::from_static("https://home.example"));
        headers.insert(
            "cookie",
            HeaderValue::from_str(cookie.split(';').next().unwrap()).unwrap(),
        );
        assert!(owner_claim(&headers).unwrap().is_none());
        assert!(
            guest_registration_client_claim(&headers, "https://home.example")
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn guided_guest_http_disabled_policy_rejects_intent_before_effects() {
        let root = local_profile_fixture_root();
        let state = test_gateway_state(root.path());
        let credential = test_credential();
        store_test_credential(root.path(), credential.clone());
        seed_test_passkey_principal(
            &state,
            &credential,
            "http://localhost:61180",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let app = guided_owner_test_router(state.clone());
        let auth_path = crate::auth::auth_state_path(root.path()).unwrap();
        let before = std::fs::read(&auth_path).unwrap();
        let credential_path = root.path().join("identity/credentials.json");
        let credentials_before = std::fs::read(&credential_path).unwrap();
        for intent in [
            json!({"purpose": "create", "public_name": "Alice"}),
            json!({"purpose": "recover"}),
        ] {
            assert_eq!(
                guided_owner_http(&app, "/begin", "", json!({"intent": intent}))
                    .await
                    .0,
                StatusCode::FORBIDDEN
            );
            assert_eq!(std::fs::read(&auth_path).unwrap(), before);
            assert_eq!(std::fs::read(&credential_path).unwrap(), credentials_before);
        }
    }

    #[tokio::test]
    async fn guided_guest_passkey_http_create_recover_keeps_role_and_replays_completion() {
        for intent in [
            json!({"purpose": "create", "public_name": "Alice"}),
            json!({"purpose": "recover"}),
        ] {
            let root = local_profile_fixture_root();
            let state = test_gateway_state(root.path());
            let credential = test_credential();
            store_test_credential(root.path(), credential.clone());
            seed_test_passkey_principal(
                &state,
                &credential,
                "http://localhost:61180",
                crate::auth::RuntimePrincipalRole::Admin,
            );
            crate::auth::set_guest_registration_enabled(root.path(), true, crate::auth::now_ts())
                .unwrap();
            let admin = crate::auth::load_auth_state(root.path())
                .unwrap()
                .principals[0]
                .clone();
            let app = guided_owner_test_router(state.clone());
            let (status, cookie, begin) =
                guided_owner_http(&app, "/begin", "", json!({"intent": intent})).await;
            assert_eq!(
                status,
                StatusCode::OK,
                "enabled guest {intent} rejected: {begin}"
            );
            assert!(cookie.starts_with("elastos-guest-registration="));
            assert!(!cookie.contains("owner-claim"));
            let mut response = crate::auth::owner_attestation_for_test(
                begin["options"]["publicKey"]["challenge"].as_str().unwrap(),
                "localhost",
                "http://localhost:61180",
            );
            response.response.transports = vec!["hybrid".into()];
            response.authenticator_attachment = Some("cross-platform".into());
            let completion = json!({
                "ceremony_id": begin["ceremony_id"],
                "response": response,
                "intent": intent,
            });
            let credentials_before =
                std::fs::read(root.path().join("identity/credentials.json")).unwrap();
            for wrong_cookie in [
                String::new(),
                format!("elastos-owner-claim={}", "a".repeat(64)),
                format!("elastos-guest-registration={}", "b".repeat(64)),
                format!("{cookie}; {cookie}"),
            ] {
                assert_eq!(
                    guided_owner_http(&app, "/complete", &wrong_cookie, completion.clone())
                        .await
                        .0,
                    StatusCode::FORBIDDEN
                );
            }
            let mut missing_intent = completion.clone();
            missing_intent.as_object_mut().unwrap().remove("intent");
            assert_eq!(
                guided_owner_http(&app, "/complete", &cookie, missing_intent)
                    .await
                    .0,
                StatusCode::UNPROCESSABLE_ENTITY
            );
            let mut changed_intent = completion.clone();
            changed_intent["intent"] = json!({"purpose": "create", "public_name": "Other"});
            assert_eq!(
                guided_owner_http(&app, "/complete", &cookie, changed_intent)
                    .await
                    .0,
                StatusCode::FORBIDDEN
            );
            assert_eq!(
                std::fs::read(root.path().join("identity/credentials.json")).unwrap(),
                credentials_before
            );
            // The server accepts completion, but the client loses the response.
            let (status, _, _) =
                guided_owner_http(&app, "/complete", &cookie, completion.clone()).await;
            assert_eq!(status, StatusCode::OK);
            let settled = crate::auth::load_auth_state(root.path()).unwrap();
            assert_eq!((settled.principals.len(), settled.sessions.len()), (2, 1));
            let guest = settled
                .principals
                .iter()
                .find(|principal| principal.principal_id != admin.principal_id)
                .unwrap();
            assert_eq!(guest.role, crate::auth::RuntimePrincipalRole::Guest);
            assert_eq!(
                guest.passkey_added_from.as_deref(),
                Some("Saved on a phone or tablet")
            );
            let profile_before = crate::collaboration_profile_authority::load_profile_authority(
                root.path(),
                &guest.principal_id,
                &guest.localhost_root,
            )
            .unwrap()
            .map(|profile| serde_json::to_value(profile.document()).unwrap());
            if intent["purpose"] == "create" {
                assert_eq!(guest.initial_profile_display_name.as_deref(), Some("Alice"));
                assert_eq!(profile_before.as_ref().unwrap()["display_name"], "Alice");
            } else {
                assert!(guest.initial_profile_display_name.is_none());
                assert!(profile_before.is_none());
            }
            drop(app);
            drop(state);
            let state = test_gateway_state(root.path());
            let app = guided_owner_test_router(state.clone());
            for _ in 0..2 {
                let (status, _, replay) =
                    guided_owner_http(&app, "/complete", &cookie, completion.clone()).await;
                assert_eq!(status, StatusCode::OK, "{intent} retry failed: {replay}");
                assert_eq!(replay["principal_id"], guest.principal_id);
                assert_eq!(replay["session_id"], settled.sessions[0].grant.session_id);
                assert_eq!(replay["proof_binding_id"], guest.proof_binding_id);
            }
            let after = crate::auth::load_auth_state(root.path()).unwrap();
            assert_eq!((after.principals.len(), after.sessions.len()), (2, 1));
            let same_admin = after
                .principals
                .iter()
                .find(|principal| principal.principal_id == admin.principal_id)
                .unwrap();
            assert_eq!(
                serde_json::to_value(same_admin).unwrap(),
                serde_json::to_value(&admin).unwrap()
            );
            assert_eq!(
                after
                    .principals
                    .iter()
                    .filter(|principal| principal.role == crate::auth::RuntimePrincipalRole::Guest)
                    .count(),
                1
            );
            let credentials = state.identity_manager().unwrap().lock().await.credentials();
            assert_eq!(credentials.len(), 2);
            assert_eq!(
                credentials
                    .iter()
                    .filter(|item| item.credential_id == credential.credential_id)
                    .count(),
                1
            );
            assert_eq!(
                serde_json::to_value(
                    credentials
                        .iter()
                        .find(|item| item.credential_id == credential.credential_id)
                        .unwrap()
                )
                .unwrap(),
                serde_json::to_value(&credential).unwrap()
            );
            assert_eq!(
                crate::collaboration_profile_authority::load_profile_authority(
                    root.path(),
                    &guest.principal_id,
                    &guest.localhost_root,
                )
                .unwrap()
                .map(|profile| serde_json::to_value(profile.document()).unwrap()),
                profile_before
            );
        }
    }

    #[tokio::test]
    async fn first_owner_registration_public_complete_returns_forbidden() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        let mut headers = HeaderMap::new();
        headers.insert("origin", HeaderValue::from_static("https://home.example"));
        let input = serde_json::from_value(json!({
            "ceremony_id": "passkey:register:absent",
            "intent": {"purpose": "recover"},
            "response": {
                "id": "fixture", "rawId": "fixture", "type": "public-key",
                "response": { "clientDataJson": "AA", "attestationObject": "AA" }
            }
        }))
        .unwrap();
        let response =
            passkey_register_complete(State(state.clone()), None, headers, Json(input)).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        assert!(
            !state
                .identity_manager()
                .unwrap()
                .lock()
                .await
                .status()
                .registered
        );
        assert_eq!(
            crate::auth::active_passkey_principal_count(temp.path()).unwrap(),
            0
        );
    }

    #[test]
    fn wallet_connector_bridge_refusal_is_typed_even_with_context() {
        let error =
            anyhow::Error::new(WalletConnectorBridgeRequired).context("wallet link refused");
        assert_eq!(auth_error_response(error).status(), StatusCode::FORBIDDEN);
    }

    #[test]
    fn registration_denial_is_typed_even_with_context() {
        for error in [
            anyhow::Error::new(crate::auth::OwnerEnrollmentDenied),
            anyhow::Error::new(PasskeyRegistrationDenied::GuestRegistrationDisabled),
        ] {
            let error = error.context("enrollment refused");
            assert_eq!(auth_error_response(error).status(), StatusCode::FORBIDDEN);
        }
        assert_eq!(
            auth_error_response(anyhow::anyhow!("storage failure")).status(),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    #[test]
    fn owner_enrollment_orphan_login_cannot_create_authority() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        let credential = test_credential();
        store_test_credential(temp.path(), credential.clone());
        let credentials_path = temp.path().join("identity/credentials.json");
        let before = std::fs::read(&credentials_path).unwrap();
        assert!(issue_named_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://home.example",
            true,
            "passkey authentication verified and session granted",
            None
        )
        .is_err());
        assert_eq!(std::fs::read(credentials_path).unwrap(), before);
        let auth = crate::auth::load_auth_state(temp.path()).unwrap();
        assert!(auth.principals.is_empty());
        assert!(auth.sessions.is_empty());
    }

    #[tokio::test]
    async fn first_owner_registration_rejects_public_origin() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("127.0.0.1:8090"));
        headers.insert(
            "origin",
            HeaderValue::from_static("https://elastos.elacitylabs.com"),
        );

        let response = passkey_register_begin_inner(&state, &headers, false, None)
            .await
            .unwrap_err();

        assert!(response
            .downcast_ref::<crate::auth::OwnerEnrollmentDenied>()
            .is_some());
    }

    fn assert_passkey_registration_name(options: &CreationOptions, expected: &str) {
        let user = &options.public_key.user;
        assert_eq!(user.name, expected);
        assert_eq!(user.display_name, expected);
        assert!(user.name.len() <= 64);
        assert!(!user.id.is_empty());
        // Check the wire spelling consumed by all browser registration paths.
        let wire = serde_json::to_value(options).unwrap();
        assert_eq!(wire["publicKey"]["user"]["displayName"], expected);
        assert_eq!(wire["publicKey"]["user"]["name"], expected);
    }

    #[tokio::test]
    async fn passkey_registration_names_first_account_guest_and_ports() {
        for port in [8090, 8091] {
            let root = local_profile_fixture_root();
            let state = test_gateway_state(root.path());
            let mut headers = HeaderMap::new();
            headers.insert(
                "origin",
                format!("http://localhost:{port}").parse().unwrap(),
            );
            prepare_owner_claim(&mut headers, true).unwrap();
            let intent = crate::auth::PasskeyEnrollmentIntent::Create {
                public_name: "Anders".into(),
            };
            let owner = passkey_register_begin_inner(&state, &headers, true, Some(&intent))
                .await
                .unwrap();
            let expected = format!("Anders · ElastOS Home (localhost:{port})");
            assert_passkey_registration_name(owner.options.as_ref().unwrap(), &expected);
            assert_eq!(
                owner.options.as_ref().unwrap().public_key.rp.id,
                "localhost"
            );

            let credential = test_credential();
            store_test_credential(root.path(), credential.clone());
            seed_test_passkey_principal(
                &state,
                &credential,
                &format!("http://localhost:{port}"),
                crate::auth::RuntimePrincipalRole::Admin,
            );
            crate::auth::set_guest_registration_enabled(root.path(), true, crate::auth::now_ts())
                .unwrap();
            let guest_intent = crate::auth::PasskeyEnrollmentIntent::Create {
                public_name: "Sasha".into(),
            };
            let guest = passkey_register_begin_inner(&state, &headers, true, Some(&guest_intent))
                .await
                .unwrap();
            assert_passkey_registration_name(
                guest.options.as_ref().unwrap(),
                &format!("Sasha · ElastOS Home (localhost:{port})"),
            );
            let recover_intent = crate::auth::PasskeyEnrollmentIntent::Recover {};
            let guest_recovery =
                passkey_register_begin_inner(&state, &headers, true, Some(&recover_intent))
                    .await
                    .unwrap();
            assert_passkey_registration_name(
                guest_recovery.options.as_ref().unwrap(),
                &format!("Account recovery · ElastOS Home (localhost:{port})"),
            );
            let legacy_guest = passkey_register_begin_inner(&state, &headers, true, None)
                .await
                .unwrap();
            assert_passkey_registration_name(
                legacy_guest.options.as_ref().unwrap(),
                &format!("Guest · ElastOS Home (localhost:{port})"),
            );
        }
    }

    #[tokio::test]
    async fn passkey_registration_names_add_and_owner_recovery() {
        let root = local_profile_fixture_root();
        let state = test_gateway_state(root.path());
        let account = passkey_add_account(
            root.path(),
            "named-owner",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let approval = passkey_add_approval(root.path(), &account);
        let add = begin_passkey_add_for(&state, &account, approval)
            .await
            .unwrap();
        assert_passkey_registration_name(
            add.options.as_ref().unwrap(),
            "Account holder · ElastOS Home (localhost:61180)",
        );
        let principal = records_for(root.path(), &account.principal_id).remove(0);
        crate::auth::store_test_principal_root_protection(root.path(), &account.principal_id);
        crate::collaboration_profile_authority::ensure_initial_profile_authority(
            root.path(),
            &principal.principal_id,
            &principal.localhost_root,
            &principal.proof_binding_id,
            "First name",
            crate::auth::now_ts(),
        )
        .unwrap();
        crate::collaboration_profile_authority::update_profile_authority(
            root.path(),
            &principal.principal_id,
            &principal.localhost_root,
            &principal.proof_binding_id,
            "Anders",
            None,
            crate::auth::now_ts(),
        )
        .unwrap();
        let renamed = begin_passkey_add_for(
            &state,
            &account,
            passkey_add_approval(root.path(), &account),
        )
        .await
        .unwrap();
        assert_passkey_registration_name(
            renamed.options.as_ref().unwrap(),
            "Anders · ElastOS Home (localhost:61180)",
        );
        let path = crate::collaboration_profile_authority::profile_authority_path(
            root.path(),
            &principal.localhost_root,
        )
        .unwrap();
        let original_profile = std::fs::read(&path).unwrap();
        std::fs::write(&path, b"damaged fixture profile").unwrap();
        let fallback = begin_passkey_add_for(
            &state,
            &account,
            passkey_add_approval(root.path(), &account),
        )
        .await
        .unwrap();
        assert_passkey_registration_name(
            fallback.options.as_ref().unwrap(),
            "Account holder · ElastOS Home (localhost:61180)",
        );
        std::fs::write(path, original_profile).unwrap();
        let code = crate::auth::arm_owner_recovery(
            root.path(),
            "http://localhost:61180",
            "localhost",
            300,
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("origin", HeaderValue::from_static("http://localhost:61180"));
        headers.insert(OWNER_RECOVERY_HEADER, code.parse().unwrap());
        let recovery = owner_recovery_begin_inner(&state, &headers).await.unwrap();
        assert_passkey_registration_name(
            &recovery.options,
            "Account recovery · ElastOS Home (localhost:61180)",
        );
    }

    #[test]
    fn passkey_registration_names_bound_utf8_plain_text_and_keep_user_id() {
        let root = local_profile_fixture_root();
        let mut manager = elastos_identity::IdentityManager::new(root.path().into()).unwrap();
        let mut options = manager
            .begin_principal_registration("label", "localhost", "http://localhost:8090")
            .unwrap();
        let id = options.public_key.user.id.clone();
        for account in [
            "界".repeat(64),
            "<Anders>\n\u{202e}".to_string(),
            String::new(),
        ] {
            crate::auth::name_passkey_registration(&mut options, &account, "http://localhost:8090")
                .unwrap();
            assert!(options.public_key.user.name.len() <= 64);
            assert!(options
                .public_key
                .user
                .name
                .ends_with(" · ElastOS Home (localhost:8090)"));
            assert!(!options.public_key.user.name.chars().any(char::is_control));
            assert!(!options
                .public_key
                .user
                .name
                .contains(['<', '>', '\u{202e}']));
            assert_eq!(options.public_key.user.id, id);
        }
        let long_origin = format!("https://{}.example:8443", "long".repeat(20));
        crate::auth::name_passkey_registration(&mut options, "Anders", &long_origin).unwrap();
        assert!(options.public_key.user.name.len() <= 64);
        assert!(options.public_key.user.name.ends_with(".example:8443)"));
        assert!(!options.public_key.user.name.contains("https://"));
        assert_eq!(options.public_key.user.id, id);
    }

    #[tokio::test]
    async fn first_owner_registration_accepts_local_runtime() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("localhost:61180"));
        headers.insert("origin", HeaderValue::from_static("http://localhost:61180"));
        prepare_owner_claim(&mut headers, true).unwrap();

        let response = passkey_register_begin_inner(&state, &headers, true, None)
            .await
            .unwrap();

        assert_eq!(response.schema, "elastos.auth.passkey.register.begin/v1");
        assert_eq!(
            response.options.as_ref().unwrap().public_key.rp.id,
            "localhost"
        );
    }

    #[tokio::test]
    async fn allowed_https_guest_passkey_registration_binds_begin_origin() {
        let temp = local_profile_fixture_root();
        let state = test_gateway_state(temp.path());
        let credential = test_credential();
        store_test_credential(temp.path(), credential.clone());
        seed_test_passkey_principal(
            &state,
            &credential,
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let admin = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test existing admin",
        )
        .unwrap();
        crate::auth::set_guest_registration_enabled(temp.path(), true, crate::auth::now_ts())
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("origin", HeaderValue::from_static("https://home.example"));
        let begin = passkey_register_begin_inner(&state, &headers, false, None)
            .await
            .unwrap();
        assert_eq!(
            begin.options.as_ref().unwrap().public_key.rp.id,
            "home.example"
        );

        // A fmt:none ES256 attestation using the P-256 generator point.
        let credential_id = b"https-guest";
        let mut auth_data = Sha256::digest(b"home.example").to_vec();
        auth_data.push(0x45); // user present, user verified, attested credential
        auth_data.extend_from_slice(&[0; 20]); // sign count and AAGUID
        auth_data.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(credential_id);
        auth_data.extend_from_slice(
            &hex::decode(concat!(
                "a5010203262001215820",
                "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
                "225820",
                "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
            ))
            .unwrap(),
        );
        let mut attestation = vec![0xa3, 0x63];
        attestation.extend_from_slice(b"fmt");
        attestation.push(0x64);
        attestation.extend_from_slice(b"none");
        attestation.push(0x67);
        attestation.extend_from_slice(b"attStmt");
        attestation.extend_from_slice(&[0xa0, 0x68]);
        attestation.extend_from_slice(b"authData");
        attestation.extend_from_slice(&[0x58, u8::try_from(auth_data.len()).unwrap()]);
        attestation.extend_from_slice(&auth_data);
        let response_for = |challenge: &str| {
            serde_json::from_value::<RegistrationResponse>(json!({
                "id": URL_SAFE_NO_PAD.encode(credential_id),
                "rawId": URL_SAFE_NO_PAD.encode(credential_id),
                "type": "public-key",
                "authenticatorAttachment": "cross-platform",
                "response": {
                    "clientDataJson": URL_SAFE_NO_PAD.encode(json!({
                        "type": "webauthn.create", "challenge": challenge,
                        "origin": "https://home.example"
                    }).to_string()),
                    "attestationObject": URL_SAFE_NO_PAD.encode(&attestation),
                    "transports": ["hybrid"]
                }
            }))
            .unwrap()
        };
        let response = response_for(&begin.options.as_ref().unwrap().public_key.challenge);
        let result = passkey_register_complete_inner(
            &state,
            &headers,
            PasskeyRegisterCompleteRequest {
                ceremony_id: begin.ceremony_id,
                intent: None,
                response: Some(response),
                display_name: Some("Private guest label".into()),
                profile_display_name: Some("Public guest name".into()),
            },
            false,
        )
        .await
        .unwrap();
        assert!(!result.home_token.is_empty());
        assert_ne!(result.principal_id, admin.principal_id);
        let guest_principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &result.proof_binding_id)
                .unwrap();
        assert_eq!(guest_principal.display_name, "Private guest label");
        assert_eq!(
            guest_principal.passkey_added_from.as_deref(),
            Some("Saved on a phone or tablet")
        );
        assert_eq!(
            guest_principal.initial_profile_display_name.as_deref(),
            Some("Public guest name")
        );
        assert_eq!(
            crate::collaboration_profile_authority::load_profile_authority(
                temp.path(),
                &guest_principal.principal_id,
                &guest_principal.localhost_root
            )
            .unwrap()
            .unwrap()
            .document()
            .display_name,
            "Public guest name"
        );
        assert_eq!(
            crate::auth::load_principal_for_proof_binding(temp.path(), &result.proof_binding_id)
                .unwrap()
                .role,
            crate::auth::RuntimePrincipalRole::Guest
        );
        let manager = state.identity_manager().unwrap();
        let manager = manager.lock().await;
        assert_eq!(manager.credentials().len(), 2);
        assert!(manager
            .credentials()
            .iter()
            .any(|credential| credential.rp_id == "home.example"));
        drop(manager);
        let credential_path = temp.path().join("identity/credentials.json");
        let auth_path = crate::auth::auth_state_path(temp.path()).unwrap();
        let credential_bytes = std::fs::read(&credential_path).unwrap();
        let auth_bytes = std::fs::read(&auth_path).unwrap();
        let fresh = passkey_register_begin_inner(&state, &headers, false, None)
            .await
            .unwrap();
        assert!(passkey_register_complete_inner(
            &state,
            &headers,
            PasskeyRegisterCompleteRequest {
                ceremony_id: fresh.ceremony_id,
                intent: None,
                response: Some(response_for(
                    &fresh.options.as_ref().unwrap().public_key.challenge
                )),
                display_name: None,
                profile_display_name: None,
            },
            false,
        )
        .await
        .is_err());
        // A fresh fmt:none ceremony cannot adopt another person's existing key.
        assert_eq!(std::fs::read(&credential_path).unwrap(), credential_bytes);
        assert_eq!(std::fs::read(&auth_path).unwrap(), auth_bytes);
    }

    #[test]
    fn first_owner_registration_distinguishes_local_and_proxied_clients() {
        let peer = "127.0.0.1:61180".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("localhost:61180"));
        headers.insert("origin", HeaderValue::from_static("http://localhost:61180"));
        assert!(local_first_owner_registration(&headers, Some(peer)));

        headers.insert("x-forwarded-for", HeaderValue::from_static("203.0.113.8"));
        assert!(!local_first_owner_registration(&headers, Some(peer)));
        assert!(!local_first_owner_registration(&headers, None));
    }

    #[test]
    fn passkey_session_grant_is_runtime_bound_and_active() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        let credential = test_credential();
        seed_test_passkey_principal(
            &state,
            &credential,
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );

        let response = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();

        assert_eq!(response.schema, "elastos.auth.passkey.verify/v2");
        assert_eq!(
            serde_json::to_value(&response.profile_readiness).unwrap(),
            serde_json::json!({
                "schema": "elastos.profile.readiness/v1",
                "status": "setup_required",
            })
        );
        assert!(response
            .proof_binding_id
            .starts_with("proof:passkey:elastos.elacitylabs.com:"));
        assert!(crate::auth::is_auth_session_active(
            temp.path(),
            &response.session_id,
            crate::auth::now_ts()
        )
        .unwrap());
        let principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &response.proof_binding_id)
                .unwrap();
        assert_eq!(principal.role, crate::auth::RuntimePrincipalRole::Admin);
        assert!(principal.localhost_root.starts_with("localhost://Users/"));
        assert!(!response.home_token.is_empty());
        assert!(!response.system_token.is_empty());
    }

    #[test]
    fn each_passkey_gets_its_own_principal_root_and_role() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        seed_test_passkey_principal(
            &state,
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Guest,
        );

        let first = issue_passkey_session_grant(
            &state,
            "same-identity-store-user",
            &test_credential(),
            "https://elastos.elacitylabs.com",
            true,
            "first passkey",
        )
        .unwrap();
        let second = issue_passkey_session_grant(
            &state,
            "same-identity-store-user",
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            true,
            "second passkey",
        )
        .unwrap();

        let first_principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &first.proof_binding_id)
                .unwrap();
        let second_principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &second.proof_binding_id)
                .unwrap();
        assert_eq!(
            first_principal.role,
            crate::auth::RuntimePrincipalRole::Admin
        );
        assert_eq!(
            second_principal.role,
            crate::auth::RuntimePrincipalRole::Guest
        );
        assert_ne!(first.principal_id, second.principal_id);
        assert_ne!(
            first_principal.localhost_root,
            second_principal.localhost_root
        );
    }

    #[test]
    fn passkey_registration_hint_uses_request_platform_and_browser() {
        for (agent, expected) in [
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X) Version/18.0 Safari/605.1.15",
                Some("Safari on Mac or iPad"),
            ),
            (
                "Mozilla/5.0 (Linux; Android 14) Chrome/130.0 Safari/537.36",
                Some("Chrome on Android"),
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS) CriOS/130.0 Mobile Safari/604.1",
                Some("Chrome on iPhone"),
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0) Chrome/130.0 Safari/537.36 Edg/130.0",
                Some("Edge on Windows"),
            ),
            (
                "Mozilla/5.0 (iPad) FxiOS/130.0 Safari/605.1",
                Some("Firefox on iPad"),
            ),
            ("<script>unknown</script>", None),
            ("", None),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(
                axum::http::header::USER_AGENT,
                HeaderValue::from_str(agent).unwrap(),
            );
            assert_eq!(passkey_added_from(&headers).as_deref(), expected);
        }
        assert_eq!(passkey_added_from(&HeaderMap::new()), None);
    }

    #[test]
    fn passkey_registration_hint_uses_authenticator_and_survives_label_write_failure() {
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::USER_AGENT,
            HeaderValue::from_static(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X) Version/18 Safari/605.1",
            ),
        );
        let mut response =
            crate::auth::owner_attestation_for_test("AA", "localhost", "http://localhost");
        response.authenticator_attachment = Some("cross-platform".into());
        response.response.transports = vec!["hybrid".into(), "internal".into()];
        assert_eq!(
            passkey_registration_hint(&headers, Some(&response)).as_deref(),
            Some("Saved on a phone or tablet (added from Safari on Mac or iPad)")
        );
        response.authenticator_attachment = Some("platform".into());
        assert_eq!(
            passkey_registration_hint(&headers, Some(&response)).as_deref(),
            Some("Device passkey (added from Safari on Mac or iPad)")
        );
        response.response.transports.clear();
        response.authenticator_attachment = Some("cross-platform".into());
        assert_eq!(
            passkey_registration_hint(&HeaderMap::new(), Some(&response)).as_deref(),
            Some("Another device or security key")
        );
        // A file where the data directory belongs forces the real save to fail.
        // The shared helper returns success to every registration completion path.
        let root = tempfile::tempdir().unwrap();
        let blocked = root.path().join("blocked");
        std::fs::write(&blocked, b"fixture").unwrap();
        assert!(crate::auth::set_passkey_added_from(&blocked, "fixture", Some("label")).is_err());
        record_passkey_added_from(&blocked, &headers, "fixture", Some(&response));
    }

    #[tokio::test]
    async fn passkey_http_stores_registration_hint_and_marks_only_this_windows_key() {
        let temp = tempfile::tempdir().unwrap();
        let mut owner = passkey_add_account(
            temp.path(),
            "owner",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        owner.host_headers.insert(
            axum::http::header::USER_AGENT,
            HeaderValue::from_static(
                "Mozilla/5.0 (Macintosh; Intel Mac OS X) Version/18.0 Safari/605.1.15",
            ),
        );
        let old_binding = records_for(temp.path(), &owner.principal_id)[0]
            .proof_binding_id
            .clone();
        let state = test_gateway_state(temp.path());
        let app = passkey_removal_test_router(state.clone());
        let (status, _, begin) = passkey_http(
            &app,
            "/api/auth/passkey/add/begin",
            &owner.host_headers,
            json!({"schema": PASSKEY_ADD_BEGIN_REQUEST_SCHEMA, "app_token": owner.system_token,
                "step_up_token": passkey_add_approval(temp.path(), &owner)}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{begin}");
        let mut response = crate::auth::passkey_attestation_with_id_for_test(
            begin["options"]["publicKey"]["challenge"].as_str().unwrap(),
            "localhost",
            "http://localhost:61180",
            b"named-backup",
        );
        response.response.transports = vec!["hybrid".into()];
        response.authenticator_attachment = Some("cross-platform".into());
        let (status, _, added) = passkey_http(
            &app,
            "/api/auth/passkey/add/complete",
            &owner.host_headers,
            json!({"schema": PASSKEY_ADD_COMPLETE_REQUEST_SCHEMA, "app_token": owner.system_token,
                "ceremony_id": begin["ceremony_id"], "response": response}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{added}");
        let added_id = added["proof_binding_id"].as_str().unwrap();
        // Read persisted facts afresh, rather than relying on a response or cache.
        assert_eq!(
            crate::auth::load_principal_for_proof_binding(temp.path(), added_id)
                .unwrap()
                .passkey_added_from
                .as_deref(),
            Some("Saved on a phone or tablet (added from Safari on Mac or iPad)")
        );
        let http_list = passkey_list(State(state.clone()), owner.host_headers.clone()).await;
        assert_eq!(http_list.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(http_list.into_body(), 65536)
            .await
            .unwrap();
        let listed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            listed["passkeys"]
                .as_array()
                .unwrap()
                .iter()
                .find(|key| key["proof_binding_id"] == added_id)
                .unwrap()["added_from"],
            "Saved on a phone or tablet (added from Safari on Mac or iPad)"
        );
        assert_eq!(
            listed["passkeys"]
                .as_array()
                .unwrap()
                .iter()
                .find(|key| key["current"] == true)
                .unwrap()["proof_binding_id"],
            old_binding
        );
        let first = passkey_list_inner(&state, &owner.host_headers)
            .await
            .unwrap();
        assert_eq!(first.passkeys.len(), 2);
        assert_eq!(first.passkeys.iter().filter(|key| key.current).count(), 1);
        let backup = first
            .passkeys
            .iter()
            .find(|key| key.proof_binding_id == added_id)
            .unwrap();
        assert!(!backup.current);
        assert_eq!(
            backup.added_from.as_deref(),
            Some("Saved on a phone or tablet (added from Safari on Mac or iPad)")
        );
        assert!(backup.created_at > 0);
        let old = first
            .passkeys
            .iter()
            .find(|key| key.proof_binding_id == old_binding)
            .unwrap();
        assert!(old.current);
        assert_eq!(old.added_from, None);
        let credential = state
            .identity_manager()
            .unwrap()
            .lock()
            .await
            .credentials()
            .into_iter()
            .find(|key| passkey_proof_binding_id(key) == added_id)
            .unwrap();
        let session = local_profile_sign_in(temp.path(), &credential);
        let session_token =
            issue_home_launch_token_for_auth_grant(temp.path(), HOME_CAPSULE_ID, &session).unwrap();
        let http_list =
            passkey_list(State(state.clone()), home_token_headers(&session_token)).await;
        assert_eq!(http_list.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(http_list.into_body(), 65536)
            .await
            .unwrap();
        let listed: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(
            listed["passkeys"]
                .as_array()
                .unwrap()
                .iter()
                .find(|key| key["current"] == true)
                .unwrap()["proof_binding_id"],
            added_id
        );
        let second = passkey_list_inner(&state, &home_token_headers(&session_token))
            .await
            .unwrap();
        assert_eq!(second.passkeys.iter().filter(|key| key.current).count(), 1);
        assert!(
            second
                .passkeys
                .iter()
                .find(|key| key.proof_binding_id == added_id)
                .unwrap()
                .current
        );
        assert_eq!(
            crate::auth::load_principal_for_proof_binding(temp.path(), added_id)
                .unwrap()
                .passkey_added_from
                .as_deref(),
            Some("Saved on a phone or tablet (added from Safari on Mac or iPad)")
        );
    }

    #[tokio::test]
    async fn passkey_list_returns_runtime_bound_credentials() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        let credential = test_credential();
        store_test_credential(temp.path(), credential.clone());
        seed_test_passkey_principal(
            &state,
            &credential,
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        crate::auth::set_principal_display_name(
            temp.path(),
            &crate::auth::load_auth_state(temp.path())
                .unwrap()
                .principals[0]
                .proof_binding_id,
            "Work laptop",
            crate::auth::now_ts(),
        )
        .unwrap();
        let grant = issue_named_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
            Some("Work laptop"),
        )
        .unwrap();
        let headers = home_token_headers(&grant.home_token);

        let response = passkey_list_inner(&state, &headers).await.unwrap();

        assert_eq!(response.schema, "elastos.auth.passkeys/v1");
        assert_eq!(response.passkeys.len(), 1);
        assert_eq!(
            response.passkeys[0].proof_binding_id,
            grant.proof_binding_id
        );
        assert_eq!(response.passkeys[0].display_name, "Work laptop");
        assert_eq!(response.passkeys[0].rp_id, "elastos.elacitylabs.com");
        assert!(response.passkeys[0].current);
    }

    #[tokio::test]
    async fn guest_passkey_list_is_scoped_to_current_principal() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        seed_test_passkey_principal(
            &state,
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let admin_credential = test_credential();
        let guest_credential = test_credential_2();
        store_test_credential(temp.path(), admin_credential.clone());
        store_test_credential(temp.path(), guest_credential.clone());
        let admin = issue_passkey_session_grant(
            &state,
            "identity-test",
            &admin_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test admin passkey grant",
        )
        .unwrap();
        let guest = issue_passkey_session_grant(
            &state,
            "identity-test",
            &guest_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test guest passkey grant",
        )
        .unwrap();

        let admin_list = passkey_list_inner(&state, &home_token_headers(&admin.home_token))
            .await
            .unwrap();
        let guest_list = passkey_list_inner(&state, &home_token_headers(&guest.home_token))
            .await
            .unwrap();

        assert_eq!(admin_list.passkeys.len(), 2);
        assert_eq!(guest_list.passkeys.len(), 1);
        assert_eq!(
            guest_list.passkeys[0].proof_binding_id,
            guest.proof_binding_id
        );
        assert!(guest_list.passkeys[0].current);
    }

    #[tokio::test]
    async fn recovery_status_is_bound_to_current_principal() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        seed_test_passkey_principal(
            &state,
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let admin_credential = test_credential();
        let guest_credential = test_credential_2();
        store_test_credential(temp.path(), admin_credential.clone());
        store_test_credential(temp.path(), guest_credential.clone());
        let admin = issue_passkey_session_grant(
            &state,
            "identity-test",
            &admin_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test admin passkey grant",
        )
        .unwrap();
        let guest = issue_passkey_session_grant(
            &state,
            "identity-test",
            &guest_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test guest passkey grant",
        )
        .unwrap();

        let admin_status = recovery_status_inner(&state, &home_token_headers(&admin.home_token))
            .await
            .unwrap();
        let guest_status = recovery_status_inner(&state, &home_token_headers(&guest.home_token))
            .await
            .unwrap();

        assert_eq!(
            admin_status.schema,
            elastos_runtime::auth::PRINCIPAL_ROOT_RECOVERY_STATUS_SCHEMA
        );
        assert_eq!(admin_status.principal_id, admin.principal_id);
        assert_eq!(guest_status.principal_id, guest.principal_id);
        assert_ne!(admin_status.localhost_root, guest_status.localhost_root);
        assert!(!guest_status.root_encrypted);
        assert!(!guest_status.recovery_configured);
        assert!(guest_status
            .required_actions
            .contains(&"create_recovery_kit".to_string()));
    }

    #[tokio::test]
    async fn recovery_status_reports_matching_root_protection() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let credential = test_credential();
        store_test_credential(temp.path(), credential.clone());
        let grant = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();
        let principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &grant.proof_binding_id)
                .unwrap();
        crate::auth::store_principal_root_protection(
            temp.path(),
            root_protection_for(&principal.principal_id, &principal.localhost_root),
        )
        .unwrap();

        let status = recovery_status_inner(&state, &home_token_headers(&grant.home_token))
            .await
            .unwrap();

        assert_eq!(status.principal_id, principal.principal_id);
        assert_eq!(status.localhost_root, principal.localhost_root);
        assert!(status.root_encrypted);
        assert!(status.protection_configured);
        assert!(status.recovery_configured);
        assert!(status.required_actions.is_empty());
    }

    #[tokio::test]
    async fn recovery_status_distinguishes_configured_protection_from_plaintext_objects() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let credential = test_credential();
        store_test_credential(temp.path(), credential.clone());
        let grant = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();
        let principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &grant.proof_binding_id)
                .unwrap();
        crate::auth::store_test_principal_root_protection(temp.path(), &principal.principal_id);
        let object_uri = format!(
            "{}/.AppData/LocalHost/GBA/ucity/rom-id.sav",
            principal.localhost_root
        );
        let object_path =
            elastos_common::localhost::rooted_localhost_fs_path(temp.path(), &object_uri).unwrap();
        std::fs::create_dir_all(object_path.parent().unwrap()).unwrap();
        std::fs::write(&object_path, b"legacy plaintext").unwrap();

        let status = recovery_status_inner(&state, &home_token_headers(&grant.home_token))
            .await
            .unwrap();

        assert!(status.protection_configured);
        assert!(!status.root_encrypted);
        assert!(status
            .required_actions
            .contains(&"migrate_declared_plaintext_objects".to_string()));
        assert!(!serde_json::to_string(&status)
            .unwrap()
            .contains(object_uri.as_str()));
    }

    #[tokio::test]
    async fn recovery_status_requires_verified_protector() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let credential = test_credential();
        store_test_credential(temp.path(), credential.clone());
        let grant = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();
        let principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &grant.proof_binding_id)
                .unwrap();
        let mut protection =
            root_protection_for(&principal.principal_id, &principal.localhost_root);
        for protector in &mut protection.protectors {
            protector.verified_at = None;
        }
        crate::auth::store_principal_root_protection(temp.path(), protection).unwrap();

        let status = recovery_status_inner(&state, &home_token_headers(&grant.home_token))
            .await
            .unwrap();

        assert_eq!(status.principal_id, principal.principal_id);
        assert_eq!(status.localhost_root, principal.localhost_root);
        assert!(status.root_encrypted);
        assert!(status.protection_configured);
        assert!(!status.recovery_configured);
        assert!(status
            .required_actions
            .contains(&"verify_recovery_before_public_guest_hosting".to_string()));
    }

    #[tokio::test]
    async fn recovery_status_ignores_cross_principal_root_protection() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        seed_test_passkey_principal(
            &state,
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let admin_credential = test_credential();
        let guest_credential = test_credential_2();
        store_test_credential(temp.path(), admin_credential.clone());
        store_test_credential(temp.path(), guest_credential.clone());
        let admin = issue_passkey_session_grant(
            &state,
            "identity-test",
            &admin_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test admin passkey grant",
        )
        .unwrap();
        let guest = issue_passkey_session_grant(
            &state,
            "identity-test",
            &guest_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test guest passkey grant",
        )
        .unwrap();
        let admin_principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &admin.proof_binding_id)
                .unwrap();
        crate::auth::store_principal_root_protection(
            temp.path(),
            root_protection_for(
                &admin_principal.principal_id,
                &admin_principal.localhost_root,
            ),
        )
        .unwrap();

        let guest_status = recovery_status_inner(&state, &home_token_headers(&guest.home_token))
            .await
            .unwrap();

        assert_eq!(guest_status.principal_id, guest.principal_id);
        assert!(!guest_status.root_encrypted);
        assert!(!guest_status.protection_configured);
        assert!(!guest_status.recovery_configured);
    }

    #[tokio::test]
    async fn recovery_status_fails_closed_for_invalid_matching_root_protection() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let credential = test_credential();
        store_test_credential(temp.path(), credential.clone());
        let grant = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();
        let principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &grant.proof_binding_id)
                .unwrap();
        let mut protection =
            root_protection_for(&principal.principal_id, &principal.localhost_root);
        protection.protectors.clear();
        let mut auth_state = crate::auth::load_auth_state(temp.path()).unwrap();
        auth_state.principal_root_protections.push(protection);
        crate::auth::save_auth_state(temp.path(), &auth_state, None).unwrap();

        let err = recovery_status_inner(&state, &home_token_headers(&grant.home_token))
            .await
            .unwrap_err()
            .to_string();

        assert!(err.contains("at least one protector"));
    }

    #[tokio::test]
    async fn recovery_status_rejects_proofless_session() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        let headers = HeaderMap::new();
        let err = recovery_status_inner(&state, &headers)
            .await
            .unwrap_err()
            .to_string();

        assert!(err.contains("home launch token"));
    }

    fn root_protection_for(
        principal_id: &str,
        localhost_root: &str,
    ) -> elastos_runtime::auth::PrincipalRootProtectionV1 {
        elastos_runtime::auth::PrincipalRootProtectionV1 {
            schema: elastos_runtime::auth::PRINCIPAL_ROOT_PROTECTION_SCHEMA.to_string(),
            principal_id: principal_id.to_string(),
            localhost_root: localhost_root.to_string(),
            data_key_id: "pdek:abc123".to_string(),
            crypto: elastos_runtime::auth::PrincipalRootCryptoProfileV1::default(),
            protectors: vec![elastos_runtime::auth::PrincipalRootProtectorV1 {
                profile_coverage: None,
                protector_id: "protector:recovery:abc123".to_string(),
                kind: elastos_runtime::auth::PrincipalRootProtectorKind::RecoveryKit,
                label: "Recovery Kit".to_string(),
                subject: None,
                created_at: 1_800_000_000,
                verified_at: Some(1_800_000_010),
                envelope: Some(elastos_runtime::auth::PrincipalRootProtectorEnvelopeV1 {
                    cipher: "aes-256-gcm".to_string(),
                    kdf: "hkdf-sha256".to_string(),
                    salt: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                    nonce: "AAAAAAAAAAAAAAAA".to_string(),
                    wrapped_data_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                }),
                archive: None,
            }],
            created_at: 1_800_000_000,
            updated_at: 1_800_000_010,
        }
    }

    fn recovery_kit_for(
        principal_id: &str,
        localhost_root: &str,
    ) -> elastos_runtime::auth::RecoveryKitV1 {
        elastos_runtime::auth::RecoveryKitV1 {
            schema: elastos_runtime::auth::RECOVERY_KIT_SCHEMA.to_string(),
            kit_id: "kit:abc123".to_string(),
            protector_id: "protector:recovery:abc123".to_string(),
            principal_id: principal_id.to_string(),
            localhost_root: localhost_root.to_string(),
            data_key_id: "pdek:abc123".to_string(),
            recovery_phrase: "aaaa-bbbb-cccc-dddd-eeee-ffff-1111-2222-3333-4444".to_string(),
            salt: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            nonce: "AAAAAAAAAAAAAAAA".to_string(),
            wrapped_data_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
            encrypted_root_descriptor: "enc:v1:metadata-ciphertext".to_string(),
            crypto: elastos_runtime::auth::PrincipalRootCryptoProfileV1 {
                recovery_kdf: "hkdf-sha256".to_string(),
                ..elastos_runtime::auth::PrincipalRootCryptoProfileV1::default()
            },
            created_at: 1_800_000_000,
            instructions: vec!["Import through ElastOS Runtime recovery.".to_string()],
        }
    }

    fn did_recovery_subject() -> &'static str {
        "did:key:z6Mkh11111111111111111111111111111111111111111"
    }

    fn did_recovery_proof_for(
        kit: &elastos_runtime::auth::RecoveryKitV1,
    ) -> elastos_runtime::auth::DidRecoveryProofV1 {
        elastos_runtime::auth::DidRecoveryProofV1 {
            schema: "elastos.did.recovery-proof/v1".to_string(),
            did: did_recovery_subject().to_string(),
            principal_id: kit.principal_id.clone(),
            localhost_root: kit.localhost_root.clone(),
            protector_id: "protector:did:abc123".to_string(),
            data_key_id: kit.data_key_id.clone(),
            nonce: "nonce:did-recovery:abc123".to_string(),
            issued_at: 1_800_000_000,
            expires_at: 1_800_000_300,
            signature: "ab".repeat(64),
        }
    }

    fn did_root_protection_for(
        kit: &elastos_runtime::auth::RecoveryKitV1,
    ) -> elastos_runtime::auth::PrincipalRootProtectionV1 {
        elastos_runtime::auth::PrincipalRootProtectionV1 {
            schema: elastos_runtime::auth::PRINCIPAL_ROOT_PROTECTION_SCHEMA.to_string(),
            principal_id: kit.principal_id.clone(),
            localhost_root: kit.localhost_root.clone(),
            data_key_id: kit.data_key_id.clone(),
            crypto: kit.crypto.clone(),
            protectors: vec![elastos_runtime::auth::PrincipalRootProtectorV1 {
                profile_coverage: None,
                protector_id: "protector:did:abc123".to_string(),
                kind: elastos_runtime::auth::PrincipalRootProtectorKind::DidRecovery,
                label: "Recovery DID".to_string(),
                subject: Some(did_recovery_subject().to_string()),
                created_at: 1_800_000_000,
                verified_at: None,
                envelope: Some(elastos_runtime::auth::PrincipalRootProtectorEnvelopeV1 {
                    cipher: "aes-256-gcm".to_string(),
                    kdf: "hkdf-sha256".to_string(),
                    salt: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                    nonce: "AAAAAAAAAAAAAAAA".to_string(),
                    wrapped_data_key: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                }),
                archive: None,
            }],
            created_at: 1_800_000_000,
            updated_at: 1_800_000_010,
        }
    }

    #[tokio::test]
    async fn recovery_kit_import_rejects_invalid_material() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let credential = test_credential();
        store_test_credential(temp.path(), credential.clone());
        let grant = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();
        let principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &grant.proof_binding_id)
                .unwrap();
        let mut kit = create_recovery_kit_for_principal(
            &grant.principal_id,
            &principal.localhost_root,
            1_800_000_000,
        )
        .unwrap();
        kit.encrypted_root_descriptor.clear();
        let request = RecoveryKitMaterialImport {
            principal_id: grant.principal_id.clone(),
            localhost_root: principal.localhost_root,
            reassign_to_current_principal: false,
            kit,
            did_recovery_proof: None,
        };

        let err =
            recovery_kit_import_inner(&state, &home_token_headers(&grant.home_token), request)
                .await
                .expect_err("invalid recovery kit material must be rejected")
                .to_string();

        assert!(err.contains("encrypted_root_descriptor"));
        let auth_state = crate::auth::load_auth_state(temp.path()).unwrap();
        let event = auth_state.audit.last().unwrap();
        assert_eq!(event.event_type, "auth.recovery_kit.import.rejected");
        assert_eq!(event.result, "denied");
        assert!(event.reason.contains("encrypted_root_descriptor"));
    }

    #[tokio::test]
    async fn recovery_kit_import_accepts_exact_kit_envelope_binding_without_prior_protection() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let credential = test_credential();
        store_test_credential(temp.path(), credential.clone());
        let grant = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();
        let principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &grant.proof_binding_id)
                .unwrap();
        let kit = create_recovery_kit_for_principal(
            &grant.principal_id,
            &principal.localhost_root,
            1_800_000_000,
        )
        .unwrap();
        let archive = crate::auth::recovery_archive_from_kit(temp.path(), &kit).unwrap();
        let protection = protection_from_recovery_kit(
            &kit,
            Some("Exact imported binding"),
            RecoveryKitDelivery::HandedToPerson,
            1_800_000_000,
            Some(archive),
        )
        .unwrap();
        crate::auth::store_principal_root_protection(temp.path(), protection).unwrap();
        let object_uri = format!(
            "{}/.AppData/LocalHost/GBA/ucity/rom-id.sav",
            principal.localhost_root
        );
        let object_path =
            elastos_common::localhost::rooted_localhost_fs_path(temp.path(), &object_uri).unwrap();
        crate::auth::write_principal_root_object(
            temp.path(),
            &grant.principal_id,
            &principal.localhost_root,
            &object_uri,
            &object_path,
            b"exact imported key",
        )
        .unwrap();
        let mut auth_state = crate::auth::load_auth_state(temp.path()).unwrap();
        auth_state.principal_root_protections.clear();
        crate::auth::save_auth_state(temp.path(), &auth_state, None).unwrap();
        let request = RecoveryKitMaterialImport {
            principal_id: grant.principal_id.clone(),
            localhost_root: principal.localhost_root.clone(),
            reassign_to_current_principal: false,
            kit: kit.clone(),
            did_recovery_proof: None,
        };

        let response =
            recovery_kit_import_inner(&state, &home_token_headers(&grant.home_token), request)
                .await
                .unwrap();

        assert_eq!(response.status, "imported");
        let status = recovery_status_inner(&state, &home_token_headers(&grant.home_token))
            .await
            .unwrap();
        assert!(status.root_encrypted);
        assert!(status.recovery_configured);
        assert_eq!(
            crate::auth::read_principal_root_object(
                temp.path(),
                &kit.principal_id,
                &kit.localhost_root,
                &object_uri,
                &object_path,
            )
            .unwrap(),
            b"exact imported key"
        );
        let auth_state = crate::auth::load_auth_state(temp.path()).unwrap();
        let event = auth_state.audit.last().unwrap();
        assert_eq!(event.event_type, "auth.recovery_kit.imported");
        assert_eq!(event.result, "ok");
    }

    #[tokio::test]
    async fn recovery_kit_import_rejects_wrong_key_binding_without_mutation() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let credential = test_credential();
        store_test_credential(temp.path(), credential.clone());
        let grant = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();
        let principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &grant.proof_binding_id)
                .unwrap();
        let exact_kit = create_recovery_kit_for_principal(
            &grant.principal_id,
            &principal.localhost_root,
            1_800_000_000,
        )
        .unwrap();
        let archive = crate::auth::recovery_archive_from_kit(temp.path(), &exact_kit).unwrap();
        let protection = protection_from_recovery_kit(
            &exact_kit,
            Some("Exact retained binding"),
            RecoveryKitDelivery::HandedToPerson,
            1_800_000_000,
            Some(archive),
        )
        .unwrap();
        crate::auth::store_principal_root_protection(temp.path(), protection).unwrap();
        let object_uri = format!(
            "{}/.AppData/LocalHost/GBA/ucity/rom-id.sav",
            principal.localhost_root
        );
        let object_path =
            elastos_common::localhost::rooted_localhost_fs_path(temp.path(), &object_uri).unwrap();
        crate::auth::write_principal_root_object(
            temp.path(),
            &grant.principal_id,
            &principal.localhost_root,
            &object_uri,
            &object_path,
            b"exact retained key",
        )
        .unwrap();
        let wrong_kit = create_recovery_kit_for_principal(
            &grant.principal_id,
            &principal.localhost_root,
            1_800_000_001,
        )
        .unwrap();
        assert_ne!(wrong_kit.data_key_id, exact_kit.data_key_id);
        let auth_state_path = crate::auth::auth_state_path(temp.path()).unwrap();
        let auth_state_before = std::fs::read(&auth_state_path).unwrap();
        let archive_key_path =
            elastos_common::localhost::rooted_localhost_fs_path(temp.path(), "ElastOS/System/Auth")
                .unwrap()
                .join("recovery-archive.key");
        let archive_key_before = std::fs::read(&archive_key_path).unwrap();
        let object_before = std::fs::read(&object_path).unwrap();

        let err = recovery_kit_import_inner(
            &state,
            &home_token_headers(&grant.home_token),
            RecoveryKitMaterialImport {
                principal_id: grant.principal_id,
                localhost_root: principal.localhost_root,
                reassign_to_current_principal: false,
                kit: wrong_kit,
                did_recovery_proof: None,
            },
        )
        .await
        .expect_err("a valid but wrong Recovery Kit must not activate the root");

        // The header names the root's key, not the kit's: D2, by name.
        let message = err.to_string();
        assert!(message.contains(crate::auth::PROTECTED_PRINCIPAL_ROOT_OBJECT_DAMAGED));
        assert!(message.contains("is labelled for key pdek:"), "{message}");
        assert_eq!(std::fs::read(auth_state_path).unwrap(), auth_state_before);
        assert_eq!(std::fs::read(archive_key_path).unwrap(), archive_key_before);
        assert_eq!(std::fs::read(object_path).unwrap(), object_before);
        assert!(crate::auth::is_auth_session_active(
            temp.path(),
            &grant.session_id,
            crate::auth::now_ts()
        )
        .unwrap());
    }

    #[tokio::test]
    async fn recovery_kit_import_requires_plaintext_migration_before_any_commit() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let credential = test_credential();
        store_test_credential(temp.path(), credential.clone());
        let grant = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();
        let principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &grant.proof_binding_id)
                .unwrap();
        let object_uri = format!(
            "{}/.AppData/LocalHost/GBA/ucity/rom-id.sav",
            principal.localhost_root
        );
        let object_path =
            elastos_common::localhost::rooted_localhost_fs_path(temp.path(), &object_uri).unwrap();
        std::fs::create_dir_all(object_path.parent().unwrap()).unwrap();
        std::fs::write(&object_path, b"existing uCity save").unwrap();
        let kit = create_recovery_kit_for_principal(
            &grant.principal_id,
            &principal.localhost_root,
            1_800_000_000,
        )
        .unwrap();
        let before = crate::auth::load_auth_state(temp.path()).unwrap();
        let archive_key_path =
            elastos_common::localhost::rooted_localhost_fs_path(temp.path(), "ElastOS/System/Auth")
                .unwrap()
                .join("recovery-archive.key");

        let err = recovery_kit_import_inner(
            &state,
            &home_token_headers(&grant.home_token),
            RecoveryKitMaterialImport {
                principal_id: grant.principal_id,
                localhost_root: principal.localhost_root.clone(),
                reassign_to_current_principal: false,
                kit,
                did_recovery_proof: None,
            },
        )
        .await
        .expect_err("plaintext migration must precede Recovery Kit import");
        let outcome = err
            .downcast_ref::<crate::auth::PrincipalRootMigrationRequiredV1>()
            .expect("typed migration-required outcome");
        let after = crate::auth::load_auth_state(temp.path()).unwrap();

        assert_eq!(outcome.plaintext_object_count, 1);
        assert_eq!(after.audit.len(), before.audit.len());
        assert_eq!(after.sessions.len(), before.sessions.len());
        assert_eq!(
            after.principal_root_protections,
            before.principal_root_protections
        );
        assert!(!archive_key_path.exists());
        assert_eq!(std::fs::read(object_path).unwrap(), b"existing uCity save");
    }

    #[test]
    fn protected_object_inventory_includes_gba_but_excludes_vm_and_provider_state() {
        let temp = tempfile::tempdir().unwrap();
        let localhost_root = crate::auth::principal_localhost_root("person:local:inventory");
        let inventory = principal_root_protected_object_inventory(temp.path(), &localhost_root);
        let uris = inventory
            .iter()
            .map(crate::auth::PrincipalRootProtectedObjectDeclarationV1::uri)
            .collect::<Vec<_>>();

        assert!(uris
            .iter()
            .any(|uri| uri.ends_with("/.AppData/LocalHost/GBA")));
        assert!(uris.iter().all(|uri| !uri.contains("/BrowserProfiles")));
        assert!(uris
            .iter()
            .all(|uri| { !uri.contains("/ProviderLogs") && !uri.contains("/.Runtime/Providers") }));
    }

    #[test]
    fn configured_principal_root_readiness_rejects_declared_plaintext() {
        let temp = tempfile::tempdir().unwrap();
        let principal_id = "person:local:startup-readiness";
        let protection =
            crate::auth::store_test_principal_root_protection(temp.path(), principal_id);
        let object_uri = format!(
            "{}/.AppData/LocalHost/GBA/ucity/legacy.sav",
            protection.localhost_root
        );
        let object_path =
            elastos_common::localhost::rooted_localhost_fs_path(temp.path(), &object_uri).unwrap();
        std::fs::create_dir_all(object_path.parent().unwrap()).unwrap();
        std::fs::write(&object_path, b"legacy save").unwrap();

        let error = verify_configured_principal_roots_ready(temp.path())
            .expect_err("Home readiness must reject declared plaintext");
        let outcome = error
            .downcast_ref::<crate::auth::PrincipalRootMigrationRequiredV1>()
            .expect("typed migration-required readiness result");

        assert_eq!(outcome.principal_id, principal_id);
        assert_eq!(outcome.plaintext_object_count, 1);
        assert_eq!(std::fs::read(object_path).unwrap(), b"legacy save");
    }

    #[tokio::test]
    async fn recovery_kit_import_consumes_matching_did_recovery_proof() {
        let temp = tempfile::tempdir().unwrap();
        let state = did_recovery_test_gateway_state(temp.path(), true).await;
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let credential = test_credential();
        store_test_credential(temp.path(), credential.clone());
        let grant = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();
        let principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &grant.proof_binding_id)
                .unwrap();
        let kit = create_recovery_kit_for_principal(
            &grant.principal_id,
            &principal.localhost_root,
            1_800_000_000,
        )
        .unwrap();
        crate::auth::store_principal_root_protection(temp.path(), did_root_protection_for(&kit))
            .unwrap();

        let response = recovery_kit_import_inner(
            &state,
            &home_token_headers(&grant.home_token),
            RecoveryKitMaterialImport {
                principal_id: grant.principal_id.clone(),
                localhost_root: principal.localhost_root,
                reassign_to_current_principal: false,
                kit: kit.clone(),
                did_recovery_proof: Some(did_recovery_proof_for(&kit)),
            },
        )
        .await
        .unwrap();

        assert_eq!(response.status, "imported");
        let protection = crate::auth::load_principal_root_protection(
            temp.path(),
            &kit.principal_id,
            &kit.localhost_root,
        )
        .unwrap()
        .unwrap();
        assert!(protection.protectors.iter().any(|protector| {
            protector.kind == elastos_runtime::auth::PrincipalRootProtectorKind::RecoveryKit
        }));
        let did = protection
            .protectors
            .iter()
            .find(|protector| {
                protector.kind == elastos_runtime::auth::PrincipalRootProtectorKind::DidRecovery
            })
            .expect("DID recovery protector should be preserved after import");
        assert_eq!(did.subject.as_deref(), Some(did_recovery_subject()));
        assert!(did.verified_at.is_some());
        assert!(did.archive.is_none());
    }

    #[tokio::test]
    async fn recovery_kit_import_rejects_unverified_did_recovery_proof() {
        let temp = tempfile::tempdir().unwrap();
        let state = did_recovery_test_gateway_state(temp.path(), false).await;
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let credential = test_credential();
        store_test_credential(temp.path(), credential.clone());
        let grant = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();
        let principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &grant.proof_binding_id)
                .unwrap();
        let kit = create_recovery_kit_for_principal(
            &grant.principal_id,
            &principal.localhost_root,
            1_800_000_000,
        )
        .unwrap();
        crate::auth::store_principal_root_protection(temp.path(), did_root_protection_for(&kit))
            .unwrap();

        let err = recovery_kit_import_inner(
            &state,
            &home_token_headers(&grant.home_token),
            RecoveryKitMaterialImport {
                principal_id: grant.principal_id,
                localhost_root: principal.localhost_root,
                reassign_to_current_principal: false,
                kit: kit.clone(),
                did_recovery_proof: Some(did_recovery_proof_for(&kit)),
            },
        )
        .await
        .expect_err("unverified DID recovery proof must fail closed")
        .to_string();

        assert!(err.contains("DID provider rejected the recovery proof"));
        let protection = crate::auth::load_principal_root_protection(
            temp.path(),
            &kit.principal_id,
            &kit.localhost_root,
        )
        .unwrap()
        .unwrap();
        assert!(protection
            .protectors
            .iter()
            .all(|protector| protector.verified_at.is_none()));
    }

    #[tokio::test]
    async fn recovery_kit_import_reassigns_orphaned_root_to_current_passkey() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        seed_test_passkey_principal(
            &state,
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let old = issue_passkey_session_grant(
            &state,
            "identity-test",
            &test_credential(),
            "https://elastos.elacitylabs.com",
            true,
            "old passkey grant",
        )
        .unwrap();
        let old_principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &old.proof_binding_id)
                .unwrap();
        let kit = create_recovery_kit_for_principal(
            &old_principal.principal_id,
            &old_principal.localhost_root,
            1_800_000_000,
        )
        .unwrap();
        let archive = crate::auth::recovery_archive_from_kit(temp.path(), &kit).unwrap();
        let protection = protection_from_recovery_kit(
            &kit,
            Some("Orphaned exact binding"),
            RecoveryKitDelivery::HandedToPerson,
            1_800_000_000,
            Some(archive),
        )
        .unwrap();
        crate::auth::store_principal_root_protection(temp.path(), protection).unwrap();
        let recovered_object_uri = format!(
            "{}/.AppData/LocalHost/GBA/ucity/rom-id.sav",
            old_principal.localhost_root
        );
        let recovered_object_path =
            elastos_common::localhost::rooted_localhost_fs_path(temp.path(), &recovered_object_uri)
                .unwrap();
        crate::auth::write_principal_root_object(
            temp.path(),
            &old_principal.principal_id,
            &old_principal.localhost_root,
            &recovered_object_uri,
            &recovered_object_path,
            b"reassigned exact key",
        )
        .unwrap();
        crate::auth::revoke_passkey_binding(
            temp.path(),
            &old.proof_binding_id,
            crate::auth::now_ts(),
        )
        .unwrap();
        let current = issue_passkey_session_grant(
            &state,
            "identity-test",
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            true,
            "replacement passkey grant",
        )
        .unwrap();
        let current_principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &current.proof_binding_id)
                .unwrap();
        assert_ne!(old_principal.principal_id, current_principal.principal_id);
        assert_ne!(
            old_principal.localhost_root,
            current_principal.localhost_root
        );

        let response = recovery_kit_import_inner(
            &state,
            &home_token_headers(&current.home_token),
            RecoveryKitMaterialImport {
                principal_id: current_principal.principal_id.clone(),
                localhost_root: current_principal.localhost_root.clone(),
                reassign_to_current_principal: true,
                kit,
                did_recovery_proof: None,
            },
        )
        .await
        .unwrap();

        assert_eq!(response.status, "reassigned");
        assert_eq!(response.principal_id, old_principal.principal_id);
        assert_eq!(response.localhost_root, old_principal.localhost_root);
        assert_eq!(
            response.previous_principal_id.as_deref(),
            Some(current_principal.principal_id.as_str())
        );
        assert_eq!(
            response.previous_localhost_root.as_deref(),
            Some(current_principal.localhost_root.as_str())
        );
        assert!(response
            .home_token
            .as_deref()
            .is_some_and(|value| !value.is_empty()));
        assert!(response
            .system_token
            .as_deref()
            .is_some_and(|value| !value.is_empty()));
        assert!(!crate::auth::is_auth_session_active(
            temp.path(),
            &current.session_id,
            crate::auth::now_ts()
        )
        .unwrap());
        let rebound =
            crate::auth::load_principal_for_proof_binding(temp.path(), &current.proof_binding_id)
                .unwrap();
        assert_eq!(rebound.principal_id, old_principal.principal_id);
        assert_eq!(rebound.localhost_root, old_principal.localhost_root);
        let status = recovery_status_inner(
            &state,
            &home_token_headers(response.home_token.as_ref().unwrap()),
        )
        .await
        .unwrap();
        assert!(status.root_encrypted);
        assert!(status.recovery_configured);
        assert_eq!(status.principal_id, old_principal.principal_id);
        assert_eq!(
            crate::auth::read_principal_root_object(
                temp.path(),
                &old_principal.principal_id,
                &old_principal.localhost_root,
                &recovered_object_uri,
                &recovered_object_path,
            )
            .unwrap(),
            b"reassigned exact key"
        );
        let auth_state = crate::auth::load_auth_state(temp.path()).unwrap();
        let event = auth_state.audit.last().unwrap();
        assert_eq!(event.event_type, "auth.recovery_kit.reassigned");
        assert_eq!(event.result, "ok");
    }

    #[tokio::test]
    async fn recovery_reassignment_precommit_failures_preserve_original_authority() {
        for fault in [
            crate::auth::RecoveryReassignmentTestFault::TokenPreparation,
            crate::auth::RecoveryReassignmentTestFault::AuditChainRejection,
            crate::auth::RecoveryReassignmentTestFault::AuthStateSave,
        ] {
            let temp = tempfile::tempdir().unwrap();
            let state = test_gateway_state(temp.path());
            seed_test_passkey_principal(
                &state,
                &test_credential(),
                "https://elastos.elacitylabs.com",
                crate::auth::RuntimePrincipalRole::Admin,
            );
            seed_test_passkey_principal(
                &state,
                &test_credential_2(),
                "https://elastos.elacitylabs.com",
                crate::auth::RuntimePrincipalRole::Guest,
            );
            let recovered = issue_passkey_session_grant(
                &state,
                "identity-test",
                &test_credential(),
                "https://elastos.elacitylabs.com",
                true,
                "recovered passkey grant",
            )
            .unwrap();
            let recovered_principal = crate::auth::load_principal_for_proof_binding(
                temp.path(),
                &recovered.proof_binding_id,
            )
            .unwrap();
            let kit = create_recovery_kit_for_principal(
                &recovered_principal.principal_id,
                &recovered_principal.localhost_root,
                1_800_000_000,
            )
            .unwrap();
            let archive = crate::auth::recovery_archive_from_kit(temp.path(), &kit).unwrap();
            crate::auth::store_principal_root_protection(
                temp.path(),
                protection_from_recovery_kit(
                    &kit,
                    Some("Recovered root"),
                    RecoveryKitDelivery::HandedToPerson,
                    1_800_000_000,
                    Some(archive),
                )
                .unwrap(),
            )
            .unwrap();
            crate::auth::revoke_passkey_binding(
                temp.path(),
                &recovered.proof_binding_id,
                crate::auth::now_ts(),
            )
            .unwrap();
            let current = issue_passkey_session_grant(
                &state,
                "identity-test",
                &test_credential_2(),
                "https://elastos.elacitylabs.com",
                true,
                "pre-reassignment passkey grant",
            )
            .unwrap();
            let current_principal = crate::auth::load_principal_for_proof_binding(
                temp.path(),
                &current.proof_binding_id,
            )
            .unwrap();
            let protection_before = serde_json::to_value(
                crate::auth::load_principal_root_protection(
                    temp.path(),
                    &kit.principal_id,
                    &kit.localhost_root,
                )
                .unwrap(),
            )
            .unwrap();
            crate::auth::inject_recovery_reassignment_test_fault(temp.path(), fault);

            let error = recovery_kit_import_inner(
                &state,
                &home_token_headers(&current.home_token),
                RecoveryKitMaterialImport {
                    principal_id: current_principal.principal_id.clone(),
                    localhost_root: current_principal.localhost_root.clone(),
                    reassign_to_current_principal: true,
                    kit: kit.clone(),
                    did_recovery_proof: None,
                },
            )
            .await
            .expect_err("fault-injected reassignment must fail");

            assert!(error.to_string().contains("injected recovery reassignment"));
            assert!(crate::auth::is_auth_session_active(
                temp.path(),
                &current.session_id,
                crate::auth::now_ts()
            )
            .unwrap());
            let unchanged = crate::auth::load_principal_for_proof_binding(
                temp.path(),
                &current.proof_binding_id,
            )
            .unwrap();
            assert_eq!(unchanged.principal_id, current_principal.principal_id);
            assert_eq!(unchanged.localhost_root, current_principal.localhost_root);
            recovery_status_inner(&state, &home_token_headers(&current.home_token))
                .await
                .expect("pre-reassignment token must remain usable");

            let auth_state = crate::auth::load_auth_state(temp.path()).unwrap();
            assert!(!auth_state.audit.iter().any(|event| {
                event.event_type == "auth.recovery_kit.reassigned" && event.result == "ok"
            }));
            assert!(!auth_state.sessions.iter().any(|stored| {
                stored.revoked_at.is_none()
                    && stored.grant.proof_binding_id == current.proof_binding_id
                    && stored.grant.principal_id == recovered_principal.principal_id
            }));
            assert_eq!(
                serde_json::to_value(
                    crate::auth::load_principal_root_protection(
                        temp.path(),
                        &kit.principal_id,
                        &kit.localhost_root,
                    )
                    .unwrap()
                )
                .unwrap(),
                protection_before
            );
        }
    }

    #[tokio::test]
    async fn recovery_kit_import_reassignment_response_sets_reissued_home_cookie() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        seed_test_passkey_principal(
            &state,
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let old = issue_passkey_session_grant(
            &state,
            "identity-test",
            &test_credential(),
            "https://elastos.elacitylabs.com",
            true,
            "old passkey grant",
        )
        .unwrap();
        let old_principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &old.proof_binding_id)
                .unwrap();
        let kit = create_recovery_kit_for_principal(
            &old_principal.principal_id,
            &old_principal.localhost_root,
            1_800_000_000,
        )
        .unwrap();
        let archive = crate::auth::recovery_archive_from_kit(temp.path(), &kit).unwrap();
        crate::auth::store_principal_root_protection(
            temp.path(),
            protection_from_recovery_kit(
                &kit,
                Some("Orphaned root"),
                RecoveryKitDelivery::HandedToPerson,
                1_800_000_000,
                Some(archive),
            )
            .unwrap(),
        )
        .unwrap();
        crate::auth::revoke_passkey_binding(
            temp.path(),
            &old.proof_binding_id,
            crate::auth::now_ts(),
        )
        .unwrap();
        let current = issue_passkey_session_grant(
            &state,
            "identity-test",
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            true,
            "replacement passkey grant",
        )
        .unwrap();
        let current_principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &current.proof_binding_id)
                .unwrap();
        let mut headers = home_token_headers(&current.home_token);
        headers.insert("host", HeaderValue::from_static("elastos.elacitylabs.com"));
        headers.insert(
            "origin",
            HeaderValue::from_static("https://elastos.elacitylabs.com"),
        );

        let bundle_principal_id = kit.principal_id.clone();
        let bundle_localhost_root = kit.localhost_root.clone();
        let import_request = FullRecoveryBundleImportRequest {
            require_profile: false,
            schema: FULL_RECOVERY_BUNDLE_IMPORT_REQUEST_SCHEMA.to_string(),
            principal_id: current_principal.principal_id,
            localhost_root: current_principal.localhost_root,
            reassign_to_current_principal: true,
            bundle: Some(serde_json::json!({
                "schema": FULL_RECOVERY_BUNDLE_SCHEMA,
                "bundle_id": "bundle:cookie-test",
                "principal_id": bundle_principal_id,
                "localhost_root": bundle_localhost_root,
                "data_kit": kit,
                "wallet_recovery_keys": [],
            })),
            package: None,
            password: None,
            did_recovery_proof: None,
        };
        let import_body = full_recovery_import_body(&import_request);
        let intent = full_recovery_bundle_import_intent(&import_body);
        let step_up_token = super::super::gateway::issue_passkey_step_up_token_for_test(
            temp.path(),
            &current.home_token,
            HOME_CAPSULE_ID,
            "auth.full-recovery-bundle.import",
            &intent,
        )
        .unwrap();
        headers.insert("content-type", HeaderValue::from_static("application/json"));
        headers.insert("x-elastos-step-up-token", step_up_token.parse().unwrap());
        let response = full_recovery_bundle_import(
            State(state),
            headers,
            axum::body::Bytes::from(import_body),
        )
        .await;
        let cookies: Vec<_> = response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect();

        assert_eq!(response.status(), StatusCode::OK);
        assert!(cookies.iter().any(|value| {
            value.starts_with("home-session-")
                && !value.contains("=;")
                && value.contains("Secure")
                && !value.contains(&current.home_token)
        }));
    }

    #[tokio::test]
    async fn recovery_kit_import_reassignment_replaces_active_root_binding() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        seed_test_passkey_principal(
            &state,
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let active = issue_passkey_session_grant(
            &state,
            "identity-test",
            &test_credential(),
            "https://elastos.elacitylabs.com",
            true,
            "active passkey grant",
        )
        .unwrap();
        let active_principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &active.proof_binding_id)
                .unwrap();
        let kit = create_recovery_kit_for_principal(
            &active_principal.principal_id,
            &active_principal.localhost_root,
            1_800_000_000,
        )
        .unwrap();
        // The admin made this Kit on this Home, so the Home holds its root binding.
        let archive = crate::auth::recovery_archive_from_kit(temp.path(), &kit).unwrap();
        crate::auth::store_principal_root_protection(
            temp.path(),
            protection_from_recovery_kit(
                &kit,
                Some("Admin Kit"),
                RecoveryKitDelivery::HandedToPerson,
                1_800_000_000,
                Some(archive),
            )
            .unwrap(),
        )
        .unwrap();
        let current = issue_passkey_session_grant(
            &state,
            "identity-test",
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            true,
            "current passkey grant",
        )
        .unwrap();
        let current_principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &current.proof_binding_id)
                .unwrap();

        let response = recovery_kit_import_inner(
            &state,
            &home_token_headers(&current.home_token),
            RecoveryKitMaterialImport {
                principal_id: current_principal.principal_id,
                localhost_root: current_principal.localhost_root,
                reassign_to_current_principal: true,
                kit,
                did_recovery_proof: None,
            },
        )
        .await
        .unwrap();

        assert_eq!(response.status, "reassigned");
        assert_eq!(response.principal_id, active_principal.principal_id);
        assert_eq!(response.localhost_root, active_principal.localhost_root);
        assert!(crate::auth::load_principal_for_proof_binding(
            temp.path(),
            &active.proof_binding_id
        )
        .is_err());
        let recovered =
            crate::auth::load_principal_for_proof_binding(temp.path(), &current.proof_binding_id)
                .unwrap();
        assert_eq!(recovered.principal_id, active_principal.principal_id);
        assert_eq!(recovered.localhost_root, active_principal.localhost_root);
        assert_eq!(recovered.role, crate::auth::RuntimePrincipalRole::Admin);
        assert_eq!(
            crate::auth::active_admin_passkey_principal_count(temp.path()).unwrap(),
            1
        );
        assert!(!crate::auth::is_auth_session_active(
            temp.path(),
            &active.session_id,
            crate::auth::now_ts()
        )
        .unwrap());
        assert!(!crate::auth::is_auth_session_active(
            temp.path(),
            &current.session_id,
            crate::auth::now_ts()
        )
        .unwrap());
    }

    #[tokio::test]
    async fn recovery_kit_import_refuses_fabricated_kit_for_admin_principal() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        seed_test_passkey_principal(
            &state,
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let admin = issue_passkey_session_grant(
            &state,
            "identity-test",
            &test_credential(),
            "https://elastos.elacitylabs.com",
            true,
            "admin passkey grant",
        )
        .unwrap();
        let admin_principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &admin.proof_binding_id)
                .unwrap();
        let guest = issue_passkey_session_grant(
            &state,
            "identity-test",
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            true,
            "guest passkey grant",
        )
        .unwrap();
        let guest_principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &guest.proof_binding_id)
                .unwrap();
        let archive_key_path =
            elastos_common::localhost::rooted_localhost_fs_path(temp.path(), "ElastOS/System/Auth")
                .unwrap()
                .join("recovery-archive.key");
        // Correct admin id and canonical root, the guest's own secret, no root objects.
        let fabricated = create_recovery_kit_for_principal(
            &admin_principal.principal_id,
            &admin_principal.localhost_root,
            1_800_000_000,
        )
        .unwrap();
        for stored_binding in [false, true] {
            if stored_binding {
                let genuine = create_recovery_kit_for_principal(
                    &admin_principal.principal_id,
                    &admin_principal.localhost_root,
                    1_800_000_000,
                )
                .unwrap();
                let archive =
                    crate::auth::recovery_archive_from_kit(temp.path(), &genuine).unwrap();
                crate::auth::store_principal_root_protection(
                    temp.path(),
                    protection_from_recovery_kit(
                        &genuine,
                        Some("Admin Kit"),
                        RecoveryKitDelivery::HandedToPerson,
                        1_800_000_000,
                        Some(archive),
                    )
                    .unwrap(),
                )
                .unwrap();
            }
            let key_before = std::fs::read(&archive_key_path).ok();
            let principals_before = serde_json::to_value(
                crate::auth::load_auth_state(temp.path())
                    .unwrap()
                    .principals,
            )
            .unwrap();

            let err = recovery_kit_import_inner(
                &state,
                &home_token_headers(&guest.home_token),
                RecoveryKitMaterialImport {
                    principal_id: guest_principal.principal_id.clone(),
                    localhost_root: guest_principal.localhost_root.clone(),
                    reassign_to_current_principal: true,
                    kit: fabricated.clone(),
                    did_recovery_proof: None,
                },
            )
            .await
            .expect_err("a fabricated Kit must not take over the admin");

            assert!(err.to_string().contains("root key"), "{err}");
            // Only the denial is recorded; no principal, role or key material changes.
            let after = crate::auth::load_auth_state(temp.path()).unwrap();
            assert_eq!(
                serde_json::to_value(&after.principals).unwrap(),
                principals_before
            );
            assert_eq!(
                after.audit.last().unwrap().event_type,
                "auth.recovery_kit.import.rejected"
            );
            assert_eq!(std::fs::read(&archive_key_path).ok(), key_before);
        }
    }

    // Recovery Kit import requires a Runtime-minted person principal before
    // reading or writing the principal's data.
    const PERSON_PRINCIPAL_REQUIREMENT: &str = "principal is not a person id this Runtime mints";

    struct RecoveryImportHome {
        temp: tempfile::TempDir,
        actor: PasskeyVerifyResponse,
        actor_principal: crate::auth::PrincipalRecord,
        device_principal: String,
    }

    /// A Home with two passkey administrators and its own DID.
    fn recovery_import_home() -> RecoveryImportHome {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        let origin = "https://elastos.elacitylabs.com";
        let admin = crate::auth::RuntimePrincipalRole::Admin;
        seed_test_passkey_principal(&state, &test_credential(), origin, admin);
        seed_test_passkey_principal(&state, &test_credential_2(), origin, admin);
        let actor = issue_passkey_session_grant(
            &state,
            "identity-test",
            &test_credential_2(),
            origin,
            true,
            "fixture grant",
        )
        .unwrap();
        let actor_principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &actor.proof_binding_id)
                .unwrap();
        assert_eq!(
            actor_principal.role,
            crate::auth::RuntimePrincipalRole::Admin
        );
        let (_, did) = elastos_identity::load_or_create_did(temp.path()).unwrap();
        let device_principal = elastos_runtime::auth::PrincipalId::device_did(&did)
            .as_str()
            .to_string();
        RecoveryImportHome {
            temp,
            actor,
            actor_principal,
            device_principal,
        }
    }

    /// Every file under the data dir with its bytes.
    fn recovery_import_snapshot(
        root: &std::path::Path,
    ) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
        let mut files = std::collections::BTreeMap::new();
        let mut pending = vec![root.to_path_buf()];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    pending.push(path);
                } else {
                    let bytes = std::fs::read(&path).unwrap();
                    files.insert(path, bytes);
                }
            }
        }
        files
    }

    /// The production HTTP handler, called with a signed-in person's session.
    async fn recovery_import_over_http(
        home: &RecoveryImportHome,
        kit: &RecoveryKitV1,
    ) -> (StatusCode, String) {
        let import_request = FullRecoveryBundleImportRequest {
            require_profile: false,
            schema: FULL_RECOVERY_BUNDLE_IMPORT_REQUEST_SCHEMA.to_string(),
            principal_id: home.actor_principal.principal_id.clone(),
            localhost_root: home.actor_principal.localhost_root.clone(),
            reassign_to_current_principal: true,
            bundle: Some(serde_json::json!({
                "schema": FULL_RECOVERY_BUNDLE_SCHEMA,
                "bundle_id": "bundle:person-principal-fixture",
                "principal_id": kit.principal_id,
                "localhost_root": kit.localhost_root,
                "data_kit": kit,
                "wallet_recovery_keys": [],
            })),
            package: None,
            password: None,
            did_recovery_proof: None,
        };
        let import_body = full_recovery_import_body(&import_request);
        let intent = full_recovery_bundle_import_intent(&import_body);
        let step_up_token = super::super::gateway::issue_passkey_step_up_token_for_test(
            home.temp.path(),
            &home.actor.home_token,
            HOME_CAPSULE_ID,
            "auth.full-recovery-bundle.import",
            &intent,
        )
        .unwrap();
        let mut headers = full_recovery_import_headers(&home.actor.home_token);
        headers.insert("x-elastos-step-up-token", step_up_token.parse().unwrap());
        let response = full_recovery_bundle_import(
            State(test_gateway_state(home.temp.path())),
            headers,
            axum::body::Bytes::from(import_body),
        )
        .await;
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap();
        (status, String::from_utf8_lossy(&body).into_owned())
    }

    /// HTTP and direct Kit import apply the person-principal requirement
    /// before file access and preserve existing principal data on refusal.
    async fn assert_recovery_import_person_requirement(
        home: &RecoveryImportHome,
        principal_id: &str,
        decoy: bool,
    ) {
        let data_dir = home.temp.path();
        let root = crate::auth::principal_localhost_root(principal_id);
        if decoy {
            // Existing files under the root.
            for name in [".AppData/LocalHost/GBA/ucity/owner.sav", "owner-notes.txt"] {
                let path = elastos_common::localhost::rooted_localhost_fs_path(
                    data_dir,
                    &format!("{root}/{name}"),
                )
                .unwrap();
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(&path, b"existing bytes").unwrap();
            }
        }
        let kit = create_recovery_kit_for_principal(principal_id, &root, 1_800_000_000).unwrap();
        let before = recovery_import_snapshot(data_dir);
        let scans = crate::auth::principal_root_scan_probes(data_dir);
        let opens = crate::auth::principal_root_object_opens(data_dir);

        let (status, body) = recovery_import_over_http(home, &kit).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{principal_id}: {body}");
        assert!(
            body.contains(PERSON_PRINCIPAL_REQUIREMENT),
            "{principal_id}: {body}"
        );
        let headers = home_token_headers(&home.actor.home_token);
        let state = test_gateway_state(data_dir);
        let err = recovery_kit_import_inner(
            &state,
            &headers,
            RecoveryKitMaterialImport {
                principal_id: home.actor_principal.principal_id.clone(),
                localhost_root: home.actor_principal.localhost_root.clone(),
                reassign_to_current_principal: true,
                kit,
                did_recovery_proof: None,
            },
        )
        .await
        .expect_err("a Kit naming a principal that is not a person must be refused");
        assert!(
            err.to_string().contains(PERSON_PRINCIPAL_REQUIREMENT),
            "{err}"
        );

        let after = recovery_import_snapshot(data_dir);
        let consumed_root = data_dir.join("ElastOS/System/Auth/passkey-step-up/consumed");
        let consumed_receipts = after
            .keys()
            .filter(|path| path.starts_with(&consumed_root))
            .count();
        assert_eq!(
            consumed_receipts, 1,
            "a refused HTTP import must consume exactly one step-up token"
        );
        let after_without_consumed_receipt = after
            .into_iter()
            .filter(|(path, _)| !path.starts_with(&consumed_root))
            .collect::<std::collections::BTreeMap<_, _>>();
        assert_eq!(
            after_without_consumed_receipt, before,
            "a refused Kit changed data other than its one-time step-up receipt"
        );
        assert_eq!(crate::auth::principal_root_scan_probes(data_dir), scans);
        assert_eq!(crate::auth::principal_root_object_opens(data_dir), opens);
        // Status still answers for the signed-in person.
        let status = recovery_status_inner(&state, &headers).await.unwrap();
        assert_eq!(status.principal_id, home.actor_principal.principal_id);
    }

    #[tokio::test]
    async fn recovery_kit_import_requires_a_person_principal() {
        for decoy in [false, true] {
            let home = recovery_import_home();
            assert_eq!(
                crate::api::gateway::local_home_launch_token_context(home.temp.path())
                    .unwrap()
                    .principal_id,
                home.device_principal,
            );
            assert_recovery_import_person_requirement(&home, &home.device_principal, decoy).await;
        }
    }

    /// Parent device contexts use the same person-principal import rule.
    #[tokio::test]
    async fn recovery_kit_import_applies_person_requirement_to_parent_context() {
        let parent = elastos_runtime::auth::PrincipalId::device_did(
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        );
        for decoy in [false, true] {
            assert_recovery_import_person_requirement(
                &recovery_import_home(),
                parent.as_str(),
                decoy,
            )
            .await;
        }
    }

    /// Agent contexts use the same person-principal import rule.
    #[tokio::test]
    async fn recovery_kit_import_applies_person_requirement_to_agent_context() {
        let agent = "agent:v1:00112233445566778899aabbccddeeff";
        assert_recovery_import_person_requirement(&recovery_import_home(), agent, false).await;
    }

    /// Control: the same administrator, route and request with a Kit that names a
    /// person id of the minted form still reassigns.
    #[tokio::test]
    async fn recovery_kit_import_accepts_a_minted_person_principal() {
        let home = recovery_import_home();
        let person =
            crate::auth::passkey_credential_principal_id("elastos.elacitylabs.com", "lost-passkey")
                .unwrap();
        let root = crate::auth::principal_localhost_root(&person);
        let kit = create_recovery_kit_for_principal(&person, &root, 1_800_000_000).unwrap();

        let (status, body) = recovery_import_over_http(&home, &kit).await;

        assert_eq!(status, StatusCode::OK, "{body}");
        let body: Value = serde_json::from_str(&body).unwrap();
        assert_eq!(body["status"], "reassigned");
        assert_eq!(body["principal_id"], person.as_str());
        assert_eq!(body["localhost_root"], root.as_str());
        let rebound = crate::auth::load_principal_for_proof_binding(
            home.temp.path(),
            &home.actor.proof_binding_id,
        )
        .unwrap();
        assert_eq!(rebound.principal_id, person);
        assert_eq!(rebound.role, crate::auth::RuntimePrincipalRole::Admin);
    }

    #[tokio::test]
    async fn recovery_kit_import_rejects_cross_principal_material() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        seed_test_passkey_principal(
            &state,
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let admin_credential = test_credential();
        let guest_credential = test_credential_2();
        store_test_credential(temp.path(), admin_credential.clone());
        store_test_credential(temp.path(), guest_credential.clone());
        let admin = issue_passkey_session_grant(
            &state,
            "identity-test",
            &admin_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test admin passkey grant",
        )
        .unwrap();
        let guest = issue_passkey_session_grant(
            &state,
            "identity-test",
            &guest_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test guest passkey grant",
        )
        .unwrap();
        let admin_principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &admin.proof_binding_id)
                .unwrap();
        let guest_principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &guest.proof_binding_id)
                .unwrap();
        let request = RecoveryKitMaterialImport {
            principal_id: guest.principal_id.clone(),
            localhost_root: guest_principal.localhost_root,
            reassign_to_current_principal: false,
            kit: recovery_kit_for(&admin.principal_id, &admin_principal.localhost_root),
            did_recovery_proof: None,
        };

        let err =
            recovery_kit_import_inner(&state, &home_token_headers(&guest.home_token), request)
                .await
                .expect_err("recovery kit material from another principal must be rejected")
                .to_string();

        assert!(err.contains("principal binding mismatch"));
        let auth_state = crate::auth::load_auth_state(temp.path()).unwrap();
        let event = auth_state.audit.last().unwrap();
        assert_eq!(event.event_type, "auth.recovery_kit.import.rejected");
        assert_eq!(
            event.principal_id.as_deref(),
            Some(guest.principal_id.as_str())
        );
        assert_eq!(
            event.proof_binding_id.as_deref(),
            Some(guest.proof_binding_id.as_str())
        );
    }

    #[tokio::test]
    async fn passkey_management_rejects_missing_grant() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        let mut headers = HeaderMap::new();
        headers.insert(axum::http::header::HOST, "localhost:61965".parse().unwrap());

        let list_err = passkey_list_inner(&state, &headers)
            .await
            .unwrap_err()
            .to_string();
        let refresh_err = refresh_session_inner(&state, &headers)
            .unwrap_err()
            .to_string();

        assert!(list_err.contains("missing home launch token"));
        assert!(refresh_err.contains("missing home launch token"));
    }

    #[tokio::test]
    async fn guest_passkey_registration_is_policy_gated() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        seed_test_passkey_principal(
            &state,
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let credential = test_credential();
        store_test_credential(temp.path(), credential.clone());
        let grant = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();
        let empty_headers = HeaderMap::new();

        let denied = passkey_register_begin_inner(&state, &empty_headers, false, None)
            .await
            .unwrap_err()
            .to_string();
        let admin_denied = passkey_register_begin_inner(
            &state,
            &home_token_headers(&grant.home_token),
            false,
            None,
        )
        .await
        .unwrap_err()
        .to_string();
        let guest = issue_passkey_session_grant(
            &state,
            "identity-test",
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            true,
            "test guest passkey grant",
        )
        .unwrap();
        let guest_denied = passkey_register_begin_inner(
            &state,
            &home_token_headers(&guest.home_token),
            false,
            None,
        )
        .await
        .unwrap_err()
        .to_string();
        crate::auth::set_guest_registration_enabled(temp.path(), true, crate::auth::now_ts())
            .unwrap();
        let public_allowed = passkey_register_begin_inner(&state, &empty_headers, false, None)
            .await
            .unwrap();

        assert!(denied.contains("guest passkey registration is disabled"));
        assert!(admin_denied.contains("guest passkey registration is disabled"));
        assert!(guest_denied.contains("guest passkey registration is disabled"));
        assert_eq!(
            public_allowed.schema,
            "elastos.auth.passkey.register.begin/v1"
        );
        assert!(public_allowed
            .options
            .as_ref()
            .unwrap()
            .public_key
            .exclude_credentials
            .is_empty());
    }

    fn local_profile_fixture_root() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        root
    }

    fn local_profile_owner_grant(
        data_dir: &std::path::Path,
    ) -> (StoredCredential, AuthSessionGrantV1) {
        let secret = crate::auth::random_secret_hex();
        let admission = crate::auth::OwnerAdmission {
            origin: "http://localhost:61180",
            rp_id: "localhost",
            claimant: &secret,
            loopback: true,
        };
        let mut identity = elastos_identity::IdentityManager::new(data_dir.into()).unwrap();
        let (ceremony, options) = crate::auth::begin_owner_enrollment(
            data_dir,
            &mut identity,
            &admission,
            "confirmed-owner",
            crate::auth::now_ts(),
        )
        .unwrap()
        .unwrap();
        let response = crate::auth::owner_attestation_for_test(
            &options.unwrap().public_key.challenge,
            admission.rp_id,
            admission.origin,
        );
        let grant = crate::auth::complete_owner_enrollment_with_names(
            data_dir,
            &mut identity,
            &admission,
            &ceremony,
            Some(&response),
            crate::auth::OwnerEnrollmentNames {
                display_name: Some("Private label"),
                profile_display_name: Some("Public name"),
            },
            crate::auth::now_ts(),
        )
        .unwrap()
        .unwrap();
        let before = std::fs::read(crate::auth::auth_state_path(data_dir).unwrap()).unwrap();
        assert!(crate::auth::complete_owner_enrollment_with_names(
            data_dir,
            &mut identity,
            &admission,
            &ceremony,
            None,
            crate::auth::OwnerEnrollmentNames {
                display_name: None,
                profile_display_name: Some("Changed consent")
            },
            crate::auth::now_ts(),
        )
        .is_err());
        assert_eq!(
            std::fs::read(crate::auth::auth_state_path(data_dir).unwrap()).unwrap(),
            before
        );
        (identity.credentials()[0].clone(), grant)
    }

    fn local_profile_sign_in(
        data_dir: &std::path::Path,
        credential: &StoredCredential,
    ) -> AuthSessionGrantV1 {
        crate::auth::grant_passkey_session(
            data_dir,
            crate::auth::PasskeySessionRequest {
                credential,
                origin: "http://localhost:61180",
                user_verified: true,
                display_name: None,
                profile_display_name: None,
                reason: "onboarding retry fixture",
                purpose: crate::auth::PasskeySessionPurpose::SignIn,
            },
        )
        .unwrap()
    }

    #[test]
    fn local_profile_setup_resumes_with_current_grant_after_interruption() {
        for fault in ["after-terminal", "after-root", "after-profile"] {
            for prune in [false, true] {
                let root = local_profile_fixture_root();
                let _auth = super::super::gateway::set_test_home_launch_auth_data_dir(root.path());
                let state = test_gateway_state(root.path());
                let (credential, original) = local_profile_owner_grant(root.path());
                let credentials =
                    std::fs::read(root.path().join("identity/credentials.json")).unwrap();
                if fault != "after-terminal" {
                    LOCAL_PROFILE_SETUP_FAULT
                        .with(|slot| *slot.borrow_mut() = Some((root.path().into(), fault)));
                    assert!(passkey_response_for_grant(&state, original.clone()).is_err());
                }
                let before = crate::auth::load_auth_state(root.path()).unwrap();
                let protections = serde_json::to_value(&before.principal_root_protections).unwrap();
                let mut auth = before;
                if prune {
                    auth.sessions.clear();
                } else {
                    auth.sessions[0].revoked_at = Some(crate::auth::now_ts());
                }
                crate::auth::save_auth_state(root.path(), &auth, None).unwrap();
                assert!(
                    crate::auth::confirmed_initial_profile_name(root.path(), &original).is_err()
                );
                let current = local_profile_sign_in(root.path(), &credential);
                assert_eq!(
                    crate::auth::confirmed_initial_profile_name(root.path(), &current)
                        .unwrap()
                        .as_deref(),
                    Some("Public name")
                );
                let restarted = test_gateway_state(root.path());
                let response = passkey_response_for_grant(&restarted, current.clone()).unwrap();
                assert_eq!(response.principal_id, original.principal_id);
                assert_eq!(response.proof_binding_id, original.proof_binding_id);
                let principal = crate::auth::load_principal_for_proof_binding(
                    root.path(),
                    &current.proof_binding_id,
                )
                .unwrap();
                assert_eq!(principal.display_name, "Private label");
                let profile = crate::collaboration_profile_authority::load_profile_authority(
                    root.path(),
                    &principal.principal_id,
                    &principal.localhost_root,
                )
                .unwrap()
                .unwrap();
                assert_eq!(profile.document().display_name, "Public name");
                assert_eq!(profile.document().revision, 1);
                let auth = crate::auth::load_auth_state(root.path()).unwrap();
                if fault != "after-terminal" {
                    assert_eq!(
                        serde_json::to_value(&auth.principal_root_protections).unwrap(),
                        protections
                    );
                }
                assert!(auth
                    .principal_root_protections
                    .iter()
                    .flat_map(|p| &p.protectors)
                    .all(|p| p.verified_at.is_none() && p.profile_coverage.is_none()));
                assert_eq!(
                    std::fs::read(root.path().join("identity/credentials.json")).unwrap(),
                    credentials
                );
                let stable_auth =
                    std::fs::read(crate::auth::auth_state_path(root.path()).unwrap()).unwrap();
                let profile_path = crate::collaboration_profile_authority::profile_authority_path(
                    root.path(),
                    &principal.localhost_root,
                )
                .unwrap();
                let profile_bytes = std::fs::read(&profile_path).unwrap();
                passkey_response_for_grant(&restarted, current).unwrap();
                assert_eq!(std::fs::read(&profile_path).unwrap(), profile_bytes);
                assert_eq!(
                    std::fs::read(crate::auth::auth_state_path(root.path()).unwrap()).unwrap(),
                    stable_auth
                );
            }
        }
    }

    #[test]
    fn local_profile_setup_concurrent_retry_preserves_edited_profile() {
        let root = local_profile_fixture_root();
        let _auth = super::super::gateway::set_test_home_launch_auth_data_dir(root.path());
        let (credential, grant) = local_profile_owner_grant(root.path());
        let principal =
            crate::auth::load_principal_for_proof_binding(root.path(), &grant.proof_binding_id)
                .unwrap();
        let barrier = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            let workers: Vec<_> = (0..2)
                .map(|_| {
                    scope.spawn(|| {
                        let state = test_gateway_state(root.path());
                        barrier.wait();
                        initialize_local_profile(
                            &state,
                            &principal,
                            &grant.session_id,
                            "Public name",
                        )
                        .unwrap();
                    })
                })
                .collect();
            for worker in workers {
                worker.join().unwrap();
            }
        });
        let initial = crate::collaboration_profile_authority::load_profile_authority(
            root.path(),
            &principal.principal_id,
            &principal.localhost_root,
        )
        .unwrap()
        .unwrap();
        assert_eq!(initial.document().revision, 1);
        crate::collaboration_profile_authority::update_profile_authority(
            root.path(),
            &principal.principal_id,
            &principal.localhost_root,
            &principal.proof_binding_id,
            "Edited public name",
            None,
            crate::auth::now_ts(),
        )
        .unwrap();
        let path = crate::collaboration_profile_authority::profile_authority_path(
            root.path(),
            &principal.localhost_root,
        )
        .unwrap();
        let bytes = std::fs::read(&path).unwrap();
        let current = local_profile_sign_in(root.path(), &credential);
        let auth = std::fs::read(crate::auth::auth_state_path(root.path()).unwrap()).unwrap();
        let state = test_gateway_state(root.path());
        passkey_response_for_grant(&state, current).unwrap();
        assert_eq!(std::fs::read(path).unwrap(), bytes);
        assert_eq!(
            std::fs::read(crate::auth::auth_state_path(root.path()).unwrap()).unwrap(),
            auth
        );
        let edited = crate::collaboration_profile_authority::load_profile_authority(
            root.path(),
            &principal.principal_id,
            &principal.localhost_root,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            edited.document().profile_did,
            initial.document().profile_did
        );
        assert_eq!(edited.document().display_name, "Edited public name");
    }

    #[test]
    fn local_profile_guest_retry_and_unrelated_sign_in_keep_separate_consent() {
        let root = local_profile_fixture_root();
        let _auth = super::super::gateway::set_test_home_launch_auth_data_dir(root.path());
        let (_, owner) = local_profile_owner_grant(root.path());
        crate::auth::set_guest_registration_enabled(root.path(), true, crate::auth::now_ts())
            .unwrap();
        let guest_credential = test_credential_2();
        store_test_credential(root.path(), guest_credential.clone());
        let guest = crate::auth::grant_passkey_session(
            root.path(),
            crate::auth::PasskeySessionRequest {
                credential: &guest_credential,
                origin: "http://localhost:61180",
                user_verified: true,
                display_name: Some("Guest private label"),
                profile_display_name: Some("Guest public name"),
                reason: "guest registration fixture",
                purpose: crate::auth::PasskeySessionPurpose::GuestRegistration,
            },
        )
        .unwrap();
        let state = test_gateway_state(root.path());
        LOCAL_PROFILE_SETUP_FAULT
            .with(|slot| *slot.borrow_mut() = Some((root.path().into(), "after-root")));
        assert!(passkey_response_for_grant(&state, guest.clone()).is_err());
        let mut auth = crate::auth::load_auth_state(root.path()).unwrap();
        auth.sessions.clear();
        crate::auth::save_auth_state(root.path(), &auth, None).unwrap();
        let current = local_profile_sign_in(root.path(), &guest_credential);
        let response = passkey_response_for_grant(&state, current.clone()).unwrap();
        assert_eq!(response.principal_id, guest.principal_id);
        assert_ne!(response.principal_id, owner.principal_id);
        let principal =
            crate::auth::load_principal_for_proof_binding(root.path(), &guest.proof_binding_id)
                .unwrap();
        let profile = crate::collaboration_profile_authority::load_profile_authority(
            root.path(),
            &principal.principal_id,
            &principal.localhost_root,
        )
        .unwrap()
        .unwrap();
        assert_eq!(profile.document().display_name, "Guest public name");
        let mut forged = current.clone();
        forged.principal_id = owner.principal_id.clone();
        assert!(crate::auth::confirmed_initial_profile_name(root.path(), &forged).is_err());
        let before = std::fs::read(crate::auth::auth_state_path(root.path()).unwrap()).unwrap();
        assert!(crate::auth::grant_passkey_session(
            root.path(),
            crate::auth::PasskeySessionRequest {
                credential: &guest_credential,
                origin: "http://localhost:61180",
                user_verified: true,
                display_name: None,
                profile_display_name: Some("Changed consent"),
                reason: "invalid consent change",
                purpose: crate::auth::PasskeySessionPurpose::SignIn,
            }
        )
        .is_err());
        assert_eq!(
            std::fs::read(crate::auth::auth_state_path(root.path()).unwrap()).unwrap(),
            before
        );
        let owner_principal =
            crate::auth::load_principal_for_proof_binding(root.path(), &owner.proof_binding_id)
                .unwrap();
        assert!(
            crate::collaboration_profile_authority::load_profile_authority(
                root.path(),
                &owner.principal_id,
                &owner_principal.localhost_root
            )
            .unwrap()
            .is_none()
        );
        let unrelated_credential = test_credential();
        store_test_credential(root.path(), unrelated_credential.clone());
        let unrelated = crate::auth::grant_passkey_session(
            root.path(),
            crate::auth::PasskeySessionRequest {
                credential: &unrelated_credential,
                origin: "http://localhost:61180",
                user_verified: true,
                display_name: Some("Unconfirmed private label"),
                profile_display_name: None,
                reason: "existing guest without public consent",
                purpose: crate::auth::PasskeySessionPurpose::GuestRegistration,
            },
        )
        .unwrap();
        let unrelated_response = passkey_response_for_grant(&state, unrelated.clone()).unwrap();
        assert_eq!(
            serde_json::to_value(unrelated_response.profile_readiness).unwrap()["status"],
            "setup_required"
        );
        assert!(
            crate::auth::confirmed_initial_profile_name(root.path(), &unrelated)
                .unwrap()
                .is_none()
        );
        assert!(
            crate::collaboration_profile_authority::load_profile_authority(
                root.path(),
                &owner.principal_id,
                &owner_principal.localhost_root
            )
            .unwrap()
            .is_none()
        );
        assert_eq!(
            crate::collaboration_profile_authority::load_profile_authority(
                root.path(),
                &principal.principal_id,
                &principal.localhost_root
            )
            .unwrap()
            .unwrap()
            .document(),
            profile.document()
        );
    }

    #[test]
    fn registration_with_a_name_keeps_profile_setup_explicit() {
        let temp = tempfile::tempdir().unwrap();
        let _auth_data_dir = super::super::gateway::set_test_home_launch_auth_data_dir(temp.path());
        let state = test_gateway_state(temp.path());
        let secret = crate::auth::random_secret_hex();
        let admission = crate::auth::OwnerAdmission {
            origin: "http://localhost:61180",
            rp_id: "localhost",
            claimant: &secret,
            loopback: true,
        };
        let mut identity = elastos_identity::IdentityManager::new(temp.path().into()).unwrap();
        let (ceremony, options) = crate::auth::begin_owner_enrollment(
            temp.path(),
            &mut identity,
            &admission,
            "named-owner",
            crate::auth::now_ts(),
        )
        .unwrap()
        .unwrap();
        let response = crate::auth::owner_attestation_for_test(
            &options.unwrap().public_key.challenge,
            admission.rp_id,
            admission.origin,
        );
        let grant = crate::auth::complete_owner_enrollment(
            temp.path(),
            &mut identity,
            &admission,
            &ceremony,
            Some(&response),
            Some("Owner"),
            crate::auth::now_ts(),
        )
        .unwrap()
        .unwrap();
        let credential = identity.credentials()[0].clone();
        let registered = passkey_response_for_grant(&state, grant).unwrap();
        let principal = crate::auth::load_principal_for_proof_binding(
            temp.path(),
            &registered.proof_binding_id,
        )
        .unwrap();
        assert_eq!(principal.display_name, "Owner");
        let legacy_record = serde_json::to_value(&principal).unwrap();
        assert!(legacy_record.get("initial_profile_display_name").is_none());
        assert!(
            serde_json::from_value::<crate::auth::PrincipalRecord>(legacy_record)
                .unwrap()
                .initial_profile_display_name
                .is_none()
        );
        assert_eq!(
            serde_json::to_value(&registered.profile_readiness).unwrap(),
            serde_json::json!({
                "schema": "elastos.profile.readiness/v1",
                "status": "setup_required",
            })
        );
        assert!(
            crate::collaboration_profile_authority::load_profile_authority(
                temp.path(),
                &principal.principal_id,
                &principal.localhost_root,
            )
            .unwrap()
            .is_none()
        );
        assert!(crate::auth::load_principal_root_protection(
            temp.path(),
            &principal.principal_id,
            &principal.localhost_root,
        )
        .unwrap()
        .is_none());
        assert!(
            !crate::collaboration_profile_authority::profile_authority_path(
                temp.path(),
                &principal.localhost_root,
            )
            .unwrap()
            .exists()
        );
        let recovery_archive_key =
            elastos_common::localhost::rooted_localhost_fs_path(temp.path(), "ElastOS/System/Auth")
                .unwrap()
                .join("recovery-archive.key");
        assert!(!recovery_archive_key.exists());
        assert!(crate::auth::is_auth_session_active(
            temp.path(),
            &registered.session_id,
            crate::auth::now_ts(),
        )
        .unwrap());

        let again = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "http://localhost:61180",
            true,
            "test passkey authentication",
        )
        .unwrap();
        assert_eq!(again.proof_binding_id, registered.proof_binding_id);
        assert_eq!(
            serde_json::to_value(&again.profile_readiness).unwrap()["status"],
            "setup_required"
        );
    }

    #[test]
    fn authentication_survives_an_invalid_profile_without_reporting_ready() {
        let temp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let _auth_data_dir = super::super::gateway::set_test_home_launch_auth_data_dir(temp.path());
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let credential = test_credential();
        let first = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "initial passkey grant",
        )
        .unwrap();
        let principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &first.proof_binding_id)
                .unwrap();
        crate::auth::store_test_principal_root_protection(temp.path(), &principal.principal_id);
        let object_uri = crate::collaboration_profile_authority::profile_authority_object_uri(
            &principal.localhost_root,
        );
        let path = crate::collaboration_profile_authority::profile_authority_path(
            temp.path(),
            &principal.localhost_root,
        )
        .unwrap();
        crate::auth::write_protected_principal_root_object(
            temp.path(),
            &principal.principal_id,
            &principal.localhost_root,
            &object_uri,
            &path,
            b"not a profile bundle",
        )
        .unwrap();

        let authenticated = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "passkey authentication with invalid Profile",
        )
        .unwrap();

        assert_eq!(authenticated.proof_binding_id, first.proof_binding_id);
        assert_eq!(
            serde_json::to_value(&authenticated.profile_readiness).unwrap(),
            serde_json::json!({
                "schema": "elastos.profile.readiness/v1",
                "status": "unavailable",
            })
        );
        assert!(crate::auth::is_auth_session_active(
            temp.path(),
            &authenticated.session_id,
            crate::auth::now_ts(),
        )
        .unwrap());
    }

    #[test]
    fn authentication_reports_ready_only_after_profile_verification() {
        let temp = tempfile::tempdir().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(temp.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let _auth_data_dir = super::super::gateway::set_test_home_launch_auth_data_dir(temp.path());
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let credential = test_credential();
        let first = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "initial passkey grant",
        )
        .unwrap();
        let principal =
            crate::auth::load_principal_for_proof_binding(temp.path(), &first.proof_binding_id)
                .unwrap();
        elastos_identity::load_or_create_did(temp.path()).unwrap();
        crate::auth::store_test_principal_root_protection(temp.path(), &principal.principal_id);
        crate::collaboration_profile_authority::update_profile_authority(
            temp.path(),
            &principal.principal_id,
            &principal.localhost_root,
            &principal.proof_binding_id,
            "Verified Profile",
            None,
            crate::auth::now_ts(),
        )
        .unwrap();

        let authenticated = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "passkey authentication with verified Profile",
        )
        .unwrap();

        assert_eq!(
            serde_json::to_value(&authenticated.profile_readiness).unwrap(),
            serde_json::json!({
                "schema": "elastos.profile.readiness/v1",
                "status": "ready",
            })
        );
        assert!(crate::auth::is_auth_session_active(
            temp.path(),
            &authenticated.session_id,
            crate::auth::now_ts(),
        )
        .unwrap());
    }

    #[test]
    fn refresh_session_reissues_proof_bound_home_and_system_tokens() {
        let temp = tempfile::tempdir().unwrap();
        let _auth_data_dir = super::super::gateway::set_test_home_launch_auth_data_dir(temp.path());
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let credential = test_credential();
        let grant = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();
        let headers = home_token_headers(&grant.home_token);

        let response = refresh_session_inner(&state, &headers).unwrap();

        assert_eq!(response.schema, "elastos.auth.session.refresh/v1");
        assert_eq!(response.principal_id, grant.principal_id);
        assert_eq!(response.proof_binding_id, grant.proof_binding_id);
        assert_eq!(response.session_id, grant.session_id);
        assert!(crate::auth::is_auth_session_active(
            temp.path(),
            &response.session_id,
            crate::auth::now_ts()
        )
        .unwrap());
        super::super::gateway::require_home_launch_token_context(
            temp.path(),
            &home_token_headers(&grant.system_token),
            super::super::gateway::SYSTEM_CAPSULE_ID,
        )
        .expect("an open child token must survive host session renewal");
        assert!(!response.home_token.is_empty());
        assert!(!response.system_token.is_empty());
    }

    #[test]
    fn refresh_session_audit_and_save_failures_issue_no_tokens() {
        for fault in [
            crate::auth::RecoveryReassignmentTestFault::AuditChainRejection,
            crate::auth::RecoveryReassignmentTestFault::AuthStateSave,
        ] {
            let temp = tempfile::tempdir().unwrap();
            let _auth_data_dir =
                super::super::gateway::set_test_home_launch_auth_data_dir(temp.path());
            let state = test_gateway_state(temp.path());
            let credential = test_credential();
            seed_test_passkey_principal(
                &state,
                &credential,
                "https://elastos.elacitylabs.com",
                crate::auth::RuntimePrincipalRole::Admin,
            );
            let grant = issue_passkey_session_grant(
                &state,
                "identity-test",
                &credential,
                "https://elastos.elacitylabs.com",
                true,
                "test passkey grant",
            )
            .unwrap();
            let auth_path = crate::auth::auth_state_path(temp.path()).unwrap();
            let before = std::fs::read(&auth_path).unwrap();
            crate::auth::inject_recovery_reassignment_test_fault(temp.path(), fault);
            let result = refresh_session_inner(&state, &home_token_headers(&grant.home_token));
            let error = result.expect_err("failed refresh must return no token response");
            assert!(error.to_string().contains(&format!("{fault:?}")));
            assert_eq!(std::fs::read(&auth_path).unwrap(), before);
            super::super::gateway::require_home_token_context(
                temp.path(),
                &home_token_headers(&grant.home_token),
            )
            .expect("failed refresh preserves existing Home authority");
        }
    }

    #[test]
    fn refresh_session_accepts_http_only_home_cookie() {
        let temp = tempfile::tempdir().unwrap();
        let _auth_data_dir = super::super::gateway::set_test_home_launch_auth_data_dir(temp.path());
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let credential = test_credential();
        let grant = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();
        let headers = home_session_cookie_headers(&grant.home_token);

        let response = refresh_session_inner(&state, &headers).unwrap();

        assert_eq!(response.schema, "elastos.auth.session.refresh/v1");
        assert_eq!(response.principal_id, grant.principal_id);
        assert_eq!(response.session_id, grant.session_id);
        assert!(!response.home_token.is_empty());
    }

    #[test]
    fn refresh_session_uses_trusted_auth_data_dir_for_refreshed_tokens() {
        let temp = tempfile::tempdir().unwrap();
        let trusted = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let credential = test_credential();
        let grant = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();
        copy_test_auth_root(temp.path(), trusted.path());
        let _auth_data_dir =
            super::super::gateway::set_test_home_launch_auth_data_dir(trusted.path());

        let response =
            refresh_session_inner(&state, &home_token_headers(&grant.home_token)).unwrap();
        let refreshed_headers = home_token_headers(&response.home_token);
        let refreshed_context =
            super::super::gateway::require_home_token_context(temp.path(), &refreshed_headers)
                .unwrap();
        let signed_out = sign_out_session_inner(&state, &refreshed_headers).unwrap();

        assert_eq!(refreshed_context.session_id, response.session_id);
        assert_eq!(signed_out.session_id, response.session_id);
        assert!(!crate::auth::is_auth_session_active(
            trusted.path(),
            &grant.session_id,
            crate::auth::now_ts(),
        )
        .unwrap());
        assert!(!crate::auth::is_auth_session_active(
            trusted.path(),
            &response.session_id,
            crate::auth::now_ts(),
        )
        .unwrap());
    }

    #[tokio::test]
    async fn sign_out_revokes_only_active_session_without_resetting_principal_or_passkey() {
        let temp = tempfile::tempdir().unwrap();
        let _auth_data_dir = super::super::gateway::set_test_home_launch_auth_data_dir(temp.path());
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let credential = test_credential();
        store_test_credential(temp.path(), credential.clone());
        let active = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();
        let retained = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "retained passkey grant",
        )
        .unwrap();
        let principal_before =
            crate::auth::load_principal_for_proof_binding(temp.path(), &active.proof_binding_id)
                .unwrap();
        let headers = home_session_cookie_headers(&active.home_token);

        let response = sign_out_session_inner(&state, &headers).unwrap();

        assert_eq!(response.status, "signed_out");
        assert_eq!(response.session_id, active.session_id);
        assert!(!crate::auth::is_auth_session_active(
            temp.path(),
            &active.session_id,
            crate::auth::now_ts()
        )
        .unwrap());
        assert!(crate::auth::is_auth_session_active(
            temp.path(),
            &retained.session_id,
            crate::auth::now_ts()
        )
        .unwrap());

        let principal_after =
            crate::auth::load_principal_for_proof_binding(temp.path(), &active.proof_binding_id)
                .unwrap();
        assert_eq!(
            serde_json::to_value(principal_after).unwrap(),
            serde_json::to_value(principal_before).unwrap(),
        );

        let passkeys = passkey_list_inner(&state, &home_token_headers(&retained.home_token))
            .await
            .unwrap();
        assert!(passkeys.passkeys.iter().any(|passkey| {
            passkey.proof_binding_id == active.proof_binding_id
                && passkey.principal_id == active.principal_id
                && passkey.current
        }));
    }

    #[tokio::test]
    async fn revoke_session_uses_trusted_auth_data_dir_for_target_session() {
        let temp = tempfile::tempdir().unwrap();
        let trusted = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let credential = test_credential();
        let grant = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();
        copy_test_auth_root(temp.path(), trusted.path());
        let _auth_data_dir =
            super::super::gateway::set_test_home_launch_auth_data_dir(trusted.path());

        let response = revoke_session(
            State(state),
            Path(grant.session_id.clone()),
            home_token_headers(&grant.home_token),
        )
        .await;

        assert_eq!(response.status(), StatusCode::OK);
        assert!(!crate::auth::is_auth_session_active(
            trusted.path(),
            &grant.session_id,
            crate::auth::now_ts(),
        )
        .unwrap());
    }

    #[test]
    fn sign_out_accepts_stale_header_beside_rotated_session_cookie() {
        let temp = tempfile::tempdir().unwrap();
        let _auth_data_dir = super::super::gateway::set_test_home_launch_auth_data_dir(temp.path());
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let credential = test_credential();
        let grant = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();

        let refreshed =
            refresh_session_inner(&state, &home_token_headers(&grant.home_token)).unwrap();
        assert_ne!(refreshed.home_token, grant.home_token);

        // The tab keeps its pre-refresh mint in the header while the browser
        // carries the rotated session cookie — one session, two generations.
        let mut headers = home_token_headers(&grant.home_token);
        headers.insert(
            axum::http::header::COOKIE,
            HeaderValue::from_str(&format!(
                "{}={}",
                super::super::gateway::home_session_cookie_name(&headers).unwrap(),
                refreshed.home_token
            ))
            .unwrap(),
        );

        let signed_out = sign_out_session_inner(&state, &headers).unwrap();

        assert_eq!(signed_out.session_id, grant.session_id);
        assert!(!crate::auth::is_auth_session_active(
            temp.path(),
            &grant.session_id,
            crate::auth::now_ts(),
        )
        .unwrap());
    }

    #[tokio::test]
    async fn sign_out_response_clears_home_cookie() {
        let temp = tempfile::tempdir().unwrap();
        let _auth_data_dir = super::super::gateway::set_test_home_launch_auth_data_dir(temp.path());
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let credential = test_credential();
        let grant = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();
        let mut headers = home_session_cookie_headers(&grant.home_token);
        headers.insert("host", HeaderValue::from_static("elastos.elacitylabs.com"));
        headers.insert(
            "origin",
            HeaderValue::from_static("https://elastos.elacitylabs.com"),
        );

        let name = super::super::gateway::home_session_cookie_name(&headers).unwrap();
        headers.insert(
            axum::http::header::COOKIE,
            format!("{name}={}", grant.home_token).parse().unwrap(),
        );
        let response = sign_out_session(State(state), headers).await;
        let cookies: Vec<_> = response
            .headers()
            .get_all(SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect();

        assert_eq!(response.status(), StatusCode::OK);
        assert!(cookies.iter().any(|value| {
            value.starts_with("home-session-")
                && value.contains("=;")
                && value.contains("Max-Age=0")
                && value.contains("Secure")
        }));
    }

    async fn passkey_http(
        app: &axum::Router,
        path: &str,
        headers: &HeaderMap,
        body: Value,
    ) -> (StatusCode, HeaderMap, Value) {
        use tower::ServiceExt;
        let mut request = axum::http::Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .body(axum::body::Body::from(body.to_string()))
            .unwrap();
        request.headers_mut().extend(headers.clone());
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let bytes = axum::body::to_bytes(response.into_body(), 65536)
            .await
            .unwrap();
        let body = serde_json::from_slice(&bytes)
            .unwrap_or_else(|_| json!(String::from_utf8_lossy(&bytes)));
        (status, headers, body)
    }

    fn passkey_removal_test_router(state: GatewayState) -> axum::Router {
        use axum::routing::post;
        axum::Router::new()
            .route(
                "/api/auth/passkeys/:proof_binding_id/revoke",
                post(passkey_revoke),
            )
            .route(
                "/api/auth/passkeys/:proof_binding_id/demote-guest",
                post(passkey_demote_guest),
            )
            .route("/api/auth/passkey/add/begin", post(passkey_add_begin))
            .route("/api/auth/passkey/add/complete", post(passkey_add_complete))
            .route("/api/auth/owner-recovery/begin", post(owner_recovery_begin))
            .route(
                "/api/auth/owner-recovery/complete",
                post(owner_recovery_complete),
            )
            .with_state(state)
    }

    fn explicit_account_removal_for_test(
        data: &std::path::Path,
        headers: &HeaderMap,
        target: &str,
    ) -> (HeaderMap, Value) {
        let account = crate::auth::load_principal_for_proof_binding(data, target)
            .unwrap()
            .principal_id;
        let token = headers
            .get("x-elastos-home-token")
            .unwrap()
            .to_str()
            .unwrap();
        let approval = super::super::gateway::issue_passkey_step_up_token_for_test(
            data,
            token,
            HOME_CAPSULE_ID,
            "auth.account.remove",
            &json!({"proof_binding_id":target,"account_id":account,"remove_account":true}),
        )
        .unwrap();
        let mut headers = headers.clone();
        headers.insert(
            "x-elastos-step-up-token",
            HeaderValue::from_str(&approval).unwrap(),
        );
        (headers, json!({"remove_account":true,"account_id":account}))
    }

    #[tokio::test]
    async fn last_admin_passkey_http_guest_leaves_and_admin_removes_another_person() {
        for (target_role, self_removal) in [
            (crate::auth::RuntimePrincipalRole::Guest, true),
            (crate::auth::RuntimePrincipalRole::Guest, false),
            (crate::auth::RuntimePrincipalRole::Admin, false),
        ] {
            let temp = tempfile::tempdir().unwrap();
            let owner = passkey_add_account(
                temp.path(),
                "owner",
                crate::auth::RuntimePrincipalRole::Admin,
            );
            let target = passkey_add_account(temp.path(), "other-person", target_role);
            let target_binding = records_for(temp.path(), &target.principal_id)[0]
                .proof_binding_id
                .clone();
            let state = test_gateway_state(temp.path());
            let app = passkey_removal_test_router(state.clone());
            let actor = if self_removal { &target } else { &owner };
            let (approved_headers, removal) = explicit_account_removal_for_test(
                temp.path(),
                &actor.host_headers,
                &target_binding,
            );
            let (status, headers, body) = passkey_http(
                &app,
                &format!("/api/auth/passkeys/{target_binding}/revoke"),
                &approved_headers,
                removal,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{body}");
            assert_eq!(body["status"], "revoked");
            assert_eq!(headers.contains_key(SET_COOKIE), self_removal);
            if self_removal {
                assert!(headers[SET_COOKIE].to_str().unwrap().contains("Max-Age=0"));
            }
            let target_state =
                crate::auth::load_principal_for_proof_binding(temp.path(), &target_binding)
                    .unwrap();
            assert!(target_state
                .proof_binding
                .passkey
                .unwrap()
                .revoked_at
                .is_some());
            let auth = crate::auth::load_auth_state(temp.path()).unwrap();
            assert!(auth
                .sessions
                .iter()
                .all(|session| session.grant.proof_binding_id != target_binding
                    || session.revoked_at.is_some()));
            assert_eq!(
                crate::auth::active_admin_passkey_principal_count(temp.path()).unwrap(),
                1
            );
            let credentials = state.identity_manager().unwrap().lock().await.credentials();
            assert_eq!(credentials.len(), 1);
            assert_eq!(credentials[0].credential_id, "owner");
            // A removed passkey's token has lost authority through the real route.
            let (status, _, _) = passkey_http(
                &app,
                &format!("/api/auth/passkeys/{target_binding}/revoke"),
                &target.host_headers,
                json!({}),
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN);
        }
    }

    #[tokio::test]
    async fn last_admin_passkey_http_owner_adds_first_then_removes_current_passkey() {
        let temp = tempfile::tempdir().unwrap();
        let owner = passkey_add_account(
            temp.path(),
            "owner",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let old_binding = records_for(temp.path(), &owner.principal_id)[0]
            .proof_binding_id
            .clone();
        let state = test_gateway_state(temp.path());
        let app = passkey_removal_test_router(state.clone());
        let (status, _, begin) = passkey_http(
            &app,
            "/api/auth/passkey/add/begin",
            &owner.host_headers,
            json!({
                "schema": PASSKEY_ADD_BEGIN_REQUEST_SCHEMA, "app_token": owner.system_token,
                "step_up_token": passkey_add_approval(temp.path(), &owner),
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{begin}");
        let response = crate::auth::passkey_attestation_with_id_for_test(
            begin["options"]["publicKey"]["challenge"].as_str().unwrap(),
            "localhost",
            "http://localhost:61180",
            b"replacement",
        );
        let (status, _, added) = passkey_http(
            &app,
            "/api/auth/passkey/add/complete",
            &owner.host_headers,
            json!({
                "schema": PASSKEY_ADD_COMPLETE_REQUEST_SCHEMA, "app_token": owner.system_token,
                "ceremony_id": begin["ceremony_id"], "response": response,
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{added}");
        assert_eq!(
            crate::auth::active_admin_passkey_principal_count(temp.path()).unwrap(),
            2
        );
        let credentials = state.identity_manager().unwrap().lock().await.credentials();
        let old = credentials
            .iter()
            .find(|credential| credential.credential_id == "owner")
            .unwrap();
        let another_window = local_profile_sign_in(temp.path(), old);
        let replacement = credentials
            .iter()
            .find(|credential| credential.credential_id != "owner")
            .unwrap();
        let replacement_session = local_profile_sign_in(temp.path(), replacement);
        let (status, headers, body) = passkey_http(
            &app,
            &format!("/api/auth/passkeys/{old_binding}/revoke"),
            &owner.host_headers,
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(headers[SET_COOKIE].to_str().unwrap().contains("Max-Age=0"));
        assert!(!crate::auth::is_auth_session_active(
            temp.path(),
            &another_window.session_id,
            crate::auth::now_ts()
        )
        .unwrap());
        assert!(crate::auth::is_auth_session_active(
            temp.path(),
            &replacement_session.session_id,
            crate::auth::now_ts()
        )
        .unwrap());
        assert_eq!(
            crate::auth::active_admin_passkey_principal_count(temp.path()).unwrap(),
            1
        );
        assert_eq!(
            state
                .identity_manager()
                .unwrap()
                .lock()
                .await
                .credentials()
                .len(),
            1
        );
        // The old, retained admin binding cannot permit removal of the replacement.
        let token = issue_home_launch_token_for_auth_grant(
            temp.path(),
            HOME_CAPSULE_ID,
            &replacement_session,
        )
        .unwrap();
        let (status, _, body) = passkey_http(
            &app,
            &format!(
                "/api/auth/passkeys/{}/revoke",
                added["proof_binding_id"].as_str().unwrap()
            ),
            &home_token_headers(&token),
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
    }

    // Competing route requests return one success and one refusal, leaving an
    // admin. The identity-manager mutex also serializes these requests, so this
    // test does not isolate the auth-state lock. The guard and mutation share
    // mutate_auth_state in revoke_passkey_for_actor.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn last_admin_passkey_http_concurrent_self_removals_keep_one_admin() {
        let temp = tempfile::tempdir().unwrap();
        let first = passkey_add_account(
            temp.path(),
            "first",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let second = passkey_add_account(
            temp.path(),
            "second",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let first_binding = records_for(temp.path(), &first.principal_id)[0]
            .proof_binding_id
            .clone();
        let second_binding = records_for(temp.path(), &second.principal_id)[0]
            .proof_binding_id
            .clone();
        let app = passkey_removal_test_router(test_gateway_state(temp.path()));
        let first_path = format!("/api/auth/passkeys/{first_binding}/revoke");
        let second_path = format!("/api/auth/passkeys/{second_binding}/revoke");
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let (first_headers, first_body) =
            explicit_account_removal_for_test(temp.path(), &first.host_headers, &first_binding);
        let (second_headers, second_body) =
            explicit_account_removal_for_test(temp.path(), &second.host_headers, &second_binding);
        let attempts = [
            (first_path, first_headers, first_body),
            (second_path, second_headers, second_body),
        ]
        .map(|(path, headers, body)| {
            let app = app.clone();
            let barrier = barrier.clone();
            tokio::spawn(async move {
                barrier.wait().await;
                passkey_http(&app, &path, &headers, body).await
            })
        });
        let [first, second] = attempts;
        let (first_result, second_result) = (first.await.unwrap(), second.await.unwrap());
        let mut statuses = [first_result.0, second_result.0];
        statuses.sort();
        assert_eq!(statuses, [StatusCode::OK, StatusCode::CONFLICT]);
        assert_eq!(
            crate::auth::active_admin_passkey_principal_count(temp.path()).unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn last_admin_passkey_http_refuses_with_guests_and_revoked_admins() {
        let temp = tempfile::tempdir().unwrap();
        let owner = passkey_add_account(
            temp.path(),
            "owner",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let guest = passkey_add_account(
            temp.path(),
            "guest",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let former_admin = passkey_add_account(
            temp.path(),
            "former-admin",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let owner_binding = records_for(temp.path(), &owner.principal_id)[0]
            .proof_binding_id
            .clone();
        let former_binding = records_for(temp.path(), &former_admin.principal_id)[0]
            .proof_binding_id
            .clone();
        let app = passkey_removal_test_router(test_gateway_state(temp.path()));
        let (approved_headers, removal) =
            explicit_account_removal_for_test(temp.path(), &owner.host_headers, &former_binding);
        let (status, _, body) = passkey_http(
            &app,
            &format!("/api/auth/passkeys/{former_binding}/revoke"),
            &approved_headers,
            removal,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let before = std::fs::read(crate::auth::auth_state_path(temp.path()).unwrap()).unwrap();
        let (status, _, body) = passkey_http(
            &app,
            &format!("/api/auth/passkeys/{owner_binding}/revoke"),
            &owner.host_headers,
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body, "Add another admin passkey before removing this one.");
        assert_eq!(
            std::fs::read(crate::auth::auth_state_path(temp.path()).unwrap()).unwrap(),
            before
        );
        assert_eq!(records_for(temp.path(), &guest.principal_id).len(), 1);
        assert_eq!(
            crate::auth::active_admin_passkey_principal_count(temp.path()).unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn last_admin_passkey_http_owner_recovery_replaces_the_only_passkey() {
        let temp = local_profile_fixture_root();
        let (_, original) = local_profile_owner_grant(temp.path());
        let protection =
            crate::auth::store_test_principal_root_protection(temp.path(), &original.principal_id);
        let kit = crate::auth::recovery_kit_from_archive(
            temp.path(),
            protection.protectors[0].archive.as_ref().unwrap(),
        )
        .unwrap();
        assert_eq!(
            crate::auth::active_admin_passkey_principal_count(temp.path()).unwrap(),
            1
        );
        let code = crate::auth::arm_owner_recovery(
            temp.path(),
            "http://localhost:61180",
            "localhost",
            300,
        )
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("host", HeaderValue::from_static("localhost:61180"));
        headers.insert("origin", HeaderValue::from_static("http://localhost:61180"));
        headers.insert(OWNER_RECOVERY_HEADER, HeaderValue::from_str(&code).unwrap());
        let app = passkey_removal_test_router(test_gateway_state(temp.path()));
        let (status, _, begin) =
            passkey_http(&app, "/api/auth/owner-recovery/begin", &headers, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{begin}");
        let response = crate::auth::passkey_attestation_with_id_for_test(
            begin["options"]["publicKey"]["challenge"].as_str().unwrap(),
            "localhost",
            "http://localhost:61180",
            b"recovered-owner",
        );
        let (status, headers, body) = passkey_http(
            &app,
            "/api/auth/owner-recovery/complete",
            &headers,
            json!({
                "ceremony_id": begin["ceremony_id"], "response": response,
                "bundle": {"schema": FULL_RECOVERY_BUNDLE_SCHEMA, "bundle_id": "bundle:only-owner",
                    "principal_id": kit.principal_id, "localhost_root": kit.localhost_root,
                    "data_kit": kit, "wallet_recovery_keys": []},
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.contains_key(SET_COOKIE));
        assert_eq!(body["principal_id"], original.principal_id);
        assert_ne!(body["proof_binding_id"], original.proof_binding_id);
        assert!(!crate::auth::is_auth_session_active(
            temp.path(),
            &original.session_id,
            crate::auth::now_ts()
        )
        .unwrap());
        assert_eq!(
            crate::auth::active_admin_passkey_principal_count(temp.path()).unwrap(),
            1
        );
    }

    // The original route reproduction removed the only credential, returned
    // 500 on sign-in and 403 on first-owner setup. Refusal keeps sign-in open.
    #[tokio::test]
    async fn last_admin_passkey_http_refusal_keeps_sign_in_available() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        let mut credential = test_credential();
        credential.rp_id = "localhost".into();
        store_test_credential(temp.path(), credential.clone());
        seed_test_passkey_principal(
            &state,
            &credential,
            "http://localhost:61180",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let grant = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "http://localhost:61180",
            true,
            "lockout reproduction",
        )
        .unwrap();
        let app = axum::Router::new()
            .route(
                "/api/auth/passkeys/:proof_binding_id/revoke",
                axum::routing::post(passkey_revoke),
            )
            .route(
                "/api/auth/passkey/authenticate/begin",
                axum::routing::post(passkey_authenticate_begin),
            )
            .route(
                "/api/auth/passkey/register/begin",
                axum::routing::post(passkey_register_begin),
            )
            .with_state(state.clone());
        let headers = home_token_headers(&grant.home_token);
        let before = std::fs::read(crate::auth::auth_state_path(temp.path()).unwrap()).unwrap();
        let (status, response_headers, body) = passkey_http(
            &app,
            &format!("/api/auth/passkeys/{}/revoke", grant.proof_binding_id),
            &headers,
            json!({}),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{body}");
        assert_eq!(body, "Add another admin passkey before removing this one.");
        assert!(!response_headers.contains_key(SET_COOKIE));
        assert_eq!(
            std::fs::read(crate::auth::auth_state_path(temp.path()).unwrap()).unwrap(),
            before
        );
        assert!(crate::auth::is_auth_session_active(
            temp.path(),
            &grant.session_id,
            crate::auth::now_ts(),
        )
        .unwrap());
        assert_eq!(
            state
                .identity_manager()
                .unwrap()
                .lock()
                .await
                .credentials()
                .len(),
            1
        );
        let (status, _, body) =
            guided_owner_http(&app, "/api/auth/passkey/authenticate/begin", "", json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let (status, _, body) = guided_owner_http(
            &app,
            "/api/auth/passkey/register/begin",
            "",
            json!({"intent": {"purpose": "create", "public_name": "Owner"}}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert_eq!(body, "guest passkey registration is disabled");
        assert_eq!(
            crate::auth::active_passkey_principal_count(temp.path()).unwrap(),
            1
        );
        assert_eq!(
            crate::auth::load_auth_state(temp.path())
                .unwrap()
                .principals
                .len(),
            1
        );
    }

    #[tokio::test]
    async fn passkey_revoke_removes_credential_and_revokes_current_session() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        seed_test_passkey_principal(
            &state,
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        store_test_credential(temp.path(), test_credential_2());
        let credential = test_credential();
        store_test_credential(temp.path(), credential.clone());
        let grant = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();
        let mut headers = home_token_headers(&grant.home_token);
        let intent = json!({"proof_binding_id":grant.proof_binding_id,"account_id":grant.principal_id,"remove_account":true});
        let approval = super::super::gateway::issue_passkey_step_up_token_for_test(
            temp.path(),
            &grant.home_token,
            HOME_CAPSULE_ID,
            "auth.account.remove",
            &intent,
        )
        .unwrap();
        headers.insert(
            "x-elastos-step-up-token",
            HeaderValue::from_str(&approval).unwrap(),
        );

        let (response, clear_cookie) = passkey_revoke_scoped_inner(
            &state,
            &headers,
            grant.proof_binding_id.clone(),
            PasskeyRevokeRequest {
                remove_account: true,
                account_id: Some(grant.principal_id.clone()),
            },
        )
        .await
        .unwrap();

        assert_eq!(response.status, "revoked");
        assert_eq!(response.proof_binding_id, grant.proof_binding_id);
        assert!(clear_cookie);
        assert!(!crate::auth::is_auth_session_active(
            temp.path(),
            &grant.session_id,
            crate::auth::now_ts()
        )
        .unwrap());
        let manager = state.identity_manager().unwrap();
        let manager = manager.lock().await;
        let credentials = manager.credentials();
        assert_eq!(credentials.len(), 1);
        assert_eq!(
            credentials[0].credential_id,
            test_credential_2().credential_id
        );
    }

    #[tokio::test]
    async fn guest_passkey_cannot_revoke_admin_passkey() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        seed_test_passkey_principal(
            &state,
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let admin_credential = test_credential();
        let guest_credential = test_credential_2();
        store_test_credential(temp.path(), admin_credential.clone());
        store_test_credential(temp.path(), guest_credential.clone());
        let admin = issue_passkey_session_grant(
            &state,
            "identity-test",
            &admin_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test admin passkey grant",
        )
        .unwrap();
        let guest = issue_passkey_session_grant(
            &state,
            "identity-test",
            &guest_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test guest passkey grant",
        )
        .unwrap();

        let err = passkey_revoke_inner(
            &state,
            &home_token_headers(&guest.home_token),
            admin.proof_binding_id.clone(),
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(err.contains("admin passkey required"));
        assert!(crate::auth::is_auth_session_active(
            temp.path(),
            &admin.session_id,
            crate::auth::now_ts()
        )
        .unwrap());
    }

    #[tokio::test]
    async fn admin_can_revoke_guest_passkey_without_revoking_admin_session() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        seed_test_passkey_principal(
            &state,
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let admin_credential = test_credential();
        let guest_credential = test_credential_2();
        store_test_credential(temp.path(), admin_credential.clone());
        store_test_credential(temp.path(), guest_credential.clone());
        let admin = issue_passkey_session_grant(
            &state,
            "identity-test",
            &admin_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test admin passkey grant",
        )
        .unwrap();
        let guest = issue_passkey_session_grant(
            &state,
            "identity-test",
            &guest_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test guest passkey grant",
        )
        .unwrap();

        let intent = json!({"proof_binding_id":guest.proof_binding_id,"account_id":guest.principal_id,"remove_account":true});
        let approval = super::super::gateway::issue_passkey_step_up_token_for_test(
            temp.path(),
            &admin.home_token,
            HOME_CAPSULE_ID,
            "auth.account.remove",
            &intent,
        )
        .unwrap();
        let mut headers = home_token_headers(&admin.home_token);
        headers.insert(
            "x-elastos-step-up-token",
            HeaderValue::from_str(&approval).unwrap(),
        );
        let (response, clear_cookie) = passkey_revoke_scoped_inner(
            &state,
            &headers,
            guest.proof_binding_id.clone(),
            PasskeyRevokeRequest {
                remove_account: true,
                account_id: Some(guest.principal_id.clone()),
            },
        )
        .await
        .unwrap();

        assert_eq!(response.status, "revoked");
        assert_eq!(response.proof_binding_id, guest.proof_binding_id);
        assert!(!clear_cookie);
        assert!(crate::auth::is_auth_session_active(
            temp.path(),
            &admin.session_id,
            crate::auth::now_ts()
        )
        .unwrap());
        assert!(!crate::auth::is_auth_session_active(
            temp.path(),
            &guest.session_id,
            crate::auth::now_ts()
        )
        .unwrap());
        let manager = state.identity_manager().unwrap();
        let manager = manager.lock().await;
        let credentials = manager.credentials();
        assert_eq!(credentials.len(), 1);
        assert_eq!(credentials[0].credential_id, admin_credential.credential_id);
    }

    #[tokio::test]
    async fn admin_can_promote_guest_passkey_to_admin() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        seed_test_passkey_principal(
            &state,
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let admin_credential = test_credential();
        let guest_credential = test_credential_2();
        store_test_credential(temp.path(), admin_credential.clone());
        store_test_credential(temp.path(), guest_credential.clone());
        let admin = issue_passkey_session_grant(
            &state,
            "identity-test",
            &admin_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test admin passkey grant",
        )
        .unwrap();
        let guest = issue_passkey_session_grant(
            &state,
            "identity-test",
            &guest_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test guest passkey grant",
        )
        .unwrap();

        let response = passkey_promote_admin_inner(
            &state,
            &home_token_headers(&admin.home_token),
            guest.proof_binding_id.clone(),
        )
        .await
        .unwrap();

        assert_eq!(response.status, "promoted");
        assert_eq!(response.role, "admin");
        assert_eq!(response.proof_binding_id, guest.proof_binding_id);
        let promoted =
            crate::auth::load_principal_for_proof_binding(temp.path(), &guest.proof_binding_id)
                .unwrap();
        assert!(crate::auth::is_admin(&promoted));
        let guest_admin_list = passkey_list_inner(&state, &home_token_headers(&guest.home_token))
            .await
            .unwrap();
        assert_eq!(guest_admin_list.passkeys.len(), 2);
        let auth_state = crate::auth::load_auth_state(temp.path()).unwrap();
        let event = auth_state.audit.last().unwrap();
        assert_eq!(event.event_type, "auth.passkey.promoted");
        assert_eq!(event.result, "ok");
    }

    #[tokio::test]
    async fn admin_can_demote_another_admin_passkey_to_guest() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        seed_test_passkey_principal(
            &state,
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let admin_credential = test_credential();
        let other_credential = test_credential_2();
        store_test_credential(temp.path(), admin_credential.clone());
        store_test_credential(temp.path(), other_credential.clone());
        let admin = issue_passkey_session_grant(
            &state,
            "identity-test",
            &admin_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test admin passkey grant",
        )
        .unwrap();
        let other = issue_passkey_session_grant(
            &state,
            "identity-test",
            &other_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test other passkey grant",
        )
        .unwrap();
        passkey_promote_admin_inner(
            &state,
            &home_token_headers(&admin.home_token),
            other.proof_binding_id.clone(),
        )
        .await
        .unwrap();

        let response = passkey_demote_guest_inner(
            &state,
            &home_token_headers(&admin.home_token),
            other.proof_binding_id.clone(),
        )
        .await
        .unwrap();

        assert_eq!(response.status, "demoted");
        assert_eq!(response.role, "guest");
        assert_eq!(response.proof_binding_id, other.proof_binding_id);
        let demoted =
            crate::auth::load_principal_for_proof_binding(temp.path(), &other.proof_binding_id)
                .unwrap();
        assert!(!crate::auth::is_admin(&demoted));
        assert_eq!(
            crate::auth::active_admin_passkey_principal_count(temp.path()).unwrap(),
            1
        );
        let auth_state = crate::auth::load_auth_state(temp.path()).unwrap();
        let event = auth_state.audit.last().unwrap();
        assert_eq!(event.event_type, "auth.passkey.demoted");
        assert_eq!(event.result, "ok");
    }

    #[tokio::test]
    async fn admin_cannot_demote_self() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        seed_test_passkey_principal(
            &state,
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let admin_credential = test_credential();
        let other_credential = test_credential_2();
        store_test_credential(temp.path(), admin_credential.clone());
        store_test_credential(temp.path(), other_credential.clone());
        let admin = issue_passkey_session_grant(
            &state,
            "identity-test",
            &admin_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test admin passkey grant",
        )
        .unwrap();
        let other = issue_passkey_session_grant(
            &state,
            "identity-test",
            &other_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test other passkey grant",
        )
        .unwrap();
        passkey_promote_admin_inner(
            &state,
            &home_token_headers(&admin.home_token),
            other.proof_binding_id,
        )
        .await
        .unwrap();

        let err = passkey_demote_guest_inner(
            &state,
            &home_token_headers(&admin.home_token),
            admin.proof_binding_id.clone(),
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(err.contains("admin passkey cannot demote itself"));
        let admin_record =
            crate::auth::load_principal_for_proof_binding(temp.path(), &admin.proof_binding_id)
                .unwrap();
        assert!(crate::auth::is_admin(&admin_record));
    }

    #[tokio::test]
    async fn guest_cannot_promote_passkeys_to_admin() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        seed_test_passkey_principal(
            &state,
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let admin_credential = test_credential();
        let guest_credential = test_credential_2();
        store_test_credential(temp.path(), admin_credential.clone());
        store_test_credential(temp.path(), guest_credential.clone());
        let admin = issue_passkey_session_grant(
            &state,
            "identity-test",
            &admin_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test admin passkey grant",
        )
        .unwrap();
        let guest = issue_passkey_session_grant(
            &state,
            "identity-test",
            &guest_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test guest passkey grant",
        )
        .unwrap();

        let err = passkey_promote_admin_inner(
            &state,
            &home_token_headers(&guest.home_token),
            admin.proof_binding_id.clone(),
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(err.contains("admin passkey required"));
        let admin_record =
            crate::auth::load_principal_for_proof_binding(temp.path(), &admin.proof_binding_id)
                .unwrap();
        assert!(crate::auth::is_admin(&admin_record));
        let guest_record =
            crate::auth::load_principal_for_proof_binding(temp.path(), &guest.proof_binding_id)
                .unwrap();
        assert!(!crate::auth::is_admin(&guest_record));
    }

    #[tokio::test]
    async fn guest_cannot_demote_admin_passkeys() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        seed_test_passkey_principal(
            &state,
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let admin_credential = test_credential();
        let guest_credential = test_credential_2();
        store_test_credential(temp.path(), admin_credential.clone());
        store_test_credential(temp.path(), guest_credential.clone());
        let admin = issue_passkey_session_grant(
            &state,
            "identity-test",
            &admin_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test admin passkey grant",
        )
        .unwrap();
        let guest = issue_passkey_session_grant(
            &state,
            "identity-test",
            &guest_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test guest passkey grant",
        )
        .unwrap();

        let err = passkey_demote_guest_inner(
            &state,
            &home_token_headers(&guest.home_token),
            admin.proof_binding_id.clone(),
        )
        .await
        .unwrap_err()
        .to_string();

        assert!(err.contains("admin passkey required"));
        let admin_record =
            crate::auth::load_principal_for_proof_binding(temp.path(), &admin.proof_binding_id)
                .unwrap();
        assert!(crate::auth::is_admin(&admin_record));
    }

    #[tokio::test]
    async fn last_active_admin_passkey_cannot_be_removed() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        seed_test_passkey_principal(
            &state,
            &test_credential_2(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let admin_credential = test_credential();
        let guest_credential = test_credential_2();
        store_test_credential(temp.path(), admin_credential.clone());
        store_test_credential(temp.path(), guest_credential.clone());
        let admin = issue_passkey_session_grant(
            &state,
            "identity-test",
            &admin_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test admin passkey grant",
        )
        .unwrap();
        let _guest = issue_passkey_session_grant(
            &state,
            "identity-test",
            &guest_credential,
            "https://elastos.elacitylabs.com",
            true,
            "test guest passkey grant",
        )
        .unwrap();

        let err = passkey_revoke_inner(
            &state,
            &home_token_headers(&admin.home_token),
            admin.proof_binding_id.clone(),
        )
        .await
        .unwrap_err()
        .to_string();

        assert_eq!(err, "Add another admin passkey before removing this one.");
        assert!(crate::auth::is_auth_session_active(
            temp.path(),
            &admin.session_id,
            crate::auth::now_ts()
        )
        .unwrap());
    }

    #[test]
    fn revoked_passkey_cannot_mint_new_session_grant() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        seed_test_passkey_principal(
            &state,
            &test_credential(),
            "https://elastos.elacitylabs.com",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let credential = test_credential();
        let grant = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap();
        crate::auth::revoke_passkey_binding(
            temp.path(),
            &grant.proof_binding_id,
            crate::auth::now_ts(),
        )
        .unwrap();

        let err = issue_passkey_session_grant(
            &state,
            "identity-test",
            &credential,
            "https://elastos.elacitylabs.com",
            true,
            "test passkey grant",
        )
        .unwrap_err()
        .to_string();

        assert!(err.contains("revoked"));
    }

    struct PasskeyAddAccount {
        principal_id: String,
        localhost_root: String,
        host_headers: HeaderMap,
        system_token: String,
    }

    /// A signed-in account on `localhost` with a Home session and the System
    /// launch Home hosts for it, as the real Add passkey journey has.
    fn passkey_add_account(
        data_dir: &std::path::Path,
        credential_id: &str,
        role: crate::auth::RuntimePrincipalRole,
    ) -> PasskeyAddAccount {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(data_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let now = crate::auth::now_ts();
        let public_key = format!("{credential_id}-public-key");
        store_test_credential(
            data_dir,
            StoredCredential {
                credential_id: credential_id.to_string(),
                public_key: public_key.clone(),
                sign_count: 1,
                rp_id: "localhost".to_string(),
            },
        );
        let binding = ProofBinding::passkey_webauthn(PasskeyWebAuthnBinding {
            credential_id: credential_id.to_string(),
            public_key,
            sign_count: 1,
            user_verified: true,
            origin: "http://localhost:61180".to_string(),
            rp_id: "localhost".to_string(),
            created_at: now,
            last_used_at: now,
            revoked_at: None,
        });
        let principal_id =
            crate::auth::passkey_credential_principal_id("localhost", credential_id).unwrap();
        let principal = crate::auth::upsert_principal_for_binding_as_role_named(
            data_dir,
            binding,
            principal_id,
            role,
            Some("Account holder"),
            now,
        )
        .unwrap();
        let grant = AuthSessionGrantV1 {
            schema: AuthSessionGrantV1::SCHEMA.to_string(),
            grant_id: format!("grant:{}", random_hex(16)),
            session_id: format!("auth:{}", random_hex(16)),
            principal_id: principal.principal_id.clone(),
            proof_binding_id: principal.proof_binding_id.clone(),
            issued_at: now,
            expires_at: now + AUTH_SESSION_TTL_SECS,
            apps: vec![
                HOME_CAPSULE_ID.to_string(),
                super::super::gateway::SYSTEM_CAPSULE_ID.to_string(),
            ],
        };
        crate::auth::store_session_grant(data_dir, grant.clone()).unwrap();
        let home_token =
            issue_home_launch_token_for_auth_grant(data_dir, HOME_CAPSULE_ID, &grant).unwrap();
        let system_token = super::super::gateway::issue_home_projection_launch_token_with_context(
            data_dir,
            super::super::gateway::SYSTEM_CAPSULE_ID,
            super::super::gateway::SYSTEM_CAPSULE_ID,
            &super::super::gateway::HomeLaunchTokenContext {
                principal_id: grant.principal_id.clone(),
                session_id: grant.session_id.clone(),
                proof_binding_id: Some(grant.proof_binding_id.clone()),
                grant_id: grant.grant_id.clone(),
            },
        )
        .unwrap();
        let mut host_headers = home_token_headers(&home_token);
        host_headers.insert("sec-fetch-site", HeaderValue::from_static("same-origin"));
        PasskeyAddAccount {
            principal_id: principal.principal_id,
            localhost_root: principal.localhost_root,
            host_headers,
            system_token,
        }
    }

    fn passkey_add_approval(data_dir: &std::path::Path, account: &PasskeyAddAccount) -> String {
        super::super::gateway::issue_passkey_step_up_token_for_test(
            data_dir,
            &account.system_token,
            super::super::gateway::SYSTEM_CAPSULE_ID,
            PASSKEY_ADD_OPERATION,
            &passkey_add_intent(),
        )
        .unwrap()
    }

    async fn begin_passkey_add_for(
        state: &GatewayState,
        account: &PasskeyAddAccount,
        step_up_token: String,
    ) -> anyhow::Result<PasskeyBeginResponse<Option<CreationOptions>>> {
        passkey_add_begin_inner(
            state,
            &account.host_headers,
            PasskeyAddBeginRequest {
                schema: PASSKEY_ADD_BEGIN_REQUEST_SCHEMA.to_string(),
                app_token: account.system_token.clone(),
                step_up_token,
            },
        )
        .await
    }

    async fn complete_passkey_add_for(
        state: &GatewayState,
        account: &PasskeyAddAccount,
        begin: &PasskeyBeginResponse<Option<CreationOptions>>,
        new_id: &[u8],
    ) -> anyhow::Result<PasskeyAddResponse> {
        let challenge = &begin.options.as_ref().unwrap().public_key.challenge;
        passkey_add_complete_inner(
            state,
            &account.host_headers,
            PasskeyAddCompleteRequest {
                schema: PASSKEY_ADD_COMPLETE_REQUEST_SCHEMA.to_string(),
                app_token: account.system_token.clone(),
                ceremony_id: begin.ceremony_id.clone(),
                response: crate::auth::passkey_attestation_with_id_for_test(
                    challenge,
                    "localhost",
                    "http://localhost:61180",
                    new_id,
                ),
            },
        )
        .await
    }

    fn records_for(
        data_dir: &std::path::Path,
        principal_id: &str,
    ) -> Vec<crate::auth::PrincipalRecord> {
        crate::auth::list_passkey_principals(data_dir)
            .unwrap()
            .into_iter()
            .filter(|record| record.principal_id == principal_id)
            .collect()
    }

    #[tokio::test]
    async fn owner_adds_passkey_after_fresh_approval_and_it_signs_in_as_owner() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        let owner = passkey_add_account(
            temp.path(),
            "owner-passkey",
            crate::auth::RuntimePrincipalRole::Admin,
        );

        // No fresh approval, or an approval for another action, adds nothing.
        assert!(begin_passkey_add_for(&state, &owner, String::new())
            .await
            .is_err());
        let other_action = super::super::gateway::issue_passkey_step_up_token_for_test(
            temp.path(),
            &owner.system_token,
            super::super::gateway::SYSTEM_CAPSULE_ID,
            "system.update.apply",
            &passkey_add_intent(),
        )
        .unwrap();
        assert!(begin_passkey_add_for(&state, &owner, other_action)
            .await
            .is_err());

        let approval = passkey_add_approval(temp.path(), &owner);
        let begin = begin_passkey_add_for(&state, &owner, approval.clone())
            .await
            .unwrap();
        // The approval is single-use.
        assert!(begin_passkey_add_for(&state, &owner, approval)
            .await
            .is_err());

        // Another signed-in account cannot finish the owner's ceremony.
        let guest = passkey_add_account(
            temp.path(),
            "guest-passkey",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        assert!(
            complete_passkey_add_for(&state, &guest, &begin, b"stolen-ceremony")
                .await
                .is_err()
        );
        assert_eq!(records_for(temp.path(), &guest.principal_id).len(), 1);

        let added = complete_passkey_add_for(&state, &owner, &begin, b"owner-second-passkey")
            .await
            .unwrap();
        assert_eq!(added.role, "admin");
        let records = records_for(temp.path(), &owner.principal_id);
        assert_eq!(records.len(), 2);
        let new_record = records
            .iter()
            .find(|record| record.proof_binding_id == added.proof_binding_id)
            .unwrap();
        assert_eq!(new_record.role, crate::auth::RuntimePrincipalRole::Admin);
        assert_eq!(new_record.localhost_root, owner.localhost_root);

        // Signing in with the new passkey opens the owner's own account.
        let credential = state
            .identity_manager()
            .unwrap()
            .lock()
            .await
            .credentials()
            .into_iter()
            .find(|credential| passkey_proof_binding_id(credential) == added.proof_binding_id)
            .unwrap();
        let grant = crate::auth::grant_passkey_session(
            temp.path(),
            crate::auth::PasskeySessionRequest {
                credential: &credential,
                origin: "http://localhost:61180",
                user_verified: true,
                display_name: None,
                profile_display_name: None,
                reason: "test sign-in with the added passkey",
                purpose: crate::auth::PasskeySessionPurpose::SignIn,
            },
        )
        .unwrap();
        assert_eq!(grant.principal_id, owner.principal_id);

        // The role stays one per account: the owner's other passkey is not
        // "another admin" that lets the owner be demoted.
        let err = crate::auth::demote_passkey_to_guest(
            temp.path(),
            &added.proof_binding_id,
            crate::auth::now_ts(),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("last admin"), "{err}");
        crate::auth::promote_passkey_to_admin(
            temp.path(),
            &records_for(temp.path(), &guest.principal_id)[0].proof_binding_id,
            crate::auth::now_ts(),
        )
        .unwrap();
        crate::auth::demote_passkey_to_guest(
            temp.path(),
            &added.proof_binding_id,
            crate::auth::now_ts(),
        )
        .unwrap();
        assert!(records_for(temp.path(), &owner.principal_id)
            .iter()
            .all(|record| record.role == crate::auth::RuntimePrincipalRole::Guest));
    }

    /// Every credential in this Home's identity store.
    async fn stored_credentials(state: &GatewayState) -> Vec<StoredCredential> {
        state.identity_manager().unwrap().lock().await.credentials()
    }

    fn sign_in_with(
        data_dir: &std::path::Path,
        credential: &StoredCredential,
    ) -> anyhow::Result<AuthSessionGrantV1> {
        crate::auth::grant_passkey_session(
            data_dir,
            crate::auth::PasskeySessionRequest {
                credential,
                origin: "http://localhost:61180",
                user_verified: true,
                display_name: None,
                profile_display_name: None,
                reason: "test sign-in",
                purpose: crate::auth::PasskeySessionPurpose::SignIn,
            },
        )
    }

    #[tokio::test]
    async fn guest_cannot_add_a_passkey() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        let _owner = passkey_add_account(
            temp.path(),
            "owner-passkey",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let guest = passkey_add_account(
            temp.path(),
            "guest-passkey",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let approval = passkey_add_approval(temp.path(), &guest);
        let err = begin_passkey_add_for(&state, &guest, approval)
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("admin passkey required"), "{err}");
        assert_eq!(records_for(temp.path(), &guest.principal_id).len(), 1);
        assert_eq!(
            crate::auth::active_admin_passkey_principal_count(temp.path()).unwrap(),
            1
        );
    }

    #[tokio::test]
    async fn only_the_starting_owner_still_admin_can_finish_adding() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        let owner = passkey_add_account(
            temp.path(),
            "owner-passkey",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let other_admin = passkey_add_account(
            temp.path(),
            "other-admin-passkey",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let approval = passkey_add_approval(temp.path(), &owner);
        let begin = begin_passkey_add_for(&state, &owner, approval)
            .await
            .unwrap();
        // Another admin's session cannot finish the owner's ceremony.
        let err = complete_passkey_add_for(&state, &other_admin, &begin, b"stolen-ceremony")
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("binding mismatch"), "{err}");
        // An owner demoted after starting cannot finish.
        let owner_binding = records_for(temp.path(), &owner.principal_id)[0]
            .proof_binding_id
            .clone();
        crate::auth::demote_passkey_to_guest(temp.path(), &owner_binding, crate::auth::now_ts())
            .unwrap();
        let err = complete_passkey_add_for(&state, &owner, &begin, b"late-passkey")
            .await
            .err()
            .unwrap()
            .to_string();
        assert!(err.contains("admin passkey required"), "{err}");
        assert_eq!(records_for(temp.path(), &owner.principal_id).len(), 1);
        assert_eq!(records_for(temp.path(), &other_admin.principal_id).len(), 1);
    }

    #[tokio::test]
    async fn failed_auth_write_after_credential_leaves_no_account_and_retry_finishes() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        let owner = passkey_add_account(
            temp.path(),
            "owner-passkey",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let approval = passkey_add_approval(temp.path(), &owner);
        let begin = begin_passkey_add_for(&state, &owner, approval)
            .await
            .unwrap();
        crate::auth::fail_owner_enrollment_once_for_test(
            temp.path(),
            crate::auth::OwnerEnrollmentTestFault::AfterCredential,
        );
        assert!(
            complete_passkey_add_for(&state, &owner, &begin, b"interrupted-passkey")
                .await
                .is_err()
        );
        // The credential was written, its account was not.
        let orphan = stored_credentials(&state)
            .await
            .into_iter()
            .find(|credential| credential.credential_id != "owner-passkey")
            .unwrap();
        assert_eq!(records_for(temp.path(), &owner.principal_id).len(), 1);
        assert!(sign_in_with(temp.path(), &orphan).is_err());
        // Passkey management keeps working and does not show it.
        let listed = passkey_list_inner(&state, &owner.host_headers)
            .await
            .unwrap();
        assert_eq!(listed.passkeys.len(), 1);

        // The same response, retried, finishes and reuses that credential.
        let added = complete_passkey_add_for(&state, &owner, &begin, b"interrupted-passkey")
            .await
            .unwrap();
        assert_eq!(added.role, "admin");
        assert_eq!(passkey_proof_binding_id(&orphan), added.proof_binding_id);
        let listed = passkey_list_inner(&state, &owner.host_headers)
            .await
            .unwrap();
        assert_eq!(listed.passkeys.len(), 2);
        assert_eq!(
            sign_in_with(temp.path(), &orphan).unwrap().principal_id,
            owner.principal_id
        );
    }

    #[tokio::test]
    async fn concurrent_removals_of_an_owners_two_passkeys_keep_one_admin() {
        let temp = tempfile::tempdir().unwrap();
        let state = test_gateway_state(temp.path());
        let owner = passkey_add_account(
            temp.path(),
            "owner-passkey",
            crate::auth::RuntimePrincipalRole::Admin,
        );
        let _guest = passkey_add_account(
            temp.path(),
            "guest-passkey",
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let approval = passkey_add_approval(temp.path(), &owner);
        let begin = begin_passkey_add_for(&state, &owner, approval)
            .await
            .unwrap();
        let added = complete_passkey_add_for(&state, &owner, &begin, b"owner-second-passkey")
            .await
            .unwrap();
        let first = records_for(temp.path(), &owner.principal_id)
            .into_iter()
            .find(|record| record.proof_binding_id != added.proof_binding_id)
            .unwrap()
            .proof_binding_id;
        let second = added.proof_binding_id;

        // Each owner passkey removes the other at the same moment.
        let barrier = std::sync::Barrier::new(2);
        let results = std::thread::scope(|scope| {
            let attempts = [(&first, &second), (&second, &first)].map(|(actor, target)| {
                let barrier = &barrier;
                let data_dir = temp.path();
                let principal_id = owner.principal_id.as_str();
                scope.spawn(move || {
                    barrier.wait();
                    crate::auth::revoke_passkey_for_actor(
                        data_dir,
                        principal_id,
                        actor,
                        target,
                        crate::auth::now_ts(),
                    )
                })
            });
            attempts.map(|attempt| attempt.join().unwrap())
        });
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            crate::auth::active_admin_passkey_principal_count(temp.path()).unwrap(),
            1
        );
    }
}
