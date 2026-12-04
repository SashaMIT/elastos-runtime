use super::*;

pub(super) const DEFAULT_POOL_CONNECT_OPERATION: &str = "protected_content.default_pool.connect";
pub(super) const DEFAULT_POOL_CONNECT_SCHEMA: &str =
    "elastos.protected-content.default-pool.connect/v1";
const DEFAULT_POOL_CONNECT_STEP_UP_MAX_AGE_SECS: u64 = 180;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct DefaultPoolConnectRequest {
    schema: String,
    step_up_token: String,
}

pub(super) async fn protected_content_default_pool_connect(
    State(state): State<GatewayState>,
    headers: HeaderMap,
    request: Result<Json<DefaultPoolConnectRequest>, axum::extract::rejection::JsonRejection>,
) -> Response {
    let launch = match require_home_launch_token_binding(
        &state.data_dir,
        &headers,
        &[
            CREATOR_CAPSULE_ID,
            MARKETPLACE_CAPSULE_ID,
            SYSTEM_CAPSULE_ID,
        ],
    ) {
        Ok(launch) => launch,
        Err(error) => return system_error_response(error),
    };
    if let Err(error) = ensure_admin_context(&state.data_dir, &launch.context) {
        return system_error_response(error);
    }
    if !crate::protected_content_runtime::protected_content_enabled(&state.data_dir) {
        return super::gateway_custody::custody_refusal_response("protected_content_off", None);
    }
    let Json(input) = match request {
        Ok(request) => request,
        Err(rejection) => {
            tracing::debug!(%rejection, "default custody pool connect request refused");
            return super::gateway_custody::custody_refusal_response("bad_request", None);
        }
    };
    if input.schema != DEFAULT_POOL_CONNECT_SCHEMA {
        return super::gateway_custody::custody_refusal_response("bad_request", None);
    }
    let Some(candidate) =
        crate::protected_content_config::configured_or_default_custody_pool_address()
    else {
        return super::gateway_custody::custody_refusal_response("bad_address", None);
    };
    let write = crate::custody_consent::lock_custody_writes().await;
    let pool_state = match default_connection_state(&state.data_dir, &candidate) {
        Ok(state) => state,
        Err(error) => {
            tracing::warn!(%error, "default custody pool state could not be read");
            return super::gateway_custody::custody_refusal_response("pool_unreachable", None);
        }
    };
    if pool_state == DefaultConnectionState::OtherPool {
        return super::gateway_custody::custody_refusal_response(
            "custom_pool_configured",
            Some("This Home already uses a different hosting pool. Open Custody to manage its pools."),
        );
    }
    let approved_request = serde_json::json!({ "schema": DEFAULT_POOL_CONNECT_SCHEMA });
    if let Err(error) = consume_passkey_step_up_token(
        &state.data_dir,
        &input.step_up_token,
        &launch,
        DEFAULT_POOL_CONNECT_STEP_UP_MAX_AGE_SECS,
        DEFAULT_POOL_CONNECT_OPERATION,
        &approved_request,
    ) {
        return system_error_response(error);
    }
    if pool_state == DefaultConnectionState::DefaultPool {
        return Json(serde_json::json!({"connected": false, "configured": true})).into_response();
    }
    let Some(registry) = state.provider_registry.clone() else {
        return super::gateway_custody::custody_refusal_response("pool_unreachable", None);
    };
    match crate::protected_content_config::ensure_default_custody_pool(
        &write,
        &state.data_dir,
        registry,
        Some(&candidate),
        now_ts(),
    )
    .await
    {
        Ok(true) => {
            Json(serde_json::json!({"connected": true, "configured": true})).into_response()
        }
        Ok(false) => super::gateway_custody::custody_refusal_response("pool_unreachable", None),
        Err(error) => {
            tracing::warn!(error = %format!("{error:#}"), "default custody pool could not be connected");
            super::gateway_custody::custody_refusal_response("pool_unreachable", None)
        }
    }
}

#[derive(PartialEq, Eq)]
enum DefaultConnectionState {
    Empty,
    DefaultPool,
    OtherPool,
}

fn default_connection_state(
    data: &std::path::Path,
    candidate: &str,
) -> anyhow::Result<DefaultConnectionState> {
    use crate::custody_pool_descriptor::{owner_pool_address, parse_pool_address};
    let target = parse_pool_address(candidate)?;
    let target_did = target
        .pool()
        .to_did_key()
        .map_err(|e| anyhow::anyhow!("{e:?}"))?;
    let known = crate::custody_pool_resolver::known_pools(data)?;
    let installed = crate::custody_pool_setup::pool_installed(data)?;
    let served = crate::protected_content_config::served_custody_pool_configured_read_only(data)?;
    let own_default = installed
        && owner_pool_address(data)
            .and_then(|address| parse_pool_address(&address).ok())
            .is_some_and(|address| address.pool() == target.pool());
    Ok(
        if own_default || known.iter().any(|entry| entry.pool == target_did) {
            DefaultConnectionState::DefaultPool
        } else if installed || served || !known.is_empty() {
            DefaultConnectionState::OtherPool
        } else {
            DefaultConnectionState::Empty
        },
    )
}

pub(super) async fn marketplace_catalog(
    State(state): State<GatewayState>,
    headers: HeaderMap,
) -> Response {
    let inventory_result = {
        let data = state.data_dir.clone();
        let headers = headers.clone();
        blocking_capsule_inventory(move || require_capsule_catalog_token(&data, &headers)).await
    };
    match inventory_result {
        Ok(_) => Json(marketplace_catalog_payload(&state.data_dir).await).into_response(),
        Err(err) => (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": gateway_error_text("marketplace", &err) })),
        )
            .into_response(),
    }
}

async fn marketplace_catalog_payload(data_dir: &std::path::Path) -> serde_json::Value {
    let mut payload = serde_json::to_value(capsule_catalog_summary_async(data_dir).await)
        .unwrap_or_else(|_| {
            serde_json::json!({
                "schema": "elastos.capsules.catalog/v1",
                "capsules": [],
            })
        });
    let configured =
        std::env::var(crate::protected_content_config::DEFAULT_CUSTODY_POOL_ADDRESS_ENV).ok();
    let Some((reason, remediation)) =
        marketplace_catalog_custody_degradation(data_dir, configured.as_deref())
    else {
        return payload;
    };
    if let Some(object) = payload.as_object_mut() {
        object.insert("degraded".to_string(), serde_json::Value::Bool(true));
        object.insert(
            "degradedReason".to_string(),
            serde_json::Value::String(reason),
        );
        object.insert(
            "remediation".to_string(),
            serde_json::Value::String(remediation.to_string()),
        );
    }
    payload
}

fn marketplace_catalog_custody_degradation(
    data_dir: &std::path::Path,
    configured: Option<&str>,
) -> Option<(String, &'static str)> {
    if !crate::protected_content_runtime::protected_content_enabled(data_dir) {
        return None;
    }
    let configured = configured
        .map(str::trim)
        .filter(|value| !value.is_empty())?;
    let remediation = "Open Custody and repair or add the configured pool setup.";
    if crate::custody_pool_descriptor::parse_pool_address(configured).is_err() {
        return Some((
            "The configured default Custody pool address is invalid.".to_string(),
            remediation,
        ));
    }
    match crate::protected_content_config::custom_custody_pool_configured(data_dir) {
        Ok(true) => None,
        Ok(false) => Some((
            "The configured default Custody pool is not pinned.".to_string(),
            remediation,
        )),
        Err(error) => {
            tracing::warn!(
                error = %format!("{error:#}"),
                "Custody state cannot be read while building the Marketplace catalog"
            );
            Some((
                "Custody pool state cannot be read.".to_string(),
                remediation,
            ))
        }
    }
}
