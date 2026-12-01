use super::*;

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
