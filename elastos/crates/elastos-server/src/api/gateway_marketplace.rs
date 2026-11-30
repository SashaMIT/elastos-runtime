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
        Ok(_) => {
            if let Some(registry) = state.provider_registry.clone() {
                let configured = std::env::var(
                    crate::protected_content_config::DEFAULT_CUSTODY_POOL_ADDRESS_ENV,
                )
                .ok();
                match crate::protected_content_config::ensure_default_custody_pool(
                    &state.data_dir,
                    registry,
                    configured.as_deref(),
                    now_ts(),
                )
                .await
                {
                    Ok(true) => tracing::info!("Pinned the configured default custody pool"),
                    Ok(false) => {}
                    Err(error) => tracing::warn!(
                        error = %format!("{error:#}"),
                        "The configured default custody pool could not be pinned"
                    ),
                }
            }
            Json(capsule_catalog_summary_async(&state.data_dir).await).into_response()
        }
        Err(err) => (
            StatusCode::FORBIDDEN,
            Json(serde_json::json!({ "error": gateway_error_text("marketplace", &err) })),
        )
            .into_response(),
    }
}
