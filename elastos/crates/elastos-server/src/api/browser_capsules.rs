use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use axum::extract::{Path as AxumPath, RawQuery, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use elastos_common::{CapsuleManifest, CapsuleRole, CapsuleType};
use sha2::{Digest, Sha256};

use super::capsule_inventory::{
    installed_active_capsule_dir, installed_capsules_root, list_active_capsule_manifests,
    load_capsule_manifest,
};
use super::gateway::{
    capsule_icon_variants, capsule_is_offered, content_type, request_uses_tls, validate_file_path,
    GatewayState, HOME_CAPSULE_ID, HOME_ROUTE,
};

const BROWSER_CAPSULE_CACHE_CONTROL: &str = "no-store";
const BROWSER_VERSIONED_ASSET_CACHE_CONTROL: &str = "private, max-age=60, must-revalidate";
const BROWSER_CAPSULE_COOP: &str = "same-origin";
const BROWSER_CAPSULE_COEP: &str = "require-corp";
const BROWSER_CAPSULE_DOCUMENT_CORP: &str = "cross-origin";
const BROWSER_CAPSULE_ASSET_CORP: &str = "cross-origin";
const BROWSER_CAPSULE_OPAQUE_ORIGIN: &str = "null";

struct BrowserCapsule {
    root: PathBuf,
    manifest: CapsuleManifest,
    entrypoint: String,
}

#[derive(Clone, Debug)]
pub(crate) struct LaunchableBrowserCapsule {
    pub name: String,
    pub window_policy: Option<elastos_common::CapsuleWindowPolicy>,
    pub description: Option<String>,
    pub role: CapsuleRole,
    /// Capsule-relative entrypoint, the anchor icon routes resolve against.
    pub entrypoint: String,
    /// Capsule-relative icon directory as declared in the manifest.
    pub icon: Option<String>,
}

#[derive(Clone, Debug)]
pub(crate) struct ViewerBoundCapsule {
    pub name: String,
    /// Window behavior belongs to the resolved executable viewer.
    pub window_policy: Option<elastos_common::CapsuleWindowPolicy>,
    pub description: Option<String>,
    pub viewer: String,
    pub entrypoint: String,
    pub storage: Vec<String>,
    /// Capsule-relative icon directory as declared in the manifest.
    pub icon: Option<String>,
}

pub async fn redirect_home_root(RawQuery(query): RawQuery) -> Response {
    let route = match query {
        Some(query) => format!("{HOME_ROUTE}?{query}"),
        None => HOME_ROUTE.to_string(),
    };
    Redirect::permanent(&route).into_response()
}

pub async fn serve_home_index(
    State(state): State<GatewayState>,
    headers: axum::http::HeaderMap,
) -> Response {
    serve_browser_capsule_path(&state.data_dir, &headers, HOME_CAPSULE_ID, None).await
}

/// The restart owner hashes the same installed document that the Home route serves.
pub(crate) fn installed_home_document(data_dir: &Path) -> Option<PathBuf> {
    let capsule = resolve_browser_capsule(data_dir, HOME_CAPSULE_ID).ok()?;
    validate_file_path(&capsule.entrypoint).ok()?;
    let root = std::fs::canonicalize(installed_capsules_root(data_dir)).ok()?;
    let capsule_root = std::fs::canonicalize(capsule.root).ok()?;
    if !capsule_root.starts_with(root) {
        return None;
    }
    let document = std::fs::canonicalize(capsule_root.join(capsule.entrypoint)).ok()?;
    document.starts_with(capsule_root).then_some(document)
}

pub async fn serve_home_asset(
    State(state): State<GatewayState>,
    headers: axum::http::HeaderMap,
    AxumPath(path): AxumPath<String>,
    RawQuery(query): RawQuery,
) -> Response {
    serve_browser_capsule_asset(
        &state.data_dir,
        &headers,
        HOME_CAPSULE_ID,
        Some(&path),
        query.as_deref(),
    )
    .await
}

pub async fn serve_browser_app_root(AxumPath(app): AxumPath<String>) -> Response {
    if app == "home-agent" {
        return Redirect::to(&format!("{HOME_ROUTE}#")).into_response();
    }
    Redirect::permanent(&format!("/apps/{app}/")).into_response()
}

pub async fn serve_browser_app_index(
    State(state): State<GatewayState>,
    headers: axum::http::HeaderMap,
    AxumPath(app): AxumPath<String>,
) -> Response {
    // Old bookmarks return to the owning Home. Its launch path issues a fresh
    // Assistant token; an old Home Agent token keeps its original actor scope.
    if app == "home-agent" {
        return Redirect::to(&format!("{HOME_ROUTE}#")).into_response();
    }
    serve_browser_capsule_path(&state.data_dir, &headers, &app, None).await
}

pub async fn serve_browser_app_asset(
    State(state): State<GatewayState>,
    headers: axum::http::HeaderMap,
    AxumPath((app, path)): AxumPath<(String, String)>,
    RawQuery(query): RawQuery,
) -> Response {
    if app == "home-agent" {
        return if path == "index.html" {
            Redirect::to(&format!("{HOME_ROUTE}#")).into_response()
        } else {
            StatusCode::NOT_FOUND.into_response()
        };
    }
    serve_browser_capsule_asset(
        &state.data_dir,
        &headers,
        &app,
        Some(&path),
        query.as_deref(),
    )
    .await
}

pub(super) fn canonical_browser_capsule_route(route: &str) -> Result<String, String> {
    let parsed = url::Url::parse(&format!("http://elastos.invalid{route}"))
        .map_err(|_| "Runtime returned an invalid capsule route".to_string())?;
    let mut segments = parsed
        .path_segments()
        .ok_or_else(|| "Runtime returned an invalid capsule route".to_string())?;
    if segments.next() != Some("apps") {
        return Err("Runtime returned a non-capsule browser route".to_string());
    }
    segments
        .next()
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "Runtime returned a capsule route without an app".to_string())?;
    Ok(parsed[url::Position::BeforePath..].to_string())
}

fn browser_capsule_versioned_static_asset(relative_path: &str, raw_query: Option<&str>) -> bool {
    let versioned = raw_query
        .unwrap_or("")
        .split('&')
        .any(|part| part.starts_with("v=browser-"));
    versioned
        && matches!(
            Path::new(relative_path)
                .extension()
                .and_then(|ext| ext.to_str()),
            Some("js" | "css" | "woff" | "woff2" | "svg")
        )
}

fn browser_capsule_cache_control(relative_path: &str, raw_query: Option<&str>) -> &'static str {
    if browser_capsule_versioned_static_asset(relative_path, raw_query) {
        BROWSER_VERSIONED_ASSET_CACHE_CONTROL
    } else {
        BROWSER_CAPSULE_CACHE_CONTROL
    }
}

fn browser_capsule_etag(bytes: &[u8]) -> String {
    format!("\"{}\"", hex::encode(Sha256::digest(bytes)))
}

fn if_none_match_contains(headers: &axum::http::HeaderMap, etag: &str) -> bool {
    headers
        .get(axum::http::header::IF_NONE_MATCH)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .map(str::trim)
                .any(|candidate| candidate == "*" || candidate == etag)
        })
}

async fn serve_browser_capsule_path(
    data_dir: &Path,
    request_headers: &axum::http::HeaderMap,
    app: &str,
    requested_path: Option<&str>,
) -> Response {
    serve_browser_capsule_asset(data_dir, request_headers, app, requested_path, None).await
}

async fn serve_browser_capsule_asset(
    data_dir: &Path,
    request_headers: &axum::http::HeaderMap,
    app: &str,
    requested_path: Option<&str>,
    raw_query: Option<&str>,
) -> Response {
    if !super::gateway::capsule_is_offered_async(data_dir, app).await {
        return (StatusCode::NOT_FOUND, "Browser capsule not found").into_response();
    }

    let capsule = match resolve_browser_capsule(data_dir, app) {
        Ok(capsule) => capsule,
        Err(_) if requested_path.is_some() => {
            match resolve_declared_asset_capsule(data_dir, app, requested_path.unwrap()) {
                Ok(capsule) => capsule,
                Err(status) => return (status, "Browser capsule not found").into_response(),
            }
        }
        Err(status) => return (status, "Browser capsule not found").into_response(),
    };

    let relative_path = requested_path.unwrap_or(&capsule.entrypoint);
    if validate_file_path(relative_path).is_err() {
        return (StatusCode::BAD_REQUEST, "Invalid file path").into_response();
    }

    let installed_root = match tokio::fs::canonicalize(installed_capsules_root(data_dir)).await {
        Ok(path) => path,
        Err(_) => return (StatusCode::NOT_FOUND, "File not found").into_response(),
    };
    let capsule_root = match tokio::fs::canonicalize(&capsule.root).await {
        Ok(path) if path.starts_with(&installed_root) => path,
        _ => return (StatusCode::NOT_FOUND, "File not found").into_response(),
    };
    if is_declared_content_icon_path(&capsule, app, relative_path)
        && strict_declared_content_icon_path(&capsule_root, relative_path)
            .await
            .is_err()
    {
        return (StatusCode::NOT_FOUND, "File not found").into_response();
    }

    // The connector's locked SDK is a sibling of browser/. This one asset has
    // a browser route; the rest of the executable capsule stays private.
    let asset_root = if app == super::gateway::WALLET_WALLETCONNECT_CAPSULE_ID
        && relative_path == "vendor/reown-appkit.js"
        && capsule.root.ends_with("browser")
    {
        let Some(root) = capsule.root.parent() else {
            return (StatusCode::NOT_FOUND, "File not found").into_response();
        };
        let root = match tokio::fs::canonicalize(root).await {
            Ok(path) if path.starts_with(&installed_root) => path,
            _ => return (StatusCode::NOT_FOUND, "File not found").into_response(),
        };
        if strict_declared_content_icon_path(&root, relative_path)
            .await
            .is_err()
        {
            return (StatusCode::NOT_FOUND, "File not found").into_response();
        }
        root
    } else {
        capsule_root.clone()
    };
    let asset_path = match tokio::fs::canonicalize(asset_root.join(relative_path)).await {
        Ok(path) if path.starts_with(&asset_root) => path,
        _ => return (StatusCode::NOT_FOUND, "File not found").into_response(),
    };
    let Ok(bytes) = tokio::fs::read(&asset_path).await else {
        return (StatusCode::NOT_FOUND, "File not found").into_response();
    };
    let resource_policy =
        if relative_path == capsule.entrypoint && app != super::gateway::HOME_CAPSULE_ID {
            BROWSER_CAPSULE_DOCUMENT_CORP
        } else {
            BROWSER_CAPSULE_ASSET_CORP
        };

    let is_document = matches!(
        content_type(relative_path),
        "text/html; charset=utf-8" | "application/xhtml+xml" | "image/svg+xml"
    );
    let cache_control = browser_capsule_cache_control(relative_path, raw_query);
    let etag = browser_capsule_versioned_static_asset(relative_path, raw_query)
        .then(|| browser_capsule_etag(&bytes));
    if let Some(etag) = etag.as_deref() {
        if if_none_match_contains(request_headers, etag) {
            let mut response = StatusCode::NOT_MODIFIED.into_response();
            let headers = response.headers_mut();
            headers.insert("cache-control", cache_control.parse().unwrap());
            headers.insert("etag", etag.parse().unwrap());
            headers.insert(
                "cross-origin-opener-policy",
                BROWSER_CAPSULE_COOP.parse().unwrap(),
            );
            headers.insert(
                "cross-origin-embedder-policy",
                BROWSER_CAPSULE_COEP.parse().unwrap(),
            );
            headers.insert(
                "cross-origin-resource-policy",
                resource_policy.parse().unwrap(),
            );
            headers.insert(
                axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
                BROWSER_CAPSULE_OPAQUE_ORIGIN.parse().unwrap(),
            );
            headers.insert("referrer-policy", "no-referrer".parse().unwrap());
            headers.insert("x-content-type-options", "nosniff".parse().unwrap());
            if is_document {
                if let Some(policy) = shell_content_security_policy(
                    request_headers,
                    app,
                    relative_path == capsule.entrypoint,
                    capsule.manifest.role == CapsuleRole::Shell,
                ) {
                    headers.insert("content-security-policy", policy.parse().unwrap());
                }
            }
            return response;
        }
    }
    let mut response = (
        StatusCode::OK,
        [
            ("content-type", content_type(relative_path)),
            ("cache-control", cache_control),
            ("cross-origin-opener-policy", BROWSER_CAPSULE_COOP),
            ("cross-origin-embedder-policy", BROWSER_CAPSULE_COEP),
            ("cross-origin-resource-policy", resource_policy),
        ],
        bytes,
    )
        .into_response();
    let headers = response.headers_mut();
    if let Some(etag) = etag.as_deref() {
        headers.insert("etag", etag.parse().unwrap());
    }
    headers.insert(
        axum::http::header::ACCESS_CONTROL_ALLOW_ORIGIN,
        BROWSER_CAPSULE_OPAQUE_ORIGIN.parse().unwrap(),
    );
    headers.insert("referrer-policy", "no-referrer".parse().unwrap());
    headers.insert("x-content-type-options", "nosniff".parse().unwrap());
    if is_document {
        if let Some(policy) = shell_content_security_policy(
            request_headers,
            app,
            relative_path == capsule.entrypoint,
            capsule.manifest.role == CapsuleRole::Shell,
        ) {
            headers.insert("content-security-policy", policy.parse().unwrap());
        }
    }
    response
}

fn shell_content_security_policy(
    headers: &axum::http::HeaderMap,
    app: &str,
    entrypoint: bool,
    shell: bool,
) -> Option<String> {
    let home_source = home_document_origin(headers)?;
    let is_home_host = app == super::gateway::HOME_CAPSULE_ID && entrypoint;
    // App documents are framed by the sandboxed shell. frame-ancestors checks
    // every ancestor and an opaque origin never matches, so apps cannot carry it.
    let frame_ancestors = if is_home_host {
        "; frame-ancestors 'none'".to_string()
    } else if shell {
        format!("; frame-ancestors {home_source}")
    } else {
        String::new()
    };
    // Runtime owns the viewer policy, including the limits formerly in CSP
    // meta tags. Exact Home sources also work for WebKit's opaque origins.
    let viewer_limits = match app {
        "gba-emulator" => Some((
            " 'wasm-unsafe-eval'",
            "",
            "worker-src 'none'; media-src 'none'".to_string(),
        )),
        // The Player attaches its MediaSource with `srcObject` where the
        // engine accepts one (WebKit); Chromium accepts only a `blob:` URL
        // for it, so `blob:` stays here and nowhere wider.
        "elacity-player" => Some(("", "", format!("media-src {home_source} blob:"))),
        "elacity-reader" => Some((
            " 'sha256-TjveGTlxVFTGeJb7FRPimOCdzEDxa2eVlMln+FIWZoM='",
            " blob:",
            "worker-src 'none'; media-src 'none'".to_string(),
        )),
        _ => None,
    };
    if let Some((script_extra, img_extra, media)) = viewer_limits {
        return Some(format!(
            "sandbox allow-scripts allow-forms allow-downloads; default-src {home_source}; script-src 'self'{script_extra} {home_source}; style-src {home_source}; img-src {home_source} data:{img_extra}; connect-src {home_source}; {media}; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'"
        ));
    }
    let (default_source, style_source) = if is_home_host {
        ("'self'".to_string(), "'self'".to_string())
    } else {
        (
            home_source.clone(),
            format!("{home_source} 'unsafe-inline'"),
        )
    };
    let connect_source = if is_home_host {
        default_source.clone()
    } else {
        format!("{default_source} {}", home_websocket_origin(&home_source)?)
    };
    // No allow-popups: a new window escapes connect-src and frame-src. Home
    // opens web links for its apps (`home:open-external`).
    let sandbox = if is_home_host {
        ""
    } else {
        "sandbox allow-scripts allow-forms allow-downloads; "
    };
    let script_source = if is_home_host {
        "'self'".to_string()
    } else {
        // WebKit does not match 'self' after the sandbox makes the origin opaque.
        format!("'self' 'wasm-unsafe-eval' {home_source}")
    };
    Some(format!(
        "{sandbox}default-src {default_source}; script-src {script_source}; style-src {style_source}; img-src {default_source} blob: data:; connect-src {connect_source}; frame-src {default_source}; object-src 'none'; base-uri 'none'; form-action {default_source}{frame_ancestors}"
    ))
}

fn home_websocket_origin(home_source: &str) -> Option<String> {
    if let Some(authority) = home_source.strip_prefix("https://") {
        return Some(format!("wss://{authority}"));
    }
    home_source
        .strip_prefix("http://")
        .map(|authority| format!("ws://{authority}"))
}

fn home_document_origin(headers: &axum::http::HeaderMap) -> Option<String> {
    let authority = headers
        .get(axum::http::header::HOST)?
        .to_str()
        .ok()?
        .parse::<axum::http::uri::Authority>()
        .ok()?;
    Some(format!(
        "{}://{authority}",
        if request_uses_tls(headers) {
            "https"
        } else {
            "http"
        }
    ))
}

pub(crate) async fn list_launchable_browser_capsules_async(
    data_dir: &Path,
) -> Vec<LaunchableBrowserCapsule> {
    let data = data_dir.to_path_buf();
    super::gateway::blocking_capsule_inventory(move || list_launchable_browser_capsules(&data))
        .await
}

pub(crate) fn list_launchable_browser_capsules(data_dir: &Path) -> Vec<LaunchableBrowserCapsule> {
    list_launchable_browser_capsules_for(data_dir, &crate::setup::detect_platform())
}

pub(super) fn list_launchable_browser_capsules_for(
    data_dir: &Path,
    platform: &str,
) -> Vec<LaunchableBrowserCapsule> {
    let mut capsules = BTreeMap::new();
    for manifest in list_active_capsule_manifests(data_dir) {
        if !manifest.role.is_shell_launchable() {
            continue;
        }
        if !capsule_is_offered(data_dir, &manifest.name) {
            continue;
        }
        if manifest.name == "browser" && !crate::setup::browser_available(platform) {
            continue;
        }
        let Ok(capsule) = resolve_browser_capsule(data_dir, &manifest.name) else {
            continue;
        };
        capsules.insert(
            capsule.manifest.name.clone(),
            LaunchableBrowserCapsule {
                name: capsule.manifest.name,
                window_policy: capsule.manifest.window_policy,
                description: capsule.manifest.description,
                role: capsule.manifest.role,
                entrypoint: capsule.manifest.entrypoint,
                icon: capsule.manifest.icon,
            },
        );
    }

    capsules.into_values().collect()
}

pub(crate) fn list_viewer_bound_capsules(data_dir: &Path, viewer: &str) -> Vec<ViewerBoundCapsule> {
    let Ok(viewer_capsule) = resolve_browser_capsule(data_dir, viewer) else {
        return Vec::new();
    };
    if viewer_capsule.manifest.role != CapsuleRole::Viewer {
        return Vec::new();
    }
    let window_policy = viewer_capsule.manifest.window_policy;
    let mut capsules = BTreeMap::new();
    let installed_root = installed_capsules_root(data_dir);
    for manifest in list_active_capsule_manifests(data_dir) {
        let dir = installed_root.join(&manifest.name);
        if manifest.role != CapsuleRole::Content
            || manifest.capsule_type != CapsuleType::Data
            || manifest.viewer.as_deref() != Some(viewer)
            || !dir.join(&manifest.entrypoint).is_file()
        {
            continue;
        }
        capsules.insert(
            manifest.name.clone(),
            ViewerBoundCapsule {
                name: manifest.name,
                window_policy,
                description: manifest.description,
                viewer: viewer.to_string(),
                entrypoint: manifest.entrypoint,
                storage: manifest.permissions.storage,
                icon: manifest.icon,
            },
        );
    }

    capsules.into_values().collect()
}

pub(crate) fn list_all_viewer_bound_capsules(data_dir: &Path) -> Vec<ViewerBoundCapsule> {
    let mut capsules = BTreeMap::new();
    for viewer in list_launchable_browser_capsules(data_dir)
        .into_iter()
        .filter(|capsule| capsule.role == CapsuleRole::Viewer)
        .map(|capsule| capsule.name)
    {
        for capsule in list_viewer_bound_capsules(data_dir, &viewer) {
            capsules
                .entry((capsule.viewer.clone(), capsule.name.clone()))
                .or_insert(capsule);
        }
    }

    capsules.into_values().collect()
}

pub(crate) fn resolve_viewer_bound_capsule(
    data_dir: &Path,
    name: &str,
    viewer: &str,
) -> Option<ViewerBoundCapsule> {
    let candidate = installed_active_capsule_dir(data_dir, name)?;
    let manifest = load_capsule_manifest(&candidate, name)?;
    let viewer_capsule = resolve_browser_capsule(data_dir, viewer).ok()?;
    if manifest.role == CapsuleRole::Content
        && manifest.capsule_type == CapsuleType::Data
        && manifest.viewer.as_deref() == Some(viewer)
        && candidate.join(&manifest.entrypoint).is_file()
        && viewer_capsule.manifest.role == CapsuleRole::Viewer
    {
        return Some(ViewerBoundCapsule {
            name: manifest.name,
            window_policy: viewer_capsule.manifest.window_policy,
            description: manifest.description,
            viewer: viewer.to_string(),
            entrypoint: manifest.entrypoint,
            storage: manifest.permissions.storage,
            icon: manifest.icon,
        });
    }

    None
}

pub(crate) fn is_viewer_capsule(data_dir: &Path, viewer: &str) -> bool {
    is_launchable_viewer_capsule(data_dir, viewer)
}

fn resolve_browser_capsule(data_dir: &Path, app: &str) -> Result<BrowserCapsule, StatusCode> {
    let candidate = installed_active_capsule_dir(data_dir, app).ok_or(StatusCode::NOT_FOUND)?;
    load_browser_capsule(&candidate, app).ok_or(StatusCode::NOT_FOUND)
}

fn resolve_declared_asset_capsule(
    data_dir: &Path,
    app: &str,
    requested_path: &str,
) -> Result<BrowserCapsule, StatusCode> {
    let candidate = installed_active_capsule_dir(data_dir, app).ok_or(StatusCode::NOT_FOUND)?;
    let manifest = load_capsule_manifest(&candidate, app).ok_or(StatusCode::NOT_FOUND)?;
    let requested_relative = requested_path.trim();
    if !declared_content_icon_paths(&manifest)
        .into_iter()
        .any(|relative| relative == requested_relative)
    {
        return Err(StatusCode::NOT_FOUND);
    }
    let root = asset_serving_root(&candidate, &manifest.entrypoint);
    Ok(BrowserCapsule {
        root,
        entrypoint: manifest.entrypoint.clone(),
        manifest,
    })
}

fn asset_serving_root(capsule_dir: &Path, entrypoint: &str) -> PathBuf {
    match entrypoint.rsplit_once('/') {
        Some((parent, _)) if !parent.is_empty() => capsule_dir.join(parent),
        _ => capsule_dir.to_path_buf(),
    }
}

/// Capsules that never serve a browser document (content data, providers) may
/// still declare an icon set; only those declared variants are servable.
fn declared_content_icon_paths(manifest: &CapsuleManifest) -> Vec<String> {
    let content_data =
        manifest.role == CapsuleRole::Content && manifest.capsule_type == CapsuleType::Data;
    if !content_data && manifest.role != CapsuleRole::Provider {
        return Vec::new();
    }
    let prefix = format!("/apps/{}/", manifest.name);
    capsule_icon_variants(
        &manifest.name,
        &manifest.entrypoint,
        manifest.icon.as_deref(),
    )
    .iter()
    .filter_map(|variant| variant.route.strip_prefix(&prefix).map(str::to_string))
    .collect()
}

fn is_declared_content_icon_path(
    capsule: &BrowserCapsule,
    _app: &str,
    relative_path: &str,
) -> bool {
    declared_content_icon_paths(&capsule.manifest)
        .into_iter()
        .any(|path| path == relative_path)
}

async fn strict_declared_content_icon_path(
    capsule_root: &Path,
    relative_path: &str,
) -> Result<(), ()> {
    let mut current = capsule_root.to_path_buf();
    for component in Path::new(relative_path).components() {
        match component {
            std::path::Component::Normal(part) => current.push(part),
            _ => return Err(()),
        }
        let metadata = tokio::fs::symlink_metadata(&current)
            .await
            .map_err(|_| ())?;
        if metadata.file_type().is_symlink() {
            return Err(());
        }
    }
    let metadata = tokio::fs::metadata(&current).await.map_err(|_| ())?;
    if metadata.is_file() {
        Ok(())
    } else {
        Err(())
    }
}

fn is_launchable_viewer_capsule(data_dir: &Path, viewer: &str) -> bool {
    matches!(
        resolve_browser_capsule(data_dir, viewer),
        Ok(capsule) if capsule.manifest.role == CapsuleRole::Viewer
    )
}

fn load_browser_capsule(dir: &Path, expected_name: &str) -> Option<BrowserCapsule> {
    let manifest = load_capsule_manifest(dir, expected_name)?;

    if manifest.capsule_type == CapsuleType::Data
        && manifest.entrypoint.ends_with(".html")
        && dir.join(&manifest.entrypoint).is_file()
    {
        return Some(BrowserCapsule {
            root: dir.to_path_buf(),
            entrypoint: manifest.entrypoint.clone(),
            manifest,
        });
    }

    let browser_root = dir.join("browser");
    let browser_entrypoint = browser_root.join("index.html");
    if browser_entrypoint.is_file() {
        return Some(BrowserCapsule {
            root: browser_root,
            entrypoint: "index.html".to_string(),
            manifest,
        });
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::gateway::WALLET_WALLETCONNECT_CAPSULE_ID;
    use std::fs;

    fn test_request_headers() -> axum::http::HeaderMap {
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(axum::http::header::HOST, "localhost:61180".parse().unwrap());
        headers
    }

    fn activate_test_capsule(data_dir: &Path, name: &str) {
        let path = data_dir.join("components.json");
        let mut components = fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<serde_json::Value>(&bytes).ok())
            .unwrap_or_else(|| {
                serde_json::json!({
                    "external": {},
                    "capsules": {},
                    "profiles": {}
                })
            });
        components["external"][name] = serde_json::json!({
            "install_path": format!("capsules/{name}"),
            "platforms": {}
        });
        fs::write(path, serde_json::to_vec_pretty(&components).unwrap()).unwrap();
    }

    fn write_test_browser_capsule(data_dir: &Path, name: &str, description: &str, role: &str) {
        activate_test_capsule(data_dir, name);
        let capsule_dir = data_dir.join("capsules").join(name);
        fs::create_dir_all(&capsule_dir).unwrap();
        fs::write(
            capsule_dir.join("capsule.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema": "elastos.capsule/v1",
                "name": name,
                "version": "0.1.0",
                "description": description,
                "author": "elastos",
                "role": role,
                "type": "data",
                "entrypoint": "index.html"
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(capsule_dir.join("index.html"), "<!doctype html>").unwrap();
    }

    fn write_test_wasm_browser_capsule(data_dir: &Path, name: &str, description: &str, role: &str) {
        activate_test_capsule(data_dir, name);
        let capsule_dir = data_dir.join("capsules").join(name);
        let browser_dir = capsule_dir.join("browser");
        fs::create_dir_all(&browser_dir).unwrap();
        fs::write(
            capsule_dir.join("capsule.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema": "elastos.capsule/v1",
                "name": name,
                "version": "0.1.0",
                "description": description,
                "author": "elastos",
                "role": role,
                "type": "wasm",
                "entrypoint": format!("{name}.wasm")
            }))
            .unwrap(),
        )
        .unwrap();
        fs::write(browser_dir.join("index.html"), "<!doctype html>").unwrap();
    }

    fn write_test_viewer_capsule(
        data_dir: &Path,
        name: &str,
        viewer: &str,
        entrypoint: &str,
        description: &str,
    ) {
        activate_test_capsule(data_dir, name);
        let capsule_dir = data_dir.join("capsules").join(name);
        fs::create_dir_all(&capsule_dir).unwrap();
        fs::write(
            capsule_dir.join("capsule.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema": "elastos.capsule/v1",
                "name": name,
                "version": "0.1.0",
                "description": description,
                "author": "elastos",
                "role": "content",
                "type": "data",
                "entrypoint": entrypoint,
                "viewer": viewer,
                "permissions": {
                    "storage": ["localhost://Users/self/.AppData/LocalHost/GBA/test/*"]
                }
            }))
            .unwrap(),
        )
        .unwrap();
        if let Some(parent) = capsule_dir.join(entrypoint).parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(capsule_dir.join(entrypoint), "rom-data").unwrap();
    }

    fn write_test_icon_content_capsule(
        data_dir: &Path,
        name: &str,
        viewer: &str,
        entrypoint: &str,
        icon: &str,
    ) {
        write_test_viewer_capsule(data_dir, name, viewer, entrypoint, "Content with icons");
        let capsule_dir = data_dir.join("capsules").join(name);
        let manifest = serde_json::json!({
            "schema": "elastos.capsule/v1",
            "name": name,
            "version": "0.1.0",
            "description": "Content with icons",
            "author": "elastos",
            "role": "content",
            "type": "data",
            "entrypoint": entrypoint,
            "viewer": viewer,
            "icon": icon,
            "permissions": {
                "storage": ["localhost://Users/self/.AppData/LocalHost/GBA/test/*"]
            }
        });
        fs::write(
            capsule_dir.join("capsule.json"),
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        let icon_dir = capsule_dir.join(icon);
        fs::create_dir_all(&icon_dir).unwrap();
        for size in [32_u32, 64, 128, 256] {
            fs::write(
                icon_dir.join(format!("icon-{size}.png")),
                format!("icon-{size}"),
            )
            .unwrap();
        }
    }

    fn write_test_icon_provider_capsule(data_dir: &Path, name: &str, icon: &str) {
        activate_test_capsule(data_dir, name);
        let capsule_dir = data_dir.join("capsules").join(name);
        fs::create_dir_all(&capsule_dir).unwrap();
        fs::write(
            capsule_dir.join("capsule.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema": "elastos.capsule/v1",
                "name": name,
                "version": "0.1.0",
                "description": "Service with icons",
                "author": "elastos",
                "role": "provider",
                "type": "microvm",
                "entrypoint": "rootfs.ext4",
                "provides": "elastos://model/*",
                "authority": {
                    "reason": "Test provider.",
                    "capabilities": [
                        { "resource": "elastos://model/*", "actions": ["read"], "operations": ["offers_list"] }
                    ],
                    "audit_events": ["model.offers_list"]
                },
                "icon": icon,
                "permissions": {}
            }))
            .unwrap(),
        )
        .unwrap();
        let icon_dir = capsule_dir.join(icon);
        fs::create_dir_all(&icon_dir).unwrap();
        for size in [32_u32, 64, 128, 256] {
            fs::write(
                icon_dir.join(format!("icon-{size}.png")),
                format!("icon-{size}"),
            )
            .unwrap();
        }
    }

    fn write_test_components_manifest(data_dir: &Path, names: &[&str]) {
        let external = names
            .iter()
            .map(|name| {
                (
                    (*name).to_string(),
                    serde_json::json!({
                        "install_path": format!("capsules/{name}"),
                        "platforms": {
                            "*": {
                                "release_path": format!("{name}.tar.gz"),
                                "extract_path": name,
                                "install_path": format!("capsules/{name}")
                            }
                        }
                    }),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        fs::write(
            data_dir.join("components.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema": "elastos.components/v1",
                "capsules": {},
                "external": external,
                "profiles": {}
            }))
            .unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn versioned_static_assets_are_cacheable_and_documents_stay_unstored() {
        assert!(browser_capsule_versioned_static_asset(
            "browser.js",
            Some("v=browser-20260907c")
        ));
        assert_eq!(
            browser_capsule_cache_control("browser.js", Some("v=browser-20260907c")),
            BROWSER_VERSIONED_ASSET_CACHE_CONTROL
        );
        assert!(
            !BROWSER_VERSIONED_ASSET_CACHE_CONTROL.contains("immutable"),
            "versioned assets must revalidate; they must not stay cached for a year"
        );
        assert!(
            !BROWSER_VERSIONED_ASSET_CACHE_CONTROL.contains("31536000"),
            "versioned assets must revalidate; they must not stay cached for a year"
        );
        assert!(BROWSER_VERSIONED_ASSET_CACHE_CONTROL.contains("must-revalidate"));
        assert_eq!(
            browser_capsule_cache_control("index.html", Some("v=browser-20260907c")),
            BROWSER_CAPSULE_CACHE_CONTROL
        );
        assert_eq!(
            browser_capsule_cache_control("browser.js", None),
            BROWSER_CAPSULE_CACHE_CONTROL
        );
    }

    #[test]
    fn versioned_asset_etag_changes_when_bytes_change() {
        let first = browser_capsule_etag(b"browser.js v1");
        let second = browser_capsule_etag(b"browser.js v2");
        assert!(first.starts_with('"') && first.ends_with('"'));
        assert_ne!(first, second);
        let mut headers = axum::http::HeaderMap::new();
        headers.insert(axum::http::header::IF_NONE_MATCH, first.parse().unwrap());
        assert!(if_none_match_contains(&headers, &first));
        assert!(!if_none_match_contains(&headers, &second));
    }

    #[tokio::test]
    async fn versioned_static_assets_revalidate_by_etag() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_browser_capsule(data_dir.path(), "test-browser", "Browser test", "app");
        fs::write(
            data_dir.path().join("capsules/test-browser/browser.js"),
            "export const version = 1;\n",
        )
        .unwrap();
        let first = serve_browser_capsule_asset(
            data_dir.path(),
            &test_request_headers(),
            "test-browser",
            Some("browser.js"),
            Some("v=browser-20260907c"),
        )
        .await;
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(
            first
                .headers()
                .get("cache-control")
                .and_then(|value| value.to_str().ok()),
            Some(BROWSER_VERSIONED_ASSET_CACHE_CONTROL)
        );
        let etag = first
            .headers()
            .get("etag")
            .and_then(|value| value.to_str().ok())
            .unwrap()
            .to_string();
        let mut headers = test_request_headers();
        headers.insert(axum::http::header::IF_NONE_MATCH, etag.parse().unwrap());
        let again = serve_browser_capsule_asset(
            data_dir.path(),
            &headers,
            "test-browser",
            Some("browser.js"),
            Some("v=browser-20260907c"),
        )
        .await;
        assert_eq!(again.status(), StatusCode::NOT_MODIFIED);
        fs::write(
            data_dir.path().join("capsules/test-browser/browser.js"),
            "export const version = 2;\n",
        )
        .unwrap();
        let changed = serve_browser_capsule_asset(
            data_dir.path(),
            &headers,
            "test-browser",
            Some("browser.js"),
            Some("v=browser-20260907c"),
        )
        .await;
        assert_eq!(changed.status(), StatusCode::OK);
        assert_ne!(
            changed
                .headers()
                .get("etag")
                .and_then(|value| value.to_str().ok()),
            Some(etag.as_str())
        );
    }

    /// DEMO-ISSUES A: the Elacity Player attaches every protected video
    /// through `URL.createObjectURL(MediaSource)` (player.js:1041-1043). Its
    /// document is served by the viewer branch, not the generic app path
    /// above, so it needs `blob:` in its own `media-src` or the browser
    /// refuses the load and the Player shows "Playback failed.".
    #[tokio::test]
    async fn player_document_lets_media_play_from_blob_urls() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_wasm_browser_capsule(data_dir.path(), "elacity-player", "Viewer", "viewer");
        let response = serve_browser_capsule_path(
            data_dir.path(),
            &test_request_headers(),
            "elacity-player",
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let policy = response.headers()["content-security-policy"]
            .to_str()
            .unwrap()
            .to_string();
        let media = policy
            .split(';')
            .map(str::trim)
            .find(|directive| directive.starts_with("media-src "))
            .unwrap_or_else(|| panic!("player policy has no media-src: {policy}"));
        assert!(
            media.split_whitespace().any(|source| source == "blob:"),
            "the Player's media-src must allow blob: for its MediaSource: {media}"
        );
        assert!(
            !media.contains('*') && !media.contains("data:"),
            "media-src must stay narrow: {media}"
        );
    }

    #[tokio::test]
    async fn cached_svg_documents_keep_the_opaque_script_policy_on_revalidation() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_browser_capsule(data_dir.path(), "test-browser", "Browser test", "app");
        fs::write(
            data_dir.path().join("capsules/test-browser/probe.svg"),
            r#"<svg xmlns="http://www.w3.org/2000/svg"><script href="probe.js"/></svg>"#,
        )
        .unwrap();
        let mut headers = test_request_headers();
        let first = serve_browser_capsule_asset(
            data_dir.path(),
            &headers,
            "test-browser",
            Some("probe.svg"),
            Some("v=browser-fixture"),
        )
        .await;
        assert_eq!(first.status(), StatusCode::OK);
        let policy = first.headers()["content-security-policy"].clone();
        assert!(policy
            .to_str()
            .unwrap()
            .contains("script-src 'self' 'wasm-unsafe-eval' http://localhost:61180;"));
        assert!(policy.to_str().unwrap().starts_with("sandbox "));
        assert!(!policy.to_str().unwrap().contains("allow-same-origin"));
        assert!(policy
            .to_str()
            .unwrap()
            .starts_with("sandbox allow-scripts allow-forms allow-downloads; "));
        assert!(!policy.to_str().unwrap().contains("allow-popups"));
        headers.insert("if-none-match", first.headers()["etag"].clone());
        let cached = serve_browser_capsule_asset(
            data_dir.path(),
            &headers,
            "test-browser",
            Some("probe.svg"),
            Some("v=browser-fixture"),
        )
        .await;
        assert_eq!(cached.status(), StatusCode::NOT_MODIFIED);
        assert_eq!(cached.headers()["content-security-policy"], policy);
    }

    #[test]
    fn resolves_installed_data_browser_capsule() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_browser_capsule(data_dir.path(), "data-viewer", "Data viewer", "viewer");

        let capsule = resolve_browser_capsule(data_dir.path(), "data-viewer").unwrap();
        assert_eq!(capsule.manifest.name, "data-viewer");
        assert_eq!(capsule.entrypoint, "index.html");
    }

    #[test]
    fn resolves_browser_surface_for_non_data_capsule() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_wasm_browser_capsule(data_dir.path(), "test-home", "Home", "app");

        let capsule = resolve_browser_capsule(data_dir.path(), "test-home").unwrap();
        assert_eq!(capsule.manifest.name, "test-home");
        assert_eq!(capsule.entrypoint, "index.html");
        assert!(capsule.root.ends_with("capsules/test-home/browser"));
    }

    #[test]
    fn resolves_installed_browser_capsule_before_dev_tree_copy() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_browser_capsule(
            data_dir.path(),
            "gba-emulator",
            "Installed browser copy",
            "viewer",
        );

        let capsule = resolve_browser_capsule(data_dir.path(), "gba-emulator").unwrap();
        assert_eq!(
            capsule.root,
            data_dir.path().join("capsules").join("gba-emulator")
        );
        assert_eq!(
            capsule.manifest.description.as_deref(),
            Some("Installed browser copy")
        );
    }

    #[test]
    fn source_only_capsules_are_not_apps_or_viewer_content() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_components_manifest(data_dir.path(), &["browser", "gba-emulator", "gba-ucity"]);

        assert!(resolve_browser_capsule(data_dir.path(), "browser").is_err());
        assert!(resolve_browser_capsule(data_dir.path(), "gba-emulator").is_err());
        assert!(
            resolve_viewer_bound_capsule(data_dir.path(), "gba-ucity", "gba-emulator").is_none()
        );
        assert!(list_launchable_browser_capsules(data_dir.path()).is_empty());
    }

    #[tokio::test]
    async fn browser_capsule_documents_allow_isolated_home_embedding() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_browser_capsule(data_dir.path(), "test-browser", "Browser test", "app");

        let response = serve_browser_capsule_path(
            data_dir.path(),
            &test_request_headers(),
            "test-browser",
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let headers = response.headers();
        assert_eq!(
            headers
                .get("cross-origin-opener-policy")
                .and_then(|value| value.to_str().ok()),
            Some(BROWSER_CAPSULE_COOP)
        );
        assert_eq!(
            headers
                .get("cross-origin-embedder-policy")
                .and_then(|value| value.to_str().ok()),
            Some(BROWSER_CAPSULE_COEP)
        );
        assert_eq!(
            headers
                .get("cross-origin-resource-policy")
                .and_then(|value| value.to_str().ok()),
            Some(BROWSER_CAPSULE_DOCUMENT_CORP)
        );
        let csp = headers
            .get("content-security-policy")
            .and_then(|value| value.to_str().ok())
            .unwrap();
        assert!(csp.starts_with("sandbox "));
        assert!(!csp.contains("allow-same-origin"));
        assert!(!csp.contains("frame-ancestors"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn browser_capsule_assets_cannot_follow_symlinks_outside_capsule_root() {
        use std::os::unix::fs::symlink;

        let data_dir = tempfile::tempdir().unwrap();
        let outside = tempfile::NamedTempFile::new().unwrap();
        fs::write(outside.path(), "host secret").unwrap();
        write_test_browser_capsule(data_dir.path(), "test-browser", "Browser test", "app");
        let index = data_dir.path().join("capsules/test-browser/index.html");
        fs::remove_file(&index).unwrap();
        symlink(outside.path(), &index).unwrap();

        let response = serve_browser_capsule_path(
            data_dir.path(),
            &test_request_headers(),
            "test-browser",
            None,
        )
        .await;

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn trusted_shell_documents_allow_only_the_home_host_to_embed_them() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_wasm_browser_capsule(data_dir.path(), "home-gui", "Home GUI", "shell");
        write_test_wasm_browser_capsule(data_dir.path(), "home-cli", "Home CLI", "shell");

        for shell in ["home-gui", "home-cli"] {
            let response =
                serve_browser_capsule_path(data_dir.path(), &test_request_headers(), shell, None)
                    .await;
            assert_eq!(response.status(), StatusCode::OK);
            assert_eq!(
                response
                    .headers()
                    .get("cross-origin-resource-policy")
                    .and_then(|value| value.to_str().ok()),
                Some(BROWSER_CAPSULE_DOCUMENT_CORP)
            );
            let csp = response
                .headers()
                .get("content-security-policy")
                .and_then(|value| value.to_str().ok())
                .unwrap();
            assert!(csp.contains("frame-src http://localhost:61180"));
            assert!(csp.contains("frame-ancestors http://localhost:61180"));
            assert!(csp.contains("script-src 'self' 'wasm-unsafe-eval' http://localhost:61180;"));
            assert!(csp.starts_with("sandbox "));
            assert!(!csp.contains("allow-same-origin"));
            assert!(csp.contains("connect-src http://localhost:61180 ws://localhost:61180"));
        }
    }

    #[tokio::test]
    async fn home_cli_tls_document_allows_only_its_same_origin_input_socket() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_wasm_browser_capsule(data_dir.path(), "home-cli", "Home CLI", "shell");
        let mut headers = test_request_headers();
        headers.insert("host", "home.example.test".parse().unwrap());
        headers.insert("origin", "https://home.example.test".parse().unwrap());

        let response =
            serve_browser_capsule_path(data_dir.path(), &headers, "home-cli", None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let csp = response
            .headers()
            .get("content-security-policy")
            .and_then(|value| value.to_str().ok())
            .unwrap();
        assert!(csp.contains("script-src 'self' 'wasm-unsafe-eval' https://home.example.test;"));
        assert!(csp.contains("connect-src https://home.example.test wss://home.example.test"));
        assert!(!csp.contains("ws://home.example.test"));
    }

    #[test]
    fn opaque_document_policy_changes_only_the_script_source() {
        let expected = "sandbox allow-scripts allow-forms allow-downloads; default-src http://localhost:61180; script-src 'self' 'wasm-unsafe-eval' http://localhost:61180; style-src http://localhost:61180 'unsafe-inline'; img-src http://localhost:61180 blob: data:; connect-src http://localhost:61180 ws://localhost:61180; frame-src http://localhost:61180; object-src 'none'; base-uri 'none'; form-action http://localhost:61180";
        for (app, entrypoint, shell, ancestors) in [
            ("documents", true, false, ""),
            ("home", false, false, ""),
            (
                "home-gui",
                true,
                true,
                "; frame-ancestors http://localhost:61180",
            ),
        ] {
            assert_eq!(
                shell_content_security_policy(&test_request_headers(), app, entrypoint, shell)
                    .unwrap(),
                format!("{expected}{ancestors}"),
                "{app}: all other directives stay fixed"
            );
        }
    }

    #[tokio::test]
    async fn viewer_documents_keep_their_stricter_policy_on_each_document_route() {
        let data_dir = tempfile::tempdir().unwrap();
        for (app, script_extra, img_extra, media) in [
            (
                "gba-emulator",
                " 'wasm-unsafe-eval'",
                "",
                "worker-src 'none'; media-src 'none'",
            ),
            ("elacity-player", "", "", "media-src HOME blob:"),
            (
                "elacity-reader",
                " 'sha256-TjveGTlxVFTGeJb7FRPimOCdzEDxa2eVlMln+FIWZoM='",
                " blob:",
                "worker-src 'none'; media-src 'none'",
            ),
        ] {
            write_test_wasm_browser_capsule(data_dir.path(), app, "Viewer", "viewer");
            fs::write(
                data_dir
                    .path()
                    .join("capsules")
                    .join(app)
                    .join("browser/details.html"),
                "<p>Details</p>",
            )
            .unwrap();
            for (host, scheme) in [("localhost:61180", "http"), ("home.example.test", "https")] {
                let origin = format!("{scheme}://{host}");
                let mut headers = test_request_headers();
                headers.insert("host", host.parse().unwrap());
                headers.insert("origin", origin.parse().unwrap());
                let media = media.replace("HOME", &origin);
                let expected = format!("sandbox allow-scripts allow-forms allow-downloads; default-src {origin}; script-src 'self'{script_extra} {origin}; style-src {origin}; img-src {origin} data:{img_extra}; connect-src {origin}; {media}; frame-src 'none'; object-src 'none'; base-uri 'none'; form-action 'none'");
                for path in [None, Some("index.html"), Some("details.html")] {
                    let response =
                        serve_browser_capsule_path(data_dir.path(), &headers, app, path).await;
                    assert_eq!(response.status(), StatusCode::OK, "{app}: {path:?}");
                    assert_eq!(response.headers()["content-security-policy"], expected);
                }
            }
        }
    }

    #[test]
    fn reader_policy_hash_matches_the_inline_import_map() {
        use base64::Engine as _;

        let index = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../capsules/elacity-reader/browser/index.html"
        ));
        let script = index
            .split_once("<script type=\"importmap\">")
            .and_then(|(_, tail)| tail.split_once("</script>"))
            .map(|(script, _)| script)
            .expect("reader index has one inline import map");
        let hash = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(script));
        assert_eq!(hash, "TjveGTlxVFTGeJb7FRPimOCdzEDxa2eVlMln+FIWZoM=");
        let csp =
            shell_content_security_policy(&test_request_headers(), "elacity-reader", true, false)
                .unwrap();
        assert!(csp.contains(&format!("'sha256-{hash}'")));
        assert!(csp.contains("img-src http://localhost:61180 data: blob:"));
        assert!(csp.contains("worker-src 'none'; media-src 'none'"));
    }

    #[test]
    fn canonical_capsule_route_stays_on_the_home_origin() {
        assert_eq!(
            canonical_browser_capsule_route(
                "/apps/browser/settings/?view=privacy#home_token=secret"
            )
            .unwrap(),
            "/apps/browser/settings/?view=privacy#home_token=secret"
        );
        assert!(canonical_browser_capsule_route("https://example.test/apps/browser/").is_err());
        assert!(canonical_browser_capsule_route(HOME_ROUTE).is_err());
    }

    #[tokio::test]
    async fn browser_capsule_assets_can_load_in_an_opaque_frame() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_browser_capsule(data_dir.path(), "browser", "Browser", "app");
        std::fs::write(
            data_dir.path().join("capsules/browser/browser.js"),
            "console.log('browser');",
        )
        .unwrap();

        let response = serve_browser_capsule_path(
            data_dir.path(),
            &test_request_headers(),
            "browser",
            Some("browser.js"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let headers = response.headers();
        assert_eq!(
            headers
                .get("cross-origin-opener-policy")
                .and_then(|value| value.to_str().ok()),
            Some(BROWSER_CAPSULE_COOP)
        );
        assert_eq!(
            headers
                .get("cross-origin-embedder-policy")
                .and_then(|value| value.to_str().ok()),
            Some(BROWSER_CAPSULE_COEP)
        );
        assert_eq!(
            headers
                .get("cross-origin-resource-policy")
                .and_then(|value| value.to_str().ok()),
            Some(BROWSER_CAPSULE_ASSET_CORP)
        );
        assert_eq!(
            headers
                .get("access-control-allow-origin")
                .and_then(|value| value.to_str().ok()),
            Some(BROWSER_CAPSULE_OPAQUE_ORIGIN)
        );
    }

    #[tokio::test]
    async fn declared_content_icons_are_servable_without_launching_the_content_capsule() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_browser_capsule(data_dir.path(), "gba-emulator", "Viewer", "viewer");
        write_test_icon_content_capsule(
            data_dir.path(),
            "gba-ucity",
            "gba-emulator",
            "games/game.gba",
            "games/icons",
        );

        for size in [32_u32, 64, 128, 256] {
            let response = serve_browser_capsule_path(
                data_dir.path(),
                &test_request_headers(),
                "gba-ucity",
                Some(&format!("icons/icon-{size}.png")),
            )
            .await;

            assert_eq!(response.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            assert_eq!(bytes.as_ref(), format!("icon-{size}").as_bytes());
        }
    }

    #[tokio::test]
    async fn declared_provider_icons_are_servable_and_nothing_else_is() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_icon_provider_capsule(data_dir.path(), "model-provider", "icons");
        fs::write(
            data_dir.path().join("capsules/model-provider/rootfs.ext4"),
            "rootfs",
        )
        .unwrap();

        for size in [32_u32, 64, 128, 256] {
            let response = serve_browser_capsule_path(
                data_dir.path(),
                &test_request_headers(),
                "model-provider",
                Some(&format!("icons/icon-{size}.png")),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK);
            let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
                .await
                .unwrap();
            assert_eq!(bytes.as_ref(), format!("icon-{size}").as_bytes());
        }

        let rootfs = serve_browser_capsule_path(
            data_dir.path(),
            &test_request_headers(),
            "model-provider",
            Some("rootfs.ext4"),
        )
        .await;
        assert_eq!(rootfs.status(), StatusCode::NOT_FOUND);

        let manifest = serve_browser_capsule_path(
            data_dir.path(),
            &test_request_headers(),
            "model-provider",
            Some("capsule.json"),
        )
        .await;
        assert_eq!(manifest.status(), StatusCode::NOT_FOUND);

        let document = serve_browser_capsule_path(
            data_dir.path(),
            &test_request_headers(),
            "model-provider",
            None,
        )
        .await;
        assert_eq!(document.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn content_capsule_rejects_missing_or_undeclared_icon_assets() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_browser_capsule(data_dir.path(), "gba-emulator", "Viewer", "viewer");
        write_test_icon_content_capsule(
            data_dir.path(),
            "gba-ucity",
            "gba-emulator",
            "game.gba",
            "icons",
        );

        fs::remove_file(data_dir.path().join("capsules/gba-ucity/icons/icon-64.png")).unwrap();

        let missing_size = serve_browser_capsule_path(
            data_dir.path(),
            &test_request_headers(),
            "gba-ucity",
            Some("icons/icon-64.png"),
        )
        .await;
        assert_eq!(missing_size.status(), StatusCode::NOT_FOUND);

        let stray_asset = serve_browser_capsule_path(
            data_dir.path(),
            &test_request_headers(),
            "gba-ucity",
            Some("icons/rom.gba"),
        )
        .await;
        assert_eq!(stray_asset.status(), StatusCode::NOT_FOUND);

        let rom = serve_browser_capsule_path(
            data_dir.path(),
            &test_request_headers(),
            "gba-ucity",
            Some("game.gba"),
        )
        .await;
        assert_eq!(rom.status(), StatusCode::NOT_FOUND);

        let traversal = serve_browser_capsule_path(
            data_dir.path(),
            &test_request_headers(),
            "gba-ucity",
            Some("icons/../game.gba"),
        )
        .await;
        assert_eq!(traversal.status(), StatusCode::NOT_FOUND);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn declared_content_icons_reject_symlink_file_and_symlink_directory_paths() {
        use std::os::unix::fs::symlink;

        let data_dir = tempfile::tempdir().unwrap();
        write_test_browser_capsule(data_dir.path(), "gba-emulator", "Viewer", "viewer");
        write_test_icon_content_capsule(
            data_dir.path(),
            "gba-ucity",
            "gba-emulator",
            "game.gba",
            "icons",
        );
        let capsule_dir = data_dir.path().join("capsules/gba-ucity");
        let icons_dir = capsule_dir.join("icons");

        fs::remove_file(icons_dir.join("icon-128.png")).unwrap();
        symlink("../game.gba", icons_dir.join("icon-128.png")).unwrap();
        let rom_link = serve_browser_capsule_path(
            data_dir.path(),
            &test_request_headers(),
            "gba-ucity",
            Some("icons/icon-128.png"),
        )
        .await;
        assert_eq!(rom_link.status(), StatusCode::NOT_FOUND);

        fs::remove_file(icons_dir.join("icon-128.png")).unwrap();
        let outside = data_dir.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::write(outside.join("icon-128.png"), "outside-icon").unwrap();
        fs::remove_file(icons_dir.join("icon-32.png")).unwrap();
        fs::remove_file(icons_dir.join("icon-64.png")).unwrap();
        fs::remove_file(icons_dir.join("icon-256.png")).unwrap();
        fs::remove_dir(&icons_dir).unwrap();
        symlink(&outside, capsule_dir.join("icons")).unwrap();
        let escape_dir = serve_browser_capsule_path(
            data_dir.path(),
            &test_request_headers(),
            "gba-ucity",
            Some("icons/icon-128.png"),
        )
        .await;
        assert_eq!(escape_dir.status(), StatusCode::NOT_FOUND);

        let icons_dir = capsule_dir.join("icons");
        fs::remove_file(&icons_dir).unwrap();
        fs::remove_file(outside.join("icon-128.png")).unwrap();
        fs::create_dir_all(&icons_dir).unwrap();
        fs::write(icons_dir.join("icon-32.png"), "icon-32").unwrap();
        fs::write(icons_dir.join("icon-64.png"), "icon-64").unwrap();
        fs::write(icons_dir.join("icon-128.png"), "icon-128").unwrap();
        fs::write(icons_dir.join("icon-256.png"), "icon-256").unwrap();
        fs::remove_file(icons_dir.join("icon-256.png")).unwrap();
        fs::write(outside.join("icon-256.png"), "outside-icon-256").unwrap();
        symlink(outside.join("icon-256.png"), icons_dir.join("icon-256.png")).unwrap();
        let escape_file_response = serve_browser_capsule_path(
            data_dir.path(),
            &test_request_headers(),
            "gba-ucity",
            Some("icons/icon-256.png"),
        )
        .await;
        assert_eq!(escape_file_response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn walletconnect_serves_exact_pinned_sdk_without_exposing_capsule_root() {
        use super::super::gateway::{
            WALLETCONNECT_CONFIG_PATH, WALLETCONNECT_CONFIG_SCHEMA, WALLETCONNECT_SDK_PACKAGE,
        };
        let data_dir = tempfile::tempdir().unwrap();
        write_test_wasm_browser_capsule(
            data_dir.path(),
            WALLET_WALLETCONNECT_CAPSULE_ID,
            "WalletConnect",
            "app",
        );
        let capsule = data_dir.path().join("capsules/wallet-walletconnect");
        let sdk = include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../capsules/wallet-walletconnect/vendor/reown-appkit.js"
        ));
        let hash = hex::encode(Sha256::digest(sdk));
        let adapter: serde_json::Value = serde_json::from_str(include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../capsules/wallet-walletconnect/vendor/adapter.json"
        )))
        .unwrap();
        assert_eq!(Some(hash.as_str()), adapter["sdk_sha256"].as_str());
        fs::create_dir_all(capsule.join("vendor")).unwrap();
        fs::write(capsule.join("vendor/reown-appkit.js"), sdk).unwrap();
        fs::write(capsule.join("vendor/adapter.json"), "private provenance").unwrap();
        fs::write(capsule.join("vendor/package-lock.json"), "private lock").unwrap();
        fs::write(
            capsule.join("wallet-walletconnect.wasm"),
            "private executable",
        )
        .unwrap();
        let config = data_dir.path().join(WALLETCONNECT_CONFIG_PATH);
        fs::create_dir_all(config.parent().unwrap()).unwrap();
        fs::write(
            config,
            serde_json::to_vec(&serde_json::json!({
                "schema": WALLETCONNECT_CONFIG_SCHEMA,
                "project_id": "fixture-project",
                "sdk_package": WALLETCONNECT_SDK_PACKAGE,
                "sdk_version": "2.23.9",
                "sdk_sha256": hash,
            }))
            .unwrap(),
        )
        .unwrap();

        let response = serve_browser_capsule_path(
            data_dir.path(),
            &test_request_headers(),
            WALLET_WALLETCONNECT_CAPSULE_ID,
            Some("vendor/reown-appkit.js"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["access-control-allow-origin"], "null");
        assert_eq!(response.headers()["content-type"], "application/javascript");
        let bytes = axum::body::to_bytes(response.into_body(), sdk.len())
            .await
            .unwrap();
        assert_eq!(hex::encode(Sha256::digest(&bytes)), hash);
        assert_eq!(bytes.as_ref(), sdk);
        for path in [
            "capsule.json",
            "wallet-walletconnect.wasm",
            "vendor/adapter.json",
            "vendor/package-lock.json",
            "vendor/../capsule.json",
            "../wallet/wallet.wasm",
        ] {
            let response = serve_browser_capsule_path(
                data_dir.path(),
                &test_request_headers(),
                WALLET_WALLETCONNECT_CAPSULE_ID,
                Some(path),
            )
            .await;
            assert!(
                matches!(
                    response.status(),
                    StatusCode::NOT_FOUND | StatusCode::BAD_REQUEST
                ),
                "capsule path was exposed: {path}"
            );
        }

        write_test_wasm_browser_capsule(data_dir.path(), "other-app", "Other app", "app");
        let other = data_dir.path().join("capsules/other-app/vendor");
        fs::create_dir_all(&other).unwrap();
        fs::write(other.join("reown-appkit.js"), sdk).unwrap();
        let response = serve_browser_capsule_path(
            data_dir.path(),
            &test_request_headers(),
            "other-app",
            Some("vendor/reown-appkit.js"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        #[cfg(unix)]
        {
            // A directory link must be refused even when its bytes match the pin.
            fs::rename(capsule.join("vendor"), capsule.join("private-vendor")).unwrap();
            std::os::unix::fs::symlink(capsule.join("private-vendor"), capsule.join("vendor"))
                .unwrap();
            let response = serve_browser_capsule_path(
                data_dir.path(),
                &test_request_headers(),
                WALLET_WALLETCONNECT_CAPSULE_ID,
                Some("vendor/reown-appkit.js"),
            )
            .await;
            assert_eq!(response.status(), StatusCode::NOT_FOUND);
        }
    }

    #[tokio::test]
    async fn walletconnect_browser_capsule_requires_pinned_runtime_config() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_browser_capsule(
            data_dir.path(),
            WALLET_WALLETCONNECT_CAPSULE_ID,
            "WalletConnect",
            "app",
        );

        let response = serve_browser_capsule_path(
            data_dir.path(),
            &test_request_headers(),
            WALLET_WALLETCONNECT_CAPSULE_ID,
            None,
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[test]
    fn unconfigured_walletconnect_browser_capsule_is_not_launchable() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_browser_capsule(
            data_dir.path(),
            WALLET_WALLETCONNECT_CAPSULE_ID,
            "WalletConnect",
            "app",
        );

        assert!(!list_launchable_browser_capsules(data_dir.path())
            .iter()
            .any(|capsule| capsule.name == WALLET_WALLETCONNECT_CAPSULE_ID));
    }

    #[test]
    fn browser_is_launchable_on_supported_hosts_before_setup() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_browser_capsule(data_dir.path(), "browser", "Browser", "app");
        for (platform, listed) in [
            ("linux-amd64", false),
            ("linux-arm64", true),
            ("darwin-arm64", true),
        ] {
            let names: Vec<_> = list_launchable_browser_capsules_for(data_dir.path(), platform)
                .into_iter()
                .map(|capsule| capsule.name)
                .collect();
            assert_eq!(names.contains(&"browser".to_string()), listed, "{platform}");
        }
    }

    #[test]
    fn list_launchable_browser_capsules_prefers_installed_metadata() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_browser_capsule(
            data_dir.path(),
            "gba-emulator",
            "Installed browser copy",
            "viewer",
        );

        let capsules = list_launchable_browser_capsules(data_dir.path());
        let gba = capsules
            .into_iter()
            .find(|capsule| capsule.name == "gba-emulator")
            .expect("gba-emulator to be listed");
        assert_eq!(gba.description.as_deref(), Some("Installed browser copy"));
        assert_eq!(gba.role, CapsuleRole::Viewer);
    }

    #[test]
    fn list_launchable_browser_capsules_hides_installed_capsules_missing_from_registry() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_browser_capsule(data_dir.path(), "system", "System", "app");
        write_test_browser_capsule(data_dir.path(), "removed-capsule", "Removed Capsule", "app");
        write_test_components_manifest(data_dir.path(), &["system"]);

        let names: Vec<_> = list_launchable_browser_capsules(data_dir.path())
            .into_iter()
            .map(|capsule| capsule.name)
            .collect();
        assert!(names.contains(&"system".to_string()));
        assert!(!names.contains(&"removed-capsule".to_string()));
        assert!(resolve_browser_capsule(data_dir.path(), "removed-capsule").is_err());
    }

    #[test]
    fn targeted_browser_resolution_reloads_registry_metadata_and_entrypoint() {
        let root = tempfile::tempdir().unwrap();
        write_test_browser_capsule(root.path(), "system", "Before", "app");
        let dir = root.path().join("capsules/system");
        assert_eq!(
            resolve_browser_capsule(root.path(), "system")
                .unwrap()
                .manifest
                .description
                .as_deref(),
            Some("Before")
        );

        write_test_browser_capsule(root.path(), "system", "After", "app");
        assert_eq!(
            resolve_browser_capsule(root.path(), "system")
                .unwrap()
                .manifest
                .description
                .as_deref(),
            Some("After")
        );
        write_test_components_manifest(root.path(), &[]);
        assert!(resolve_browser_capsule(root.path(), "system").is_err());
        activate_test_capsule(root.path(), "system");
        assert!(resolve_browser_capsule(root.path(), "system").is_ok());

        let contract = fs::read(dir.join("capsule.json")).unwrap();
        fs::remove_file(dir.join("capsule.json")).unwrap();
        assert!(resolve_browser_capsule(root.path(), "system").is_err());
        fs::write(dir.join("capsule.json"), b"invalid manifest").unwrap();
        assert!(resolve_browser_capsule(root.path(), "system").is_err());
        let mut mismatch: serde_json::Value = serde_json::from_slice(&contract).unwrap();
        mismatch["name"] = "other".into();
        fs::write(
            dir.join("capsule.json"),
            serde_json::to_vec(&mismatch).unwrap(),
        )
        .unwrap();
        assert!(resolve_browser_capsule(root.path(), "system").is_err());
        fs::write(dir.join("capsule.json"), contract).unwrap();
        fs::remove_file(dir.join("index.html")).unwrap();
        assert!(resolve_browser_capsule(root.path(), "system").is_err());
    }

    #[test]
    fn targeted_browser_resolution_keeps_platform_install_path_rules() {
        let root = tempfile::tempdir().unwrap();
        write_test_browser_capsule(root.path(), "system", "System", "app");
        let path = root.path().join("components.json");
        let original: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let absolute = root.path().join("capsules/system");
        let platform = crate::setup::detect_platform();
        for unsafe_path in [absolute.to_str().unwrap(), "../outside", "missing"] {
            let mut changed = original.clone();
            changed["external"]["system"]["platforms"][platform.as_str()] =
                serde_json::json!({"install_path": unsafe_path});
            fs::write(&path, serde_json::to_vec(&changed).unwrap()).unwrap();
            assert!(
                resolve_browser_capsule(root.path(), "system").is_err(),
                "{unsafe_path}"
            );
        }
        fs::write(&path, serde_json::to_vec(&original).unwrap()).unwrap();
        assert!(resolve_browser_capsule(root.path(), "system").is_ok());
    }

    #[test]
    fn targeted_viewer_resolution_rechecks_both_current_contracts() {
        let root = tempfile::tempdir().unwrap();
        write_test_browser_capsule(root.path(), "viewer", "Viewer", "viewer");
        write_test_viewer_capsule(root.path(), "content", "viewer", "game.gba", "Content");
        assert!(resolve_viewer_bound_capsule(root.path(), "content", "viewer").is_some());
        assert!(resolve_viewer_bound_capsule(root.path(), "content", "other").is_none());
        let path = root.path().join("capsules/content/capsule.json");
        let original = fs::read(&path).unwrap();
        let mut retargeted: serde_json::Value = serde_json::from_slice(&original).unwrap();
        retargeted["viewer"] = "other".into();
        fs::write(&path, serde_json::to_vec(&retargeted).unwrap()).unwrap();
        assert!(resolve_viewer_bound_capsule(root.path(), "content", "viewer").is_none());
        fs::write(path, original).unwrap();
        write_test_components_manifest(root.path(), &["content"]);
        assert!(resolve_viewer_bound_capsule(root.path(), "content", "viewer").is_none());
        activate_test_capsule(root.path(), "viewer");
        write_test_browser_capsule(root.path(), "viewer", "Wrong role", "app");
        assert!(resolve_viewer_bound_capsule(root.path(), "content", "viewer").is_none());
        write_test_browser_capsule(root.path(), "viewer", "Viewer", "viewer");
        assert!(resolve_viewer_bound_capsule(root.path(), "content", "viewer").is_some());
        fs::remove_file(root.path().join("capsules/content/game.gba")).unwrap();
        assert!(resolve_viewer_bound_capsule(root.path(), "content", "viewer").is_none());
    }

    #[test]
    fn list_viewer_bound_capsules_prefers_installed_capsules() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_browser_capsule(
            data_dir.path(),
            "gba-emulator",
            "Installed browser copy",
            "viewer",
        );
        write_test_viewer_capsule(
            data_dir.path(),
            "gba-ucity",
            "gba-emulator",
            "override.gba",
            "Demo ROM - test cartridge",
        );

        let capsules = list_viewer_bound_capsules(data_dir.path(), "gba-emulator");
        let capsule = capsules
            .into_iter()
            .find(|capsule| capsule.name == "gba-ucity")
            .expect("gba-ucity to be listed");
        assert_eq!(capsule.viewer, "gba-emulator");
        assert_eq!(capsule.entrypoint, "override.gba");
        assert_eq!(
            capsule.description.as_deref(),
            Some("Demo ROM - test cartridge")
        );
        assert_eq!(capsule.storage.len(), 1);
    }

    #[test]
    fn launchable_browser_capsules_exclude_provider_and_content_roles() {
        let data_dir = tempfile::tempdir().unwrap();
        write_test_browser_capsule(data_dir.path(), "viewer-surface", "Viewer", "viewer");
        write_test_browser_capsule(data_dir.path(), "provider-surface", "Provider", "provider");
        write_test_browser_capsule(data_dir.path(), "content-surface", "Content", "content");

        let capsules = list_launchable_browser_capsules(data_dir.path());
        let names: Vec<_> = capsules.into_iter().map(|capsule| capsule.name).collect();
        assert!(names.contains(&"viewer-surface".to_string()));
        assert!(!names.contains(&"provider-surface".to_string()));
        assert!(!names.contains(&"content-surface".to_string()));
    }
}
