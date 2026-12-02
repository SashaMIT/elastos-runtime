use super::super::gateway_home_update::{
    check_matches_source, choice_matches, system_runtime_update_summary_with_cache,
    system_update_failure, SystemUpdateApplyRequest, UpdateCheckCache, UpdateCheckKey,
    UpdateCheckSnapshot,
};
use super::home_system::{home_test_get_json, home_test_post_json};
use super::*;

const UPDATE_APPLY_ROUTE: &str = "/api/apps/system/summary";
const UPDATE_APPLY_OPERATION: &str = "system.update.apply";

const CHANNEL_ROUTE: &str = "/api/apps/system/update-channel";
const CHANNEL_OPERATION: &str = "system.source.switch-channel";

#[tokio::test]
#[ignore = "run by the Cargo linked_path_journeys integration target"]
async fn linked_start_journey_fresh_start_after_update_keeps_summary_and_updates_again() {
    let mut fixture = crate::update_controller::tests::LinkedStartFixture::new(true);
    let owner = passkey_authority_with_name(fixture.data(), Some("owner"));
    let context = HomeLaunchTokenContext {
        principal_id: owner.principal_id,
        session_id: owner.session_id,
        proof_binding_id: Some(owner.proof_binding_id),
        grant_id: owner.grant_id,
    };
    fixture.start().await;
    fixture.update("0.7.1").await;
    fixture.stop().await;
    // The update saved the physical path. A later launch still uses linked-bin.
    fixture.start().await;
    let summary = system_runtime_update_summary_with_cache(
        fixture.data(),
        &context,
        &tokio::sync::Mutex::new(UpdateCheckCache::default()),
        |_, _, _| async { None },
    )
    .await
    .expect("System keeps its update summary after a fresh linked start");
    assert_eq!(summary["configured"], true);
    assert_eq!(summary["current_version"], "0.7.1");
    fixture.update("0.7.2").await;
    fixture.stop().await;
}

#[tokio::test]
async fn system_channel_choice_requires_owner_and_exact_fresh_approval() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(test_state(dir.path()));
    configure_update_summary(dir.path());
    let owner = passkey_authority_with_name(dir.path(), Some("owner"));
    let guest = passkey_authority_with_name_role(
        dir.path(),
        Some("guest"),
        crate::auth::RuntimePrincipalRole::Guest,
    );
    let intent = json!({"source_name":"update-fixture", "channel":"canary"});
    for refusal in [
        "guest",
        "wrong capsule",
        "unknown",
        "retired",
        "missing",
        "expired",
        "wrong operation",
        "changed channel",
        "changed source",
    ] {
        let approval = match refusal {
            "missing" => String::new(),
            "expired" => stale_step_up_token_for_app_context(
                dir.path(),
                SYSTEM_CAPSULE_ID,
                &owner.system_token,
                CHANNEL_OPERATION,
                &intent,
            ),
            _ => step_up_token_for_app_context(
                dir.path(),
                SYSTEM_CAPSULE_ID,
                &owner.system_token,
                if refusal == "wrong operation" {
                    UPDATE_APPLY_OPERATION
                } else {
                    CHANNEL_OPERATION
                },
                &intent,
            ),
        };
        let mut body = intent.clone();
        body["step_up_token"] = json!(approval);
        match refusal {
            "unknown" => body["channel"] = json!("nightly"),
            "retired" => body["channel"] = json!("jetson-test"),
            "changed channel" => body["channel"] = json!("stable"),
            "changed source" => body["source_name"] = json!("another source"),
            _ => {}
        }
        let token = match refusal {
            "guest" => &guest.system_token,
            "wrong capsule" => &owner.people_token,
            _ => &owner.system_token,
        };
        let before = std::fs::read(crate::sources::trusted_sources_path(dir.path())).unwrap();
        let (status, _) = home_test_post_json(&app, CHANNEL_ROUTE, token, "null", body).await;
        let expected = match refusal {
            "guest" | "missing" | "expired" | "wrong operation" | "changed channel"
            | "changed source" => StatusCode::FORBIDDEN,
            "wrong capsule" => StatusCode::UNAUTHORIZED,
            _ => StatusCode::BAD_REQUEST,
        };
        assert_eq!(status, expected, "{refusal}");
        assert_eq!(
            std::fs::read(crate::sources::trusted_sources_path(dir.path())).unwrap(),
            before,
            "{refusal}"
        );
    }
}

#[tokio::test]
async fn system_channel_choice_changes_admission_preserves_install_and_retires_jetson() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(test_state(dir.path()));
    configure_update_summary(dir.path());
    let owner = passkey_authority_with_name(dir.path(), Some("owner"));
    let mut config = crate::sources::load_trusted_sources(dir.path()).unwrap();
    let source = config.source_named_mut(None).unwrap();
    source.channel = "jetson-test".into();
    source.installed_version = "2.1.0-rc.1".into();
    source.discovery_uri = "elastos://source/jetson-test/fixture".into();
    crate::sources::save_trusted_sources(dir.path(), &config).unwrap();
    let original = config.default_source().unwrap().clone();
    assert!(crate::update::verify_source_channel(&original, "canary").is_err());
    {
        let _writer = crate::install_transaction::InstallationGuard::acquire(dir.path()).unwrap();
        let intent = json!({"source_name":"update-fixture", "channel":"canary"});
        let approval = step_up_token_for_app_context(
            dir.path(),
            SYSTEM_CAPSULE_ID,
            &owner.system_token,
            CHANNEL_OPERATION,
            &intent,
        );
        let mut body = intent;
        body["step_up_token"] = json!(approval);
        let before = std::fs::read(crate::sources::trusted_sources_path(dir.path())).unwrap();
        let (status, _) =
            home_test_post_json(&app, CHANNEL_ROUTE, &owner.system_token, "null", body).await;
        assert_eq!(
            status,
            StatusCode::CONFLICT,
            "an installation writer owns the release state"
        );
        assert_eq!(
            std::fs::read(crate::sources::trusted_sources_path(dir.path())).unwrap(),
            before
        );
    }
    for channel in ["canary", "stable"] {
        let intent = json!({"source_name":"update-fixture", "channel":channel});
        let approval = step_up_token_for_app_context(
            dir.path(),
            SYSTEM_CAPSULE_ID,
            &owner.system_token,
            CHANNEL_OPERATION,
            &intent,
        );
        let mut body = intent;
        body["step_up_token"] = json!(approval);
        let (status, payload) = home_test_post_json(
            &app,
            CHANNEL_ROUTE,
            &owner.system_token,
            "null",
            body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{payload}");
        let config = crate::sources::load_trusted_sources(dir.path()).unwrap();
        let source = config.default_source().unwrap();
        assert_eq!(source.channel, channel);
        assert_eq!(source.installed_version, original.installed_version);
        assert_eq!(source.install_path, original.install_path);
        assert_eq!(source.publisher_dids, original.publisher_dids);
        assert!(source
            .discovery_uri
            .starts_with(&format!("elastos://source/{channel}/")));
        assert_eq!(
            crate::update::verify_source_channel(source, "canary").is_ok(),
            channel == "canary"
        );
        let mut offer = cached_offer();
        offer.channel = "canary".into();
        offer.current_version = source.installed_version.clone();
        assert_eq!(check_matches_source(source, &offer), channel == "canary");
        crate::update::verify_source_channel(source, "stable").unwrap();
        assert_eq!(
            crate::update::compare_release_versions(&source.installed_version, "2.0.1").unwrap(),
            std::cmp::Ordering::Less
        );
        assert_eq!(
            crate::update::compare_release_versions(&source.installed_version, "2.1.0").unwrap(),
            std::cmp::Ordering::Greater
        );
        assert_update_stays_unqueued(dir.path());
        let (status, _) =
            home_test_post_json(&app, CHANNEL_ROUTE, &owner.system_token, "null", body).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "approval replay");
    }
}

#[tokio::test]
async fn system_channel_choice_preserves_signed_install_and_home_start() {
    use crate::update_controller::tests::PrivateFixture;
    for (installed_channel, subscription) in [
        ("canary", "stable"),
        ("jetson-test", "stable"),
        ("jetson-test", "canary"),
    ] {
        let fixture = PrivateFixture::new();
        let app = gateway_router(test_state(&fixture.data));
        let owner = passkey_authority_with_name(&fixture.data, Some("owner"));
        let components_path = fixture.data.join("components.json");
        let mut components: Value =
            serde_json::from_slice(&std::fs::read(&components_path).unwrap()).unwrap();
        components["schema"] = json!("elastos.components/v1");
        let components = serde_json::to_vec(&components).unwrap();
        std::fs::write(&components_path, &components).unwrap();
        let original = fixture.publish_installed_release_on_channel(
            &components,
            json!({}),
            installed_channel,
            "2.1.0-rc.1",
        );
        crate::installed_release::read_without_migration(&fixture.data, &fixture.binary, &original)
            .unwrap();
        let intent = json!({"source_name":original.name, "channel":subscription});
        let approval = step_up_token_for_app_context(
            &fixture.data,
            SYSTEM_CAPSULE_ID,
            &owner.system_token,
            CHANNEL_OPERATION,
            &intent,
        );
        let mut body = intent;
        body["step_up_token"] = json!(approval);
        let (status, payload) =
            home_test_post_json(&app, CHANNEL_ROUTE, &owner.system_token, "null", body).await;
        assert_eq!(status, StatusCode::OK, "{payload}");
        let config = crate::sources::load_trusted_sources(&fixture.data).unwrap();
        let source = config.default_source().unwrap();
        assert_eq!(source.channel, subscription);
        assert_eq!(source.installed_version, original.installed_version);
        assert_eq!(source.head_cid, original.head_cid);
        assert_eq!(source.publisher_dids, original.publisher_dids);
        let installed = crate::installed_release::read_without_migration(
            &fixture.data,
            &fixture.binary,
            source,
        )
        .unwrap();
        {
            let writer = crate::install_transaction::InstallationGuard::acquire(
                fixture.binary.parent().unwrap(),
            )
            .unwrap();
            let loaded = crate::installed_release::load_or_migrate(
                &fixture.data,
                &fixture.binary,
                source,
                &writer,
            )
            .unwrap();
            assert_eq!(loaded.head, installed.head);
            assert_eq!(loaded.release, installed.release);
        }
        fixture.assert_home_start(source);
        // Pin failures still refuse the installed set after a subscription change.
        for field in ["installed_version", "head_cid", "publisher_dids"] {
            let mut bad = serde_json::to_value(source).unwrap();
            bad[field] = match field {
                "installed_version" => json!("2.1.0-rc.2"),
                "head_cid" => json!(TEST_CIDV1),
                _ => json!(["did:key:wrong-publisher"]),
            };
            let bad = serde_json::from_value(bad).unwrap();
            let mut config = config.clone();
            config.sources[0] = bad;
            crate::sources::save_trusted_sources(&fixture.data, &config).unwrap();
            assert!(
                crate::installed_release::read_without_migration(
                    &fixture.data,
                    &fixture.binary,
                    &config.sources[0],
                )
                .is_err(),
                "{field}"
            );
        }
    }
}

fn update_intent() -> Value {
    json!({
        "action": "apply", "request_id": "c".repeat(32),
        "source_name": "update-fixture", "channel": "stable",
        "publisher_did": crate::crypto::encode_signing_key_did(
            &ed25519_dalek::SigningKey::from_bytes(&[43; 32])),
        "current_version": "0.7.0", "new_version": "0.7.1",
        "head_cid": TEST_CIDV1, "release_cid": TEST_CIDV0,
    })
}

fn assert_update_stays_unqueued(data_dir: &std::path::Path) {
    for name in ["request.json", "active-request.json", "owner-action.json"] {
        assert!(
            !data_dir.join("update-controller").join(name).exists(),
            "refused System action wrote {name}"
        );
    }
}

fn cached_offer() -> crate::operator_control::OperatorUpdateCheck {
    let intent = update_intent();
    crate::operator_control::OperatorUpdateCheck {
        source_name: intent["source_name"].as_str().unwrap().into(),
        channel: intent["channel"].as_str().unwrap().into(),
        current_version: intent["current_version"].as_str().unwrap().into(),
        latest_version: intent["new_version"].as_str().unwrap().into(),
        update_available: true,
        version_status: crate::operator_control::UpdateVersionStatus::Available,
        discovery: "Carrier".into(),
        head_cid: Some(intent["head_cid"].as_str().unwrap().into()),
        release_cid: Some(intent["release_cid"].as_str().unwrap().into()),
        publisher_did: intent["publisher_did"].as_str().unwrap().into(),
        changes: vec!["Signed update fixture".into()],
    }
}

fn cache_key(policy: &str) -> UpdateCheckKey {
    UpdateCheckKey {
        data_dir: std::path::PathBuf::from("isolated-cache-home"),
        source_policy_sha256: policy.into(),
    }
}

fn unexpected_check() -> std::future::Ready<Option<crate::operator_control::OperatorUpdateCheck>> {
    panic!("summary started a duplicate check")
}

async fn completed_check(
    cache: &mut UpdateCheckCache,
    key: &UpdateCheckKey,
) -> Option<crate::operator_control::OperatorUpdateCheck> {
    tokio::time::timeout(std::time::Duration::from_millis(500), async {
        loop {
            match cache
                .read(key.clone(), std::time::Instant::now(), unexpected_check)
                .await
            {
                UpdateCheckSnapshot::Completed(check) => return check.map(|check| *check),
                UpdateCheckSnapshot::Checking => tokio::task::yield_now().await,
            }
        }
    })
    .await
    .expect("local update worker did not finish")
}

#[tokio::test]
async fn system_update_cache_returns_pending_then_completed_without_duplicate_workers() {
    let mut cache = UpdateCheckCache::default();
    let key = cache_key("policy-a");
    let (release, paused) = tokio::sync::oneshot::channel();
    assert!(matches!(
        cache
            .read(key.clone(), std::time::Instant::now(), || async move {
                paused.await.unwrap()
            })
            .await,
        UpdateCheckSnapshot::Checking
    ));
    for _ in 0..3 {
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            cache.read(key.clone(), std::time::Instant::now(), unexpected_check),
        )
        .await
        .expect("pending worker delayed summary");
        assert!(matches!(result, UpdateCheckSnapshot::Checking));
    }
    release.send(Some(cached_offer())).unwrap();
    let completed = completed_check(&mut cache, &key).await.unwrap();
    assert_eq!(completed.latest_version, "0.7.1");
    let fresh = cache
        .read(
            key.clone(),
            std::time::Instant::now() + std::time::Duration::from_secs(29),
            unexpected_check,
        )
        .await;
    assert!(matches!(fresh, UpdateCheckSnapshot::Completed(Some(_))));
    let (finished, completion) = tokio::sync::oneshot::channel();
    assert!(matches!(
        cache
            .read(
                key.clone(),
                std::time::Instant::now() + std::time::Duration::from_secs(31),
                || async move {
                    finished.send(()).unwrap();
                    None
                },
            )
            .await,
        UpdateCheckSnapshot::Checking
    ));
    // The expiry read advances only its clock; finish the replacement before live-clock reads.
    completion.await.unwrap();
    assert!(completed_check(&mut cache, &key).await.is_none());
}

#[tokio::test]
async fn system_update_cache_refreshes_failed_checks_after_completion_expiry() {
    let mut cache = UpdateCheckCache::default();
    let key = cache_key("policy-a");
    cache
        .read(key.clone(), std::time::Instant::now(), || async { None })
        .await;
    assert!(completed_check(&mut cache, &key).await.is_none());
    assert!(matches!(
        cache
            .read(key.clone(), std::time::Instant::now(), unexpected_check)
            .await,
        UpdateCheckSnapshot::Completed(None)
    ));
    let (release, paused) = tokio::sync::oneshot::channel();
    let (finished, completion) = tokio::sync::oneshot::channel();
    assert!(matches!(
        cache
            .read(
                key.clone(),
                std::time::Instant::now() + std::time::Duration::from_secs(31),
                || async move {
                    let check = paused.await.unwrap();
                    finished.send(()).unwrap();
                    check
                },
            )
            .await,
        UpdateCheckSnapshot::Checking
    ));
    release.send(Some(cached_offer())).unwrap();
    completion.await.unwrap();
    assert!(completed_check(&mut cache, &key).await.is_some());
}

#[tokio::test]
async fn system_update_cache_hides_old_policy_and_home_while_one_worker_finishes() {
    for change_home in [false, true] {
        let mut cache = UpdateCheckCache::default();
        let old_key = cache_key("policy-a");
        let mut new_key = cache_key("policy-b");
        if change_home {
            new_key.source_policy_sha256 = old_key.source_policy_sha256.clone();
            new_key.data_dir = std::path::PathBuf::from("another-isolated-cache-home");
        }
        let (release, paused) = tokio::sync::oneshot::channel();
        cache
            .read(old_key.clone(), std::time::Instant::now(), || async move {
                paused.await.unwrap()
            })
            .await;
        assert!(matches!(
            cache
                .read(new_key.clone(), std::time::Instant::now(), unexpected_check)
                .await,
            UpdateCheckSnapshot::Checking
        ));
        release.send(Some(cached_offer())).unwrap();
        completed_check(&mut cache, &old_key).await.unwrap();
        assert!(matches!(
            cache
                .read(new_key.clone(), std::time::Instant::now(), || async {
                    None
                })
                .await,
            UpdateCheckSnapshot::Checking
        ));
        assert!(completed_check(&mut cache, &new_key).await.is_none());
    }
}

fn configure_update_summary(data_dir: &std::path::Path) {
    use std::os::unix::fs::PermissionsExt;
    let offer = cached_offer();
    crate::sources::save_trusted_sources(
        data_dir,
        &crate::sources::TrustedSourcesConfig {
            schema: "elastos.trusted-sources/v1".into(),
            default_source: offer.source_name.clone(),
            sources: vec![crate::sources::TrustedSource {
                name: offer.source_name,
                publisher_dids: vec![offer.publisher_did],
                channel: offer.channel,
                discovery_uri: String::new(),
                connect_ticket: String::new(),
                gateways: Vec::new(),
                install_path: data_dir.join("installed-runtime").display().to_string(),
                installed_version: offer.current_version,
                head_cid: String::new(),
                publisher_node_id: String::new(),
                ipns_name: String::new(),
            }],
        },
    )
    .unwrap();
    let directory = data_dir.join("update-controller");
    std::fs::create_dir_all(&directory).unwrap();
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let status = directory.join("status.json");
    std::fs::write(
        &status,
        serde_json::to_vec(&crate::update_controller::UpdateStatus {
            id: None,
            phase: "ready".into(),
            current_version: "0.7.0".into(),
            new_version: None,
            message: "isolated summary fixture".into(),
            controller_pid: std::process::id(),
            controller_start: crate::update_controller::child::process_start(std::process::id())
                .unwrap(),
            host_pid: Some(std::process::id()),
            generation: "a".repeat(32),
            completed_bytes: 0,
            total_bytes: None,
        })
        .unwrap(),
    )
    .unwrap();
    std::fs::set_permissions(status, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn system_update_completed_offer_is_bound_to_captured_source_fields_and_signers() {
    let dir = tempfile::tempdir().unwrap();
    configure_update_summary(dir.path());
    let config = crate::sources::load_trusted_sources(dir.path()).unwrap();
    let mut source = config.default_source().unwrap().clone();
    let check = cached_offer();
    assert!(check_matches_source(&source, &check));
    for field in ["source_name", "channel", "current_version", "publisher_did"] {
        let mut changed = serde_json::to_value(&check).unwrap();
        changed[field] = json!("intermediate policy choice");
        let changed = serde_json::from_value(changed).unwrap();
        assert!(!check_matches_source(&source, &changed), "{field}");
    }
    source
        .publisher_dids
        .insert(0, "another trusted publisher".into());
    assert!(check_matches_source(&source, &check));
    source.channel = " stable ".into();
    assert!(check_matches_source(&source, &check));
    source.channel.clear();
    assert!(check_matches_source(&source, &check));
}

#[test]
fn system_update_queue_eligibility_uses_the_controller_phase_classification() {
    let dir = tempfile::tempdir().unwrap();
    let _state = test_state(dir.path());
    let owner = passkey_authority_with_name(dir.path(), Some("owner"));
    let context = HomeLaunchTokenContext {
        principal_id: owner.principal_id,
        session_id: owner.session_id,
        proof_binding_id: Some(owner.proof_binding_id),
        grant_id: owner.grant_id,
    };
    configure_update_summary(dir.path());
    let source = crate::sources::load_trusted_sources(dir.path())
        .unwrap()
        .default_source()
        .unwrap()
        .clone();
    let status_path = dir.path().join("update-controller/status.json");
    let mut controller: crate::update_controller::UpdateStatus =
        serde_json::from_slice(&std::fs::read(status_path).unwrap()).unwrap();
    let check = cached_offer();
    for (phase, expected) in [
        ("ready", true),
        ("updated", true),
        ("restored", true),
        ("failed", true),
        ("staging", false),
        ("downloading", false),
        ("verifying", false),
        ("restarting", false),
        ("recovery_required", false),
        ("idle", false),
        ("unknown", false),
    ] {
        controller.phase = phase.into();
        let summary = update_account_view(
            dir.path(),
            &context,
            &controller,
            &source,
            Some(&check),
            false,
        )
        .unwrap();
        assert_eq!(summary["can_apply"], expected, "{phase}");
    }
}

#[tokio::test]
async fn system_offers_a_canary_home_its_signers_stable_release_and_binds_that_choice() {
    let dir = tempfile::tempdir().unwrap();
    let _state = test_state(dir.path());
    let owner = passkey_authority_with_name(dir.path(), Some("owner"));
    let context = HomeLaunchTokenContext {
        principal_id: owner.principal_id,
        session_id: owner.session_id,
        proof_binding_id: Some(owner.proof_binding_id),
        grant_id: owner.grant_id,
    };
    configure_update_summary(dir.path());
    let mut sources = crate::sources::load_trusted_sources(dir.path()).unwrap();
    sources.sources[0].channel = "canary".into();
    crate::sources::save_trusted_sources(dir.path(), &sources).unwrap();
    let source = sources.default_source().unwrap().clone();
    let offer = cached_offer();
    assert_eq!(offer.channel, "stable");
    // The summary keeps a canary Home's signed stable offer.
    assert!(check_matches_source(&source, &offer));
    let mut stable = source.clone();
    stable.channel = "stable".into();
    let mut canary_offer = offer.clone();
    canary_offer.channel = "canary".into();
    assert!(!check_matches_source(&stable, &canary_offer));
    let mut jetson = source.clone();
    jetson.channel = "jetson-test".into();
    assert!(!check_matches_source(&jetson, &offer));

    let cache = tokio::sync::Mutex::new(UpdateCheckCache::default());
    let mut pending = Some(offer.clone());
    let summary = loop {
        let next = pending.take();
        let summary = system_runtime_update_summary_with_cache(
            dir.path(),
            &context,
            &cache,
            |_, _, _| async move { next },
        )
        .await
        .unwrap();
        if summary["checking"] == false {
            break summary;
        }
        tokio::task::yield_now().await;
    };
    assert_eq!(summary["available"], true);
    assert_eq!(summary["can_apply"], true);
    assert_eq!(summary["channel"], "stable");
    assert_eq!(summary["new_version"], offer.latest_version);

    // System posts the summary's fields; the route and the controller admit them.
    let field = |name: &str| summary[name].as_str().unwrap().to_owned();
    let request = crate::update_controller::UpdateRequest {
        id: "c".repeat(32),
        source_name: field("source_name"),
        channel: field("channel"),
        publisher_did: field("publisher_did"),
        current_version: field("current_version"),
        new_version: field("new_version"),
        head_cid: field("head_cid"),
        release_cid: field("release_cid"),
    };
    assert!(choice_matches(&request, &offer));
    assert!(crate::update_controller::owner_choice_matches_source(
        &request, &source
    ));
    assert!(!crate::update_controller::owner_choice_matches_source(
        &request, &jetson
    ));
}

#[tokio::test]
async fn system_update_summary_explains_newer_test_install_without_offer() {
    for (subscription, current_version, expected_message) in [
        ("stable", "2.1.0-rc.1", "Home has a newer test version than the latest stable release. The next newer stable release will be offered."),
        ("canary", "2.1.0-rc.1", "Home has a newer version than the latest release on this channel. The next newer release will be offered."),
        ("stable", "2.1.0", "Home has a newer version than the latest release on this channel. The next newer release will be offered."),
        ("canary", "2.1.0", "Home has a newer version than the latest release on this channel. The next newer release will be offered."),
        ("stable", "2.1.0+test-build", "Home has a newer version than the latest release on this channel. The next newer release will be offered."),
        ("canary", "2.1.0+test-build", "Home has a newer version than the latest release on this channel. The next newer release will be offered."),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let _state = test_state(dir.path());
        let owner = passkey_authority_with_name(dir.path(), Some("owner"));
        let context = HomeLaunchTokenContext {
            principal_id: owner.principal_id,
            session_id: owner.session_id,
            proof_binding_id: Some(owner.proof_binding_id),
            grant_id: owner.grant_id,
        };
        configure_update_summary(dir.path());
        let mut sources = crate::sources::load_trusted_sources(dir.path()).unwrap();
        sources.sources[0].channel = subscription.into();
        sources.sources[0].installed_version = current_version.into();
        crate::sources::save_trusted_sources(dir.path(), &sources).unwrap();
        let mut offer = serde_json::to_value(cached_offer()).unwrap();
        offer["current_version"] = json!(current_version);
        offer["latest_version"] = json!("2.0.1");
        offer["update_available"] = json!(false);
        offer["version_status"] = json!("installed_newer");
        let mut pending = Some(serde_json::from_value(offer).unwrap());
        let cache = tokio::sync::Mutex::new(UpdateCheckCache::default());
        let summary = loop {
            let next = pending.take();
            let summary = system_runtime_update_summary_with_cache(
                dir.path(),
                &context,
                &cache,
                |_, _, _| async move { next },
            )
            .await
            .unwrap();
            if summary["checking"] == false {
                break summary;
            }
            tokio::task::yield_now().await;
        };
        assert_eq!(summary["available"], false);
        assert_eq!(summary["can_apply"], false);
        assert_eq!(
            summary["message"], expected_message,
            "{subscription}: {current_version}"
        );
    }
}

#[tokio::test]
async fn system_update_summary_refuses_invalid_installed_version_with_local_repair_hint() {
    let dir = tempfile::tempdir().unwrap();
    let state = test_state(dir.path());
    let owner = passkey_authority_with_name(dir.path(), Some("owner"));
    let context = HomeLaunchTokenContext {
        principal_id: owner.principal_id,
        session_id: owner.session_id,
        proof_binding_id: Some(owner.proof_binding_id),
        grant_id: owner.grant_id,
    };
    configure_update_summary(dir.path());
    let mut sources = crate::sources::load_trusted_sources(dir.path()).unwrap();
    sources.sources[0].installed_version = "broken".into();
    crate::sources::save_trusted_sources(dir.path(), &sources).unwrap();
    let cache = tokio::sync::Mutex::new(UpdateCheckCache::default());
    let summary =
        system_runtime_update_summary_with_cache(dir.path(), &context, &cache, |_, _, _| {
            unexpected_check()
        })
        .await
        .unwrap();
    let app = gateway_router(test_state(dir.path()));
    for enabled in [false, true] {
        let (status, settings) = home_test_post_json(
            &app,
            "/api/apps/system/update-background",
            &owner.system_token,
            "null",
            json!({"enabled": enabled}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(settings["enabled"], enabled);
        assert_eq!(
            settings["message"], summary["background_checks"]["message"],
            "invalid installation text applies with the switch on or off"
        );
    }
    assert_eq!(summary["available"], false);
    assert_eq!(summary["message"], summary["background_checks"]["message"]);
    assert_eq!(summary["can_apply"], false);
    assert!(!summary["message"]
        .as_str()
        .unwrap()
        .contains("elastos update"));
    assert_update_stays_unqueued(dir.path());
    let intent = update_intent();
    let approval = step_up_token_for_app_context(
        dir.path(),
        SYSTEM_CAPSULE_ID,
        &owner.system_token,
        UPDATE_APPLY_OPERATION,
        &intent,
    );
    let mut body = intent;
    body["step_up_token"] = json!(approval);
    let app = gateway_router(state);
    let (status, response) =
        home_test_post_json(&app, UPDATE_APPLY_ROUTE, &owner.system_token, "null", body).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert!(response["error"]
        .as_str()
        .unwrap()
        .contains("Home's log has the repair steps"));
    assert_update_stays_unqueued(dir.path());
}

#[tokio::test]
async fn system_update_summary_stays_fast_while_check_is_pending_and_keeps_queue_eligibility() {
    let dir = tempfile::tempdir().unwrap();
    let _state = test_state(dir.path());
    let owner = passkey_authority_with_name(dir.path(), Some("owner"));
    let context = HomeLaunchTokenContext {
        principal_id: owner.principal_id,
        session_id: owner.session_id,
        proof_binding_id: Some(owner.proof_binding_id),
        grant_id: owner.grant_id,
    };
    let cache = tokio::sync::Mutex::new(UpdateCheckCache::default());
    assert!(
        system_runtime_update_summary_with_cache(dir.path(), &context, &cache, |_, _, _| {
            unexpected_check()
        })
        .await
        .is_none()
    );
    configure_update_summary(dir.path());
    let (release, paused) = tokio::sync::oneshot::channel();
    let summary = tokio::time::timeout(
        std::time::Duration::from_millis(50),
        system_runtime_update_summary_with_cache(
            dir.path(),
            &context,
            &cache,
            |_, _, _| async move { paused.await.unwrap() },
        ),
    )
    .await
    .expect("pending update check delayed System summary")
    .unwrap();
    assert_eq!(summary["checking"], true);
    assert_eq!(summary["available"], false);
    assert_eq!(summary["can_apply"], false);
    assert!(summary["new_version"].is_null());
    let public_status = summary["controller"].as_object().unwrap();
    assert_eq!(public_status.len(), 7);
    for field in [
        "id",
        "phase",
        "current_version",
        "new_version",
        "message",
        "completed_bytes",
        "total_bytes",
    ] {
        assert!(public_status.contains_key(field), "{field}");
    }
    for field in [
        "controller_pid",
        "controller_start",
        "host_pid",
        "generation",
    ] {
        assert!(!public_status.contains_key(field), "{field}");
    }
    assert_eq!(public_status["completed_bytes"], 0);
    assert!(public_status["total_bytes"].is_null());
    release.send(Some(cached_offer())).unwrap();
    let completed = tokio::time::timeout(std::time::Duration::from_millis(500), async {
        loop {
            let summary = system_runtime_update_summary_with_cache(
                dir.path(),
                &context,
                &cache,
                |_, _, _| unexpected_check(),
            )
            .await
            .unwrap();
            if summary["checking"] == false {
                break summary;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    assert_eq!(completed["available"], true);
    assert_eq!(completed["can_apply"], true);
    let member = passkey_authority_with_name_role(
        dir.path(),
        Some("member"),
        crate::auth::RuntimePrincipalRole::Guest,
    );
    let member_context = HomeLaunchTokenContext {
        principal_id: member.principal_id,
        session_id: member.session_id,
        proof_binding_id: Some(member.proof_binding_id),
        grant_id: member.grant_id,
    };
    let member_summary =
        system_runtime_update_summary_with_cache(dir.path(), &member_context, &cache, |_, _, _| {
            unexpected_check()
        })
        .await;
    assert!(member_summary.is_none());
    std::fs::write(dir.path().join("update-controller/request.json"), b"{}").unwrap();
    let queued =
        system_runtime_update_summary_with_cache(dir.path(), &context, &cache, |_, _, _| {
            unexpected_check()
        })
        .await
        .unwrap();
    assert_eq!(queued["available"], true);
    assert_eq!(queued["can_apply"], false);
}

#[tokio::test]
async fn system_update_summary_never_reoffers_a_refused_release_but_offers_a_new_one() {
    let dir = tempfile::tempdir().unwrap();
    let _state = test_state(dir.path());
    let owner = passkey_authority_with_name(dir.path(), Some("owner"));
    let context = HomeLaunchTokenContext {
        principal_id: owner.principal_id,
        session_id: owner.session_id,
        proof_binding_id: Some(owner.proof_binding_id),
        grant_id: owner.grant_id,
    };
    configure_update_summary(dir.path());
    let status_path = dir.path().join("update-controller/status.json");
    let mut status: crate::update_controller::UpdateStatus =
        serde_json::from_slice(&std::fs::read(&status_path).unwrap()).unwrap();
    status.phase = "failed".into();
    status.message = crate::update_controller::REFUSED_MESSAGE.into();
    std::fs::write(&status_path, serde_json::to_vec(&status).unwrap()).unwrap();
    let offer = cached_offer();
    crate::update_controller::record_refused_release(
        &dir.path().join("update-controller"),
        &crate::update_controller::UpdateRequest {
            id: "c".repeat(32),
            source_name: offer.source_name,
            channel: offer.channel,
            publisher_did: offer.publisher_did,
            current_version: offer.current_version,
            new_version: offer.latest_version,
            head_cid: TEST_CIDV1.into(),
            release_cid: TEST_CIDV0.into(),
        },
    )
    .unwrap();
    let summary = |offer: crate::operator_control::OperatorUpdateCheck| {
        let context = &context;
        let path = dir.path();
        async move {
            let cache = tokio::sync::Mutex::new(UpdateCheckCache::default());
            let mut offer = Some(offer);
            loop {
                let next = offer.take();
                let summary = system_runtime_update_summary_with_cache(
                    path,
                    context,
                    &cache,
                    |_, _, _| async move { next },
                )
                .await
                .unwrap();
                if summary["checking"] == false {
                    break summary;
                }
                tokio::task::yield_now().await;
            }
        }
    };
    let mut republished_head = cached_offer();
    republished_head.head_cid = Some("republished-head".into());
    for refused in [cached_offer(), republished_head] {
        let same = summary(refused).await;
        assert_eq!(same["available"], false);
        assert_eq!(same["can_apply"], false);
        assert_eq!(same["message"], crate::update_controller::REFUSED_MESSAGE);
        assert_eq!(
            same["controller"]["message"],
            crate::update_controller::REFUSED_MESSAGE
        );
    }
    let mut next = cached_offer();
    next.latest_version = "0.7.2".into();
    next.head_cid = Some("next-head".into());
    next.release_cid = Some("next-release".into());
    let offered = summary(next).await;
    assert_eq!(offered["available"], true);
    assert_eq!(offered["can_apply"], true);
    assert_eq!(offered["head_cid"], "next-head");
}

#[tokio::test]
async fn system_update_guest_summary_skips_discovery_and_keeps_owner_check_unstarted() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(test_state(dir.path()));
    let member = passkey_authority_with_name_role(
        dir.path(),
        Some("member"),
        crate::auth::RuntimePrincipalRole::Guest,
    );
    let context = HomeLaunchTokenContext {
        principal_id: member.principal_id.clone(),
        session_id: member.session_id.clone(),
        proof_binding_id: Some(member.proof_binding_id.clone()),
        grant_id: member.grant_id.clone(),
    };
    configure_update_summary(dir.path());
    let cache = tokio::sync::Mutex::new(UpdateCheckCache::default());
    assert!(
        system_runtime_update_summary_with_cache(dir.path(), &context, &cache, |_, _, _| {
            unexpected_check()
        })
        .await
        .is_none()
    );
    let (status, summary) =
        home_test_get_json(&app, UPDATE_APPLY_ROUTE, &member.system_token, "null").await;
    assert_eq!(status, StatusCode::OK);
    assert!(summary["runtime_update"].is_null());
    assert_update_stays_unqueued(dir.path());

    let owner = passkey_authority_with_name(dir.path(), Some("owner"));
    let owner_context = HomeLaunchTokenContext {
        principal_id: owner.principal_id,
        session_id: owner.session_id,
        proof_binding_id: Some(owner.proof_binding_id),
        grant_id: owner.grant_id,
    };
    let (started, observed) = tokio::sync::oneshot::channel();
    let owner_summary = system_runtime_update_summary_with_cache(
        dir.path(),
        &owner_context,
        &cache,
        |_, _, _| async move {
            started.send(()).unwrap();
            Some(cached_offer())
        },
    )
    .await
    .unwrap();
    assert_eq!(owner_summary["checking"], true);
    observed.await.unwrap();
}

#[tokio::test]
async fn system_get_summary_returns_offline_update_state_without_waiting_for_carrier() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(test_state(dir.path()));
    let owner = passkey_authority_with_name(dir.path(), Some("owner"));
    configure_update_summary(dir.path());
    let (status, summary) = tokio::time::timeout(
        std::time::Duration::from_millis(500),
        home_test_get_json(&app, UPDATE_APPLY_ROUTE, &owner.system_token, "null"),
    )
    .await
    .expect("offline update check delayed mandatory System GET");
    assert_eq!(status, StatusCode::OK);
    assert_eq!(summary["runtime_update"]["configured"], true);
    assert_eq!(summary["runtime_update"]["checking"], true);
    assert_eq!(summary["runtime_update"]["can_apply"], false);
    // This source has no transport endpoint. Its retained worker finishes
    // locally, so the fixture leaves no live endpoint or background operation.
    tokio::time::timeout(std::time::Duration::from_millis(500), async {
        loop {
            let (status, summary) =
                home_test_get_json(&app, UPDATE_APPLY_ROUTE, &owner.system_token, "null").await;
            assert_eq!(status, StatusCode::OK);
            if summary["runtime_update"]["checking"] == false {
                assert_eq!(summary["runtime_update"]["available"], false);
                assert_eq!(summary["runtime_update"]["can_apply"], false);
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("offline local check did not finish");
}

#[tokio::test]
async fn system_update_post_requires_system_launch_and_admin_role() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(test_state(dir.path()));
    let owner = passkey_authority_with_name(dir.path(), Some("owner"));
    let member = passkey_authority_with_name_role(
        dir.path(),
        Some("member"),
        crate::auth::RuntimePrincipalRole::Guest,
    );
    let intent = update_intent();
    let approval = step_up_token_for_app_context(
        dir.path(),
        SYSTEM_CAPSULE_ID,
        &owner.system_token,
        UPDATE_APPLY_OPERATION,
        &intent,
    );
    let mut body = intent.clone();
    body["step_up_token"] = json!(approval);
    for (token, expected_status, expected_error) in [
        ("", StatusCode::FORBIDDEN, None),
        (owner.home_token.as_str(), StatusCode::FORBIDDEN, None),
        (
            owner.people_token.as_str(),
            StatusCode::UNAUTHORIZED,
            Some("Open System from Home and sign in again."),
        ),
        (
            member.system_token.as_str(),
            StatusCode::FORBIDDEN,
            Some("Ask an admin of this Home to install this update."),
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                test_browser_request("localhost:61180", "null")
                    .method("POST")
                    .uri(UPDATE_APPLY_ROUTE)
                    .header("x-elastos-home-token", token)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected_status);
        let response_body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        if let Some(error) = expected_error {
            let payload: Value = serde_json::from_slice(&response_body).unwrap();
            assert_eq!(payload, json!({"error": error}));
        } else {
            // Gateway admission rejects these callers before the System JSON handler.
            assert_eq!(
                response_body.as_ref(),
                b"Gateway request requires an admitted host and caller"
            );
        }
        assert_update_stays_unqueued(dir.path());
    }
}

#[tokio::test]
async fn system_update_post_requires_fresh_exact_passkey_operation() {
    for refusal in ["missing", "expired", "wrong operation", "other principal"] {
        let dir = tempfile::tempdir().unwrap();
        let app = gateway_router(test_state(dir.path()));
        let owner = passkey_authority_with_name(dir.path(), Some("owner"));
        let intent = update_intent();
        let approval = match refusal {
            "missing" => String::new(),
            "expired" => stale_step_up_token_for_app_context(
                dir.path(),
                SYSTEM_CAPSULE_ID,
                &owner.system_token,
                UPDATE_APPLY_OPERATION,
                &intent,
            ),
            "wrong operation" => step_up_token_for_app_context(
                dir.path(),
                SYSTEM_CAPSULE_ID,
                &owner.system_token,
                "system.config.save",
                &intent,
            ),
            "other principal" => {
                let other = passkey_authority_with_name_role_credential(
                    dir.path(),
                    Some("other owner"),
                    crate::auth::RuntimePrincipalRole::Admin,
                    "update-other-owner-passkey",
                );
                step_up_token_for_app_context(
                    dir.path(),
                    SYSTEM_CAPSULE_ID,
                    &other.system_token,
                    UPDATE_APPLY_OPERATION,
                    &intent,
                )
            }
            _ => unreachable!(),
        };
        let mut body = intent;
        body["step_up_token"] = json!(approval);
        let (status, _) =
            home_test_post_json(&app, UPDATE_APPLY_ROUTE, &owner.system_token, "null", body).await;
        assert!(status.is_client_error(), "{refusal}: {status}");
        assert_update_stays_unqueued(dir.path());
    }
}

#[tokio::test]
async fn system_update_post_binds_every_approved_intent_field() {
    for field in [
        "action",
        "request_id",
        "source_name",
        "channel",
        "publisher_did",
        "current_version",
        "new_version",
        "head_cid",
        "release_cid",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let app = gateway_router(test_state(dir.path()));
        let owner = passkey_authority_with_name(dir.path(), Some("owner"));
        let intent = update_intent();
        let approval = step_up_token_for_app_context(
            dir.path(),
            SYSTEM_CAPSULE_ID,
            &owner.system_token,
            UPDATE_APPLY_OPERATION,
            &intent,
        );
        let mut body = intent;
        body[field] = json!(if field == "request_id" {
            "d".repeat(32)
        } else {
            "changed approved intent".to_owned()
        });
        body["step_up_token"] = json!(approval);
        let (status, _) =
            home_test_post_json(&app, UPDATE_APPLY_ROUTE, &owner.system_token, "null", body).await;
        assert!(status.is_client_error(), "{field}: {status}");
        assert_update_stays_unqueued(dir.path());
    }
}

#[tokio::test]
async fn system_update_recovered_approval_keeps_its_preconsumption_intent() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(test_state(dir.path()));
    let owner = passkey_authority_with_name(dir.path(), Some("owner"));
    let intent = update_intent();
    let approval = step_up_token_for_app_context(
        dir.path(),
        SYSTEM_CAPSULE_ID,
        &owner.system_token,
        UPDATE_APPLY_OPERATION,
        &intent,
    );
    let mut body = intent;
    body["step_up_token"] = json!(approval);
    // Metadata fails in this isolated Home. Approval is reserved before consumption,
    // so the exact retry can recheck the same intent without another passkey.
    for attempt in 0..2 {
        let (status, _) = home_test_post_json(
            &app,
            UPDATE_APPLY_ROUTE,
            &owner.system_token,
            "null",
            body.clone(),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "attempt {attempt}");
        for name in ["request.json", "active-request.json"] {
            assert!(!dir.path().join("update-controller").join(name).exists());
        }
        let receipt: Value = serde_json::from_slice(
            &std::fs::read(dir.path().join("update-controller/owner-action.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(receipt["queued"], false);
        assert_eq!(receipt["request"]["id"], "c".repeat(32));
    }
}

#[tokio::test]
async fn system_update_refuses_a_concurrent_tab_and_a_replaced_approval() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(test_state(dir.path()));
    let owner = passkey_authority_with_name(dir.path(), Some("owner"));
    let controller = dir.path().join("update-controller");
    let approved = |request_id: char| {
        let mut intent = update_intent();
        intent["request_id"] = json!(request_id.to_string().repeat(32));
        let mut body = intent.clone();
        body["step_up_token"] = json!(step_up_token_for_app_context(
            dir.path(),
            SYSTEM_CAPSULE_ID,
            &owner.system_token,
            UPDATE_APPLY_OPERATION,
            &intent,
        ));
        (intent, body)
    };
    let post = |body: Value| {
        home_test_post_json(&app, UPDATE_APPLY_ROUTE, &owner.system_token, "null", body)
    };
    let in_progress = json!({"error": "Another update was started on this Home. Wait for it to finish, then check the update again."});
    let replaced = json!({"error": "This approval is no longer valid. Check for the update again and approve it once more."});
    // Tab A and then tab B each approve their own action. Metadata fails in this
    // isolated Home after reservation, so each stays retryable until B replaces A.
    // Nothing is queued then, so A is told to approve again, not to wait.
    let (_, tab_a) = approved('c');
    let (intent_b, tab_b) = approved('e');
    assert_eq!(post(tab_a.clone()).await.0, StatusCode::CONFLICT);
    assert_eq!(post(tab_b.clone()).await.0, StatusCode::CONFLICT);
    let receipt = std::fs::read(controller.join("owner-action.json")).unwrap();
    assert_eq!(post(tab_a.clone()).await, (StatusCode::GONE, replaced));
    assert_eq!(
        std::fs::read(controller.join("owner-action.json")).unwrap(),
        receipt
    );
    assert_eq!(
        post(tab_b).await.0,
        StatusCode::CONFLICT,
        "B keeps its exact retry"
    );
    // While another owner action holds the lock, a third tab is told to wait.
    let (_, tab_c) = approved('f');
    let held = std::fs::File::open(controller.join("owner-action.lock")).unwrap();
    held.try_lock().unwrap();
    assert_eq!(
        post(tab_c.clone()).await,
        (StatusCode::LOCKED, in_progress.clone())
    );
    drop(held);
    // Once B is queued, neither the replaced approval nor a fresh one can queue.
    let request_b = crate::update_controller::UpdateRequest {
        id: intent_b["request_id"].as_str().unwrap().into(),
        source_name: intent_b["source_name"].as_str().unwrap().into(),
        channel: intent_b["channel"].as_str().unwrap().into(),
        publisher_did: intent_b["publisher_did"].as_str().unwrap().into(),
        current_version: intent_b["current_version"].as_str().unwrap().into(),
        new_version: intent_b["new_version"].as_str().unwrap().into(),
        head_cid: intent_b["head_cid"].as_str().unwrap().into(),
        release_cid: intent_b["release_cid"].as_str().unwrap().into(),
    };
    let queued = controller.join("request.json");
    let bytes = serde_json::to_vec(&request_b).unwrap();
    std::fs::write(&queued, &bytes).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&queued, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(post(tab_a).await, (StatusCode::LOCKED, in_progress.clone()));
    assert_eq!(post(tab_c).await, (StatusCode::LOCKED, in_progress));
    assert_eq!(std::fs::read(&queued).unwrap(), bytes);
    assert_eq!(
        std::fs::read(controller.join("owner-action.json")).unwrap(),
        receipt
    );
}

#[test]
fn system_update_choice_matches_every_signed_offer_field() {
    let intent = update_intent();
    let request = crate::update_controller::UpdateRequest {
        id: intent["request_id"].as_str().unwrap().into(),
        source_name: intent["source_name"].as_str().unwrap().into(),
        channel: intent["channel"].as_str().unwrap().into(),
        publisher_did: intent["publisher_did"].as_str().unwrap().into(),
        current_version: intent["current_version"].as_str().unwrap().into(),
        new_version: intent["new_version"].as_str().unwrap().into(),
        head_cid: intent["head_cid"].as_str().unwrap().into(),
        release_cid: intent["release_cid"].as_str().unwrap().into(),
    };
    let check = crate::operator_control::OperatorUpdateCheck {
        source_name: request.source_name.clone(),
        channel: request.channel.clone(),
        current_version: request.current_version.clone(),
        latest_version: request.new_version.clone(),
        update_available: true,
        version_status: crate::operator_control::UpdateVersionStatus::Available,
        discovery: "Carrier".into(),
        head_cid: Some(request.head_cid.clone()),
        release_cid: Some(request.release_cid.clone()),
        publisher_did: request.publisher_did.clone(),
        changes: Vec::new(),
    };
    assert!(choice_matches(&request, &check));
    for field in [
        "source_name",
        "channel",
        "publisher_did",
        "current_version",
        "new_version",
        "head_cid",
        "release_cid",
    ] {
        let mut changed = serde_json::to_value(&request).unwrap();
        changed[field] = json!("different signed choice");
        let changed = serde_json::from_value(changed).unwrap();
        assert!(!choice_matches(&changed, &check), "{field}");
    }
    let mut unavailable = check.clone();
    unavailable.update_available = false;
    assert!(!choice_matches(&request, &unavailable));
    unavailable = check.clone();
    unavailable.head_cid = None;
    assert!(!choice_matches(&request, &unavailable));
    unavailable = check;
    unavailable.release_cid = None;
    assert!(!choice_matches(&request, &unavailable));
}

#[test]
fn system_update_post_rejects_hidden_authority_fields() {
    for field in [
        "admin",
        "owner",
        "auto_confirm",
        "force",
        "repair_invalid_version",
        "recovered",
        "effect_id",
        "request_sha256",
    ] {
        let mut body = update_intent();
        body["step_up_token"] = json!("fixture token");
        body[field] = json!(true);
        assert!(
            serde_json::from_value::<SystemUpdateApplyRequest>(body).is_err(),
            "{field}"
        );
    }
}

#[tokio::test]
async fn system_update_exact_retry_recovers_both_queue_write_boundaries() {
    for dispatched in ["queued", "active", "completed"] {
        let dir = tempfile::tempdir().unwrap();
        let state = test_state(dir.path());
        let app = gateway_router(state);
        let owner = passkey_authority_with_name(dir.path(), Some("owner"));
        let intent = update_intent();
        let approval = step_up_token_for_app_context(
            dir.path(),
            SYSTEM_CAPSULE_ID,
            &owner.system_token,
            UPDATE_APPLY_OPERATION,
            &intent,
        );
        let mut body = intent.clone();
        body["step_up_token"] = json!(approval);
        let request = crate::update_controller::UpdateRequest {
            id: intent["request_id"].as_str().unwrap().into(),
            source_name: intent["source_name"].as_str().unwrap().into(),
            channel: intent["channel"].as_str().unwrap().into(),
            publisher_did: intent["publisher_did"].as_str().unwrap().into(),
            current_version: intent["current_version"].as_str().unwrap().into(),
            new_version: intent["new_version"].as_str().unwrap().into(),
            head_cid: intent["head_cid"].as_str().unwrap().into(),
            release_cid: intent["release_cid"].as_str().unwrap().into(),
        };
        let mut headers = HeaderMap::new();
        headers.insert(
            "x-elastos-home-token",
            HeaderValue::from_str(&owner.system_token).unwrap(),
        );
        // Use the same native null-origin System launch binding as the router fixture.
        headers.insert("Origin", HeaderValue::from_static("null"));
        headers.insert(HOST, HeaderValue::from_static("localhost:61180"));
        let launch =
            require_home_launch_token_binding(dir.path(), &headers, &[SYSTEM_CAPSULE_ID]).unwrap();
        consume_prepared_passkey_step_up_effect(
            dir.path(),
            body["step_up_token"].as_str().unwrap(),
            &launch,
            180,
            UPDATE_APPLY_OPERATION,
            &intent,
            |effect| {
                crate::update_controller::reserve_owner_update(
                    dir.path(),
                    &request,
                    &effect.step_up_id,
                    &effect.request_sha256,
                    effect.recovered,
                )
            },
        )
        .unwrap();
        let controller = dir.path().join("update-controller");
        let (name, bytes) = if dispatched == "completed" {
            (
                "status.json",
                serde_json::to_vec(&crate::update_controller::UpdateStatus {
                    id: Some(request.id.clone()),
                    phase: "updated".into(),
                    current_version: request.new_version.clone(),
                    new_version: Some(request.new_version.clone()),
                    message: "completed fixture".into(),
                    controller_pid: std::process::id(),
                    controller_start: crate::update_controller::child::process_start(
                        std::process::id(),
                    )
                    .unwrap(),
                    host_pid: Some(std::process::id()),
                    generation: "a".repeat(32),
                    completed_bytes: 0,
                    total_bytes: None,
                })
                .unwrap(),
            )
        } else {
            (
                if dispatched == "queued" {
                    "request.json"
                } else {
                    "active-request.json"
                },
                serde_json::to_vec(&request).unwrap(),
            )
        };
        let path = controller.join(name);
        std::fs::write(&path, &bytes).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        for _ in 0..2 {
            let (status, result) = home_test_post_json(
                &app,
                UPDATE_APPLY_ROUTE,
                &owner.system_token,
                "null",
                body.clone(),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{dispatched}: {result}");
            assert_eq!(result["id"], request.id);
            assert_eq!(std::fs::read(&path).unwrap(), bytes);
        }
        let receipt: Value =
            serde_json::from_slice(&std::fs::read(controller.join("owner-action.json")).unwrap())
                .unwrap();
        assert_eq!(receipt["queued"], true);
        if dispatched == "completed" {
            assert!(!controller.join("request.json").exists());
        }
    }
}

#[tokio::test]
async fn system_update_failures_explain_the_cause_without_private_error_details() {
    for (error, expected_status, expected_cause) in [
        (
            anyhow::Error::from(crate::update_controller::UpdateInProgress)
                .context("private lock detail"),
            StatusCode::LOCKED,
            "Wait for it to finish",
        ),
        (
            anyhow::Error::from(crate::update_controller::ApprovalReplaced)
                .context("private receipt detail"),
            StatusCode::GONE,
            "approve it once more",
        ),
        (
            anyhow::Error::from(std::io::Error::other("private lock failure"))
                .context("Home could not lock the owner action."),
            StatusCode::CONFLICT,
            "release was refused or verification failed",
        ),
        (
            anyhow::Error::from(crate::update::UpdateSourceUnavailable)
                .context("private source endpoint"),
            StatusCode::FAILED_DEPENDENCY,
            "Connect to the internet and select Update again.",
        ),
        (
            anyhow::Error::from(crate::update::InvalidInstalledVersion)
                .context("private source detail"),
            StatusCode::CONFLICT,
            "Home's log has the repair steps",
        ),
        (
            anyhow::anyhow!("private verification detail"),
            StatusCode::CONFLICT,
            "release was refused or verification failed",
        ),
    ] {
        let response = system_update_failure(&error);
        assert_eq!(response.status(), expected_status);
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let value: Value = serde_json::from_slice(&bytes).unwrap();
        let message = value["error"].as_str().unwrap();
        assert!(message.contains(expected_cause));
        assert!(!message.contains("private"));
        assert!(
            !message.contains("elastos update"),
            "terminal repair command on screen: {message}"
        );
    }
}

// Notice fixtures reuse System's offered release, controller and account setup.
use super::super::gateway_home_update::{
    update_check_cache, update_inputs, with_test_check_cache, CheckOutcome,
};
use super::super::gateway_update_notice as notice;

async fn notice_seed(data_dir: &std::path::Path, outcome: CheckOutcome) {
    let cache = update_check_cache();
    // Expire the short System response cache, while keeping confirmed history.
    cache.lock().await.expire_response();
    let (_, _, key) = update_inputs(data_dir).unwrap();
    UpdateCheckCache::check_and_store(&cache, key, || async move { outcome }).await;
}

async fn notice_list(app: &Router, token: &str) -> Vec<Value> {
    let (status, body) = home_test_get_json(app, "/api/apps/inbox/summary", token, "null").await;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["notifications"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["kind"] == "home_update_available")
        .cloned()
        .collect()
}

#[tokio::test]
async fn update_notice_real_inbox_accounts_lifecycle_and_shared_system_view() {
    with_test_check_cache(async {
        let dir = tempfile::tempdir().unwrap();
        let app = gateway_router(test_state(dir.path()));
        configure_update_summary(dir.path());
        let alice = passkey_authority_with_name(dir.path(), Some("notice-alice"));
        let bob = passkey_authority_with_name_role_credential(
            dir.path(),
            Some("notice-bob"),
            crate::auth::RuntimePrincipalRole::Admin,
            "notice-bob-passkey",
        );
        assert_ne!(alice.principal_id, bob.principal_id);
        let guest = passkey_authority_with_name_role(
            dir.path(),
            Some("notice-guest"),
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let alice_inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &alice);
        let bob_inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &bob);
        let guest_inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &guest);
        for version_status in [
            crate::operator_control::UpdateVersionStatus::Current,
            crate::operator_control::UpdateVersionStatus::InstalledNewer,
        ] {
            let mut check = cached_offer();
            check.latest_version =
                if version_status == crate::operator_control::UpdateVersionStatus::Current {
                    check.current_version.clone()
                } else {
                    "0.6.9".into()
                };
            check.version_status = version_status;
            check.update_available = false;
            notice_seed(dir.path(), CheckOutcome::from(Some(check))).await;
            assert!(notice_list(&app, &alice_inbox).await.is_empty());
        }
        notice_seed(dir.path(), CheckOutcome::from(Some(cached_offer()))).await;
        // No System GET has occurred. Inbox uses the confirmed offer, never discovery.
        let entries = notice_list(&app, &alice_inbox).await;
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0]["id"], format!("home-update:{TEST_CIDV0}"));
        assert_eq!(entries[0]["source_app"], "system");
        assert_eq!(entries[0]["severity"], "info");
        assert_eq!(entries[0]["read"], false);
        assert!(entries[0]["action_ref"].is_null());
        assert!(entries[0]["created_at"].as_u64().unwrap() > 0);
        assert!(notice_list(&app, &guest_inbox).await.is_empty());
        let (_, summary) =
            home_test_get_json(&app, UPDATE_APPLY_ROUTE, &alice.system_token, "null").await;
        assert_eq!(summary["runtime_update"]["can_apply"], true);
        assert_eq!(summary["runtime_update"]["release_cid"], TEST_CIDV0);
        let action =
            |kind: &str| json!({"action_id":format!("notification-{kind}:home-update:{TEST_CIDV0}")});
        for (token, kind, expected) in [
            (&alice_inbox, "read", StatusCode::OK),
            (&alice_inbox, "dismiss", StatusCode::OK),
            (&guest_inbox, "dismiss", StatusCode::FORBIDDEN),
        ] {
            let response = app
                .clone()
                .oneshot(
                    test_browser_request("localhost:61180", "null")
                        .method("POST")
                        .uri("/api/apps/inbox/actions")
                        .header("x-elastos-home-token", token)
                        .header(CONTENT_TYPE, "application/json")
                        .body(Body::from(action(kind).to_string()))
                        .unwrap(),
                )
                .await
                .unwrap();
            let status = response.status();
            let body = axum::body::to_bytes(response.into_body(), 8192)
                .await
                .unwrap();
            assert_eq!(
                status,
                expected,
                "{kind}: {}",
                String::from_utf8_lossy(&body)
            );
            if kind == "read" {
                assert_eq!(notice_list(&app, &alice_inbox).await[0]["read"], true);
            }
        }
        assert!(notice_list(&app, &alice_inbox).await.is_empty());
        assert_eq!(notice_list(&app, &bob_inbox).await.len(), 1);
        // A restart loses offers, not acknowledgement; the next check restores it.
        *update_check_cache().lock().await = UpdateCheckCache::default();
        notice_seed(dir.path(), CheckOutcome::from(Some(cached_offer()))).await;
        assert!(notice_list(&app, &alice_inbox).await.is_empty());
        assert_eq!(notice_list(&app, &bob_inbox).await.len(), 1);
        let mut higher = cached_offer();
        higher.latest_version = "0.7.2".into();
        higher.release_cid = Some(TEST_CIDV1.into());
        notice_seed(dir.path(), CheckOutcome::from(Some(higher))).await;
        assert_eq!(notice_list(&app, &alice_inbox).await.len(), 1);
        assert_eq!(notice_list(&app, &bob_inbox).await.len(), 1);
        let path = notice::state_path(dir.path()).unwrap();
        let state: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(state["release_cid"], TEST_CIDV1);
        assert_eq!(state["accounts"], json!({}));
        assert!(state.get("offer").is_none());
        assert_update_stays_unqueued(dir.path());
        let mut config = crate::sources::load_trusted_sources(dir.path()).unwrap();
        config.sources[0].installed_version = "0.7.2".into();
        crate::sources::save_trusted_sources(dir.path(), &config).unwrap();
        assert!(notice_list(&app, &alice_inbox).await.is_empty());
        assert!(notice_list(&app, &bob_inbox).await.is_empty());

    }).await;
}

#[tokio::test]
async fn update_notice_reconciles_live_refusal_queue_failure_channel_and_source() {
    with_test_check_cache(async {
        let dir = tempfile::tempdir().unwrap();
        let app = gateway_router(test_state(dir.path()));
        configure_update_summary(dir.path());
        let owner = passkey_authority_with_name(dir.path(), Some("notice-owner"));
        let inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &owner);
        notice_seed(dir.path(), CheckOutcome::from(Some(cached_offer()))).await;
        assert_eq!(notice_list(&app, &inbox).await.len(), 1);
        let path = dir.path().join("update-controller/status.json");
        let original: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        for phase in [
            "staging",
            "downloading",
            "verifying",
            "restarting",
            "failed",
        ] {
            let mut status = original.clone();
            status["phase"] = json!(phase);
            std::fs::write(&path, serde_json::to_vec(&status).unwrap()).unwrap();
            assert_eq!(
                notice_list(&app, &inbox).await.len(),
                usize::from(phase == "failed"),
                "{phase}"
            );
        }
        std::fs::write(&path, serde_json::to_vec(&original).unwrap()).unwrap();
        crate::update_controller::record_refused_release(
            &dir.path().join("update-controller"),
            &serde_json::from_value({
                let mut request = update_intent();
                request.as_object_mut().unwrap().remove("action");
                request.as_object_mut().unwrap().remove("request_id");
                request["id"] = json!("c".repeat(32));
                request
            })
            .unwrap(),
        )
        .unwrap();
        assert!(
            notice_list(&app, &inbox).await.is_empty(),
            "live refusal without another check"
        );
        // Keep each policy case independent of the earlier local refusal.
        std::fs::remove_file(dir.path().join("update-controller/refused-releases.json")).unwrap();
        for field in ["channel", "connect_ticket"] {
            configure_update_summary(dir.path());
            notice_seed(dir.path(), CheckOutcome::from(Some(cached_offer()))).await;
            assert_eq!(notice_list(&app, &inbox).await.len(), 1);
            let mut config = crate::sources::load_trusted_sources(dir.path()).unwrap();
            if field == "channel" {
                config.sources[0].channel = "canary".into();
            } else {
                config.sources[0].connect_ticket = "changed-source".into();
            }
            crate::sources::save_trusted_sources(dir.path(), &config).unwrap();
            assert!(notice_list(&app, &inbox).await.is_empty(), "{field}");
            // Switching back cannot resurrect a dropped offer.
            configure_update_summary(dir.path());
            assert!(notice_list(&app, &inbox).await.is_empty());
        }
    })
    .await;
}

#[tokio::test]
async fn update_notice_typed_failures_preserve_only_unreachable_confirmed_offer() {
    with_test_check_cache(async {
        let dir = tempfile::tempdir().unwrap();
        let app = gateway_router(test_state(dir.path()));
        configure_update_summary(dir.path());
        let owner = passkey_authority_with_name(dir.path(), Some("notice-failure"));
        let inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &owner);
        *update_check_cache().lock().await = UpdateCheckCache::default();
        notice_seed(dir.path(), CheckOutcome::Unavailable).await;
        assert!(notice_list(&app, &inbox).await.is_empty());
        notice_seed(dir.path(), CheckOutcome::from(Some(cached_offer()))).await;
        let first = notice_list(&app, &inbox).await;
        assert!(first
            .iter()
            .all(|entry| entry.get("requesting_origin").is_none()));
        assert_eq!(first.len(), 1, "retention starts with a real entry");
        notice_seed(dir.path(), CheckOutcome::Unavailable).await;
        assert_eq!(notice_list(&app, &inbox).await, first);
        let (_, summary) =
            home_test_get_json(&app, UPDATE_APPLY_ROUTE, &owner.system_token, "null").await;
        assert_eq!(summary["runtime_update"]["can_apply"], false);
        assert!(summary["runtime_update"]["message"]
            .as_str()
            .unwrap()
            .starts_with("Could not check"));
        notice_seed(dir.path(), CheckOutcome::Rejected).await;
        assert!(
            notice_list(&app, &inbox).await.is_empty(),
            "Stable refusal of Test head also maps to Rejected"
        );
    })
    .await;
}

#[tokio::test]
async fn update_notice_state_defaults_admin_switch_and_explicit_repair() {
    with_test_check_cache(async {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let app = gateway_router(test_state(dir.path()));
        configure_update_summary(dir.path());
        let owner = passkey_authority_with_name(dir.path(), Some("notice-settings"));
        let guest = passkey_authority_with_name_role(
            dir.path(),
            Some("notice-settings-guest"),
            crate::auth::RuntimePrincipalRole::Guest,
        );
        let inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &owner);
        assert_eq!(notice::preference(dir.path())["enabled"], true);
        let route = "/api/apps/system/update-background";
        for (token, expected) in [
            (&guest.system_token, StatusCode::FORBIDDEN),
            (&owner.people_token, StatusCode::UNAUTHORIZED),
        ] {
            let (status, _) =
                home_test_post_json(&app, route, token, "null", json!({"enabled":false})).await;
            assert_eq!(status, expected);
        }
        let (status, _) = home_test_post_json(
            &app,
            route,
            &owner.system_token,
            "null",
            json!({"enabled":false}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        notice_seed(dir.path(), CheckOutcome::from(Some(cached_offer()))).await;
        assert_eq!(
            notice_list(&app, &inbox).await.len(),
            1,
            "off keeps confirmed entry"
        );
        let path = notice::state_path(dir.path()).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        for corrupt in [
            b"broken".to_vec(),
            Vec::new(),
            b"{\"schema\":\"unknown\"}".to_vec(),
            vec![b' '; 64 * 1024 + 1],
        ] {
            std::fs::write(&path, corrupt).unwrap();
            assert_eq!(notice::preference(dir.path())["enabled"], false);
            assert_eq!(notice::preference(dir.path())["readable"], false);
            assert!(notice_list(&app, &inbox).await.is_empty());
            let (_, summary) =
                home_test_get_json(&app, UPDATE_APPLY_ROUTE, &owner.system_token, "null").await;
            assert_eq!(
                summary["runtime_update"]["background_checks"],
                notice::preference(dir.path())
            );
            let (status, _) = home_test_post_json(
                &app,
                route,
                &owner.system_token,
                "null",
                json!({"enabled":false}),
            )
            .await;
            assert_eq!(
                status,
                StatusCode::CONFLICT,
                "only explicit enable repairs unreadable state"
            );
            let (status, settings) = home_test_post_json(
                &app,
                route,
                &owner.system_token,
                "null",
                json!({"enabled":true}),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(settings["enabled"], true);
            assert_eq!(notice_list(&app, &inbox).await.len(), 1);
        }
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn update_notice_task_simulated_clock_spread_wake_failures_and_restart_off() {
    with_test_check_cache(async {
        use std::sync::{
            atomic::{AtomicU64, AtomicUsize, Ordering},
            Arc,
        };
        let dir = tempfile::tempdir().unwrap();
        let app = gateway_router(test_state(dir.path()));
        configure_update_summary(dir.path());
        let clock = Arc::new(AtomicU64::new(1000));
        let calls = Arc::new(AtomicUsize::new(0));
        let cache = update_check_cache();
        *cache.lock().await = UpdateCheckCache::default();
        let (stop, receiver) = tokio::sync::watch::channel(false);
        let path = dir.path().to_path_buf();
        let now = clock.clone();
        let count = calls.clone();
        let worker_cache = cache.clone();
        let worker = tokio::spawn(async move {
            notice::run(
                path,
                &worker_cache,
                receiver,
                || now.load(Ordering::SeqCst),
                || 3600,
                move |_, _, _| {
                    count.fetch_add(1, Ordering::SeqCst);
                    async { CheckOutcome::from(Some(cached_offer())) }
                },
            )
            .await;
        });
        tokio::task::yield_now().await;
        notice_tick(&clock, 1359).await;
        assert_eq!(calls.load(Ordering::SeqCst), 0, "first spread applied");
        notice_tick(&clock, 1360).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // The task found the release before this Home had any account or login.
        let owner = passkey_authority_with_name(dir.path(), Some("notice-clock"));
        let inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &owner);
        assert_eq!(
            notice_list(&app, &inbox).await.len(),
            1,
            "found before System opened"
        );
        cache.lock().await.expire_response();
        notice_tick(&clock, 1360 + 21600 + 3599).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1, "six hours plus spread");
        // Expire only System's monotonic response TTL; worker schedule uses wall time.
        tokio::time::advance(std::time::Duration::from_secs(31)).await;
        cache.lock().await.expire_response();
        notice_tick(&clock, 900000).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "one check after long sleep"
        );
        notice_tick(&clock, 900030).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2, "no catch-up burst");
        stop.send(true).unwrap();
        worker.await.unwrap();
        let (status, _) = home_test_post_json(
            &app,
            "/api/apps/system/update-background",
            &owner.system_token,
            "null",
            json!({"enabled":false}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        for _ in 0..2 {
            let (stop, receiver) = tokio::sync::watch::channel(false);
            let path = dir.path().to_path_buf();
            let now = clock.clone();
            let count = calls.clone();
            let worker_cache = cache.clone();
            let worker = tokio::spawn(async move {
                notice::run(
                    path,
                    &worker_cache,
                    receiver,
                    || now.load(Ordering::SeqCst),
                    || 0,
                    move |_, _, _| {
                        count.fetch_add(1, Ordering::SeqCst);
                        async { CheckOutcome::Rejected }
                    },
                )
                .await;
            });
            tokio::task::yield_now().await;
            cache.lock().await.expire_response();
            notice_tick(&clock, clock.load(Ordering::SeqCst) + 100000).await;
            assert_eq!(
                calls.load(Ordering::SeqCst),
                2,
                "persisted off across restart"
            );
            stop.send(true).unwrap();
            worker.await.unwrap();
        }
        cache.lock().await.expire_response();
        let (_, summary) =
            home_test_get_json(&app, UPDATE_APPLY_ROUTE, &owner.system_token, "null").await;
        assert_eq!(
            summary["runtime_update"]["checking"], true,
            "System still starts its check while background is off"
        );
        UpdateCheckCache::cancel_for_home(&cache, dir.path()).await;
    })
    .await;
}

async fn notice_tick(clock: &std::sync::atomic::AtomicU64, now: u64) {
    clock.store(now, std::sync::atomic::Ordering::SeqCst);
    tokio::time::advance(std::time::Duration::from_secs(30)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
    tokio::time::advance(std::time::Duration::from_millis(50)).await;
    for _ in 0..10 {
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn update_notice_queued_recovery_missing_host_and_installed_are_shared_view_states() {
    with_test_check_cache(async {
        let dir = tempfile::tempdir().unwrap();
        let app = gateway_router(test_state(dir.path()));
        configure_update_summary(dir.path());
        let owner = passkey_authority_with_name(dir.path(), Some("notice-eligibility"));
        let other = passkey_authority_with_name_role_credential(
            dir.path(),
            Some("notice-eligibility-other"),
            crate::auth::RuntimePrincipalRole::Admin,
            "notice-other-passkey",
        );
        assert_ne!(owner.principal_id, other.principal_id);
        let inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &owner);
        let other_inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &other);
        notice_seed(dir.path(), CheckOutcome::from(Some(cached_offer()))).await;
        assert_eq!(notice_list(&app, &inbox).await.len(), 1);
        // Existing System fixture uses the real controller queue-presence contract.
        for name in ["request.json", "active-request.json"] {
            let path = dir.path().join("update-controller").join(name);
            std::fs::write(&path, b"{}").unwrap();
            assert!(notice_list(&app, &inbox).await.is_empty(), "{name}");
            let (_, summary) =
                home_test_get_json(&app, UPDATE_APPLY_ROUTE, &owner.system_token, "null").await;
            assert_eq!(summary["runtime_update"]["can_apply"], false);
            std::fs::remove_file(&path).unwrap();
            assert_eq!(
                notice_list(&app, &inbox).await.len(),
                1,
                "queue cleared without a new check"
            );
        }
        let journal = dir.path().join(".elastos.update-journal.json");
        std::fs::write(&journal, b"{}").unwrap();
        assert!(
            notice_list(&app, &inbox).await.is_empty(),
            "pending installation recovery"
        );
        std::fs::remove_file(&journal).unwrap();
        assert_eq!(notice_list(&app, &inbox).await.len(), 1);
        let status_path = dir.path().join("update-controller/status.json");
        let original = std::fs::read(&status_path).unwrap();
        let mut status: Value = serde_json::from_slice(&original).unwrap();
        status["host_pid"] = Value::Null;
        std::fs::write(&status_path, serde_json::to_vec(&status).unwrap()).unwrap();
        assert!(notice_list(&app, &inbox).await.is_empty());
        std::fs::write(&status_path, original).unwrap();
        assert_eq!(notice_list(&app, &other_inbox).await.len(), 1);
        let mut config = crate::sources::load_trusted_sources(dir.path()).unwrap();
        config.sources[0].installed_version = cached_offer().latest_version;
        crate::sources::save_trusted_sources(dir.path(), &config).unwrap();
        assert!(notice_list(&app, &inbox).await.is_empty());
        assert!(notice_list(&app, &other_inbox).await.is_empty());
        assert_update_stays_unqueued(dir.path());
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn update_notice_task_signed_stable_test_head_unreachable_and_normal_retries() {
    with_test_check_cache(async {
        use super::super::gateway_home_update::checked_outcome;
        use std::sync::{
            atomic::{AtomicU64, AtomicUsize, Ordering},
            Arc,
        };
        let dir = tempfile::tempdir().unwrap();
        let app = gateway_router(test_state(dir.path()));
        configure_update_summary(dir.path());
        let owner = passkey_authority_with_name(dir.path(), Some("notice-signed"));
        let inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &owner);
        let (mut source, _) =
            crate::operator_control::signed_update_check_fixture("stable", "stable", "0.7.1");
        source.install_path = dir.path().join("installed-runtime").display().to_string();
        let mut config = crate::sources::load_trusted_sources(dir.path()).unwrap();
        config.sources = vec![source.clone()];
        config.default_source = source.name;
        crate::sources::save_trusted_sources(dir.path(), &config).unwrap();
        let source_bytes = std::fs::read(crate::sources::trusted_sources_path(dir.path())).unwrap();
        let cache = update_check_cache();
        *cache.lock().await = UpdateCheckCache::default();
        let wall = Arc::new(AtomicU64::new(1000));
        let calls = Arc::new(AtomicUsize::new(0));
        let mode = Arc::new(AtomicUsize::new(0));
        let clock = wall.clone();
        let count = calls.clone();
        let next = mode.clone();
        let (stop, receiver) = tokio::sync::watch::channel(false);
        let path = dir.path().to_path_buf();
        let worker_cache = cache.clone();
        let worker = tokio::spawn(async move {
            notice::run(
                path,
                &worker_cache,
                receiver,
                || clock.load(Ordering::SeqCst),
                || 0,
                move |_, _, source| {
                    count.fetch_add(1, Ordering::SeqCst);
                    let mode = next.load(Ordering::SeqCst);
                    async move {
                        let result = if mode == 1 {
                            Err(anyhow::Error::new(crate::update::UpdateSourceUnavailable)
                                .context("fixture source is unreachable"))
                        } else {
                            crate::operator_control::signed_update_check_fixture(
                                if mode == 2 { "canary" } else { "stable" },
                                "stable",
                                "0.7.1",
                            )
                            .1
                        };
                        checked_outcome(&source, result)
                    }
                },
            )
            .await;
        });
        tokio::task::yield_now().await;
        notice_tick(&wall, 1180).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let confirmed = notice_list(&app, &inbox).await;
        assert_eq!(confirmed.len(), 1, "signed offer found before System opens");
        assert!(confirmed[0]["body"].as_str().unwrap().contains("0.7.2"));
        mode.store(1, Ordering::SeqCst);
        cache.lock().await.expire_response();
        notice_tick(&wall, 1180 + 21600).await;
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(
            notice_list(&app, &inbox).await,
            confirmed,
            "unreachable retains dated confirmation"
        );
        cache.lock().await.expire_response();
        notice_tick(&wall, 1180 + 21600 + 3600).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "unreachable waits the normal turn"
        );
        mode.store(2, Ordering::SeqCst);
        cache.lock().await.expire_response();
        notice_tick(&wall, 1180 + 43200).await;
        assert_eq!(calls.load(Ordering::SeqCst), 3);
        assert!(
            notice_list(&app, &inbox).await.is_empty(),
            "Stable Home refuses actual signed Test head"
        );
        let (_, summary) =
            home_test_get_json(&app, UPDATE_APPLY_ROUTE, &owner.system_token, "null").await;
        assert_eq!(summary["runtime_update"]["can_apply"], false);
        assert!(summary["runtime_update"]["message"]
            .as_str()
            .unwrap()
            .starts_with("Could not check"));
        cache.lock().await.expire_response();
        notice_tick(&wall, 1180 + 43200 + 3600).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            3,
            "Test refusal has no fast retries"
        );
        assert_eq!(
            std::fs::read(crate::sources::trusted_sources_path(dir.path())).unwrap(),
            source_bytes
        );
        assert_update_stays_unqueued(dir.path());
        stop.send(true).unwrap();
        worker.await.unwrap();
        // At an offline first start there is no past offer to retain.
        *cache.lock().await = UpdateCheckCache::default();
        let (_, _, key) = update_inputs(dir.path()).unwrap();
        UpdateCheckCache::check_and_store(&cache, key, || async { CheckOutcome::Unavailable })
            .await;
        assert!(notice_list(&app, &inbox).await.is_empty());
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn update_notice_task_shares_one_worker_with_system_and_skips_sleep_backlog() {
    with_test_check_cache(async {
        use std::sync::{
            atomic::{AtomicU64, AtomicUsize, Ordering},
            Arc,
        };
        let dir = tempfile::tempdir().unwrap();
        let app = gateway_router(test_state(dir.path()));
        configure_update_summary(dir.path());
        let owner = passkey_authority_with_name(dir.path(), Some("notice-single-worker"));
        let inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &owner);
        let cache = update_check_cache();
        *cache.lock().await = UpdateCheckCache::default();
        let wall = Arc::new(AtomicU64::new(1000));
        let calls = Arc::new(AtomicUsize::new(0));
        let release = Arc::new(tokio::sync::Notify::new());
        let clock = wall.clone();
        let count = calls.clone();
        let ready = release.clone();
        let path = dir.path().to_path_buf();
        let (stop, receiver) = tokio::sync::watch::channel(false);
        let worker_cache = cache.clone();
        let worker = tokio::spawn(async move {
            notice::run(
                path,
                &worker_cache,
                receiver,
                || clock.load(Ordering::SeqCst),
                || 0,
                move |_, _, _| {
                    count.fetch_add(1, Ordering::SeqCst);
                    let ready = ready.clone();
                    async move {
                        ready.notified().await;
                        CheckOutcome::from(Some(cached_offer()))
                    }
                },
            )
            .await;
        });
        tokio::task::yield_now().await;
        notice_tick(&wall, 1180).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let context = HomeLaunchTokenContext {
            principal_id: owner.principal_id.clone(),
            session_id: owner.session_id.clone(),
            proof_binding_id: Some(owner.proof_binding_id.clone()),
            grant_id: owner.grant_id.clone(),
        };
        for _ in 0..3 {
            let count = calls.clone();
            let ready = release.clone();
            let summary = system_runtime_update_summary_with_cache(
                dir.path(),
                &context,
                &cache,
                move |_, _, _| {
                    count.fetch_add(1, Ordering::SeqCst);
                    async move {
                        ready.notified().await;
                        CheckOutcome::from(Some(cached_offer()))
                    }
                },
            )
            .await
            .unwrap();
            assert_eq!(summary["checking"], true);
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "System shares the background worker"
            );
            assert!(notice_list(&app, &inbox).await.is_empty());
        }
        notice_tick(&wall, 900000).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "System reads and sleep keep the same worker"
        );
        release.notify_one();
        notice_tick(&wall, 900030).await;
        assert_eq!(notice_list(&app, &inbox).await.len(), 1);
        cache.lock().await.expire_response();
        notice_tick(&wall, 900060).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "a check spanning sleep is followed by the normal delay"
        );
        stop.send(true).unwrap();
        worker.await.unwrap();
        UpdateCheckCache::cancel_for_home(&cache, dir.path()).await;
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn update_notice_unreadable_state_keeps_background_off_and_offer_hidden() {
    with_test_check_cache(async {
        use std::sync::{
            atomic::{AtomicU64, AtomicUsize, Ordering},
            Arc,
        };
        let dir = tempfile::tempdir().unwrap();
        let app = gateway_router(test_state(dir.path()));
        configure_update_summary(dir.path());
        let owner = passkey_authority_with_name(dir.path(), Some("notice-unreadable"));
        let inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &owner);
        notice_seed(dir.path(), CheckOutcome::from(Some(cached_offer()))).await;
        assert_eq!(notice_list(&app, &inbox).await.len(), 1);
        let settings = notice::state_path(dir.path()).unwrap();
        std::fs::write(&settings, b"broken").unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        for _ in 0..2 {
            let wall = Arc::new(AtomicU64::new(1000));
            let now = wall.clone();
            let count = calls.clone();
            let path = dir.path().to_path_buf();
            let cache = update_check_cache();
            let (stop, receiver) = tokio::sync::watch::channel(false);
            let worker_cache = cache.clone();
            let worker = tokio::spawn(async move {
                notice::run(
                    path,
                    &worker_cache,
                    receiver,
                    || now.load(Ordering::SeqCst),
                    || 0,
                    move |_, _, _| {
                        count.fetch_add(1, Ordering::SeqCst);
                        async { CheckOutcome::from(Some(cached_offer())) }
                    },
                )
                .await;
            });
            tokio::task::yield_now().await;
            cache.lock().await.expire_response();
            notice_tick(&wall, 100000).await;
            assert_eq!(calls.load(Ordering::SeqCst), 0);
            assert!(notice_list(&app, &inbox).await.is_empty());
            let (_, summary) =
                home_test_get_json(&app, UPDATE_APPLY_ROUTE, &owner.system_token, "null").await;
            assert_eq!(
                summary["runtime_update"]["background_checks"]["readable"],
                false
            );
            stop.send(true).unwrap();
            worker.await.unwrap();
        }
    })
    .await;
}

#[tokio::test]
async fn update_notice_confirmed_offer_rechecks_source_fields_without_discovery() {
    with_test_check_cache(async {
        let dir = tempfile::tempdir().unwrap();
        let app = gateway_router(test_state(dir.path()));
        configure_update_summary(dir.path());
        let owner = passkey_authority_with_name(dir.path(), Some("notice-source-binding"));
        let inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &owner);
        for field in ["source_name", "publisher_did", "current_version", "channel"] {
            let mut check = serde_json::to_value(cached_offer()).unwrap();
            check[field] = json!(if field == "channel" {
                "canary"
            } else {
                "different"
            });
            notice_seed(
                dir.path(),
                CheckOutcome::from(Some(serde_json::from_value(check).unwrap())),
            )
            .await;
            assert!(notice_list(&app, &inbox).await.is_empty(), "{field}");
        }
        assert_update_stays_unqueued(dir.path());
    })
    .await;
}

#[tokio::test]
async fn update_notice_first_confirmation_date_survives_rechecks_and_rejection() {
    with_test_check_cache(async {
        let dir = tempfile::tempdir().unwrap();
        configure_update_summary(dir.path());
        let app = gateway_router(test_state(dir.path()));
        let owner = passkey_authority_with_name(dir.path(), Some("notice-first-date"));
        let inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &owner);
        notice_seed(dir.path(), CheckOutcome::from(Some(cached_offer()))).await;
        let first = notice_list(&app, &inbox).await;
        assert_eq!(first.len(), 1);
        // A real second boundary gives the next confirmation a later wall date.
        // This test checks wall-clock metadata, not the scheduling clock.
        tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
        for outcome in [
            CheckOutcome::from(Some(cached_offer())),
            CheckOutcome::Unavailable,
            CheckOutcome::Rejected,
            CheckOutcome::from(Some(cached_offer())),
        ] {
            let confirmed = matches!(outcome, CheckOutcome::Confirmed(_));
            notice_seed(dir.path(), outcome).await;
            if confirmed {
                let entries = notice_list(&app, &inbox).await;
                assert_eq!(entries.len(), 1);
                assert_eq!(
                    entries[0]["created_at"], first[0]["created_at"],
                    "first date stays fixed"
                );
                assert_eq!(entries[0]["body"], first[0]["body"]);
            }
        }
        let mut higher = cached_offer();
        higher.release_cid = Some(TEST_CIDV1.into());
        higher.latest_version = "0.7.2".into();
        notice_seed(dir.path(), CheckOutcome::from(Some(higher))).await;
        let entries = notice_list(&app, &inbox).await;
        assert_eq!(entries.len(), 1);
        assert_ne!(
            entries[0]["created_at"], first[0]["created_at"],
            "a new release has its own date"
        );
    })
    .await;
}

#[tokio::test]
async fn update_notice_folder_failure_gives_action_that_can_work() {
    with_test_check_cache(async {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        configure_update_summary(dir.path());
        let app = gateway_router(test_state(dir.path()));
        let owner = passkey_authority_with_name(dir.path(), Some("notice-folder"));
        let path = notice::state_path(dir.path()).unwrap();
        assert_eq!(notice::preference(dir.path())["enabled"], true);
        for target in [
            path.parent().unwrap().to_path_buf(),
            path.parent().unwrap().join(".notice.lock"),
        ] {
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
            let settings = notice::preference(dir.path());
            assert_eq!(settings["enabled"], false);
            assert_eq!(settings["readable"], false);
            let (status, _) = home_test_post_json(
                &app,
                "/api/apps/system/update-background",
                &owner.system_token,
                "null",
                json!({"enabled":true}),
            )
            .await;
            assert_eq!(status, StatusCode::CONFLICT);
            let mode = if target.is_dir() { 0o700 } else { 0o600 };
            std::fs::set_permissions(target, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn update_notice_task_shutdown_joins_blocked_check_and_start_stops() {
    with_test_check_cache(async {
        use std::sync::{
            atomic::{AtomicU64, Ordering},
            Arc,
        };
        let dir = tempfile::tempdir().unwrap();
        configure_update_summary(dir.path());
        notice::start(dir.path().into()).shutdown().await;
        let wall = Arc::new(AtomicU64::new(1000));
        let clock = wall.clone();
        let cache = update_check_cache();
        let (started, starting) = tokio::sync::oneshot::channel();
        let (dropped, stopped) = tokio::sync::oneshot::channel::<()>();
        let signals = std::sync::Mutex::new(Some((started, dropped)));
        let task = notice::start_with(
            dir.path().into(),
            cache.clone(),
            move || clock.load(Ordering::SeqCst),
            || 0,
            move |_, _, _| {
                let (started, dropped) = signals.lock().unwrap().take().unwrap();
                async move {
                    let _lifetime = dropped;
                    let _ = started.send(());
                    std::future::pending::<CheckOutcome>().await
                }
            },
        );
        tokio::task::yield_now().await;
        notice_tick(&wall, 1180).await;
        starting.await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(1), task.shutdown())
            .await
            .expect("shutdown joins a blocked check");
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(1), stopped)
                .await
                .expect("shutdown drops the blocked worker")
                .is_err()
        );
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            notice_seed(dir.path(), CheckOutcome::from(Some(cached_offer()))),
        )
        .await
        .expect("worker slot accepts the next check");
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn update_notice_task_policy_change_mid_check_runs_new_choice_same_turn() {
    for field in ["channel", "source"] {
        with_test_check_cache(async {
            use std::sync::{
                atomic::{AtomicU64, AtomicUsize, Ordering},
                Arc,
            };
            let dir = tempfile::tempdir().unwrap();
            configure_update_summary(dir.path());
            let cache = update_check_cache();
            let (_, old_source, old_key) = update_inputs(dir.path()).unwrap();
            let (release, waiting) = tokio::sync::oneshot::channel();
            cache
                .lock()
                .await
                .read(old_key.clone(), std::time::Instant::now(), || async move {
                    waiting.await.unwrap();
                    CheckOutcome::Rejected
                })
                .await;
            let mut config = crate::sources::load_trusted_sources(dir.path()).unwrap();
            if field == "channel" {
                config.sources[0].channel = "canary".into();
            } else {
                config.sources[0].connect_ticket = "new-source".into();
            }
            crate::sources::save_trusted_sources(dir.path(), &config).unwrap();
            let (_, _, next_key) = update_inputs(dir.path()).unwrap();
            let calls = Arc::new(AtomicUsize::new(0));
            let count = calls.clone();
            let wall = Arc::new(AtomicU64::new(1000));
            let clock = wall.clone();
            let task = notice::start_with(
                dir.path().into(),
                cache.clone(),
                move || clock.load(Ordering::SeqCst),
                || 0,
                move |_, policy, source| {
                    assert_ne!(policy, old_key.source_policy_sha256);
                    assert_eq!(policy, next_key.source_policy_sha256);
                    if field == "channel" {
                        assert_ne!(source.channel, old_source.channel);
                    } else {
                        assert_ne!(source.connect_ticket, old_source.connect_ticket);
                    }
                    count.fetch_add(1, Ordering::SeqCst);
                    async { CheckOutcome::Rejected }
                },
            );
            tokio::task::yield_now().await;
            notice_tick(&wall, 1180).await;
            assert_eq!(
                calls.load(Ordering::SeqCst),
                0,
                "waits for old policy worker"
            );
            release.send(()).unwrap();
            notice_tick(&wall, 1180).await;
            assert_eq!(
                calls.load(Ordering::SeqCst),
                1,
                "new choice checked in this turn: {field}"
            );
            task.shutdown().await;
        })
        .await;
    }
}

#[tokio::test(start_paused = true)]
async fn update_notice_task_policy_changes_during_own_check_are_rechecked_same_turn() {
    with_test_check_cache(async {
        use std::sync::{
            atomic::{AtomicU64, AtomicUsize, Ordering},
            Arc,
        };
        let dir = tempfile::tempdir().unwrap();
        configure_update_summary(dir.path());
        let cache = update_check_cache();
        let wall = Arc::new(AtomicU64::new(1000));
        let clock = wall.clone();
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let release = Arc::new(tokio::sync::Notify::new());
        let ready = release.clone();
        let task = notice::start_with(
            dir.path().into(),
            cache.clone(),
            move || clock.load(Ordering::SeqCst),
            || 0,
            move |_, _, _| {
                let first = count.fetch_add(1, Ordering::SeqCst) == 0;
                let ready = ready.clone();
                async move {
                    if first {
                        ready.notified().await;
                    }
                    CheckOutcome::Rejected
                }
            },
        );
        tokio::task::yield_now().await;
        notice_tick(&wall, 1180).await;
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let mut config = crate::sources::load_trusted_sources(dir.path()).unwrap();
        config.sources[0].channel = "canary".into();
        crate::sources::save_trusted_sources(dir.path(), &config).unwrap();
        release.notify_one();
        notice_tick(&wall, 1180).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            2,
            "changed policy runs before next six-hour turn"
        );
        task.shutdown().await;
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn update_notice_hung_close_deadline_releases_shared_worker() {
    with_test_check_cache(async {
        let dir = tempfile::tempdir().unwrap();
        configure_update_summary(dir.path());
        let app = gateway_router(test_state(dir.path()));
        let owner = passkey_authority_with_name(dir.path(), Some("notice-close-deadline"));
        let inbox = app_token_for_authority(dir.path(), INBOX_CAPSULE_ID, &owner);
        notice_seed(dir.path(), CheckOutcome::from(Some(cached_offer()))).await;
        let first = notice_list(&app, &inbox).await;
        assert_eq!(first.len(), 1);
        let cache = update_check_cache();
        cache.lock().await.expire_response();
        let (_, source, key) = update_inputs(dir.path()).unwrap();
        let worker_cache = cache.clone();
        let (started, starting) = tokio::sync::oneshot::channel();
        let (dropped, mut stopped) = tokio::sync::oneshot::channel::<()>();
        let (release_close, wait_close) = tokio::sync::oneshot::channel::<()>();
        let worker = tokio::spawn(async move {
            UpdateCheckCache::check_and_store(&worker_cache, key, || async move {
                let result = crate::carrier::update_check_close_fixture(async move {
                    let _lifetime = dropped;
                    let _ = started.send(());
                    let _ = wait_close.await;
                })
                .await;
                super::super::gateway_home_update::checked_outcome(
                    &source,
                    result.map(|()| cached_offer()),
                )
            })
            .await;
        });
        starting.await.unwrap();
        tokio::time::advance(std::time::Duration::from_secs(5)).await;
        tokio::time::timeout(std::time::Duration::from_millis(1), worker)
            .await
            .expect("deadline frees background waiter")
            .unwrap();
        assert!(
            matches!(
                stopped.try_recv(),
                Err(tokio::sync::oneshot::error::TryRecvError::Empty)
            ),
            "timed-out close must stay running instead of aborting iroh endpoint shutdown"
        );
        let _ = release_close.send(());
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(1), stopped)
                .await
                .unwrap()
                .is_err(),
            "retained close task must finish and release its endpoint handle once unblocked"
        );
        assert_eq!(
            notice_list(&app, &inbox).await,
            first,
            "typed unavailable keeps first offer"
        );
        let (_, summary) =
            home_test_get_json(&app, UPDATE_APPLY_ROUTE, &owner.system_token, "null").await;
        assert_eq!(summary["runtime_update"]["checking"], false);
        assert!(summary["runtime_update"]["message"]
            .as_str()
            .unwrap()
            .starts_with("Could not check"));
        cache.lock().await.expire_response();
        notice_seed(dir.path(), CheckOutcome::from(Some(cached_offer()))).await;
        assert_eq!(
            notice_list(&app, &inbox).await,
            first,
            "next normal check completes"
        );
    })
    .await;
}

#[tokio::test(start_paused = true)]
async fn update_notice_task_switch_off_while_foreign_policy_worker_drains() {
    with_test_check_cache(async {
        use std::sync::{
            atomic::{AtomicU64, AtomicUsize, Ordering},
            Arc,
        };
        let dir = tempfile::tempdir().unwrap();
        configure_update_summary(dir.path());
        let app = gateway_router(test_state(dir.path()));
        let owner = passkey_authority_with_name(dir.path(), Some("notice-switch-off-during-check"));
        let cache = update_check_cache();
        let (_, _, old_key) = update_inputs(dir.path()).unwrap();
        let (release, waiting) = tokio::sync::oneshot::channel();
        cache
            .lock()
            .await
            .read(old_key, std::time::Instant::now(), || async move {
                waiting.await.unwrap();
                CheckOutcome::Rejected
            })
            .await;
        let mut config = crate::sources::load_trusted_sources(dir.path()).unwrap();
        config.sources[0].channel = "canary".into();
        crate::sources::save_trusted_sources(dir.path(), &config).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let count = calls.clone();
        let wall = Arc::new(AtomicU64::new(1000));
        let clock = wall.clone();
        let task = notice::start_with(
            dir.path().into(),
            cache.clone(),
            move || clock.load(Ordering::SeqCst),
            || 0,
            move |_, _, _| {
                count.fetch_add(1, Ordering::SeqCst);
                async { CheckOutcome::Rejected }
            },
        );
        tokio::task::yield_now().await;
        notice_tick(&wall, 1180).await;
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let (status, _) = home_test_post_json(
            &app,
            "/api/apps/system/update-background",
            &owner.system_token,
            "null",
            json!({"enabled":false}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        release.send(()).unwrap();
        notice_tick(&wall, 1180).await;
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "switch-off must prevent the new policy worker after the older worker drains"
        );
        cache.lock().await.expire_response();
        notice_tick(&wall, 100000).await;
        assert_eq!(calls.load(Ordering::SeqCst), 0, "later turns stay off");
        task.shutdown().await;
    })
    .await;
}

#[tokio::test]
async fn update_notice_settings_directory_reports_failed_repair_and_stays_off() {
    with_test_check_cache(async {
        let dir = tempfile::tempdir().unwrap();
        configure_update_summary(dir.path());
        let app = gateway_router(test_state(dir.path()));
        let owner = passkey_authority_with_name(dir.path(), Some("notice-directory-settings"));
        assert_eq!(notice::preference(dir.path())["enabled"], true);
        let path = notice::state_path(dir.path()).unwrap();
        std::fs::create_dir(&path).unwrap();
        let settings = notice::preference(dir.path());
        assert_eq!(settings["readable"], false);
        let (status, result) = home_test_post_json(
            &app,
            "/api/apps/system/update-background",
            &owner.system_token,
            "null",
            json!({"enabled":true}),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_ne!(result["error"], settings["message"]);
        assert_eq!(notice::preference(dir.path())["enabled"], false);
    })
    .await;
}

#[tokio::test]
async fn update_repair_details_go_only_to_home_log() {
    use std::os::unix::fs::PermissionsExt;

    // Home installs one global subscriber. Give this check its own process so
    // parallel tests cannot change the callsite interests while it captures logs.
    const CHILD: &str = "ELASTOS_WORDING_REPAIR_LOG_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "api::gateway::gateway_tests::home_update::update_repair_details_go_only_to_home_log",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(stdout.contains("test result: ok. 1 passed;"), "{stdout}");
        return;
    }

    let log = tempfile::NamedTempFile::new().unwrap();
    let writer = log.reopen().unwrap();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_env_filter("off,elastos_server::api::gateway::gateway_update_notice=info,elastos_server::api::gateway::gateway_home_update=warn")
        .with_writer(move || writer.try_clone().unwrap())
        .finish();
    tracing::subscriber::set_global_default(subscriber).unwrap();
    async {
        for fault in ["folder", "unreadable", "save", "save-temp", "version"] {
            let dir = tempfile::Builder::new()
                .prefix("private-path-sentinel-")
                .tempdir()
                .unwrap();
            configure_update_summary(dir.path());
            let owner = passkey_authority_with_name(dir.path(), Some("repair-log"));
            let path = notice::state_path(dir.path()).unwrap();
            notice::preference(dir.path());
            match fault {
                "folder" => std::fs::set_permissions(
                    path.parent().unwrap(),
                    std::fs::Permissions::from_mode(0o755),
                )
                .unwrap(),
                "unreadable" => {
                    std::fs::write(&path, "private-content-sentinel").unwrap();
                    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
                        .unwrap();
                }
                "save" => std::fs::create_dir(&path).unwrap(),
                "save-temp" => std::fs::set_permissions(
                    path.parent().unwrap(),
                    std::fs::Permissions::from_mode(0o500),
                )
                .unwrap(),
                "version" => {
                    let mut sources = crate::sources::load_trusted_sources(dir.path()).unwrap();
                    sources.sources[0].installed_version = "broken".into();
                    crate::sources::save_trusted_sources(dir.path(), &sources).unwrap();
                }
                _ => unreachable!(),
            }
            let mut views = (0..5)
                .map(|_| notice::preference(dir.path()))
                .collect::<Vec<_>>();
            if fault == "unreadable" {
                // A new cause of the same kind must be logged once too.
                std::fs::write(
                    &path,
                    r#"{"schema":"unknown","background_checks":true,"release_cid":null,"accounts":{}}"#,
                )
                .unwrap();
                for _ in 0..5 {
                    views.push(notice::preference(dir.path()));
                }
            }
            if ["save", "save-temp"].contains(&fault) {
                let app = gateway_router(test_state(dir.path()));
                for _ in 0..5 {
                    let (status, response) = home_test_post_json(
                        &app,
                        "/api/apps/system/update-background",
                        &owner.system_token,
                        "null",
                        json!({"enabled":true}),
                    )
                    .await;
                    assert_eq!(status, StatusCode::CONFLICT);
                    views.push(response);
                }
            }
            match fault {
                "folder" => std::fs::set_permissions(
                    path.parent().unwrap(),
                    std::fs::Permissions::from_mode(0o700),
                )
                .unwrap(),
                "unreadable" => std::fs::remove_file(&path).unwrap(),
                "save" => std::fs::remove_dir(&path).unwrap(),
                "save-temp" => std::fs::set_permissions(
                    path.parent().unwrap(),
                    std::fs::Permissions::from_mode(0o700),
                )
                .unwrap(),
                "version" => {
                    let mut sources = crate::sources::load_trusted_sources(dir.path()).unwrap();
                    sources.sources[0].installed_version = "2.0.1".into();
                    crate::sources::save_trusted_sources(dir.path(), &sources).unwrap();
                }
                _ => unreachable!(),
            }
            if ["save", "save-temp"].contains(&fault) {
                let app = gateway_router(test_state(dir.path()));
                for _ in 0..5 {
                    let (status, _) = home_test_post_json(
                        &app,
                        "/api/apps/system/update-background",
                        &owner.system_token,
                        "null",
                        json!({"enabled":true}),
                    )
                    .await;
                    assert_eq!(status, StatusCode::OK);
                }
            }
            for _ in 0..5 {
                notice::preference(dir.path());
            }
            for view in views {
                for field in ["message", "save_error", "error"] {
                    if let Some(text) = view[field].as_str() {
                        if ["save_error", "error"].contains(&field)
                            || (field == "message" && ["folder", "version"].contains(&fault))
                        {
                            assert!(
                                text.contains("Home's log"),
                                "missing repair handoff: {text}"
                            );
                        }
                        for detail in [
                            "Local/",
                            ".notice.lock",
                            "notice.json",
                            "elastos update",
                            "private-",
                        ] {
                            assert!(!text.contains(detail), "repair detail on screen: {text}");
                        }
                    }
                }
            }
        }
    }
    .await;
    let output = std::fs::read_to_string(log.path()).unwrap();
    for detail in [
        "Local/Shared/System/Updates",
        ".notice.lock",
        "notice.json",
        "elastos update --force",
        "write access",
        "Move notice.json aside",
    ] {
        assert!(
            output.contains(detail),
            "repair detail missing from Home log: {detail}; captured log: {output}"
        );
    }
    assert_eq!(
        output
            .matches("Update checks are off because Home cannot use Local/")
            .count(),
        1,
        "{output}"
    );
    assert_eq!(
        output
            .matches(
                "Update checks are off because Home could not read its settings. On the device"
            )
            .count(),
        3,
        "{output}"
    );
    assert_eq!(
        output
            .matches("Home cannot check for updates until you repair")
            .count(),
        1,
        "{output}"
    );
    assert_eq!(
        output
            .matches("Update settings are readable again.")
            .count(),
        2,
        "{output}"
    );
    for recovery in [
        "Update settings folder is usable again.",
        "Installed version is readable again.",
    ] {
        assert_eq!(output.matches(recovery).count(), 1, "{output}");
    }
    assert_eq!(
        output
            .matches("Home could not save update checks. On the device")
            .count(),
        2,
        "{output}"
    );
    assert_eq!(
        output
            .matches("Update settings can be saved again.")
            .count(),
        2,
        "{output}"
    );
    assert!(
        output.contains("error="),
        "failure detail missing: {output}"
    );
    for cause in [
        "not owner-only",
        "expected value at line 1 column 1",
        "unknown update settings schema",
        "Permission denied",
        "must be a regular non-symlink file",
    ] {
        assert!(
            output.contains(cause),
            "missing actual failure cause {cause}: {output}"
        );
    }
    assert!(
        !output.contains(" at path "),
        "temporary paths must not split one fault: {output}"
    );
    assert!(!output.contains("private-path-sentinel"));
    assert!(!output.contains("private-content-sentinel"));
}
