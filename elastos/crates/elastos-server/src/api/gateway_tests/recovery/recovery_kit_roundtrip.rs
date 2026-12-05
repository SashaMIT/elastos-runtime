use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use elastos_common::host_memory::{HostMemory, MemoryPressure};
use elastos_protected_content_contracts::{CanonicalContract, Digest32};
use elastos_protected_content_custody::{
    derive_creator_recovery_public_key, wrap_creator_backup_cek_with_os_rng, PayloadSealerV1,
};
use elastos_runtime::auth::RecoveryKitV1;
use sha2::Sha256;
use std::{collections::BTreeMap, fs, path::Path};

const FORMER_WRAP_LIMIT: usize = 4_096;
const PASSWORD: &str = "fixture recovery passphrase";

#[derive(Clone, Copy, PartialEq, Eq)]
enum RecoveryJourney {
    SameHome,
    FreshHome,
    LocalArchive,
}

fn observed_test_memory(available: u64) -> HostMemory {
    HostMemory {
        total: 4 << 30,
        available,
        pressure: MemoryPressure::Normal,
    }
}

fn seed_creator_records(root: &Path, kit: &RecoveryKitV1, count: usize) -> Vec<Value> {
    let data_key = zeroize::Zeroizing::new(crate::auth::recovery_kit_data_key(kit).unwrap());
    let public_key =
        derive_creator_recovery_public_key(&data_key, &kit.principal_id, &kit.localhost_root)
            .unwrap();
    let entries: Vec<_> = (0..count)
        .map(|index| {
            let payload = (index as u64).to_be_bytes();
            let (mut sealer, prefix) =
                PayloadSealerV1::open("application/octet-stream", payload.len() as u64).unwrap();
            sealer.seal_chunk(0, &payload).unwrap();
            let sealed = sealer.finish_unprovisioned().unwrap();
            let commitment = Digest32::new(prefix[prefix.len() - 32..].try_into().unwrap());
            let wrap = wrap_creator_backup_cek_with_os_rng(sealed.content_key(), commitment, &public_key)
                .unwrap();
            json!({
                "mint_id": format!("{index:064x}"),
                "canonical_creator_recovery_wrap": URL_SAFE_NO_PAD.encode(wrap.canonical_bytes().unwrap()),
            })
        })
        .collect();
    // A Home accumulates records over time; seed them in ordinary import-sized groups.
    for group in entries.chunks(1_024) {
        let prepared =
            crate::protected_content_runtime::prepare_creator_recovery_wraps_from_bundle(
                &json!({"creator_recovery_wraps": group}),
                kit,
            )
            .unwrap();
        crate::protected_content_runtime::restore_prepared_creator_recovery_wraps(root, prepared)
            .unwrap();
    }
    entries
}

// Include both the canonical wrap and Runtime's owner/mint binding in the comparison.
fn sidecar_hashes(root: &Path) -> BTreeMap<std::ffi::OsString, [u8; 32]> {
    fs::read_dir(root)
        .unwrap()
        .map(Result::unwrap)
        .filter(|file| file.file_name() != ".lock")
        .map(|file| {
            (
                file.file_name(),
                Sha256::digest(fs::read(file.path()).unwrap()).into(),
            )
        })
        .collect()
}

async fn json_ok(response: Response) -> Value {
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(status, StatusCode::OK, "Recovery request failed ({status})");
    serde_json::from_slice(&bytes).unwrap()
}

async fn export_file(
    app: &axum::Router,
    root: &Path,
    system_token: &str,
    principal: &crate::auth::PrincipalRecord,
    password: Option<&str>,
    save_to_home: bool,
) -> Value {
    let mut intent = json!({
        "principal_id": principal.principal_id,
        "localhost_root": principal.localhost_root,
        "label": "Recovery test",
        "download_password": password,
    });
    if save_to_home {
        intent["save_to_home"] = json!(true);
    }
    let token = step_up_token_for_app_context(
        root,
        SYSTEM_CAPSULE_ID,
        system_token,
        "auth.full-recovery-bundle.export",
        &intent,
    );
    let document =
        json_ok(post_full_recovery_export(app, system_token, &intent, &token).await).await;

    let kind = if password.is_some() {
        "package"
    } else {
        "bundle"
    };
    if save_to_home {
        assert!(crate::recovery_kit_transfer::is_reference(&document));
        assert_eq!(document["kind"], kind);
    } else {
        let schema = if password.is_some() {
            "elastos.full-recovery-bundle.package/v1"
        } else {
            "elastos.full-recovery-bundle/v1"
        };
        assert_eq!(document["schema"], schema);
    }
    let mut file = json!({(kind): document});
    if let Some(password) = password {
        file["password"] = json!(password);
    }
    file
}

fn archive_path(home: &Path, reference: &Value) -> std::path::PathBuf {
    home.join("recovery-kit-transfer")
        .join(reference["filename"].as_str().unwrap())
}

fn stage_on_destination(source: &Path, destination: &Path, file: &Value) -> Value {
    let kind = if file.get("bundle").is_some() {
        "bundle"
    } else {
        "package"
    };
    let original = &file[kind];
    let staged =
        crate::recovery_kit_transfer::stage_file(destination, &archive_path(source, original))
            .unwrap();
    for field in [
        "sha256",
        "bytes",
        "kind",
        "principal_id",
        "localhost_root",
        "has_profile",
    ] {
        assert_eq!(
            staged[field], original[field],
            "staged archive field {field}"
        );
    }
    let mut input = file.clone();
    input[kind] = staged;
    assert!(input.to_string().len() < 4 * 1024);
    input
}

async fn restore_file(
    app: &axum::Router,
    root: &Path,
    system_token: &str,
    principal: &crate::auth::PrincipalRecord,
    mut import: Value,
) -> Value {
    import["schema"] = json!("elastos.full-recovery-bundle.import.request/v1");
    import["principal_id"] = json!(principal.principal_id);
    import["localhost_root"] = json!(principal.localhost_root);
    import["reassign_to_current_principal"] = json!(true);
    let restored =
        json_ok(post_full_recovery_bundle_import(app, root, system_token, import, None).await)
            .await;
    assert_eq!(restored["wallet_restore"]["status"], "complete");
    assert_eq!(restored["runtime_audit"]["status"], "complete");
    restored
}

async fn roundtrip_creator_records(count: usize, journey: RecoveryJourney) {
    let staged = journey == RecoveryJourney::LocalArchive;
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    let app = gateway_router(wallet_test_state(root).await);
    let owner = passkey_authority_with_name(root, Some("owner"));
    let mut principal =
        crate::auth::load_principal_for_proof_binding(root, &owner.proof_binding_id).unwrap();
    store_owner_passkey(root, &principal);
    let initial = if staged {
        elastos_identity::load_or_create_did(root).unwrap();
        export_full_recovery_with_name(
            &app,
            root,
            &owner,
            &principal,
            Some("Archive Profile"),
            Some("Archive Profile"),
        )
        .await
    } else {
        export_full_recovery_bundle_response(&app, root, &owner, &principal).await
    };
    let initial = json_ok(initial).await;
    let kit: RecoveryKitV1 = serde_json::from_value(initial["data_kit"].clone()).unwrap();

    let entries = seed_creator_records(root, &kit, count);
    let sidecars = root.join("protected-content/creator-recovery-wraps");
    let expected = sidecar_hashes(&sidecars);
    assert_eq!(expected.len(), count * 2);

    if staged {
        crate::recovery_kit_transfer::run(
            crate::recovery_kit_transfer::Command::EnableExport,
            root,
        )
        .unwrap();
    }
    let handoff_before = crate::auth::load_principal_root_protection(
        root,
        &principal.principal_id,
        &principal.localhost_root,
    )
    .unwrap()
    .unwrap();
    let mut files = Vec::new();
    for password in [None, Some(PASSWORD)] {
        let mut file = export_file(
            &app,
            root,
            &owner.system_token,
            &principal,
            password,
            staged,
        )
        .await;
        let kind = if password.is_some() {
            "package"
        } else {
            "bundle"
        };
        let document = &file[kind];
        let bytes = if staged {
            fs::read(archive_path(root, document)).unwrap()
        } else {
            let path = root.join(format!("recovery-kit-{count}-{kind}.json"));
            let download = tempfile::NamedTempFile::new_in(root).unwrap();
            serde_json::to_writer_pretty(download.as_file(), document).unwrap();
            download.persist_noclobber(&path).unwrap();
            fs::read(path).unwrap()
        };
        let file_bytes = bytes.len();
        eprintln!(
            "Full Recovery Kit: records={count} password={} file_bytes={file_bytes} sha256={:x}",
            password.is_some(),
            Sha256::digest(&bytes)
        );
        if staged {
            assert!(file_bytes > crate::api::auth_gateway::MAX_RECOVERY_KIT_FILE_BYTES);
            assert_eq!(document["has_profile"], true);
            assert_eq!(document["bytes"], file_bytes);
            assert_eq!(document["sha256"], format!("{:x}", Sha256::digest(&bytes)));
        } else {
            assert!(file_bytes <= crate::api::auth_gateway::MAX_RECOVERY_KIT_FILE_BYTES);
        }
        if count >= FORMER_WRAP_LIMIT {
            assert!(file_bytes > 2 * 1024 * 1024);
        }
        if password.is_none() {
            let bundle: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(bundle["included"]["creator_recovery_wrap_count"], count);
            assert!(bundle["creator_recovery_wraps"].as_array().unwrap() == &entries);
        }
        files.push(if staged {
            let mut selected = stage_on_destination(root, root, &file);
            selected["require_profile"] = json!(true);
            selected
        } else {
            file[kind] = serde_json::from_slice(&bytes).unwrap();
            file
        });
    }

    if staged {
        let handoff_after = crate::auth::load_principal_root_protection(
            root,
            &principal.principal_id,
            &principal.localhost_root,
        )
        .unwrap()
        .unwrap();
        assert!(handoff_before.protectors == handoff_after.protectors);
    }

    for (index, file) in files.into_iter().enumerate() {
        // Simulate loss on this test Home. Success must reinstall every file and binding.
        fs::remove_dir_all(&sidecars).unwrap();
        if count == 1 && index == 0 {
            let root_before = crate::auth::load_principal_root_protection(
                root,
                &principal.principal_id,
                &principal.localhost_root,
            )
            .unwrap()
            .unwrap();
            let mut repeated_id = file["bundle"].clone();
            repeated_id["creator_recovery_wraps"]
                .as_array_mut()
                .unwrap()
                .push(entries[0].clone());
            repeated_id["included"]["creator_recovery_wrap_count"] = json!(count + 1);
            let (status, rejection) = import_raw_full_recovery_bundle(
                &app,
                root,
                &owner.system_token,
                &principal.principal_id,
                &principal.localhost_root,
                &repeated_id,
                false,
            )
            .await;
            assert!(!status.is_success());
            assert!(rejection
                .to_string()
                .contains("repeats a creator recovery mint id"));
            assert!(!sidecars.exists());
            let root_after = crate::auth::load_principal_root_protection(
                root,
                &principal.principal_id,
                &principal.localhost_root,
            )
            .unwrap()
            .unwrap();
            assert!(root_before == root_after);
            let current =
                crate::auth::load_principal_for_proof_binding(root, &owner.proof_binding_id)
                    .unwrap();
            assert_eq!(current.principal_id, principal.principal_id);
            assert_eq!(current.role, crate::auth::RuntimePrincipalRole::Admin);
        }
        let (complete, _) = replace_owner_passkey_from_kit(
            &app,
            root,
            &principal,
            &file,
            format!("restored-owner-{index}").as_bytes(),
        )
        .await;
        let restored = restore_file(
            &app,
            root,
            complete["system_token"].as_str().unwrap(),
            &principal,
            file,
        )
        .await;
        assert!(
            sidecar_hashes(&sidecars) == expected,
            "restored creator records or mint bindings changed"
        );
        principal = crate::auth::load_principal_for_proof_binding(
            root,
            complete["proof_binding_id"].as_str().unwrap(),
        )
        .unwrap();
        if journey != RecoveryJourney::SameHome {
            let password = if index == 0 { None } else { Some(PASSWORD) };
            let reexport = export_file(
                &app,
                root,
                restored["system_token"].as_str().unwrap(),
                &principal,
                password,
                staged,
            )
            .await;
            let fresh = tempfile::tempdir().unwrap();
            let fresh_app = gateway_router(wallet_test_state(fresh.path()).await);
            let replacement = passkey_authority_with_name_role_credential(
                fresh.path(),
                Some("replacement"),
                crate::auth::RuntimePrincipalRole::Admin,
                "fresh-device-test-passkey",
            );
            let fresh_principal = crate::auth::load_principal_for_proof_binding(
                fresh.path(),
                &replacement.proof_binding_id,
            )
            .unwrap();
            assert_ne!(fresh_principal.principal_id, principal.principal_id);
            let reexport = if staged {
                let mut staged_here = stage_on_destination(root, fresh.path(), &reexport);
                staged_here["require_profile"] = json!(true);
                assert!(!crate::recovery_kit_transfer::export_available(
                    fresh.path()
                ));
                let mut foreign = reexport;
                foreign["schema"] = json!("elastos.full-recovery-bundle.import.request/v1");
                foreign["principal_id"] = json!(fresh_principal.principal_id);
                foreign["localhost_root"] = json!(fresh_principal.localhost_root);
                foreign["reassign_to_current_principal"] = json!(true);
                let rejection = post_full_recovery_bundle_import(
                    &fresh_app,
                    fresh.path(),
                    &replacement.system_token,
                    foreign,
                    None,
                )
                .await;
                assert!(!rejection.status().is_success());
                let old_account = crate::auth::load_principal_for_proof_binding(
                    fresh.path(),
                    &replacement.proof_binding_id,
                )
                .unwrap();
                assert_eq!(old_account.principal_id, fresh_principal.principal_id);
                assert!(!fresh
                    .path()
                    .join("protected-content/creator-recovery-wraps")
                    .exists());
                assert!(sidecar_hashes(&sidecars) == expected);
                staged_here
            } else {
                reexport
            };
            let transferred = restore_file(
                &fresh_app,
                fresh.path(),
                &replacement.system_token,
                &fresh_principal,
                reexport,
            )
            .await;
            assert_eq!(transferred["principal_id"], principal.principal_id);
            assert_eq!(transferred["localhost_root"], principal.localhost_root);
            let persisted = crate::auth::load_principal_for_proof_binding(
                fresh.path(),
                &replacement.proof_binding_id,
            )
            .unwrap();
            assert_eq!(persisted.principal_id, principal.principal_id);
            assert_eq!(persisted.localhost_root, principal.localhost_root);
            assert_eq!(persisted.role, crate::auth::RuntimePrincipalRole::Admin);
            assert!(
                sidecar_hashes(
                    &fresh
                        .path()
                        .join("protected-content/creator-recovery-wraps")
                ) == expected,
                "re-export to a fresh Home changed a creator record or its mint binding"
            );
        }
    }
}

#[tokio::test]
async fn normal_creator_kits_restore_through_home_and_system() {
    roundtrip_creator_records(1, RecoveryJourney::FreshHome).await;
}

#[tokio::test]
#[ignore = "large Recovery Kit compatibility; run explicitly during release qualification"]
async fn creator_4096_records_restore_through_home_and_system() {
    roundtrip_creator_records(FORMER_WRAP_LIMIT, RecoveryJourney::SameHome).await;
}

#[tokio::test]
#[ignore = "large Recovery Kit compatibility; run explicitly during release qualification"]
async fn legacy_4097_creator_records_reexport_and_restore_on_a_fresh_home() {
    roundtrip_creator_records(FORMER_WRAP_LIMIT + 1, RecoveryJourney::FreshHome).await;
}

#[tokio::test]
#[ignore = "large Recovery Kit compatibility; run explicitly during release qualification"]
async fn local_archives_over_the_download_limit_restore_on_a_fresh_home() {
    roundtrip_creator_records(10_000, RecoveryJourney::LocalArchive).await;
}

#[tokio::test]
async fn local_export_preserves_the_profile_download_requirement() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    let _memory =
        crate::recovery_kit_transfer::test_memory::set(root, Some(observed_test_memory(4 << 30)));
    let owner = passkey_authority_with_name(root, Some("owner"));
    let principal =
        crate::auth::load_principal_for_proof_binding(root, &owner.proof_binding_id).unwrap();
    elastos_identity::load_or_create_did(root).unwrap();
    let app = gateway_router(wallet_test_state(root).await);
    crate::recovery_kit_transfer::run(crate::recovery_kit_transfer::Command::EnableExport, root)
        .unwrap();
    let intent = json!({
        "principal_id": principal.principal_id, "localhost_root": principal.localhost_root,
        "label": "Recovery test", "download_password": null,
        "profile_display_name": "Local export test", "save_to_home": true,
    });
    let token = step_up_token_for_app_context(
        root,
        SYSTEM_CAPSULE_ID,
        &owner.system_token,
        "auth.full-recovery-bundle.export",
        &intent,
    );
    let descriptor =
        json_ok(post_full_recovery_export(&app, &owner.system_token, &intent, &token).await).await;
    let local: Value =
        serde_json::from_reader(fs::File::open(archive_path(root, &descriptor)).unwrap()).unwrap();
    assert_eq!(local["included"]["people_identity"], true);
    let profile = &local["people_identity"]["profile_authority_bundle"]["signed_profile"]
        ["payload"]["profile_did"];
    let protection = || {
        crate::auth::load_principal_root_protection(
            root,
            &principal.principal_id,
            &principal.localhost_root,
        )
        .unwrap()
        .unwrap()
    };
    let staged = protection();
    assert!(!staged.protectors.is_empty());
    assert!(staged
        .protectors
        .iter()
        .all(|p| p.verified_at.is_none() && p.profile_coverage.is_none()));
    assert!(crate::auth::load_auth_state(root)
        .unwrap()
        .audit
        .iter()
        .any(|event| event.event_type == "auth.full_recovery_bundle.saved_locally"));
    let downloaded =
        json_ok(export_full_recovery_bundle_response(&app, root, &owner, &principal).await).await;
    assert_eq!(downloaded["principal_id"], principal.principal_id);
    assert!(protection()
        .protectors
        .iter()
        .any(|p| p.verified_at.is_some()
            && p.profile_coverage
                .as_ref()
                .is_some_and(|coverage| Some(coverage.profile_did.as_str()) == profile.as_str())));
}

#[tokio::test]
async fn unavailable_memory_and_busy_home_preserve_the_original_kit_and_account() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    let owner = passkey_authority_with_name(root, Some("owner"));
    let principal =
        crate::auth::load_principal_for_proof_binding(root, &owner.proof_binding_id).unwrap();
    store_owner_passkey(root, &principal);
    let app = gateway_router(wallet_test_state(root).await);
    let initial =
        json_ok(export_full_recovery_bundle_response(&app, root, &owner, &principal).await).await;
    let kit = serde_json::from_value(initial["data_kit"].clone()).unwrap();
    seed_creator_records(root, &kit, 1);
    let file = export_file(&app, root, &owner.system_token, &principal, None, false).await;
    let original = tempfile::NamedTempFile::new_in(root).unwrap();
    let bytes = serde_json::to_vec_pretty(&file["bundle"]).unwrap();
    fs::write(original.path(), &bytes).unwrap();
    crate::recovery_kit_transfer::enable_export(root).unwrap();
    let transfer = root.join("recovery-kit-transfer");
    let storage = sidecar_hashes(&transfer);
    let sidecars = root.join("protected-content/creator-recovery-wraps");
    let records = sidecar_hashes(&sidecars);
    let auth = serde_json::to_vec(&crate::auth::load_auth_state(root).unwrap()).unwrap();
    let assert_preserved = || {
        assert!(fs::read(original.path()).unwrap() == bytes);
        assert!(sidecar_hashes(&transfer) == storage);
        assert!(sidecar_hashes(&sidecars) == records);
        assert!(serde_json::to_vec(&crate::auth::load_auth_state(root).unwrap()).unwrap() == auth);
    };
    for (observation, reason) in [
        (None, "Cannot measure memory"),
        (
            Some(observed_test_memory(256 << 20)),
            "too little available memory",
        ),
    ] {
        let _memory = crate::recovery_kit_transfer::test_memory::set(root, observation);
        let error = crate::recovery_kit_transfer::stage_file(root, original.path())
            .err()
            .unwrap();
        assert!(error.to_string().contains(reason));
        assert_preserved();
    }
    let _memory =
        crate::recovery_kit_transfer::test_memory::set(root, Some(observed_test_memory(4 << 30)));
    let held = fs::File::open(&transfer).unwrap();
    held.try_lock().unwrap();
    let error = crate::recovery_kit_transfer::stage_file(root, original.path())
        .err()
        .unwrap();
    assert!(error.to_string().contains("Another process"));
    assert_preserved();
    drop(held);
    let staged = crate::recovery_kit_transfer::stage_file(root, original.path()).unwrap();
    assert_eq!(staged["sha256"], format!("{:x}", Sha256::digest(&bytes)));
}

async fn assert_kit_refused_by_both_routes(
    app: &axum::Router,
    root: &Path,
    owner: &TestPasskeyAuthority,
    file: &Value,
    expected_status: StatusCode,
    reason: &str,
) {
    let principal =
        crate::auth::load_principal_for_proof_binding(root, &owner.proof_binding_id).unwrap();
    let sidecars = root.join("protected-content/creator-recovery-wraps");
    let records = sidecar_hashes(&sidecars);
    let current_authority = || {
        let state = crate::auth::load_auth_state(root).unwrap();
        json!([
            state.principals,
            state.principal_root_protections,
            state.sessions
        ])
    };
    let original = current_authority();
    for via_owner_recovery in [false, true] {
        let response = if via_owner_recovery {
            let (request, _) =
                owner_recovery_requests(app, root, file, b"refused-replacement").await;
            app.clone().oneshot(request).await.unwrap()
        } else {
            let mut import = file.clone();
            import["schema"] = json!("elastos.full-recovery-bundle.import.request/v1");
            import["principal_id"] = json!(principal.principal_id);
            import["localhost_root"] = json!(principal.localhost_root);
            import["reassign_to_current_principal"] = json!(true);
            post_full_recovery_bundle_import(app, root, &owner.system_token, import, None).await
        };
        assert_eq!(response.status(), expected_status);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert!(std::str::from_utf8(&body).unwrap().contains(reason));
        assert!(current_authority() == original);
        assert!(sidecar_hashes(&sidecars) == records);
    }
}

#[tokio::test]
async fn home_recovery_requires_the_signed_profile_before_replacing_a_passkey() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    let owner = passkey_authority_with_name(root, Some("owner"));
    let principal =
        crate::auth::load_principal_for_proof_binding(root, &owner.proof_binding_id).unwrap();
    store_owner_passkey(root, &principal);
    elastos_identity::load_or_create_did(root).unwrap();
    let app = gateway_router(wallet_test_state(root).await);
    let legacy =
        json_ok(export_full_recovery_bundle_response(&app, root, &owner, &principal).await).await;
    assert_eq!(legacy["included"]["people_identity"], false);
    let kit = serde_json::from_value(legacy["data_kit"].clone()).unwrap();
    seed_creator_records(root, &kit, 1);
    let signed = json_ok(
        export_full_recovery_with_name(
            &app,
            root,
            &owner,
            &principal,
            Some("Recovered Profile"),
            Some("Recovered Profile"),
        )
        .await,
    )
    .await;
    assert_eq!(signed["included"]["people_identity"], true);
    let profile = signed["people_identity"]["profile_authority_bundle"]["signed_profile"].clone();
    assert_kit_refused_by_both_routes(
        &app,
        root,
        &owner,
        &json!({"bundle": legacy, "require_profile": true}),
        StatusCode::UNPROCESSABLE_ENTITY,
        "verified Profile",
    )
    .await;
    let file = json!({"bundle": signed, "require_profile": true});
    let (complete, _) =
        replace_owner_passkey_from_kit(&app, root, &principal, &file, b"profile-recovered-owner")
            .await;
    let restored = restore_file(
        &app,
        root,
        complete["system_token"].as_str().unwrap(),
        &principal,
        file,
    )
    .await;
    assert_eq!(restored["people_identity_restore"]["status"], "restored");
    let reexport = export_file(
        &app,
        root,
        restored["system_token"].as_str().unwrap(),
        &principal,
        None,
        false,
    )
    .await;
    assert!(
        reexport["bundle"]["people_identity"]["profile_authority_bundle"]["signed_profile"]
            == profile
    );
}

#[tokio::test]
async fn destination_space_refusal_preserves_records_and_the_owner_passkey() {
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    let owner = passkey_authority_with_name(root, Some("owner"));
    let principal =
        crate::auth::load_principal_for_proof_binding(root, &owner.proof_binding_id).unwrap();
    store_owner_passkey(root, &principal);
    let app = gateway_router(wallet_test_state(root).await);
    let initial =
        json_ok(export_full_recovery_bundle_response(&app, root, &owner, &principal).await).await;
    let kit = serde_json::from_value(initial["data_kit"].clone()).unwrap();
    let records = seed_creator_records(root, &kit, 2);
    let file = export_file(&app, root, &owner.system_token, &principal, None, false).await;
    let sidecars = root.join("protected-content/creator-recovery-wraps");
    let complete = sidecar_hashes(&sidecars);
    let last = records[1]["mint_id"].as_str().unwrap();
    let missing = sidecars.join(format!("{last}.bin"));
    let missing_bytes = u128::from(fs::metadata(&missing).unwrap().len());
    let (_, _, allocation_unit) =
        crate::install_transaction::disk_space_with_unit(&sidecars).unwrap();
    fs::remove_file(missing).unwrap();
    assert_eq!(sidecar_hashes(&sidecars).len(), 3);
    let reserve = u128::from(elastos_common::FREE_SPACE_RESERVE_BYTES);
    // One missing file uses rounded data blocks, one metadata block and three
    // blocks for the directory, lock and temporary filename.
    let exact_fit = reserve + (missing_bytes.div_ceil(allocation_unit) + 4) * allocation_unit;
    {
        let _space =
            crate::protected_content_runtime::creator_recovery_space_for_test(root, exact_fit - 1);
        assert_kit_refused_by_both_routes(
            &app,
            root,
            &owner,
            &file,
            StatusCode::INSUFFICIENT_STORAGE,
            "not enough free space",
        )
        .await;
    }
    let _space = crate::protected_content_runtime::creator_recovery_space_for_test(root, exact_fit);
    restore_file(&app, root, &owner.system_token, &principal, file).await;
    assert!(sidecar_hashes(&sidecars) == complete);
}

#[test]
fn file_budget_counts_the_exact_download_encoding() {
    use crate::api::auth_gateway::{ensure_recovery_kit_file_fits, MAX_RECOVERY_KIT_FILE_BYTES};
    let mut value = json!({"fixture": ""});
    let overhead = serde_json::to_vec_pretty(&value).unwrap().len();
    let fill = "x".repeat(MAX_RECOVERY_KIT_FILE_BYTES - overhead);
    value["fixture"] = Value::String(fill);
    ensure_recovery_kit_file_fits(&value).expect("a file at the exact byte limit fits");
    if let Value::String(text) = &mut value["fixture"] {
        text.push('x');
    }
    assert!(ensure_recovery_kit_file_fits(&value).is_err());
}

#[tokio::test]
async fn request_budget_preserves_the_owners_account_and_recovery_records() {
    use crate::api::auth_gateway::MAX_RECOVERY_KIT_REQUEST_BYTES;
    let home = tempfile::tempdir().unwrap();
    let root = home.path();
    let owner = passkey_authority_with_name(root, Some("owner"));
    let principal =
        crate::auth::load_principal_for_proof_binding(root, &owner.proof_binding_id).unwrap();
    store_owner_passkey(root, &principal);
    let app = gateway_router(wallet_test_state(root).await);
    let bundle =
        json_ok(export_full_recovery_bundle_response(&app, root, &owner, &principal).await).await;
    let kit: RecoveryKitV1 = serde_json::from_value(bundle["data_kit"].clone()).unwrap();
    let entries = seed_creator_records(root, &kit, 1);
    let sidecars = root.join("protected-content/creator-recovery-wraps");
    let wraps_before = sidecar_hashes(&sidecars);
    let code =
        crate::auth::arm_owner_recovery(root, "http://localhost:61180", "localhost", 300).unwrap();
    let import = json!({
        "schema": "elastos.full-recovery-bundle.import.request/v1",
        "principal_id": principal.principal_id,
        "localhost_root": principal.localhost_root,
        "bundle": bundle,
    });
    let intent =
        crate::api::auth_gateway::full_recovery_bundle_import_intent(import.to_string().as_bytes());
    let approval = step_up_token_for_app_context(
        root,
        SYSTEM_CAPSULE_ID,
        &owner.system_token,
        "auth.full-recovery-bundle.import",
        &intent,
    );
    let before = serde_json::to_vec(&crate::auth::load_auth_state(root).unwrap()).unwrap();

    let system = test_browser_request("localhost:61180", "null")
        .uri("/api/auth/recovery/full-import")
        .header("x-elastos-home-token", owner.system_token)
        .header("x-elastos-step-up-token", approval);
    let signin = test_browser_request("localhost:61180", "http://localhost:61180")
        .uri("/api/auth/owner-recovery/complete")
        .header("x-elastos-owner-recovery", code.as_str())
        .extension(axum::extract::ConnectInfo(
            "127.0.0.1:1234".parse::<std::net::SocketAddr>().unwrap(),
        ));
    for request in [system, signin] {
        // The declared size is enough to refuse an upload before reading its body.
        let request = request
            .method("POST")
            .header(CONTENT_TYPE, "application/json")
            .header(
                axum::http::header::CONTENT_LENGTH,
                MAX_RECOVERY_KIT_REQUEST_BYTES + 1,
            )
            .body(Body::empty())
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert!(
            serde_json::to_vec(&crate::auth::load_auth_state(root).unwrap()).unwrap() == before
        );
        assert!(sidecar_hashes(&sidecars) == wraps_before);
    }

    let mut repeated = bundle;
    repeated["creator_recovery_wraps"] = json!([&entries[0], &entries[0]]);
    repeated["included"]["creator_recovery_wrap_count"] = json!(2);
    let (request, _) = owner_recovery_requests(
        &app,
        root,
        &json!({"bundle": repeated}),
        b"refused-owner-fixture",
    )
    .await;
    let before = crate::auth::load_auth_state(root).unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert!(!response.status().is_success());
    let after = crate::auth::load_auth_state(root).unwrap();
    assert!(
        serde_json::to_value(&before.principals).unwrap()
            == serde_json::to_value(&after.principals).unwrap()
    );
    assert!(before.principal_root_protections == after.principal_root_protections);
    assert!(
        serde_json::to_value(&before.sessions).unwrap()
            == serde_json::to_value(&after.sessions).unwrap()
    );
    assert!(sidecar_hashes(&sidecars) == wraps_before);
}
