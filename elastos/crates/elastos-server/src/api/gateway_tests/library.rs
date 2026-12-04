use super::*;

fn provider_body(value: serde_json::Value) -> Body {
    Body::from(serde_json::to_vec(&value).unwrap())
}

async fn set_mock_wallet_transaction_default(
    wallet_provider: &MockWalletProvider,
    principal_id: &str,
    chain_namespace: &str,
    account_id: &str,
    set_at: u64,
) {
    let mut defaults = wallet_provider.defaults.lock().await;
    defaults.push(json!({
        "schema": "elastos.wallet.default_account/v1",
        "principal_id": principal_id,
        "chain_namespace": chain_namespace,
        "intent": "transaction_intent",
        "account_id": account_id,
        "set_at": set_at,
    }));
}

fn protected_content_gateway_mock_test_guard() -> &'static tokio::sync::Mutex<()> {
    static GUARD: std::sync::OnceLock<tokio::sync::Mutex<()>> = std::sync::OnceLock::new();
    GUARD.get_or_init(|| tokio::sync::Mutex::new(()))
}

const ELACITY_PLAYER_CAPSULE_ID_FOR_TEST: &str = "elacity-player";
const ELACITY_READER_CAPSULE_ID_FOR_TEST: &str = "elacity-reader";
const RUNTIME_PORTABLE_LISTING_TEST_CID: &str =
    "bafybeibwzif2r5tn7z7cq4f5a2mmepmab4s4m5a2hqu5v4f4uzkd3t2u7m";

async fn post_library(
    app: axum::Router,
    token: &str,
    op: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let response = app
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri(format!("/api/provider/object/{op}"))
                .header("x-elastos-home-token", token)
                .header(CONTENT_TYPE, "application/json")
                .body(provider_body(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or_else(|err| {
            panic!(
                "invalid json response for {op} (status={status}): {err}; body={}",
                String::from_utf8_lossy(&bytes)
            )
        })
    };
    (status, payload)
}

fn make_box(box_type: &[u8; 4], content: &[u8]) -> Vec<u8> {
    let size = (8 + content.len()) as u32;
    let mut out = Vec::with_capacity(size as usize);
    out.extend_from_slice(&size.to_be_bytes());
    out.extend_from_slice(box_type);
    out.extend_from_slice(content);
    out
}

fn make_fullbox(box_type: &[u8; 4], flags: u32, payload: &[u8]) -> Vec<u8> {
    let mut content = vec![0u8];
    content.extend_from_slice(&flags.to_be_bytes()[1..]);
    content.extend_from_slice(payload);
    make_box(box_type, &content)
}

fn make_clear_track(track_id: u32, handler_type: &[u8; 4]) -> Vec<u8> {
    let mut tkhd_payload = vec![0u8; 12];
    tkhd_payload[8..12].copy_from_slice(&track_id.to_be_bytes());
    let tkhd = make_fullbox(b"tkhd", 0, &tkhd_payload);
    let mut hdlr_payload = vec![0u8; 4];
    hdlr_payload.extend_from_slice(handler_type);
    let hdlr = make_fullbox(b"hdlr", 0, &hdlr_payload);
    let (entry_type, fixed) = match handler_type {
        b"vide" => (b"avc1", 78usize),
        b"soun" => (b"mp4a", 28usize),
        _ => panic!("unsupported handler"),
    };
    let entry = make_box(entry_type, &vec![0u8; fixed]);
    let mut stsd_payload = vec![0u8; 4];
    stsd_payload.extend_from_slice(&1u32.to_be_bytes());
    stsd_payload.extend_from_slice(&entry);
    let stsd = make_box(b"stsd", &stsd_payload);
    let stbl = make_box(b"stbl", &stsd);
    let minf = make_box(b"minf", &stbl);
    let mut mdia_content = Vec::new();
    mdia_content.extend_from_slice(&hdlr);
    mdia_content.extend_from_slice(&minf);
    let mdia = make_box(b"mdia", &mdia_content);
    let mut trak_content = Vec::new();
    trak_content.extend_from_slice(&tkhd);
    trak_content.extend_from_slice(&mdia);
    make_box(b"trak", &trak_content)
}

fn make_clear_segment(track_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut tfhd_payload = Vec::new();
    tfhd_payload.extend_from_slice(&track_id.to_be_bytes());
    tfhd_payload.extend_from_slice(&1u32.to_be_bytes());
    tfhd_payload.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    tfhd_payload.extend_from_slice(&0u32.to_be_bytes());
    let tfhd = make_fullbox(b"tfhd", 0x020038, &tfhd_payload);
    let tfdt = make_fullbox(b"tfdt", 0, &1u32.to_be_bytes());
    let mut trun_payload = Vec::new();
    trun_payload.extend_from_slice(&1u32.to_be_bytes());
    trun_payload.extend_from_slice(&0i32.to_be_bytes());
    trun_payload.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    let trun = make_fullbox(b"trun", 0x000201, &trun_payload);
    let mut traf_content = Vec::new();
    traf_content.extend_from_slice(&tfhd);
    traf_content.extend_from_slice(&tfdt);
    traf_content.extend_from_slice(&trun);
    let traf = make_box(b"traf", &traf_content);
    let mfhd = make_fullbox(b"mfhd", 0, &1u32.to_be_bytes());
    let mut moof_content = Vec::new();
    moof_content.extend_from_slice(&mfhd);
    moof_content.extend_from_slice(&traf);
    let mut moof = make_box(b"moof", &moof_content);
    let data_offset = (moof.len() + 8) as i32;
    let trun_offset = moof
        .windows(4)
        .position(|window| window == b"trun")
        .expect("trun box present")
        - 4;
    let trun_data_offset_at = trun_offset + 16;
    moof[trun_data_offset_at..trun_data_offset_at + 4].copy_from_slice(&data_offset.to_be_bytes());
    let mdat = make_box(b"mdat", payload);
    let mut out = moof;
    out.extend_from_slice(&mdat);
    out
}

fn clear_runtime_custody_media(seed: u8) -> (Vec<u8>, Vec<Vec<u8>>) {
    let ftyp = make_box(b"ftyp", b"isom\0\0\0\0isomiso6");
    let trak_video = make_clear_track(1, b"vide");
    let trak_audio = make_clear_track(2, b"soun");
    let trex_video = make_fullbox(
        b"trex",
        0,
        &[0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    );
    let trex_audio = make_fullbox(
        b"trex",
        0,
        &[0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
    );
    let mut mvex_content = Vec::new();
    mvex_content.extend_from_slice(&trex_video);
    mvex_content.extend_from_slice(&trex_audio);
    let mvex = make_box(b"mvex", &mvex_content);
    let mvhd = make_box(b"mvhd", &[0u8; 4]);
    let mut moov_content = Vec::new();
    moov_content.extend_from_slice(&mvhd);
    moov_content.extend_from_slice(&trak_video);
    moov_content.extend_from_slice(&trak_audio);
    moov_content.extend_from_slice(&mvex);
    let moov = make_box(b"moov", &moov_content);
    let clear_segments = [0usize, 1]
        .into_iter()
        .map(|index| {
            let track_id = if index % 2 == 0 { 1 } else { 2 };
            let payload = vec![
                seed,
                track_id as u8,
                (index & 0xff) as u8,
                ((index >> 8) & 0xff) as u8,
                b's',
                b'e',
                b'g',
                b'x',
            ];
            make_clear_segment(track_id, &payload)
        })
        .collect();
    ([ftyp, moov].concat(), clear_segments)
}

fn library_object_path(data_dir: &std::path::Path, uri: &str) -> std::path::PathBuf {
    elastos_common::localhost::rooted_localhost_fs_path(data_dir, uri).unwrap()
}

fn library_publish_records_dir(
    data_dir: &std::path::Path,
    principal_id: &str,
) -> std::path::PathBuf {
    let root = crate::auth::principal_localhost_root(principal_id);
    library_object_path(
        data_dir,
        &format!("{root}/.AppData/LocalHost/.Runtime/Library/Published"),
    )
}

fn assert_no_publish_records(data_dir: &std::path::Path, principal_id: &str) {
    let records_dir = library_publish_records_dir(data_dir, principal_id);
    if records_dir.exists() {
        assert!(std::fs::read_dir(records_dir).unwrap().next().is_none());
    }
}

/// The seeded mints below are v1 records: a seeded record needs no protect run,
/// and v1 stays readable. They declare what the v1 test media always did.
const SEEDED_V1_MIME_TYPE: &str = "video/mp4";
const SEEDED_V1_CODECS: &str = "avc1.64001f,mp4a.40.2";

fn runtime_custody_creator_test_input(
    principal_id: &str,
    object_uri: &str,
    seed: u8,
    wallet_account_id: &str,
) -> crate::protected_content_runtime::RuntimeCustodyLibraryPublishInput {
    let wallet_account_address = wallet_account_id
        .rsplit(':')
        .next()
        .filter(|value| value.starts_with("0x") && value.len() == 42)
        .unwrap_or("0x1111111111111111111111111111111111111111")
        .to_string();
    crate::protected_content_runtime::RuntimeCustodyLibraryPublishInput {
        // Every mint names the channel it publishes into.
        channel: "0x0000000000000000000000000000000000000022".to_string(),
        pay_token: String::new(),
        listing: None,
        object_uri: object_uri.to_string(),
        principal_id: principal_id.to_string(),
        wallet_account_id: wallet_account_id.to_string(),
        wallet_account_address,
        creator_mint_source_digest: runtime_custody_creator_source_digest(),
        copies: "0x2".to_string(),
        price: MOCK_PROTECTED_CONTENT_LISTING_AMOUNT.to_string(),
        media: crate::protected_content_runtime::tests::declared_prepared_media_for_test(seed),
        source_storage: "protected_principal_root".to_string(),
        pool_did: None,
    }
}

fn runtime_custody_creator_source_digest() -> elastos_protected_content_contracts::Digest32 {
    let mut hasher = sha2::Sha256::new();
    // The deployment, and only the deployment. The channel and the pay token
    // used to be hashed in here, back when a Home had exactly one of each;
    // they are the creator's choice now and are pinned in the mint's own
    // recorded terms instead.
    hasher.update(b"elastos.runtime-custody.creator-mint-source/v2");
    for field in [
        "base-mainnet",
        "eip155:8453",
        "elacity_mint_v1",
        "mint(string,uint16,bytes,bytes)",
    ] {
        hasher.update((field.len() as u32).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    elastos_protected_content_contracts::Digest32::new(hasher.finalize().into())
}

/// Everything a mint record needs before its custody fan-out: the composition,
/// the draft, and the intent recorded against it.
///
/// Extracted so a seeder can stop at the fan-out and take a different ending.
/// The two seeders must share this part or they stop testing the same mint.
struct SeededRuntimeCustodyMintDraft {
    journal: elastos_protected_content_runtime::RuntimeMintJournal,
    draft: elastos_protected_content_runtime::RuntimeMintDraft,
    node_bindings: Vec<elastos_protected_content_runtime::RuntimeMintNodeBinding>,
    request_id: elastos_protected_content_contracts::Digest32,
    protected_init_segment: Vec<u8>,
    protected_segments: Vec<Vec<u8>>,
}

fn seed_runtime_custody_mint_draft(
    data_dir: &std::path::Path,
    input: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishInput,
) -> SeededRuntimeCustodyMintDraft {
    let protected_content_root = data_dir.join("protected-content");
    std::fs::create_dir_all(&protected_content_root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            &protected_content_root,
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    let journal = crate::protected_content_runtime::runtime_mint_journal(data_dir);
    let (protected_init_segment, protected_segments) =
        crate::protected_content_runtime::tests::media_components(0x41);
    let (node_bindings, pool_identity, epoch_identity, committee_identity) =
        crate::protected_content_runtime::tests::library_publish_test_mint_composition(data_dir);
    // One per object: a mint record is found for its intent by this id and
    // the custody selection, and the selection repeats within a second, so a
    // journal holding several seeded mints needs each to carry its own.
    let mut content_access_id = [0x51; 16];
    content_access_id.copy_from_slice(
        &<sha2::Sha256 as sha2::Digest>::digest(input.object_uri.as_bytes())[..16],
    );
    let content_access_id =
        elastos_protected_content_contracts::ContentAccessIdV1::new(content_access_id).unwrap();
    let media_identity =
        elastos_protected_content_provider_contracts::CencFmp4MediaIdentityV1::new_from_bytes(
            &protected_init_segment,
            &protected_segments,
            SEEDED_V1_MIME_TYPE,
            SEEDED_V1_CODECS,
        )
        .unwrap();
    let threshold = elastos_protected_content_contracts::ThresholdV1::new(2, 3).unwrap();
    let node_set = elastos_protected_content_contracts::NodeSetV1::new(
        threshold,
        node_bindings
            .iter()
            .map(|node| node.node_public_key())
            .collect(),
    )
    .unwrap();
    let key_envelope = elastos_protected_content_contracts::KeyEnvelopeIdentityV1::new(
        media_identity.encrypted_content().clone(),
        elastos_protected_content_contracts::Digest32::new([0x52; 32]),
        256,
        node_set.node_set_id().unwrap(),
        threshold,
        pool_identity,
        epoch_identity,
        committee_identity,
    )
    .unwrap();
    let policy = mock_chain_rights_policy(
        media_identity.encrypted_content().clone(),
        content_access_id,
        elastos_protected_content_contracts::RightsActionV1::View,
    )
    .policy_identity()
    .unwrap();
    let draft = elastos_protected_content_runtime::RuntimeMintDraft::new(
        &protected_init_segment,
        &protected_segments,
        SEEDED_V1_MIME_TYPE.to_string(),
        SEEDED_V1_CODECS.to_string(),
        content_access_id,
        key_envelope,
        policy,
        elastos_protected_content_contracts::Digest32::new([0x61; 32]),
        threshold,
        node_bindings.clone(),
    )
    .unwrap();
    journal.persist_bound(&draft).unwrap();
    let request_id = elastos_protected_content_runtime::RuntimeMintIntent::request_id_for_source(
        &input.principal_id,
        &input.object_uri,
        &input.source_storage,
    )
    .unwrap();
    let (seeded_clear_init_segment, seeded_clear_segments) = clear_runtime_custody_media(0x41);
    let intent = elastos_protected_content_runtime::RuntimeMintIntent::new(
        input.principal_id.clone(),
        &input.object_uri,
        &input.source_storage,
        input.wallet_account_id.clone(),
        input.wallet_account_address.clone(),
        input.creator_mint_source_digest,
        SEEDED_V1_MIME_TYPE.to_string(),
        SEEDED_V1_CODECS.to_string(),
        &seeded_clear_init_segment,
        &seeded_clear_segments,
        draft.content_access_id(),
        draft.pool(),
        draft.epoch(),
        draft.committee(),
        node_bindings.clone(),
    )
    .unwrap();
    journal.persist_intent(&intent).unwrap();
    journal
        .mark_intent_protect_effect_started(request_id)
        .unwrap();
    journal
        .mark_intent_protect_closed_before_draft(request_id)
        .unwrap();
    SeededRuntimeCustodyMintDraft {
        journal,
        draft,
        node_bindings,
        request_id,
        protected_init_segment,
        protected_segments,
    }
}

/// A mint that took a receipt from one node and then aborted, the shape the
/// owner's own failed mints left on disk.
///
/// Returns the mint id. The record is terminal: the journal refuses every
/// further custody transition against it.
fn seed_aborted_runtime_custody_mint(
    data_dir: &std::path::Path,
    input: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishInput,
) -> elastos_protected_content_contracts::Digest32 {
    let SeededRuntimeCustodyMintDraft {
        journal,
        draft,
        node_bindings,
        ..
    } = seed_runtime_custody_mint_draft(data_dir, input);
    let first = &node_bindings[0];
    journal
        .mark_node_effect_started(draft.mint_id(), first.node_public_key())
        .unwrap();
    journal
        .mark_node_receipt(
            draft.mint_id(),
            elastos_protected_content_runtime::RuntimeMintNodeReceipt::new(
                first.node_public_key(),
                elastos_protected_content_contracts::RuntimeCustodyProvisioningIdV1::new(
                    elastos_protected_content_contracts::Digest32::new([0x71; 32]),
                )
                .unwrap(),
                elastos_protected_content_contracts::CustodyNodeProvisioningRecordIdentityV1::new(
                    elastos_protected_content_contracts::Digest32::new([0x81; 32]),
                    128,
                )
                .unwrap(),
                first.owner_state_root(),
            )
            .unwrap(),
        )
        .unwrap();
    journal
        .mark_node_effect_started(draft.mint_id(), node_bindings[1].node_public_key())
        .unwrap();
    journal
        .mark_aborted_partial_provision(draft.mint_id())
        .unwrap();
    draft.mint_id()
}

/// A mint whose escrow settled on every node and whose ciphertext never
/// reached verified availability: the shape a failed "Publish to storage"
/// leaves behind.
fn seed_provisioned_runtime_custody_mint(
    data_dir: &std::path::Path,
    input: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishInput,
) -> SeededRuntimeCustodyMintDraft {
    let seeded = seed_runtime_custody_mint_draft(data_dir, input);
    let SeededRuntimeCustodyMintDraft {
        journal,
        draft,
        node_bindings,
        ..
    } = &seeded;
    for (index, node) in node_bindings.iter().enumerate() {
        journal
            .mark_node_effect_started(draft.mint_id(), node.node_public_key())
            .unwrap();
        journal
            .mark_node_receipt(
                draft.mint_id(),
                elastos_protected_content_runtime::RuntimeMintNodeReceipt::new(
                    node.node_public_key(),
                    elastos_protected_content_contracts::RuntimeCustodyProvisioningIdV1::new(
                        elastos_protected_content_contracts::Digest32::new([0x71 + index as u8; 32]),
                    )
                    .unwrap(),
                    elastos_protected_content_contracts::CustodyNodeProvisioningRecordIdentityV1::new(
                        elastos_protected_content_contracts::Digest32::new([0x81 + index as u8; 32]),
                        128 + index as u32,
                    )
                    .unwrap(),
                    node.owner_state_root(),
                )
                .unwrap(),
            )
            .unwrap();
    }
    journal.mark_custody_provisioned(draft.mint_id()).unwrap();
    seeded
}

fn seed_completed_runtime_custody_mint(
    data_dir: &std::path::Path,
    input: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishInput,
) -> crate::protected_content_runtime::RuntimeCustodyLibraryPublishFacts {
    let SeededRuntimeCustodyMintDraft {
        journal,
        draft,
        request_id,
        protected_init_segment,
        protected_segments,
        ..
    } = seed_provisioned_runtime_custody_mint(data_dir, input);
    let content_id =
        crate::protected_content_runtime::runtime_protected_content_id(draft.encrypted_content())
            .unwrap();
    let publisher_profile_did = crate::collaboration_profile_authority::load_profile_authority(
        data_dir,
        &input.principal_id,
        &crate::auth::principal_localhost_root(&input.principal_id),
    )
    .unwrap()
    .unwrap()
    .document()
    .profile_did
    .clone();
    let requirement =
        elastos_protected_content_runtime::RuntimeContentAvailabilityRequirement::new(
            mock_protected_content_provider_signer_did(),
            content_id.clone(),
            publisher_profile_did.clone(),
            "protected-content-replication/v1",
            3,
            600,
            60,
        )
        .unwrap();
    let evidence = elastos_protected_content_runtime::RuntimeVerifiedContentAvailability::new(
        TEST_CIDV1,
        content_id.clone(),
        publisher_profile_did.clone(),
        &requirement,
        3,
        crate::auth::now_ts(),
        elastos_protected_content_contracts::Digest32::new([0xa1; 32]),
        draft.encrypted_content().clone(),
        elastos_protected_content_runtime::RuntimeVerifiedContentIdentityRootV1::for_media(
            draft.media_identity().unwrap(),
        ),
    )
    .unwrap();
    journal
        .mark_content_available(draft.mint_id(), &requirement, evidence.clone())
        .unwrap();
    seed_mock_published_protected_content(
        &content_id,
        &publisher_profile_did,
        draft.media_identity().unwrap(),
        &protected_init_segment,
        &protected_segments,
        evidence.checked_at(),
    );
    journal
        .mark_intent_completed(request_id, draft.mint_id())
        .unwrap();
    crate::protected_content_runtime::RuntimeCustodyLibraryPublishFacts {
        content_cid: TEST_CIDV1.to_string(),
        mint_id: draft.mint_id(),
        content_id,
        display_name: "protected-tail.mp4".to_string(),
        availability: json!({
            "status": "local_pinned",
            "provider": "mock-content-provider",
            "replicas": 3
        }),
        receipt: json!({
            "schema": "elastos.content.availability.receipt/v1",
            "cid": TEST_CIDV1
        }),
        content_security: json!({
            "mode": "runtime_custody",
            // Every mint names the channel it publishes into.
            "channel": "0x0000000000000000000000000000000000000022",
            "access": "buyer_purchase_required"
        }),
        listing_uri: None,
        capsule_uri: None,
    }
}

fn seed_runtime_custody_creator_listing_for_buy(
    data_dir: &std::path::Path,
    publisher_principal_id: &str,
    facts: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishFacts,
    seller_address: &str,
    native_purchase: bool,
) -> crate::protected_content_runtime::RuntimeCustodyListingRecord {
    let mint = crate::protected_content_runtime::runtime_mint_journal(data_dir)
        .load(facts.mint_id)
        .unwrap();
    let metadata_cid = TEST_CIDV0;
    let token_uri = format!("ipfs://{metadata_cid}/metadata.json");
    let pay_token = if native_purchase {
        "0x0000000000000000000000000000000000000000".to_string()
    } else {
        MOCK_PROTECTED_CONTENT_PAY_TOKEN.to_ascii_lowercase()
    };
    let terminal = elastos_protected_content_runtime::RuntimeMintCreatorTerminalEvidence::new(
        metadata_cid,
        &token_uri,
        seller_address.to_ascii_lowercase(),
        "eip155:8453",
        "base-mainnet",
        MOCK_PROTECTED_CONTENT_AUTHORITY_GATEWAY.to_ascii_lowercase(),
        MOCK_PROTECTED_CONTENT_TOKEN_ID,
        MOCK_PROTECTED_CONTENT_OPERATIVE.to_ascii_lowercase(),
        if native_purchase { "0x1" } else { "0x2" },
        MOCK_PROTECTED_CONTENT_LISTING_PRICE,
        pay_token,
        (!native_purchase).then_some(MOCK_PROTECTED_CONTENT_PAYMENT_PROCESSOR.to_ascii_lowercase()),
        format!("0x{}", hex::encode([0xc1; 32])),
        crate::auth::now_ts(),
    )
    .unwrap();
    let package = crate::protected_content_runtime::runtime_custody_creator_listing_package(
        data_dir,
        &mint,
        facts,
        publisher_principal_id,
        &terminal,
        None,
    )
    .unwrap();
    crate::protected_content_runtime::persist_runtime_custody_creator_listing(
        data_dir,
        &mint,
        package,
        publisher_principal_id,
        format!("elastos://{RUNTIME_PORTABLE_LISTING_TEST_CID}"),
    )
    .unwrap();
    crate::protected_content_runtime::load_runtime_custody_listing(data_dir, facts.mint_id)
        .unwrap()
        .unwrap()
}

fn runtime_custody_owned_copy_path_for_test(
    data_dir: &std::path::Path,
    principal_id: &str,
    mint_id: elastos_protected_content_contracts::Digest32,
) -> std::path::PathBuf {
    let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
    <sha2::Sha256 as sha2::Digest>::update(&mut hasher, principal_id.as_bytes());
    data_dir
        .join("protected-content/runtime-purchases")
        .join(hex::encode(<sha2::Sha256 as sha2::Digest>::finalize(
            hasher,
        )))
        .join(format!("{}.json", hex::encode(mint_id.as_bytes())))
}

fn runtime_custody_listing_path_for_test(
    data_dir: &std::path::Path,
    mint_id: elastos_protected_content_contracts::Digest32,
) -> std::path::PathBuf {
    data_dir
        .join("protected-content/runtime-listings")
        .join(format!("{}.json", hex::encode(mint_id.as_bytes())))
}

fn runtime_custody_viewer_record_path_for_test(
    data_dir: &std::path::Path,
    principal_id: &str,
    mint_id: elastos_protected_content_contracts::Digest32,
) -> std::path::PathBuf {
    data_dir
        .join("protected-content/runtime-open")
        .join(hex::encode(mint_id.as_bytes()))
        .join("viewers")
        .join(format!(
            "{}.json",
            hex::encode(sha2::Sha256::digest(principal_id.as_bytes()))
        ))
}

async fn write_library_bytes(app: &axum::Router, token: &str, uri: &str, bytes: &[u8]) {
    let (status, payload) = post_library(
        app.clone(),
        token,
        "write",
        json!({
            "uri": uri,
            "data": base64::engine::general_purpose::STANDARD.encode(bytes),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "uri={uri} payload={payload}");
    assert_eq!(payload["status"], "ok", "uri={uri} payload={payload}");
}

async fn create_runtime_custody_publish_directory(
    data_dir: &std::path::Path,
    app: &axum::Router,
    token: &str,
    directory_uri: &str,
    seed: u8,
) -> (Vec<u8>, Vec<Vec<u8>>) {
    let directory_path = library_object_path(data_dir, directory_uri);
    std::fs::create_dir_all(directory_path.join("segments")).unwrap();
    let (init, segments) = clear_runtime_custody_media(seed);
    write_library_bytes(app, token, &format!("{directory_uri}/init.mp4"), &init).await;
    for (index, segment) in segments.iter().enumerate() {
        write_library_bytes(
            app,
            token,
            &format!("{directory_uri}/segments/{index:08}.m4s"),
            segment,
        )
        .await;
    }
    (init, segments)
}

/// Reads every part of an open v2 viewer in the order `read_viewer` walks
/// (every init, then each segment index across the renditions) and requires
/// each to decrypt to the clear part the media provider prepared. `extra` is
/// merged into every request, so a caller can send fields that must be ignored.
async fn assert_runtime_custody_dash_media_reads(
    app: &axum::Router,
    token: &str,
    mint_id_hex: &str,
    viewer_handle: &str,
    extra: serde_json::Value,
) {
    for (rendition, segment, expected) in
        crate::protected_content_runtime::tests::runtime_custody_gateway_media_parts_for_test()
    {
        let mut body = json!({
            "mint_id": mint_id_hex,
            "viewer_session_handle": viewer_handle,
        });
        if let Some(extra) = extra.as_object() {
            body.as_object_mut().unwrap().extend(extra.clone());
        }
        if let Some(index) = segment {
            body["segment_index"] = json!(index);
        }
        let (status, payload) = post_library(app.clone(), token, "read_viewer", body).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            payload["status"], "ok",
            "rendition {rendition} segment {segment:?}: {payload}"
        );
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(payload["data"]["data"].as_str().unwrap())
                .unwrap(),
            expected,
            "rendition {rendition} segment {segment:?}"
        );
    }
}

fn enable_protected_content(data_dir: &std::path::Path) {
    std::fs::write(data_dir.join("config.toml"), "protected_content = true\n").unwrap();
}

async fn publish_runtime_custody(
    app: &axum::Router,
    token: &str,
    uri: &str,
) -> (StatusCode, serde_json::Value) {
    post_library(
        app.clone(),
        token,
        "publish",
        json!({
            "uri": uri,
            "protection": {
                "mode": "runtime_custody",
                // Every mint names the channel it publishes into.
                "channel": "0x0000000000000000000000000000000000000022",
                "copies": "0x1",
                "price": "1"
            }
        }),
    )
    .await
}

#[allow(
    clippy::too_many_arguments,
    reason = "test helper binds every fixture fact explicitly"
)]
async fn assert_rejected_runtime_custody_protection_field(
    data_dir: &std::path::Path,
    app: &axum::Router,
    token: &str,
    principal_id: &str,
    uri: &str,
    field: &str,
    value: &str,
    expected_message: &str,
) {
    let mut protection = serde_json::Map::new();
    protection.insert(
        "mode".into(),
        serde_json::Value::String("runtime_custody".into()),
    );
    protection.insert("copies".into(), serde_json::Value::String("0x1".into()));
    protection.insert(
        "price".into(),
        serde_json::Value::String("0xde0b6b3a7640000".into()),
    );
    protection.insert(field.into(), serde_json::Value::String(value.to_string()));
    let (publish_status, publish) = post_library(
        app.clone(),
        token,
        "publish",
        json!({
            "uri": uri,
            "protection": serde_json::Value::Object(protection),
        }),
    )
    .await;
    assert_eq!(publish_status, StatusCode::OK);
    assert_eq!(publish["status"], "error");
    let message = publish["message"].as_str().unwrap();
    assert!(
        message.contains(expected_message),
        "expected `{expected_message}` in `{message}`"
    );
    assert!(!message.contains(uri));
    assert!(!message.contains(&data_dir.display().to_string()));
    assert_no_publish_records(data_dir, principal_id);
}

async fn assert_runtime_custody_publish_error(
    data_dir: &std::path::Path,
    app: &axum::Router,
    token: &str,
    principal_id: &str,
    uri: &str,
    expected_message: &str,
) -> serde_json::Value {
    let (status, payload) = publish_runtime_custody(app, token, uri).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(payload["status"], "error");
    let message = payload["message"].as_str().unwrap();
    assert_eq!(message, expected_message);
    let payload_text = payload.to_string();
    assert!(!payload_text.contains(uri));
    assert!(!payload_text.contains(&data_dir.display().to_string()));
    assert!(!payload_text.contains("segx"));
    assert_no_publish_records(data_dir, principal_id);
    payload
}

async fn put_library_upload(
    app: axum::Router,
    token: &str,
    uri: &str,
    body: &'static [u8],
) -> (StatusCode, HeaderMap, serde_json::Value) {
    let encoded_uri = uri.replace(':', "%3A").replace('/', "%2F");
    let response = app
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("PUT")
                .uri(format!("/api/provider/object/upload?uri={encoded_uri}"))
                .header("x-elastos-home-token", token)
                .header(CONTENT_TYPE, "text/plain")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, headers, payload)
}

async fn post_library_upload_start(
    app: axum::Router,
    token: &str,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let response = app
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/provider/object/upload/start")
                .header("x-elastos-home-token", token)
                .header(CONTENT_TYPE, "application/json")
                .body(provider_body(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, payload)
}

async fn put_library_upload_chunk(
    app: axum::Router,
    token: &str,
    upload_id: &str,
    offset: u64,
    body: &'static [u8],
) -> (StatusCode, serde_json::Value) {
    let response = app
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("PUT")
                .uri(format!("/api/provider/object/upload/{upload_id}/chunk"))
                .header("x-elastos-home-token", token)
                .header("x-elastos-upload-offset", offset.to_string())
                .header(CONTENT_TYPE, "text/plain")
                .body(Body::from(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, payload)
}

async fn post_library_upload_finish(
    app: axum::Router,
    token: &str,
    upload_id: &str,
) -> (StatusCode, HeaderMap, serde_json::Value) {
    let response = app
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri(format!("/api/provider/object/upload/{upload_id}/finish"))
                .header("x-elastos-home-token", token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    let payload = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap()
    };
    (status, headers, payload)
}

async fn get_library_download(
    app: axum::Router,
    token: &str,
    uri: &str,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    get_library_download_with_range(app, token, uri, None).await
}

async fn get_library_download_with_range(
    app: axum::Router,
    token: &str,
    uri: &str,
    range: Option<&str>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let encoded_uri = uri.replace(':', "%3A").replace('/', "%2F");
    let mut request = test_browser_request("localhost:61180", "null")
        .method("GET")
        .uri(format!(
            "/api/provider/object/download/raw?uri={encoded_uri}"
        ))
        .header("x-elastos-home-token", token);
    if let Some(range) = range {
        request = request.header(axum::http::header::RANGE, range);
    }
    let response = app
        .oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, headers, bytes)
}

async fn get_library_download_many(
    app: axum::Router,
    token: &str,
    uris: &[String],
) -> (StatusCode, HeaderMap, Vec<u8>) {
    get_library_download_many_with_archive(app, token, uris, None).await
}

async fn get_library_download_many_with_archive(
    app: axum::Router,
    token: &str,
    uris: &[String],
    archive: Option<&str>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut query_parts = uris
        .iter()
        .map(|uri| {
            let encoded_uri = uri.replace(':', "%3A").replace('/', "%2F");
            format!("uri={encoded_uri}")
        })
        .collect::<Vec<_>>();
    if let Some(archive) = archive {
        query_parts.push(format!("archive={archive}"));
    }
    let query = query_parts.join("&");
    let response = app
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("GET")
                .uri(format!("/api/provider/object/download/raw?{query}"))
                .header("x-elastos-home-token", token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap()
        .to_vec();
    (status, headers, bytes)
}

fn transfer_receipt(headers: &HeaderMap) -> serde_json::Value {
    serde_json::from_str(
        headers
            .get("x-elastos-transfer-receipt")
            .and_then(|value| value.to_str().ok())
            .unwrap(),
    )
    .unwrap()
}

fn zip_text_files(bytes: &[u8]) -> std::collections::BTreeMap<String, String> {
    use std::io::Read as _;

    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
    let mut files = std::collections::BTreeMap::new();
    for index in 0..archive.len() {
        let mut entry = archive.by_index(index).unwrap();
        if entry.is_dir() {
            continue;
        }
        let name = entry.name().unwrap().into_owned();
        let mut body = String::new();
        entry.read_to_string(&mut body).unwrap();
        files.insert(name, body);
    }
    files
}

#[tokio::test]
async fn test_library_provider_requires_library_token() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);

    let denied = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/provider/object/roots")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    let documents_token = issue_home_launch_token(dir.path(), DOCUMENTS_CAPSULE_ID).unwrap();
    let rejected = app
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/provider/object/roots")
                .header("x-elastos-home-token", documents_token)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_library_download_route_requires_library_token_and_streams_download_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let documents_token = app_token_for_authority(dir.path(), DOCUMENTS_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Documents/raw-download.txt");
    let encoded_uri = uri.replace(':', "%3A").replace('/', "%2F");

    let (write_status, write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": uri,
            "mime": "text/plain",
            "data": base64::engine::general_purpose::STANDARD.encode(b"raw download body"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    assert_eq!(write["status"], "ok");

    let denied = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("GET")
                .uri(format!(
                    "/api/provider/object/download/raw?uri={encoded_uri}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    let (rejected_status, _headers, _bytes) =
        get_library_download(app.clone(), &documents_token, &uri).await;
    assert_eq!(rejected_status, StatusCode::FORBIDDEN);

    let (download_status, headers, bytes) = get_library_download(app.clone(), &token, &uri).await;
    assert_eq!(download_status, StatusCode::OK);
    assert_eq!(bytes, b"raw download body");
    assert_eq!(
        headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/plain"),
    );
    assert_eq!(
        headers
            .get(axum::http::header::CONTENT_DISPOSITION)
            .and_then(|value| value.to_str().ok()),
        Some("attachment; filename=\"raw-download.txt\""),
    );
    assert_eq!(
        headers
            .get(axum::http::header::ACCEPT_RANGES)
            .and_then(|value| value.to_str().ok()),
        Some("bytes"),
    );
    assert!(headers
        .get("x-elastos-request-id")
        .and_then(|value| value.to_str().ok())
        .unwrap()
        .starts_with("object:download:"));
    let receipt = transfer_receipt(&headers);
    assert_eq!(receipt["schema"], "elastos.object.transfer.receipt/v1");
    assert_eq!(receipt["op"], "download");
    assert_eq!(receipt["status"], "completed");
    assert_eq!(receipt["bytes"], 17);
    assert_eq!(receipt["total_bytes"], 17);
    assert_eq!(receipt["transport"], "http-body-stream");
    assert_eq!(
        receipt["stream"]["schema"],
        "elastos.object.download-stream/v1"
    );
    assert_eq!(receipt["stream"]["mode"], "response_body_chunks");
    assert_eq!(receipt["stream"]["backpressure"], "http_body_poll");
    assert_eq!(receipt["stream"]["cancel"], "drop_body");

    let (range_status, range_headers, range_bytes) =
        get_library_download_with_range(app, &token, &uri, Some("bytes=4-11")).await;
    assert_eq!(range_status, StatusCode::PARTIAL_CONTENT);
    assert_eq!(range_bytes, b"download");
    assert_eq!(
        range_headers
            .get(axum::http::header::CONTENT_RANGE)
            .and_then(|value| value.to_str().ok()),
        Some("bytes 4-11/17"),
    );
    assert_eq!(
        range_headers
            .get(axum::http::header::ACCEPT_RANGES)
            .and_then(|value| value.to_str().ok()),
        Some("bytes"),
    );
    let range_receipt = transfer_receipt(&range_headers);
    assert_eq!(
        range_receipt["schema"],
        "elastos.object.transfer.receipt/v1"
    );
    assert_eq!(range_receipt["op"], "download");
    assert_eq!(range_receipt["status"], "completed");
    assert_eq!(range_receipt["bytes"], 8);
    assert_eq!(range_receipt["total_bytes"], 17);
    assert_eq!(range_receipt["range"]["start"], 4);
    assert_eq!(range_receipt["range"]["end"], 11);
    assert_eq!(range_receipt["transport"], "http-body-stream");
    assert_eq!(range_receipt["stream"]["mode"], "response_body_chunks");
}

#[tokio::test]
async fn test_library_upload_route_requires_library_token_and_writes_raw_body() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let documents_token = app_token_for_authority(dir.path(), DOCUMENTS_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Documents/raw-upload.txt");
    let encoded_uri = uri.replace(':', "%3A").replace('/', "%2F");

    let denied = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("PUT")
                .uri(format!("/api/provider/object/upload?uri={encoded_uri}"))
                .header(CONTENT_TYPE, "text/plain")
                .body(Body::from("no token"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);

    let rejected = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("PUT")
                .uri(format!("/api/provider/object/upload?uri={encoded_uri}"))
                .header("x-elastos-home-token", documents_token)
                .header(CONTENT_TYPE, "text/plain")
                .body(Body::from("wrong app"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::FORBIDDEN);

    let (upload_status, upload_headers, upload) =
        put_library_upload(app.clone(), &token, &uri, b"raw upload body").await;
    assert_eq!(upload_status, StatusCode::OK);
    assert_eq!(upload["status"], "ok");
    assert_eq!(upload["data"]["transport"], "raw-body");
    assert_eq!(upload["data"]["object"]["uri"], uri);
    assert!(upload["data"]["object"]["content_cid"]
        .as_str()
        .unwrap()
        .starts_with("bafkrei"));
    assert_eq!(upload["data"]["object"].get("published_cid"), None);
    assert_eq!(upload["data"]["object"]["published"], false);
    assert!(upload["data"]["request_id"]
        .as_str()
        .unwrap()
        .starts_with("object:upload:"));
    assert_eq!(
        upload["data"]["receipt"]["schema"],
        "elastos.object.transfer.receipt/v1"
    );
    assert_eq!(upload["data"].get("provider_receipt"), None);
    assert_eq!(upload["data"]["receipt"]["op"], "upload");
    assert_eq!(upload["data"]["receipt"]["status"], "completed");
    assert_eq!(upload["data"]["receipt"]["bytes"], 15);
    assert_eq!(upload["data"]["receipt"]["total_bytes"], 15);
    assert_eq!(
        upload_headers
            .get("x-elastos-request-id")
            .and_then(|value| value.to_str().ok()),
        upload["data"]["request_id"].as_str()
    );
    assert_eq!(
        transfer_receipt(&upload_headers)["schema"],
        "elastos.object.transfer.receipt/v1"
    );

    let (read_status, read) = post_library(
        app.clone(),
        &token,
        "read",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(read_status, StatusCode::OK);
    let data = read["data"]["data"].as_str().unwrap();
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(data)
            .unwrap(),
        b"raw upload body"
    );
}

#[tokio::test]
async fn test_library_chunked_upload_session_writes_object_and_emits_receipt() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Documents/chunked-upload.txt");
    let body = b"chunked upload body";

    let (start_status, start) = post_library_upload_start(
        app.clone(),
        &token,
        json!({
            "uri": uri,
            "mime": "text/plain",
            "size_bytes": body.len(),
        }),
    )
    .await;
    assert_eq!(start_status, StatusCode::OK);
    assert_eq!(start["status"], "ok");
    assert_eq!(start["data"]["schema"], "elastos.object.upload-session/v1");
    assert_eq!(start["data"]["transport"], "http-chunk-session");
    assert_eq!(start["data"]["received_bytes"], 0);
    assert!(start["data"]["chunk_size"].as_u64().unwrap() < 1024 * 1024);
    let upload_id = start["data"]["upload_id"].as_str().unwrap();

    let (first_status, first_chunk) =
        put_library_upload_chunk(app.clone(), &token, upload_id, 0, b"chunked ").await;
    assert_eq!(first_status, StatusCode::OK);
    assert_eq!(first_chunk["data"]["received_bytes"], 8);
    assert_eq!(first_chunk["data"]["chunk_count"], 1);

    let (second_status, second_chunk) =
        put_library_upload_chunk(app.clone(), &token, upload_id, 8, b"upload body").await;
    assert_eq!(second_status, StatusCode::OK);
    assert_eq!(second_chunk["data"]["received_bytes"], body.len());
    assert_eq!(second_chunk["data"]["chunk_count"], 2);

    let (finish_status, finish_headers, finish) =
        post_library_upload_finish(app.clone(), &token, upload_id).await;
    assert_eq!(finish_status, StatusCode::OK);
    assert_eq!(finish["status"], "ok");
    assert_eq!(finish["data"]["object"]["uri"], uri);
    assert!(finish["data"]["object"]["content_cid"]
        .as_str()
        .unwrap()
        .starts_with("bafkrei"));
    assert_eq!(finish["data"]["object"].get("published_cid"), None);
    assert_eq!(finish["data"]["object"]["published"], false);
    assert_eq!(finish["data"]["transport"], "raw-body");
    assert_eq!(finish["data"]["browser_transport"], "http-chunk-session");
    assert_eq!(finish["data"]["upload_session"]["chunk_count"], 2);
    assert_eq!(finish["data"]["receipt"]["op"], "upload");
    assert_eq!(finish["data"]["receipt"]["transport"], "http-chunk-session");
    assert_eq!(
        finish["data"]["receipt"]["stream"]["backpressure"],
        "client_waits_for_chunk_ack"
    );
    assert_eq!(
        transfer_receipt(&finish_headers)["transport"],
        "http-chunk-session"
    );

    let (read_status, read) = post_library(
        app.clone(),
        &token,
        "read",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(read_status, StatusCode::OK);
    let data = read["data"]["data"].as_str().unwrap();
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(data)
            .unwrap(),
        body
    );
}

#[tokio::test]
async fn test_documents_viewer_route_can_read_and_save_library_file_only() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let library_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let documents_token = app_token_for_authority(dir.path(), DOCUMENTS_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Documents/from-library.md");
    write_test_static_capsule(
        dir.path(),
        DOCUMENTS_CAPSULE_ID,
        "viewer",
        "Test Documents viewer",
        "<!doctype html><title>Documents Viewer</title>",
    );
    let encoded_uri = uri.replace(':', "%3A").replace('/', "%2F");

    let (write_status, write) = post_library(
        app.clone(),
        &library_token,
        "write",
        json!({
            "uri": uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"# From Library"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    assert_eq!(write["status"], "ok");

    let direct_read = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/provider/object/read")
                .header("x-elastos-home-token", documents_token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "uri": uri,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(direct_read.status(), StatusCode::FORBIDDEN);

    let read = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("GET")
                .uri(format!(
                    "/api/viewers/documents/library-object?uri={encoded_uri}"
                ))
                .header("x-elastos-home-token", documents_token.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(read.status(), StatusCode::OK);
    let read_body = axum::body::to_bytes(read.into_body(), usize::MAX)
        .await
        .unwrap();
    let read: serde_json::Value = serde_json::from_slice(&read_body).unwrap();
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(read["data"]["data"].as_str().unwrap())
        .unwrap();
    assert_eq!(decoded, b"# From Library");

    let revision = read["data"]["object"]["revision"].as_str().unwrap();
    let save = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("PUT")
                .uri(format!(
                    "/api/viewers/documents/library-object?uri={encoded_uri}"
                ))
                .header("x-elastos-home-token", documents_token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "if_revision": revision,
                        "data": base64::engine::general_purpose::STANDARD
                            .encode(b"# Saved From Documents"),
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(save.status(), StatusCode::OK);
    let save_body = axum::body::to_bytes(save.into_body(), usize::MAX)
        .await
        .unwrap();
    let save: serde_json::Value = serde_json::from_slice(&save_body).unwrap();
    assert_eq!(save["status"], "ok");
}

#[cfg(unix)]
#[tokio::test]
async fn test_documents_viewer_route_refuses_a_file_reached_through_a_link() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let documents_token = app_token_for_authority(dir.path(), DOCUMENTS_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    write_test_static_capsule(
        dir.path(),
        DOCUMENTS_CAPSULE_ID,
        "viewer",
        "Test Documents viewer",
        "<!doctype html><title>Documents Viewer</title>",
    );
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("Secret.txt"), b"outside secret").unwrap();
    let documents_path = library_object_path(dir.path(), &format!("{root}/Documents"));
    std::fs::create_dir_all(&documents_path).unwrap();
    std::os::unix::fs::symlink(outside.path(), documents_path.join("Linked")).unwrap();
    let uri = format!("{root}/Documents/Linked/Secret.txt");
    let encoded_uri = uri.replace(':', "%3A").replace('/', "%2F");

    for (method, body) in [
        ("GET", Body::empty()),
        (
            "PUT",
            Body::from(
                serde_json::to_vec(&json!({
                    "data": base64::engine::general_purpose::STANDARD.encode(b"overwritten"),
                }))
                .unwrap(),
            ),
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                test_browser_request("localhost:61180", "null")
                    .method(method)
                    .uri(format!(
                        "/api/viewers/documents/library-object?uri={encoded_uri}"
                    ))
                    .header("x-elastos-home-token", documents_token.clone())
                    .header(CONTENT_TYPE, "application/json")
                    .body(body)
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let text = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let text = String::from_utf8_lossy(&text);
        assert_eq!(status, StatusCode::FORBIDDEN, "{method}: {text}");
        assert!(text.contains("linked folder"), "{method}: {text}");
    }
    assert_eq!(
        std::fs::read(outside.path().join("Secret.txt")).unwrap(),
        b"outside secret"
    );
}

#[tokio::test]
async fn test_library_provider_rejects_unknown_operation() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let token = issue_home_launch_token(dir.path(), LIBRARY_CAPSULE_ID).unwrap();

    let rejected = app
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/provider/object/raw_host_path")
                .header("x-elastos-home-token", token)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rejected.status(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn protected_publish_route_refuses_while_protected_content_is_off() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "protected_content = false\n",
    )
    .unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let token = issue_home_launch_token(dir.path(), CREATOR_CAPSULE_ID).unwrap();

    let (status, payload) = post_library(
        app,
        &token,
        "publish",
        json!({
            "uri": "localhost://Documents/protected.pdf",
            "protection": {
                "mode": "runtime_custody",
                "channel": "0x0000000000000000000000000000000000000022",
                "copies": "0x1",
                "price": "1"
            }
        }),
    )
    .await;

    assert_eq!(status, StatusCode::NOT_FOUND, "{payload}");
    assert_eq!(payload["code"], "protected_content_off", "{payload}");
}

#[tokio::test]
async fn test_gateway_provider_proxy_rejects_predeclared_runtime_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let token = issue_home_launch_token(dir.path(), LIBRARY_CAPSULE_ID).unwrap();

    for reserved in [
        "_runtime_invocation",
        "_runtime_transfer",
        "connect_ticket",
        "carrier_route",
        "carrier",
    ] {
        let rejected = app
            .clone()
            .oneshot(
                test_browser_request("localhost:61180", "null")
                    .method("POST")
                    .uri("/api/provider/object/roots")
                    .header("x-elastos-home-token", token.clone())
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({
                            reserved: { "schema": "spoofed" }
                        }))
                        .unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
        let body = axum::body::to_bytes(rejected.into_body(), usize::MAX)
            .await
            .unwrap();
        let message = String::from_utf8(body.to_vec()).unwrap();
        assert!(message.contains("provider request must not predeclare Runtime metadata field"));
        assert!(message.contains(reserved));
    }
}

#[tokio::test]
async fn test_library_public_root_reports_whether_it_holds_items() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let public_root = |roots: &serde_json::Value| {
        roots["data"]["roots"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == "public")
            .cloned()
            .expect("public Library root")
    };

    let (status, roots) = post_library(app.clone(), &token, "roots", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    let public = public_root(&roots);
    assert_eq!(public["uri"], format!("{root}/Public"));
    assert_eq!(public["metadata"]["empty"], true, "{public}");
    assert_eq!(public["metadata"]["item_count"], 0, "{public}");

    let (mkdir_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({ "parent_uri": root, "name": "Public" }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);
    let (write_status, _) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": format!("{root}/Public/draft.txt"),
            "mime": "text/plain",
            "data": base64::engine::general_purpose::STANDARD.encode(b"draft"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    let (_, roots) = post_library(app.clone(), &token, "roots", json!({})).await;
    let public = public_root(&roots);
    assert_eq!(public["metadata"]["empty"], false, "{public}");
    assert_eq!(public["metadata"]["item_count"], 1, "{public}");
}

#[tokio::test]
async fn test_library_stat_of_an_untouched_place_is_the_empty_folder_list_shows() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let pictures_uri = format!("{root}/Pictures");

    let (list_status, list) =
        post_library(app.clone(), &token, "list", json!({ "uri": pictures_uri })).await;
    assert_eq!(list_status, StatusCode::OK, "{list}");
    assert_eq!(list["data"]["objects"], json!([]), "{list}");

    let (stat_status, stat) =
        post_library(app.clone(), &token, "stat", json!({ "uri": pictures_uri })).await;
    assert_eq!(stat_status, StatusCode::OK, "{stat}");
    let object = &stat["data"]["object"];
    assert_eq!(object["uri"], pictures_uri, "{stat}");
    assert_eq!(object["name"], "Pictures", "{stat}");
    assert_eq!(object["kind"], "directory", "{stat}");
    assert_eq!(object["modified_at"], 0, "{stat}");
    assert_eq!(object["created_at"], 0, "{stat}");

    // Only a place stands in for a missing directory; any other missing path
    // still fails.
    let (missing_status, missing) = post_library(
        app.clone(),
        &token,
        "stat",
        json!({ "uri": format!("{root}/Pictures/Missing") }),
    )
    .await;
    assert!(
        missing_status != StatusCode::OK || missing["status"] != "ok",
        "{missing}"
    );
}

#[tokio::test]
async fn test_library_provider_object_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");

    let (roots_status, roots) = post_library(app.clone(), &token, "roots", json!({})).await;
    assert_eq!(roots_status, StatusCode::OK);
    assert_eq!(roots["status"], "ok");
    assert!(roots["data"]["roots"]
        .as_array()
        .unwrap()
        .iter()
        .any(|root| root["id"] == "documents" && root["label"] == "Documents"));
    assert!(roots["data"]["roots"]
        .as_array()
        .unwrap()
        .iter()
        .any(|root| root["id"] == "desktop" && root["label"] == "Desktop"));
    assert!(roots["data"]["roots"]
        .as_array()
        .unwrap()
        .iter()
        .any(|root| {
            root["id"] == "webspaces"
                && root["label"] == "Spaces"
                && root["uri"] == "localhost://WebSpaces"
        }));
    assert!(roots["data"]["roots"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| {
            entry["id"] == "trash"
                && entry["label"] == "Trash"
                && entry["uri"] == format!("{root}/.Trash")
                && entry["metadata"]["empty"] == true
        }));

    let (mkdir_status, mkdir) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": root,
            "name": "Documents",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);
    assert_eq!(mkdir["status"], "ok");
    assert_eq!(mkdir["data"]["object"]["uri"], documents_uri);

    let notes_uri = format!("{documents_uri}/notes.txt");
    let (write_status, write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": notes_uri,
            "mime": "text/plain",
            "data": base64::engine::general_purpose::STANDARD.encode(b"hello library"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    assert_eq!(write["status"], "ok");
    assert_eq!(write["data"]["object"]["name"], "notes.txt");

    let (list_status, list) = post_library(
        app.clone(),
        &token,
        "list",
        json!({
            "uri": documents_uri,
        }),
    )
    .await;
    assert_eq!(list_status, StatusCode::OK);
    assert!(list["data"]["objects"]
        .as_array()
        .unwrap()
        .iter()
        .any(|object| object["name"] == "notes.txt" && object["kind"] == "file"));

    let (read_status, read) = post_library(
        app.clone(),
        &token,
        "read",
        json!({
            "uri": notes_uri,
        }),
    )
    .await;
    assert_eq!(read_status, StatusCode::OK);
    let data = read["data"]["data"].as_str().unwrap();
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(data)
            .unwrap(),
        b"hello library"
    );

    let (rename_status, rename) = post_library(
        app.clone(),
        &token,
        "rename",
        json!({
            "uri": notes_uri,
            "name": "renamed.txt",
        }),
    )
    .await;
    assert_eq!(rename_status, StatusCode::OK);
    let renamed_uri = rename["data"]["object"]["uri"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(renamed_uri.ends_with("/Documents/renamed.txt"));

    let (trash_status, trash) = post_library(
        app.clone(),
        &token,
        "trash",
        json!({
            "uri": renamed_uri,
        }),
    )
    .await;
    assert_eq!(trash_status, StatusCode::OK);
    let trash_uri = trash["data"]["object"]["uri"].as_str().unwrap().to_string();
    assert!(trash_uri.contains("/.Trash/"));
    assert_eq!(
        trash["data"]["object"]["metadata"]["trash"]["original_uri"],
        renamed_uri
    );

    let (restore_status, restore) = post_library(
        app.clone(),
        &token,
        "restore",
        json!({
            "uri": trash_uri,
        }),
    )
    .await;
    assert_eq!(restore_status, StatusCode::OK);
    assert_eq!(restore["data"]["object"]["uri"], renamed_uri);

    let (trash_again_status, trash_again) = post_library(
        app.clone(),
        &token,
        "trash",
        json!({
            "uri": renamed_uri,
        }),
    )
    .await;
    assert_eq!(trash_again_status, StatusCode::OK);
    let deleted_uri = trash_again["data"]["object"]["uri"].as_str().unwrap();
    let (delete_status, deleted) = post_library(
        app.clone(),
        &token,
        "delete_permanently",
        json!({
            "uri": deleted_uri,
        }),
    )
    .await;
    assert_eq!(delete_status, StatusCode::OK);
    assert_eq!(deleted["data"]["deleted_uri"], deleted_uri);

    let cleanup_uri = format!("{documents_uri}/cleanup.txt");
    let (cleanup_status, _) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": cleanup_uri,
            "mime": "text/plain",
            "data": base64::engine::general_purpose::STANDARD.encode(b"cleanup"),
        }),
    )
    .await;
    assert_eq!(cleanup_status, StatusCode::OK);
    let (trash_cleanup_status, _) = post_library(
        app.clone(),
        &token,
        "trash",
        json!({
            "uri": cleanup_uri,
        }),
    )
    .await;
    assert_eq!(trash_cleanup_status, StatusCode::OK);
    let (empty_status, empty) = post_library(app, &token, "empty_trash", json!({})).await;
    assert_eq!(empty_status, StatusCode::OK);
    assert_eq!(empty["data"]["deleted_count"], 1);
}

#[tokio::test]
async fn test_library_provider_separates_public_placement_from_publish_visibility() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let public_uri = format!("{root}/Public");

    let (mkdir_status, mkdir) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": root,
            "name": "Public",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);
    assert_eq!(
        mkdir["data"]["object"]["metadata"]["visibility"]["schema"],
        "elastos.library.visibility/v1"
    );
    assert_eq!(
        mkdir["data"]["object"]["metadata"]["visibility"]["placement"],
        "public_folder"
    );
    assert_eq!(
        mkdir["data"]["object"]["metadata"]["visibility"]["effective_access"],
        "principal_private"
    );

    let file_uri = format!("{public_uri}/draft.txt");
    let (write_status, write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": file_uri,
            "mime": "text/plain",
            "data": base64::engine::general_purpose::STANDARD.encode(b"public placement draft"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    assert_eq!(write["status"], "ok");
    assert_eq!(
        write["data"]["object"]["metadata"]["visibility"]["schema"],
        "elastos.library.visibility/v1"
    );
    assert_eq!(
        write["data"]["object"]["metadata"]["visibility"]["placement"],
        "public_folder"
    );
    assert_eq!(
        write["data"]["object"]["metadata"]["visibility"]["effective_access"],
        "principal_private"
    );
    assert_eq!(
        write["data"]["object"]["metadata"]["visibility"]["publish_required_for_public_link"],
        true
    );
    assert_eq!(write["data"]["object"]["published"], false);
    assert!(write["data"]["object"]["published_cid"].is_null());
    assert!(write["data"]["object"]["metadata"]["visibility"]["published_cid"].is_null());

    let (publish_status, publish) = post_library(
        app,
        &token,
        "publish",
        json!({
            "uri": file_uri,
            "if_revision": write["data"]["object"]["revision"],
        }),
    )
    .await;
    assert_eq!(publish_status, StatusCode::OK);
    assert_eq!(publish["status"], "ok");
    assert_eq!(publish["data"]["cid"], TEST_CIDV1);
    assert_eq!(publish["data"]["uri"], format!("elastos://{TEST_CIDV1}"));
    assert_eq!(
        publish["data"]["object"]["metadata"]["visibility"]["placement"],
        "public_folder"
    );
    assert_eq!(
        publish["data"]["object"]["metadata"]["visibility"]["effective_access"],
        "public_content_link"
    );
    assert_eq!(
        publish["data"]["object"]["metadata"]["visibility"]["publish_required_for_public_link"],
        false
    );
    assert_eq!(publish["data"]["object"]["published"], true);
    assert_eq!(publish["data"]["object"]["published_cid"], TEST_CIDV1);
    assert_eq!(
        publish["data"]["object"]["metadata"]["visibility"]["published_cid"],
        TEST_CIDV1
    );
    assert_eq!(
        publish["data"]["object"]["metadata"]["visibility"]["published_link"],
        format!("elastos://{TEST_CIDV1}")
    );
}

#[tokio::test]
async fn test_library_provider_downloads_directory_archive() {
    use std::io::Read as _;

    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let nested_uri = format!("{documents_uri}/Nested");

    let (mkdir_status, mkdir) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": root,
            "name": "Documents",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);
    assert!(mkdir["data"]["object"]["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|capability| capability == "download"));

    let (root_stat_status, root_stat) = post_library(
        app.clone(),
        &token,
        "stat",
        json!({
            "uri": root,
        }),
    )
    .await;
    assert_eq!(root_stat_status, StatusCode::OK);
    assert!(!root_stat["data"]["object"]["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|capability| capability == "download"));

    let (nested_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": documents_uri,
            "name": "Nested",
        }),
    )
    .await;
    assert_eq!(nested_status, StatusCode::OK);

    for (uri, bytes) in [
        (
            format!("{documents_uri}/notes.txt"),
            b"folder archive".as_slice(),
        ),
        (
            format!("{nested_uri}/deep.txt"),
            b"nested archive".as_slice(),
        ),
    ] {
        let (write_status, write) = post_library(
            app.clone(),
            &token,
            "write",
            json!({
                "uri": uri,
                "mime": "text/plain",
                "data": base64::engine::general_purpose::STANDARD.encode(bytes),
            }),
        )
        .await;
        assert_eq!(write_status, StatusCode::OK);
        assert_eq!(write["status"], "ok");
    }

    let (download_status, download) = post_library(
        app,
        &token,
        "download",
        json!({
            "uri": documents_uri,
        }),
    )
    .await;
    assert_eq!(download_status, StatusCode::OK);
    assert_eq!(download["data"]["filename"], "Documents.tar.gz");
    assert_eq!(download["data"]["object"]["mime"], "application/gzip");
    let archive_bytes = base64::engine::general_purpose::STANDARD
        .decode(download["data"]["data"].as_str().unwrap())
        .unwrap();
    let decoder = flate2::read::GzDecoder::new(archive_bytes.as_slice());
    let mut archive = tar::Archive::new(decoder);
    let mut files = std::collections::BTreeMap::new();
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path().unwrap().to_string_lossy().to_string();
        let mut body = String::new();
        entry.read_to_string(&mut body).unwrap();
        files.insert(path, body);
    }
    assert_eq!(
        files.get("Documents/notes.txt").map(String::as_str),
        Some("folder archive")
    );
    assert_eq!(
        files.get("Documents/Nested/deep.txt").map(String::as_str),
        Some("nested archive")
    );
}

#[tokio::test]
async fn test_library_download_route_archives_selected_objects() {
    use std::io::Read as _;

    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let nested_uri = format!("{documents_uri}/Nested");
    let alpha_uri = format!("{documents_uri}/alpha.txt");
    let deep_uri = format!("{nested_uri}/deep.txt");

    let (mkdir_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": root,
            "name": "Documents",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);
    let (nested_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": documents_uri,
            "name": "Nested",
        }),
    )
    .await;
    assert_eq!(nested_status, StatusCode::OK);

    for (uri, bytes) in [
        (alpha_uri.clone(), b"selected alpha".as_slice()),
        (deep_uri, b"selected nested".as_slice()),
    ] {
        let (write_status, write) = post_library(
            app.clone(),
            &token,
            "write",
            json!({
                "uri": uri,
                "mime": "text/plain",
                "data": base64::engine::general_purpose::STANDARD.encode(bytes),
            }),
        )
        .await;
        assert_eq!(write_status, StatusCode::OK);
        assert_eq!(write["status"], "ok");
    }

    let selected = vec![alpha_uri, nested_uri];
    let (download_status, headers, archive_bytes) =
        get_library_download_many(app, &token, &selected).await;
    assert_eq!(download_status, StatusCode::OK);
    assert_eq!(
        headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/gzip"),
    );
    assert_eq!(
        headers
            .get(axum::http::header::CONTENT_DISPOSITION)
            .and_then(|value| value.to_str().ok()),
        Some("attachment; filename=\"Documents Selection.tar.gz\""),
    );
    let receipt = transfer_receipt(&headers);
    assert_eq!(receipt["schema"], "elastos.object.transfer.receipt/v1");
    assert_eq!(receipt["op"], "download");
    assert_eq!(receipt["status"], "completed");
    assert_eq!(receipt["uri"], "selection:2");

    let decoder = flate2::read::GzDecoder::new(archive_bytes.as_slice());
    let mut archive = tar::Archive::new(decoder);
    let mut files = std::collections::BTreeMap::new();
    for entry in archive.entries().unwrap() {
        let mut entry = entry.unwrap();
        if !entry.header().entry_type().is_file() {
            continue;
        }
        let path = entry.path().unwrap().to_string_lossy().to_string();
        let mut body = String::new();
        entry.read_to_string(&mut body).unwrap();
        files.insert(path, body);
    }
    assert_eq!(
        files.get("alpha.txt").map(String::as_str),
        Some("selected alpha")
    );
    assert_eq!(
        files.get("Nested/deep.txt").map(String::as_str),
        Some("selected nested")
    );
}

#[tokio::test]
async fn test_library_download_route_archives_directory_as_zip() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let nested_uri = format!("{documents_uri}/Nested");

    let (mkdir_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": root,
            "name": "Documents",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);
    let (nested_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": documents_uri,
            "name": "Nested",
        }),
    )
    .await;
    assert_eq!(nested_status, StatusCode::OK);

    for (uri, bytes) in [
        (
            format!("{documents_uri}/alpha.txt"),
            b"zip alpha".as_slice(),
        ),
        (format!("{nested_uri}/deep.txt"), b"zip nested".as_slice()),
    ] {
        let (write_status, write) = post_library(
            app.clone(),
            &token,
            "write",
            json!({
                "uri": uri,
                "mime": "text/plain",
                "data": base64::engine::general_purpose::STANDARD.encode(bytes),
            }),
        )
        .await;
        assert_eq!(write_status, StatusCode::OK);
        assert_eq!(write["status"], "ok");
    }

    let (download_status, headers, archive_bytes) =
        get_library_download_many_with_archive(app, &token, &[documents_uri], Some("zip")).await;
    assert_eq!(download_status, StatusCode::OK);
    assert_eq!(
        headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/zip"),
    );
    assert_eq!(
        headers
            .get(axum::http::header::CONTENT_DISPOSITION)
            .and_then(|value| value.to_str().ok()),
        Some("attachment; filename=\"Documents.zip\""),
    );
    let files = zip_text_files(&archive_bytes);
    assert_eq!(
        files.get("Documents/alpha.txt").map(String::as_str),
        Some("zip alpha")
    );
    assert_eq!(
        files.get("Documents/Nested/deep.txt").map(String::as_str),
        Some("zip nested")
    );
}

#[tokio::test]
async fn test_library_download_route_archives_selected_objects_as_zip() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let nested_uri = format!("{documents_uri}/Nested");
    let alpha_uri = format!("{documents_uri}/alpha.txt");
    let deep_uri = format!("{nested_uri}/deep.txt");

    let (mkdir_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": root,
            "name": "Documents",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);
    let (nested_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": documents_uri,
            "name": "Nested",
        }),
    )
    .await;
    assert_eq!(nested_status, StatusCode::OK);

    for (uri, bytes) in [
        (alpha_uri.clone(), b"selected zip alpha".as_slice()),
        (deep_uri, b"selected zip nested".as_slice()),
    ] {
        let (write_status, write) = post_library(
            app.clone(),
            &token,
            "write",
            json!({
                "uri": uri,
                "mime": "text/plain",
                "data": base64::engine::general_purpose::STANDARD.encode(bytes),
            }),
        )
        .await;
        assert_eq!(write_status, StatusCode::OK);
        assert_eq!(write["status"], "ok");
    }

    let selected = vec![alpha_uri, nested_uri];
    let (download_status, headers, archive_bytes) =
        get_library_download_many_with_archive(app, &token, &selected, Some("zip")).await;
    assert_eq!(download_status, StatusCode::OK);
    assert_eq!(
        headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/zip"),
    );
    assert_eq!(
        headers
            .get(axum::http::header::CONTENT_DISPOSITION)
            .and_then(|value| value.to_str().ok()),
        Some("attachment; filename=\"Documents Selection.zip\""),
    );
    let receipt = transfer_receipt(&headers);
    assert_eq!(receipt["schema"], "elastos.object.transfer.receipt/v1");
    assert_eq!(receipt["op"], "download");
    assert_eq!(receipt["status"], "completed");
    assert_eq!(receipt["uri"], "selection:2");

    let files = zip_text_files(&archive_bytes);
    assert_eq!(
        files.get("alpha.txt").map(String::as_str),
        Some("selected zip alpha")
    );
    assert_eq!(
        files.get("Nested/deep.txt").map(String::as_str),
        Some("selected zip nested")
    );
}

#[tokio::test]
async fn test_library_download_route_rejects_unknown_archive_format() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");

    let (mkdir_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": root,
            "name": "Documents",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);

    let (download_status, _headers, body) =
        get_library_download_many_with_archive(app, &token, &[documents_uri], Some("rar")).await;
    assert_eq!(download_status, StatusCode::BAD_REQUEST);
    assert!(String::from_utf8(body)
        .unwrap()
        .contains("unsupported Library archive format: rar"));
}

#[tokio::test]
async fn test_library_provider_marks_generic_archive_families_policy_gated() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let archive_token = app_token_for_authority(dir.path(), "archive-manager", &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Documents/Bundle.7z");
    let encoded_uri = uri.replace(':', "%3A").replace('/', "%2F");
    write_test_static_capsule(
        dir.path(),
        "archive-manager",
        "viewer",
        "Test Archive viewer",
        "<!doctype html><title>Archive</title>",
    );
    write_test_static_capsule(
        dir.path(),
        "documents",
        "viewer",
        "Test Documents viewer",
        "<!doctype html><title>Documents</title>",
    );

    let (write_status, _) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"not a real 7z archive"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);

    let (stat_status, stat) = post_library(
        app.clone(),
        &token,
        "stat",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(stat_status, StatusCode::OK);
    let object = &stat["data"]["object"];
    assert_eq!(
        object["metadata"]["archive_support"]["schema"],
        "elastos.library.archive-support/v1"
    );
    assert_eq!(object["metadata"]["archive_support"]["family"], "7z");
    assert_eq!(
        object["metadata"]["archive_support"]["status"],
        "policy_gated_unsupported_archive_family"
    );
    assert!(!object["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|capability| capability == "extract_archive"));
    assert_eq!(object["viewer"], "archive-manager");
    assert_eq!(object["viewers"][0]["id"], "archive-manager");

    let direct_read = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/provider/object/read")
                .header("x-elastos-home-token", archive_token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "uri": uri,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(direct_read.status(), StatusCode::FORBIDDEN);

    let viewer_stat = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("GET")
                .uri(format!(
                    "/api/viewers/archive-manager/library-object?uri={encoded_uri}&stat_only=true"
                ))
                .header("x-elastos-home-token", archive_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(viewer_stat.status(), StatusCode::OK);
    let viewer_body = axum::body::to_bytes(viewer_stat.into_body(), usize::MAX)
        .await
        .unwrap();
    let viewer_stat: serde_json::Value = serde_json::from_slice(&viewer_body).unwrap();
    assert_eq!(
        viewer_stat["data"]["object"]["metadata"]["archive_support"]["status"],
        "policy_gated_unsupported_archive_family"
    );
    assert!(viewer_stat["data"].get("data").is_none());

    let viewer_read = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("GET")
                .uri(format!(
                    "/api/viewers/archive-manager/library-object?uri={encoded_uri}"
                ))
                .header(
                    "x-elastos-home-token",
                    app_token_for_authority(dir.path(), "archive-manager", &authority),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(viewer_read.status(), StatusCode::FORBIDDEN);

    let (extract_status, extract) = post_library(
        app.clone(),
        &token,
        "extract_archive",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(extract_status, StatusCode::OK);
    assert_eq!(extract["status"], "error");
    assert!(extract["message"]
        .as_str()
        .unwrap()
        .contains("only supports .tar, .tar.gz, .tgz, and .zip"));

    let (entries_status, entries) = post_library(
        app,
        &token,
        "archive_entries",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(entries_status, StatusCode::OK);
    assert_eq!(entries["status"], "error");
    assert!(entries["message"]
        .as_str()
        .unwrap()
        .contains("archive listing only supports .tar, .tar.gz, .tgz, and .zip"));
}

#[tokio::test]
async fn test_library_provider_compresses_folder_to_zip_object() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let projects_uri = format!("{documents_uri}/Projects");
    let nested_uri = format!("{projects_uri}/Nested");

    let (mkdir_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": root,
            "name": "Documents",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);
    let (projects_status, projects) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": documents_uri,
            "name": "Projects",
        }),
    )
    .await;
    assert_eq!(projects_status, StatusCode::OK);
    assert!(projects["data"]["object"]["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|capability| capability == "compress_archive"));
    let (nested_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": projects_uri,
            "name": "Nested",
        }),
    )
    .await;
    assert_eq!(nested_status, StatusCode::OK);

    for (uri, bytes) in [
        (format!("{projects_uri}/alpha.txt"), b"zip alpha".as_slice()),
        (format!("{nested_uri}/deep.txt"), b"zip nested".as_slice()),
    ] {
        let (write_status, write) = post_library(
            app.clone(),
            &token,
            "write",
            json!({
                "uri": uri,
                "mime": "text/plain",
                "data": base64::engine::general_purpose::STANDARD.encode(bytes),
            }),
        )
        .await;
        assert_eq!(write_status, StatusCode::OK);
        assert_eq!(write["status"], "ok");
        assert!(write["data"]["object"]["capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .any(|capability| capability == "compress_archive"));
    }

    let (compress_status, compressed) = post_library(
        app.clone(),
        &token,
        "compress_archive",
        json!({
            "uri": projects_uri,
        }),
    )
    .await;
    assert_eq!(compress_status, StatusCode::OK);
    assert_eq!(compressed["status"], "ok");
    assert_eq!(
        compressed["data"]["object"]["uri"],
        format!("{documents_uri}/Projects.zip")
    );
    assert_eq!(compressed["data"]["object"]["mime"], "application/zip");
    assert!(compressed["data"]["object"]["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|capability| capability == "extract_archive"));

    let (compress_again_status, compressed_again) = post_library(
        app.clone(),
        &token,
        "compress_archive",
        json!({
            "uri": projects_uri,
        }),
    )
    .await;
    assert_eq!(compress_again_status, StatusCode::OK);
    let second_zip_uri = compressed_again["data"]["object"]["uri"].as_str().unwrap();
    assert_ne!(second_zip_uri, format!("{documents_uri}/Projects.zip"));
    assert!(second_zip_uri.starts_with(&format!("{documents_uri}/Projects (")));
    assert!(second_zip_uri.ends_with(").zip"));

    let zip_uri = compressed["data"]["object"]["uri"].as_str().unwrap();
    let (read_status, read) = post_library(
        app.clone(),
        &token,
        "read",
        json!({
            "uri": zip_uri,
        }),
    )
    .await;
    assert_eq!(read_status, StatusCode::OK);
    let archive_bytes = base64::engine::general_purpose::STANDARD
        .decode(read["data"]["data"].as_str().unwrap())
        .unwrap();
    let files = zip_text_files(&archive_bytes);
    assert_eq!(
        files.get("Projects/alpha.txt").map(String::as_str),
        Some("zip alpha")
    );
    assert_eq!(
        files.get("Projects/Nested/deep.txt").map(String::as_str),
        Some("zip nested")
    );

    let (events_status, events) = post_library(
        app,
        &token,
        "events",
        json!({
            "uri": zip_uri,
        }),
    )
    .await;
    assert_eq!(events_status, StatusCode::OK);
    assert!(events["data"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|event| event["op"] == "compress_archive"));
}

#[tokio::test]
async fn test_library_provider_stores_incompressible_zip_entries() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let video_uri = format!("{documents_uri}/Screen Recording.mp4");

    let (mkdir_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": root,
            "name": "Documents",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);
    let video_bytes = vec![0x5a; 2048];
    let (write_status, _) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": video_uri,
            "mime": "video/mp4",
            "data": base64::engine::general_purpose::STANDARD.encode(&video_bytes),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    let (compress_status, compressed) = post_library(
        app.clone(),
        &token,
        "compress_archive",
        json!({
            "uri": video_uri,
        }),
    )
    .await;
    assert_eq!(compress_status, StatusCode::OK);
    let zip_uri = compressed["data"]["object"]["uri"].as_str().unwrap();
    let (read_status, read) = post_library(
        app,
        &token,
        "read",
        json!({
            "uri": zip_uri,
        }),
    )
    .await;
    assert_eq!(read_status, StatusCode::OK);
    let archive_bytes = base64::engine::general_purpose::STANDARD
        .decode(read["data"]["data"].as_str().unwrap())
        .unwrap();
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(archive_bytes)).unwrap();
    let mut entry = archive.by_name("Screen Recording.mp4").unwrap();
    assert_eq!(entry.compression(), zip::CompressionMethod::Stored);
    let mut roundtrip = Vec::new();
    std::io::Read::read_to_end(&mut entry, &mut roundtrip).unwrap();
    assert_eq!(roundtrip, video_bytes);
}

#[tokio::test]
async fn test_library_provider_compresses_selected_objects_to_zip_object() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let nested_uri = format!("{documents_uri}/Nested");
    let alpha_uri = format!("{documents_uri}/alpha.txt");
    let deep_uri = format!("{nested_uri}/deep.txt");

    let (mkdir_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": root,
            "name": "Documents",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);
    let (nested_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": documents_uri,
            "name": "Nested",
        }),
    )
    .await;
    assert_eq!(nested_status, StatusCode::OK);

    for (uri, bytes) in [
        (alpha_uri.clone(), b"selected zip alpha".as_slice()),
        (deep_uri, b"selected zip nested".as_slice()),
    ] {
        let (write_status, write) = post_library(
            app.clone(),
            &token,
            "write",
            json!({
                "uri": uri,
                "mime": "text/plain",
                "data": base64::engine::general_purpose::STANDARD.encode(bytes),
            }),
        )
        .await;
        assert_eq!(write_status, StatusCode::OK);
        assert_eq!(write["status"], "ok");
    }

    let (compress_status, compressed) = post_library(
        app.clone(),
        &token,
        "compress_archive",
        json!({
            "uris": [alpha_uri, nested_uri],
        }),
    )
    .await;
    assert_eq!(compress_status, StatusCode::OK);
    assert_eq!(compressed["status"], "ok");
    assert_eq!(
        compressed["data"]["object"]["uri"],
        format!("{documents_uri}/Documents Selection.zip")
    );
    assert_eq!(compressed["data"]["object"]["mime"], "application/zip");

    let zip_uri = compressed["data"]["object"]["uri"].as_str().unwrap();
    let (read_status, read) = post_library(
        app,
        &token,
        "read",
        json!({
            "uri": zip_uri,
        }),
    )
    .await;
    assert_eq!(read_status, StatusCode::OK);
    let archive_bytes = base64::engine::general_purpose::STANDARD
        .decode(read["data"]["data"].as_str().unwrap())
        .unwrap();
    let files = zip_text_files(&archive_bytes);
    assert_eq!(
        files.get("alpha.txt").map(String::as_str),
        Some("selected zip alpha")
    );
    assert_eq!(
        files.get("Nested/deep.txt").map(String::as_str),
        Some("selected zip nested")
    );
}

#[tokio::test]
async fn test_library_provider_extracts_tar_gz_archive() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let archive_uri = format!("{documents_uri}/Bundle.tar.gz");

    let (mkdir_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": root,
            "name": "Documents",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);

    let encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    let mut builder = tar::Builder::new(encoder);
    let mut alpha = b"extracted alpha".as_slice();
    let mut alpha_header = tar::Header::new_gnu();
    alpha_header.set_size(alpha.len() as u64);
    alpha_header.set_mode(0o644);
    alpha_header.set_cksum();
    builder
        .append_data(&mut alpha_header, "alpha.txt", &mut alpha)
        .unwrap();
    let mut deep = b"extracted nested".as_slice();
    let mut deep_header = tar::Header::new_gnu();
    deep_header.set_size(deep.len() as u64);
    deep_header.set_mode(0o644);
    deep_header.set_cksum();
    builder
        .append_data(&mut deep_header, "Nested/deep.txt", &mut deep)
        .unwrap();
    let archive_bytes = builder.into_inner().unwrap().finish().unwrap();

    let (write_status, write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": archive_uri,
            "mime": "application/gzip",
            "data": base64::engine::general_purpose::STANDARD.encode(archive_bytes),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    assert_eq!(write["data"]["object"]["mime"], "application/gzip");
    assert!(write["data"]["object"]["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|capability| capability == "extract_archive"));

    let (extract_status, extract) = post_library(
        app.clone(),
        &token,
        "extract_archive",
        json!({
            "uri": archive_uri,
        }),
    )
    .await;
    assert_eq!(extract_status, StatusCode::OK);
    let extracted_uri = extract["data"]["object"]["uri"].as_str().unwrap();
    assert_eq!(extracted_uri, format!("{documents_uri}/Bundle"));

    for (path, expected) in [
        ("alpha.txt", "extracted alpha"),
        ("Nested/deep.txt", "extracted nested"),
    ] {
        let (read_status, read) = post_library(
            app.clone(),
            &token,
            "read",
            json!({
                "uri": format!("{extracted_uri}/{path}"),
            }),
        )
        .await;
        assert_eq!(read_status, StatusCode::OK);
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(read["data"]["data"].as_str().unwrap())
            .unwrap();
        let body = String::from_utf8(bytes).unwrap();
        assert_eq!(body, expected);
    }
}

#[tokio::test]
async fn test_library_provider_extracts_plain_tar_archive() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let archive_uri = format!("{documents_uri}/Bundle.tar");

    let (mkdir_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": root,
            "name": "Documents",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);

    let mut builder = tar::Builder::new(Vec::new());
    let mut alpha = b"plain tar alpha".as_slice();
    let mut alpha_header = tar::Header::new_gnu();
    alpha_header.set_size(alpha.len() as u64);
    alpha_header.set_mode(0o644);
    alpha_header.set_cksum();
    builder
        .append_data(&mut alpha_header, "alpha.txt", &mut alpha)
        .unwrap();
    let archive_bytes = builder.into_inner().unwrap();

    let (write_status, write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": archive_uri,
            "mime": "application/x-tar",
            "data": base64::engine::general_purpose::STANDARD.encode(archive_bytes),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    assert_eq!(write["data"]["object"]["mime"], "application/x-tar");
    assert!(write["data"]["object"]["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|capability| capability == "extract_archive"));

    let (extract_status, extract) = post_library(
        app.clone(),
        &token,
        "extract_archive",
        json!({
            "uri": archive_uri,
        }),
    )
    .await;
    assert_eq!(extract_status, StatusCode::OK);
    let extracted_uri = extract["data"]["object"]["uri"].as_str().unwrap();
    assert_eq!(extracted_uri, format!("{documents_uri}/Bundle"));

    let (read_status, read) = post_library(
        app.clone(),
        &token,
        "read",
        json!({
            "uri": format!("{extracted_uri}/alpha.txt"),
        }),
    )
    .await;
    assert_eq!(read_status, StatusCode::OK);
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(read["data"]["data"].as_str().unwrap())
        .unwrap();
    let body = String::from_utf8(bytes).unwrap();
    assert_eq!(body, "plain tar alpha");
}

#[tokio::test]
async fn test_library_gateway_lists_webspaces_through_runtime_provider() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_webspace_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);

    let (root_status, root) = post_library(
        app.clone(),
        &token,
        "list",
        json!({
            "uri": "localhost://WebSpaces",
        }),
    )
    .await;
    assert_eq!(root_status, StatusCode::OK);
    assert_eq!(root["status"], "ok");
    assert_eq!(root["data"]["uri"], "localhost://WebSpaces");
    let root_objects = root["data"]["objects"].as_array().unwrap();
    let localhost_root = crate::auth::principal_localhost_root(&authority.principal_id);
    assert!(root_objects.iter().any(|object| {
        object["uri"] == localhost_root
            && object["name"] == "Localhost"
            && object["kind"] == "directory"
            && object["availability"] == "local-principal"
            && object["metadata"]["schema"] == "elastos.library.space-pointer/v1"
            && object["metadata"]["space"] == "localhost"
            && object["metadata"]["target_uri"] == localhost_root
            && object["metadata"]["provider"] == "object-provider"
            && object["metadata"]["authority"] == "signed-principal-root"
            && object["metadata"]["writable"] == true
            && object["capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .any(|capability| capability == "list")
    }));
    assert!(root_objects.iter().any(|object| {
        object["uri"] == "localhost://WebSpaces/Elastos"
            && object["kind"] == "directory"
            && object["availability"] == "resolver-owned"
            && object["metadata"]["schema"] == "elastos.library.webspace-object/v1"
            && object["metadata"]["mount"] == "Elastos"
            && object["metadata"]["resolver"] == "builtin"
            && object["metadata"]["cache_policy"] == "metadata-only"
            && object["metadata"]["sync_policy"] == "manual"
            && object["metadata"]["object_id"] == "object:webspace:elastos"
            && object["metadata"]["head_id"] == "head:webspace:elastos"
            && object["metadata"]["cache_state"] == "metadata_cached"
            && object["metadata"]["sync_state"] == "manual_idle"
            && object["metadata"]["webspace_kind"] == "dynamic-webspace"
            && object["metadata"]["readonly"] == true
            && object["capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .any(|capability| capability == "list")
    }));
    let cloud = root_objects
        .iter()
        .find(|object| object["uri"] == "localhost://WebSpaces/Cloud")
        .expect("indexed Cloud WebSpace mount should be listed");
    assert_eq!(cloud["kind"], "directory");
    assert_eq!(cloud["metadata"]["target_uri"], "cloud://drive");
    assert_eq!(cloud["metadata"]["resolver"], "cloud-drive");
    assert_eq!(cloud["metadata"]["cache_policy"], "metadata-and-thumbnails");
    assert_eq!(cloud["metadata"]["webspace_kind"], "mounted-webspace");

    let (elastos_status, elastos) = post_library(
        app.clone(),
        &token,
        "list",
        json!({
            "uri": "localhost://WebSpaces/Elastos",
        }),
    )
    .await;
    assert_eq!(elastos_status, StatusCode::OK);
    assert_eq!(elastos["status"], "ok");
    let names: Vec<&str> = elastos["data"]["objects"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|object| object["name"].as_str())
        .collect();
    for expected in ["_meta.json", "content", "peer", "did"] {
        assert!(
            names.contains(&expected),
            "missing WebSpace child {expected}"
        );
    }
    let content = elastos["data"]["objects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|object| object["name"] == "content")
        .expect("content WebSpace child should be listed");
    assert_eq!(content["metadata"]["target_uri"], "elastos://<cid>");
    assert_eq!(content["metadata"]["resolver"], "builtin");
    assert_eq!(content["metadata"]["object_id"], "object:webspace:content");
    assert_eq!(content["metadata"]["head_id"], "head:webspace:content");
    assert_eq!(content["metadata"]["cache_state"], "metadata_cached");
    assert_eq!(content["metadata"]["sync_state"], "manual_idle");
    assert_eq!(content["metadata"]["webspace_kind"], "folder-handle");

    let (cloud_status, cloud_list) = post_library(
        app.clone(),
        &token,
        "list",
        json!({
            "uri": "localhost://WebSpaces/Cloud",
        }),
    )
    .await;
    assert_eq!(cloud_status, StatusCode::OK);
    let cloud_names: Vec<&str> = cloud_list["data"]["objects"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|object| object["name"].as_str())
        .collect();
    for expected in ["_meta.json", "Drive", "Shared"] {
        assert!(
            cloud_names.contains(&expected),
            "missing indexed Cloud child {expected}"
        );
    }

    let (project_status, project) = post_library(
        app,
        &token,
        "list",
        json!({
            "uri": "localhost://WebSpaces/Cloud/Drive/Project X",
        }),
    )
    .await;
    assert_eq!(project_status, StatusCode::OK);
    let file = project["data"]["objects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|object| object["name"] == "file.pdf")
        .expect("indexed Cloud file should be listed");
    assert_eq!(
        file["metadata"]["target_uri"],
        "cloud://drive/Drive/Project X/file.pdf"
    );
    assert_eq!(file["metadata"]["resolver"], "cloud-drive");
    assert_eq!(file["metadata"]["webspace_kind"], "indexed-file");
    assert_eq!(file["availability"], "resolver-owned");
}

#[tokio::test]
async fn test_library_provider_extracts_zip_archive() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let zip_uri = format!("{documents_uri}/Bundle.zip");

    let (mkdir_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": root,
            "name": "Documents",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);

    let archive_bytes = {
        use std::io::Write as _;
        let cursor = std::io::Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(cursor);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        writer.start_file("alpha.txt", options).unwrap();
        writer.write_all(b"zip alpha").unwrap();
        writer.add_directory("Nested/", options).unwrap();
        writer.start_file("Nested/deep.txt", options).unwrap();
        writer.write_all(b"zip nested").unwrap();
        writer.finish().unwrap().into_inner()
    };

    let (write_status, write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": zip_uri,
            "mime": "application/zip",
            "data": base64::engine::general_purpose::STANDARD.encode(archive_bytes),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    assert_eq!(write["status"], "ok");
    assert_eq!(write["data"]["object"]["mime"], "application/zip");
    assert!(write["data"]["object"]["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|capability| capability == "extract_archive"));

    let (extract_status, extracted) = post_library(
        app.clone(),
        &token,
        "extract_archive",
        json!({
            "uri": zip_uri,
        }),
    )
    .await;
    assert_eq!(extract_status, StatusCode::OK);
    assert_eq!(extracted["status"], "ok");
    let extracted_uri = extracted["data"]["object"]["uri"].as_str().unwrap();
    assert_eq!(extracted_uri, format!("{documents_uri}/Bundle"));

    for (path, expected) in [
        ("alpha.txt", "zip alpha"),
        ("Nested/deep.txt", "zip nested"),
    ] {
        let (read_status, read) = post_library(
            app.clone(),
            &token,
            "read",
            json!({
                "uri": format!("{extracted_uri}/{path}"),
            }),
        )
        .await;
        assert_eq!(read_status, StatusCode::OK);
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(read["data"]["data"].as_str().unwrap())
            .unwrap();
        assert_eq!(String::from_utf8(bytes).unwrap(), expected);
    }
}

#[tokio::test]
async fn test_library_provider_lists_supported_archive_entries_through_viewer_route() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let archive_token = app_token_for_authority(dir.path(), "archive-manager", &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let zip_uri = format!("{documents_uri}/Bundle.zip");
    let tar_uri = format!("{documents_uri}/Bundle.tar");
    let encoded_zip_uri = zip_uri.replace(':', "%3A").replace('/', "%2F");
    write_test_static_capsule(
        dir.path(),
        "archive-manager",
        "viewer",
        "Test Archive viewer",
        "<!doctype html><title>Archive</title>",
    );
    write_test_static_capsule(
        dir.path(),
        "documents",
        "viewer",
        "Test Documents viewer",
        "<!doctype html><title>Documents</title>",
    );

    let (mkdir_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": root,
            "name": "Documents",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);

    let zip_bytes = {
        use std::io::Write as _;
        let cursor = std::io::Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(cursor);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        writer.start_file("alpha.txt", options).unwrap();
        writer.write_all(b"zip alpha").unwrap();
        writer.add_directory("Nested/", options).unwrap();
        writer.start_file("Nested/deep.txt", options).unwrap();
        writer.write_all(b"zip nested").unwrap();
        writer.finish().unwrap().into_inner()
    };
    let (zip_write_status, zip_write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": zip_uri,
            "mime": "application/zip",
            "data": base64::engine::general_purpose::STANDARD.encode(zip_bytes),
        }),
    )
    .await;
    assert_eq!(zip_write_status, StatusCode::OK);
    assert_eq!(zip_write["data"]["object"]["viewer"], "archive-manager");

    let (entries_status, entries) = post_library(
        app.clone(),
        &token,
        "archive_entries",
        json!({
            "uri": zip_uri,
        }),
    )
    .await;
    assert_eq!(entries_status, StatusCode::OK);
    assert_eq!(entries["status"], "ok");
    assert_eq!(
        entries["data"]["schema"],
        "elastos.library.archive-entries/v1"
    );
    assert_eq!(entries["data"]["family"], "zip");
    assert_eq!(entries["data"]["limits"]["truncated"], false);
    let entry_rows = entries["data"]["entries"].as_array().unwrap();
    assert!(entry_rows.iter().any(|entry| {
        entry["path"] == "alpha.txt"
            && entry["kind"] == "file"
            && entry["safety"]["status"] == "safe"
            && entry["size"] == 9
            && entry["compressed_size"].as_u64().is_some()
    }));
    assert!(entry_rows
        .iter()
        .any(|entry| { entry["path"] == "Nested" && entry["kind"] == "directory" }));
    assert!(entry_rows.iter().any(|entry| {
        entry["path"] == "Nested/deep.txt" && entry["safety"]["status"] == "safe"
    }));

    let direct_entries = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/provider/object/archive_entries")
                .header("x-elastos-home-token", archive_token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "uri": zip_uri,
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(direct_entries.status(), StatusCode::FORBIDDEN);

    let direct_preview = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/provider/object/archive_preview_entry")
                .header("x-elastos-home-token", archive_token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "uri": zip_uri,
                        "entry": "Nested/deep.txt",
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(direct_preview.status(), StatusCode::FORBIDDEN);

    let direct_roots = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/provider/object/roots")
                .header("x-elastos-home-token", archive_token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(direct_roots.status(), StatusCode::FORBIDDEN);

    let viewer_entries = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("GET")
                .uri(format!(
                    "/api/viewers/archive-manager/library-object?uri={encoded_zip_uri}&entries=true"
                ))
                .header("x-elastos-home-token", archive_token.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let viewer_status = viewer_entries.status();
    let viewer_body = axum::body::to_bytes(viewer_entries.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        viewer_status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&viewer_body)
    );
    let viewer_entries: serde_json::Value = serde_json::from_slice(&viewer_body).unwrap();
    assert_eq!(
        viewer_entries["data"]["schema"],
        "elastos.library.archive-entries/v1"
    );
    assert!(viewer_entries["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["path"] == "Nested/deep.txt"));

    let viewer_preview = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("GET")
                .uri(format!(
                    "/api/viewers/archive-manager/library-object?uri={encoded_zip_uri}&preview_entry=Nested%2Fdeep.txt"
                ))
                .header("x-elastos-home-token", archive_token.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let viewer_preview_status = viewer_preview.status();
    let viewer_preview_body = axum::body::to_bytes(viewer_preview.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        viewer_preview_status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&viewer_preview_body)
    );
    let viewer_preview: serde_json::Value = serde_json::from_slice(&viewer_preview_body).unwrap();
    assert_eq!(
        viewer_preview["data"]["schema"],
        "elastos.library.archive-preview-entry/v1"
    );
    assert_eq!(viewer_preview["data"]["entry"]["path"], "Nested/deep.txt");
    assert_eq!(viewer_preview["data"]["entry"]["mime"], "text/plain");
    assert_eq!(
        viewer_preview["data"]["entry"]["viewers"][0]["id"],
        "documents"
    );
    assert_eq!(viewer_preview["data"]["preview"]["text"], "zip nested");
    assert_eq!(viewer_preview["data"]["preview"]["truncated"], false);

    let viewer_roots = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("GET")
                .uri("/api/viewers/archive-manager/library-roots")
                .header("x-elastos-home-token", archive_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let viewer_roots_status = viewer_roots.status();
    let viewer_roots_body = axum::body::to_bytes(viewer_roots.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        viewer_roots_status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&viewer_roots_body)
    );
    let viewer_roots: serde_json::Value = serde_json::from_slice(&viewer_roots_body).unwrap();
    assert!(viewer_roots["data"]["roots"]
        .as_array()
        .unwrap()
        .iter()
        .any(|root| root["label"] == "Documents" && root["uri"] == documents_uri));

    let tar_bytes = {
        let mut builder = tar::Builder::new(Vec::new());
        let mut alpha = b"tar alpha".as_slice();
        let mut alpha_header = tar::Header::new_gnu();
        alpha_header.set_size(alpha.len() as u64);
        alpha_header.set_mode(0o644);
        alpha_header.set_mtime(1_780_000_000);
        alpha_header.set_cksum();
        builder
            .append_data(&mut alpha_header, "alpha.txt", &mut alpha)
            .unwrap();
        builder.into_inner().unwrap()
    };
    let (tar_write_status, _) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": tar_uri,
            "mime": "application/x-tar",
            "data": base64::engine::general_purpose::STANDARD.encode(tar_bytes),
        }),
    )
    .await;
    assert_eq!(tar_write_status, StatusCode::OK);
    let (tar_entries_status, tar_entries) = post_library(
        app,
        &token,
        "archive_entries",
        json!({
            "uri": tar_uri,
        }),
    )
    .await;
    assert_eq!(tar_entries_status, StatusCode::OK);
    assert_eq!(tar_entries["data"]["family"], "tar");
    assert!(tar_entries["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| {
            entry["path"] == "alpha.txt"
                && entry["size"] == 9
                && entry["modified_at"] == 1_780_000_000u64
                && entry["safety"]["status"] == "safe"
        }));
}

#[tokio::test]
async fn test_library_provider_lists_unsafe_archive_entries_as_blocked() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let zip_uri = format!("{documents_uri}/Unsafe.zip");
    let tar_uri = format!("{documents_uri}/Unsafe.tar");

    let (mkdir_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": root,
            "name": "Documents",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);

    let zip_bytes = {
        use std::io::Write as _;
        let cursor = std::io::Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(cursor);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        writer.start_file("../escape.txt", options).unwrap();
        writer.write_all(b"escape").unwrap();
        writer.start_file("/absolute.txt", options).unwrap();
        writer.write_all(b"absolute").unwrap();
        writer.start_file("safe.txt", options).unwrap();
        writer.write_all(b"safe").unwrap();
        writer.finish().unwrap().into_inner()
    };
    let (zip_write_status, _) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": zip_uri,
            "mime": "application/zip",
            "data": base64::engine::general_purpose::STANDARD.encode(zip_bytes),
        }),
    )
    .await;
    assert_eq!(zip_write_status, StatusCode::OK);
    let (zip_entries_status, zip_entries) = post_library(
        app.clone(),
        &token,
        "archive_entries",
        json!({
            "uri": zip_uri,
        }),
    )
    .await;
    assert_eq!(zip_entries_status, StatusCode::OK);
    assert_eq!(zip_entries["status"], "ok");
    let zip_rows = zip_entries["data"]["entries"].as_array().unwrap();
    assert!(zip_rows.iter().any(|entry| {
        entry["path"] == "../escape.txt"
            && entry["kind"] == "blocked"
            && entry["safety"]["status"] == "blocked"
            && entry["safety"]["reason"]
                .as_str()
                .unwrap()
                .contains("relative and safe")
    }));
    assert!(zip_rows
        .iter()
        .any(|entry| entry["path"] == "safe.txt" && entry["safety"]["status"] == "safe"));
    assert!(zip_rows.iter().any(|entry| {
        entry["path"] == "/absolute.txt"
            && entry["kind"] == "blocked"
            && entry["safety"]["reason"]
                .as_str()
                .unwrap()
                .contains("relative and safe")
    }));

    let tar_bytes = {
        let mut builder = tar::Builder::new(Vec::new());
        let mut alpha = b"tar safe".as_slice();
        let mut alpha_header = tar::Header::new_gnu();
        alpha_header.set_size(alpha.len() as u64);
        alpha_header.set_mode(0o644);
        alpha_header.set_cksum();
        builder
            .append_data(&mut alpha_header, "safe.txt", &mut alpha)
            .unwrap();
        let mut link_header = tar::Header::new_gnu();
        link_header.set_entry_type(tar::EntryType::Symlink);
        link_header.set_size(0);
        link_header.set_mode(0o644);
        link_header.set_cksum();
        builder
            .append_link(&mut link_header, "link.txt", "safe.txt")
            .unwrap();
        builder.into_inner().unwrap()
    };
    let (tar_write_status, _) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": tar_uri,
            "mime": "application/x-tar",
            "data": base64::engine::general_purpose::STANDARD.encode(tar_bytes),
        }),
    )
    .await;
    assert_eq!(tar_write_status, StatusCode::OK);
    let (tar_entries_status, tar_entries) = post_library(
        app,
        &token,
        "archive_entries",
        json!({
            "uri": tar_uri,
        }),
    )
    .await;
    assert_eq!(tar_entries_status, StatusCode::OK);
    let tar_rows = tar_entries["data"]["entries"].as_array().unwrap();
    assert!(tar_rows
        .iter()
        .any(|entry| entry["path"] == "safe.txt" && entry["safety"]["status"] == "safe"));
    assert!(tar_rows.iter().any(|entry| {
        entry["path"] == "link.txt"
            && entry["kind"] == "blocked"
            && entry["safety"]["reason"]
                .as_str()
                .unwrap()
                .contains("non-file")
    }));
}

#[tokio::test]
async fn test_library_provider_selectively_extracts_archive_entries_through_viewer_route() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let archive_token = app_token_for_authority(dir.path(), "archive-manager", &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let imports_uri = format!("{documents_uri}/Imports");
    let nested_imports_uri = format!("{imports_uri}/Nested");
    let zip_uri = format!("{documents_uri}/Bundle.zip");
    let encoded_zip_uri = zip_uri.replace(':', "%3A").replace('/', "%2F");
    write_test_static_capsule(
        dir.path(),
        "archive-manager",
        "viewer",
        "Test Archive viewer",
        "<!doctype html><title>Archive</title>",
    );

    let (mkdir_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": root,
            "name": "Documents",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);
    let (imports_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": documents_uri,
            "name": "Imports",
        }),
    )
    .await;
    assert_eq!(imports_status, StatusCode::OK);
    let (nested_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": imports_uri,
            "name": "Nested",
        }),
    )
    .await;
    assert_eq!(nested_status, StatusCode::OK);

    let zip_bytes = {
        use std::io::Write as _;
        let cursor = std::io::Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(cursor);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Deflated);
        writer.start_file("alpha.txt", options).unwrap();
        writer.write_all(b"zip alpha").unwrap();
        writer.start_file("Nested/deep.txt", options).unwrap();
        writer.write_all(b"zip nested").unwrap();
        writer.finish().unwrap().into_inner()
    };
    let (zip_write_status, _) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": zip_uri,
            "mime": "application/zip",
            "data": base64::engine::general_purpose::STANDARD.encode(zip_bytes),
        }),
    )
    .await;
    assert_eq!(zip_write_status, StatusCode::OK);
    let (existing_status, _) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": format!("{nested_imports_uri}/deep.txt"),
            "mime": "text/plain",
            "data": base64::engine::general_purpose::STANDARD.encode(b"existing"),
        }),
    )
    .await;
    assert_eq!(existing_status, StatusCode::OK);

    let direct_extract = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/provider/object/archive_extract_entries")
                .header("x-elastos-home-token", archive_token.clone())
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "uri": zip_uri,
                        "destination_uri": imports_uri,
                        "entries": ["Nested/deep.txt"],
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(direct_extract.status(), StatusCode::FORBIDDEN);

    let viewer_extract = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri(format!(
                    "/api/viewers/archive-manager/library-object?uri={encoded_zip_uri}"
                ))
                .header("x-elastos-home-token", archive_token)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "destination_uri": imports_uri,
                        "entries": ["Nested/deep.txt"],
                        "conflict_policy": "replace",
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let viewer_status = viewer_extract.status();
    let viewer_body = axum::body::to_bytes(viewer_extract.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        viewer_status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&viewer_body)
    );
    let viewer_extract: serde_json::Value = serde_json::from_slice(&viewer_body).unwrap();
    assert_eq!(viewer_extract["status"], "ok");
    assert_eq!(
        viewer_extract["data"]["schema"],
        "elastos.library.archive-extract-entries/v1"
    );
    assert_eq!(viewer_extract["data"]["receipt"]["status"], "completed");
    assert_eq!(
        viewer_extract["data"]["receipt"]["progress"]["requested_entries"],
        1
    );
    assert_eq!(
        viewer_extract["data"]["receipt"]["progress"]["written_entries"],
        1
    );
    assert_eq!(
        viewer_extract["data"]["receipt"]["cancel"]["status"],
        "not_requested"
    );

    let (read_status, read) = post_library(
        app.clone(),
        &token,
        "read",
        json!({
            "uri": format!("{nested_imports_uri}/deep.txt"),
        }),
    )
    .await;
    assert_eq!(read_status, StatusCode::OK);
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(read["data"]["data"].as_str().unwrap())
        .unwrap();
    assert_eq!(String::from_utf8(bytes).unwrap(), "zip nested");

    let (cancel_status, cancel) = post_library(
        app.clone(),
        &token,
        "archive_extract_entries",
        json!({
            "uri": zip_uri,
            "destination_uri": imports_uri,
            "entries": ["alpha.txt"],
            "cancel": true,
        }),
    )
    .await;
    assert_eq!(cancel_status, StatusCode::OK);
    assert_eq!(cancel["status"], "ok");
    assert_eq!(cancel["data"]["receipt"]["status"], "cancelled");
    assert_eq!(
        cancel["data"]["receipt"]["cancel"]["status"],
        "cancelled_before_write"
    );

    let (list_status, list) = post_library(
        app,
        &token,
        "list",
        json!({
            "uri": imports_uri,
        }),
    )
    .await;
    assert_eq!(list_status, StatusCode::OK);
    assert!(!list["data"]["objects"]
        .as_array()
        .unwrap()
        .iter()
        .any(|object| object["name"] == "alpha.txt"));
}

#[tokio::test]
async fn test_library_provider_selective_extract_blocks_unsafe_entries() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let imports_uri = format!("{documents_uri}/Imports");
    let tar_uri = format!("{documents_uri}/Unsafe.tar");
    let zip_uri = format!("{documents_uri}/Unsafe.zip");

    let (mkdir_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": root,
            "name": "Documents",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);
    let (imports_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": documents_uri,
            "name": "Imports",
        }),
    )
    .await;
    assert_eq!(imports_status, StatusCode::OK);

    let tar_bytes = {
        let mut builder = tar::Builder::new(Vec::new());
        let mut link_header = tar::Header::new_gnu();
        link_header.set_entry_type(tar::EntryType::Symlink);
        link_header.set_size(0);
        link_header.set_mode(0o644);
        link_header.set_cksum();
        builder
            .append_link(&mut link_header, "link.txt", "safe.txt")
            .unwrap();
        builder.into_inner().unwrap()
    };
    let (tar_write_status, _) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": tar_uri,
            "mime": "application/x-tar",
            "data": base64::engine::general_purpose::STANDARD.encode(tar_bytes),
        }),
    )
    .await;
    assert_eq!(tar_write_status, StatusCode::OK);
    let (extract_status, extract) = post_library(
        app.clone(),
        &token,
        "archive_extract_entries",
        json!({
            "uri": tar_uri,
            "destination_uri": imports_uri,
            "entries": ["link.txt"],
        }),
    )
    .await;
    assert_eq!(extract_status, StatusCode::OK);
    assert_eq!(extract["status"], "ok");
    assert_eq!(
        extract["data"]["receipt"]["status"],
        "completed_with_blocked_entries"
    );
    assert_eq!(extract["data"]["receipt"]["progress"]["blocked_entries"], 1);
    assert!(extract["data"]["blocked"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("non-file"));

    let zip_bytes = {
        use std::io::Write as _;
        let cursor = std::io::Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(cursor);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        writer.start_file("../escape.txt", options).unwrap();
        writer.write_all(b"escape").unwrap();
        writer.finish().unwrap().into_inner()
    };
    let (zip_write_status, _) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": zip_uri,
            "mime": "application/zip",
            "data": base64::engine::general_purpose::STANDARD.encode(zip_bytes),
        }),
    )
    .await;
    assert_eq!(zip_write_status, StatusCode::OK);
    let (unsafe_select_status, unsafe_select) = post_library(
        app,
        &token,
        "archive_extract_entries",
        json!({
            "uri": zip_uri,
            "destination_uri": imports_uri,
            "entries": ["../escape.txt"],
        }),
    )
    .await;
    assert_eq!(unsafe_select_status, StatusCode::OK);
    assert_eq!(unsafe_select["status"], "error");
    assert!(unsafe_select["message"]
        .as_str()
        .unwrap()
        .contains("relative and safe"));
}

#[tokio::test]
async fn test_library_provider_rejects_unsafe_zip_entries() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let zip_uri = format!("{documents_uri}/Unsafe.zip");

    let (mkdir_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": root,
            "name": "Documents",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);

    let archive_bytes = {
        use std::io::Write as _;
        let cursor = std::io::Cursor::new(Vec::new());
        let mut writer = zip::ZipWriter::new(cursor);
        let options = zip::write::SimpleFileOptions::default()
            .compression_method(zip::CompressionMethod::Stored);
        writer.start_file("../escape.txt", options).unwrap();
        writer.write_all(b"escape").unwrap();
        writer.finish().unwrap().into_inner()
    };

    let (write_status, write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": zip_uri,
            "mime": "application/zip",
            "data": base64::engine::general_purpose::STANDARD.encode(archive_bytes),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    assert_eq!(write["status"], "ok");

    let (extract_status, extracted) = post_library(
        app,
        &token,
        "extract_archive",
        json!({
            "uri": zip_uri,
        }),
    )
    .await;
    assert_eq!(extract_status, StatusCode::OK);
    assert_eq!(extracted["status"], "error");
    assert!(extracted["message"]
        .as_str()
        .unwrap()
        .contains("relative and safe"));
}

/// Every path under `root` (files, folders and symlinks, not followed).
fn walk_paths(root: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                stack.push(path.clone());
            }
            out.push(path);
        }
    }
    out
}

#[tokio::test]
async fn test_library_provider_extract_zip_refuses_absolute_dotdot_and_symlink_entries() {
    use std::io::Write as _;

    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let imports_uri = format!("{documents_uri}/Imports");

    let (status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({ "parent_uri": root, "name": "Documents" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({ "parent_uri": documents_uri, "name": "Imports" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    // Each archive holds one hostile entry. The whole-archive extract must
    // refuse it and write nothing for it, inside or outside the Library.
    // (archive name, entry kind, entry name, symlink target, expected message)
    let cases: [(&str, &str, &str, &str, &str); 9] = [
        (
            "Absolute.zip",
            "file",
            "/absolute-escape.txt",
            "",
            "relative and safe",
        ),
        (
            "DotDot.zip",
            "file",
            "../dotdot-escape.txt",
            "",
            "relative and safe",
        ),
        (
            "Inner.zip",
            "file",
            "Nested/../inner-escape.txt",
            "",
            "relative and safe",
        ),
        (
            "Backslash.zip",
            "file",
            "..\\backslash-escape.txt",
            "",
            "relative and safe",
        ),
        // Windows path forms. Linux and macOS read each as an ordinary name,
        // so the extract must refuse them by its own rule.
        (
            "DriveBackslash.zip",
            "file",
            "C:\\drive-backslash-escape.txt",
            "",
            "relative and safe",
        ),
        (
            "DriveSlash.zip",
            "file",
            "C:/drive-slash-escape.txt",
            "",
            "relative and safe",
        ),
        (
            "Unc.zip",
            "file",
            "\\\\server\\share\\unc-escape.txt",
            "",
            "relative and safe",
        ),
        (
            "Verbatim.zip",
            "file",
            "\\\\?\\C:\\verbatim-escape.txt",
            "",
            "relative and safe",
        ),
        (
            "Symlink.zip",
            "symlink",
            "symlink-escape.txt",
            "/etc/passwd",
            "non-file",
        ),
    ];
    for (archive_name, kind, entry_name, link_target, expected) in cases {
        let archive_bytes = {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            if kind == "symlink" {
                writer
                    .add_symlink(entry_name, link_target, options)
                    .unwrap();
            } else {
                writer.start_file(entry_name, options).unwrap();
                writer.write_all(b"escape").unwrap();
            }
            writer.finish().unwrap().into_inner()
        };
        let zip_uri = format!("{documents_uri}/{archive_name}");
        let (write_status, write) = post_library(
            app.clone(),
            &token,
            "write",
            json!({
                "uri": zip_uri,
                "mime": "application/zip",
                "data": base64::engine::general_purpose::STANDARD.encode(archive_bytes),
            }),
        )
        .await;
        assert_eq!(write_status, StatusCode::OK, "{archive_name}");
        assert_eq!(write["status"], "ok", "{archive_name}: {write}");

        let (extract_status, extracted) = post_library(
            app.clone(),
            &token,
            "extract_archive",
            json!({ "uri": zip_uri }),
        )
        .await;
        assert_eq!(extract_status, StatusCode::OK, "{archive_name}");
        assert_eq!(
            extracted["status"], "error",
            "{archive_name}: hostile entry {entry_name:?} was not refused: {extracted}"
        );
        assert!(
            extracted["message"].as_str().unwrap().contains(expected),
            "{archive_name}: {extracted}"
        );

        if kind == "symlink" {
            // The listing marks it blocked and a selected extract refuses it.
            let (list_status, listed) = post_library(
                app.clone(),
                &token,
                "archive_entries",
                json!({ "uri": zip_uri }),
            )
            .await;
            assert_eq!(list_status, StatusCode::OK);
            let rows = listed["data"]["entries"].as_array().unwrap();
            assert!(
                rows.iter().any(|entry| entry["path"] == entry_name
                    && entry["kind"] == "blocked"
                    && entry["safety"]["reason"]
                        .as_str()
                        .unwrap()
                        .contains("non-file")),
                "{listed}"
            );
            let (select_status, selected) = post_library(
                app.clone(),
                &token,
                "archive_extract_entries",
                json!({
                    "uri": zip_uri,
                    "destination_uri": imports_uri,
                    "entries": [entry_name],
                }),
            )
            .await;
            assert_eq!(select_status, StatusCode::OK);
            assert_eq!(selected["status"], "ok", "{selected}");
            assert_eq!(
                selected["data"]["receipt"]["progress"]["blocked_entries"],
                1
            );
            assert!(selected["data"]["blocked"][0]["reason"]
                .as_str()
                .unwrap()
                .contains("non-file"));
        }
    }

    // Nothing from any hostile entry exists anywhere under the data dir, and
    // no symlink was created.
    for path in walk_paths(dir.path()) {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        assert!(
            !name.contains("escape"),
            "hostile entry was written: {}",
            path.display()
        );
        assert!(
            !std::fs::symlink_metadata(&path)
                .unwrap()
                .file_type()
                .is_symlink(),
            "symlink was created: {}",
            path.display()
        );
    }
}

/// A tar archive whose entry names are kept byte for byte. `tar::Builder`
/// refuses `..` and absolute names, so the header name is written directly.
fn tar_with_raw_entry_names(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (name, body) in entries {
        let mut header = tar::Header::new_gnu();
        header.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name.as_bytes());
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(body.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, *body).unwrap();
    }
    builder.into_inner().unwrap()
}

#[tokio::test]
async fn test_library_provider_every_archive_reader_refuses_root_drive_unc_and_climb_names() {
    use std::io::Write as _;

    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let imports_uri = format!("{documents_uri}/Imports");
    for (parent_uri, name) in [
        (root.as_str(), "Documents"),
        (documents_uri.as_str(), "Imports"),
    ] {
        let (status, _) = post_library(
            app.clone(),
            &token,
            "mkdir",
            json!({ "parent_uri": parent_uri, "name": name }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    // One rule for every reader: list, preview, selected extract and
    // whole-archive extract, for ZIP and for tar. Each archive holds one
    // hostile entry and one safe entry.
    let hostile = [
        "C:/drive-slash-escape.txt",
        "C:\\drive-backslash-escape.txt",
        "\\\\server\\share\\unc-escape.txt",
        "/etc/absolute-escape.txt",
        "../dotdot-escape.txt",
    ];
    let unsafe_reason = "library archive entry path must be relative and safe";
    let mut failures = Vec::new();
    for (case, entry_name) in hostile.into_iter().enumerate() {
        let leaf = entry_name.rsplit(['/', '\\']).next().unwrap();
        for format in ["zip", "tar"] {
            let label = format!("{format} {entry_name:?}");
            let (bytes, mime) = if format == "zip" {
                let options = zip::write::SimpleFileOptions::default()
                    .compression_method(zip::CompressionMethod::Stored);
                let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
                writer.start_file(entry_name, options).unwrap();
                writer.write_all(b"escape").unwrap();
                writer.start_file("safe.txt", options).unwrap();
                writer.write_all(b"safe").unwrap();
                (writer.finish().unwrap().into_inner(), "application/zip")
            } else {
                (
                    tar_with_raw_entry_names(&[(entry_name, b"escape"), ("safe.txt", b"safe")]),
                    "application/x-tar",
                )
            };
            let archive_uri = format!("{documents_uri}/Case{case}.{format}");
            let (status, write) = post_library(
                app.clone(),
                &token,
                "write",
                json!({
                    "uri": archive_uri,
                    "mime": mime,
                    "data": base64::engine::general_purpose::STANDARD.encode(bytes),
                }),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{label}");
            assert_eq!(write["status"], "ok", "{label}: {write}");

            // List: the archive is still shown; the hostile entry is a
            // blocked row with the rule's reason, never a safe row.
            let (_, listed) = post_library(
                app.clone(),
                &token,
                "archive_entries",
                json!({ "uri": archive_uri }),
            )
            .await;
            let rows = listed["data"]["entries"]
                .as_array()
                .cloned()
                .unwrap_or_default();
            let hostile_rows: Vec<_> = rows
                .iter()
                .filter(|row| row["path"] != "safe.txt")
                .collect();
            let blocked_by_rule = hostile_rows.len() == 1
                && hostile_rows[0]["kind"] == "blocked"
                && hostile_rows[0]["safety"]["status"] == "blocked"
                && hostile_rows[0]["safety"]["reason"] == unsafe_reason;
            if !blocked_by_rule {
                failures.push(format!("{label} list: {hostile_rows:?}"));
            }

            // Preview: the name is refused as a request, and its last part
            // matches nothing; neither gives the bytes.
            for (requested, message) in [
                (entry_name, unsafe_reason),
                (leaf, "library archive preview entry not found"),
            ] {
                let (_, preview) = post_library(
                    app.clone(),
                    &token,
                    "archive_preview_entry",
                    json!({ "uri": archive_uri, "entry": requested }),
                )
                .await;
                if preview["status"] != "error" || preview["message"] != message {
                    failures.push(format!(
                        "{label} preview {requested:?}: status={} message={} text={}",
                        preview["status"], preview["message"], preview["data"]["preview"]["text"]
                    ));
                }
            }

            // Selected extract: the name is refused as a selection, and the
            // last part matches nothing; the entry is reported as blocked.
            let (_, selected) = post_library(
                app.clone(),
                &token,
                "archive_extract_entries",
                json!({
                    "uri": archive_uri,
                    "destination_uri": imports_uri,
                    "entries": [entry_name],
                }),
            )
            .await;
            if selected["status"] != "error" || selected["message"] != unsafe_reason {
                failures.push(format!(
                    "{label} selected {entry_name:?}: status={} message={} written={}",
                    selected["status"], selected["message"], selected["data"]["written"]
                ));
            }
            let (_, selected) = post_library(
                app.clone(),
                &token,
                "archive_extract_entries",
                json!({
                    "uri": archive_uri,
                    "destination_uri": imports_uri,
                    "entries": [leaf],
                }),
            )
            .await;
            let blocked = &selected["data"]["blocked"];
            if selected["data"]["receipt"]["progress"]["written_entries"] != 0
                || blocked.as_array().map(Vec::len) != Some(1)
                || blocked[0]["reason"] != unsafe_reason
            {
                failures.push(format!(
                    "{label} selected {leaf:?}: written={} blocked={blocked}",
                    selected["data"]["written"]
                ));
            }

            // Whole-archive extract: refused with the rule's message.
            let (_, extracted) = post_library(
                app.clone(),
                &token,
                "extract_archive",
                json!({ "uri": archive_uri }),
            )
            .await;
            if extracted["status"] != "error" || extracted["message"] != unsafe_reason {
                failures.push(format!(
                    "{label} extract: status={} message={}",
                    extracted["status"], extracted["message"]
                ));
            }
        }
    }

    for path in walk_paths(dir.path()) {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        if name.contains("escape") {
            failures.push(format!("hostile entry was written: {}", path.display()));
        }
    }
    assert!(
        failures.is_empty(),
        "{} reader checks failed:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The sentence a Library write gets when it would put a folder deeper than
/// Home starts with (#449).
fn too_deep_refusal(relative: &str) -> String {
    format!(
        "{relative} was not saved: it would be more than 16 folders deep in Documents, and Home \
         does not start with folders that deep. Save it fewer folders down."
    )
}

/// `Documents/1/2/…/levels` relative to the Home root.
fn numbered_folders(levels: usize) -> String {
    let mut path = String::from("Documents");
    for level in 1..=levels {
        path.push_str(&format!("/{level}"));
    }
    path
}

#[tokio::test]
async fn test_library_writes_refuse_folders_deeper_than_home_starts_with() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = |relative: &str| format!("{root}/{relative}");
    let mkdir = |parent: String, name: &str| {
        post_library(
            app.clone(),
            &token,
            "mkdir",
            json!({ "parent_uri": parent, "name": name }),
        )
    };
    let write = |relative: String| {
        post_library(
            app.clone(),
            &token,
            "write",
            json!({
                "uri": uri(&relative),
                "data": base64::engine::general_purpose::STANDARD.encode(b"deep"),
            }),
        )
    };

    // The start walk allows 15 folders below Documents and refuses a 16th.
    let (_, made) = mkdir(root.clone(), "Documents").await;
    assert_eq!(made["status"], "ok", "{made}");
    for level in 1..=15 {
        let (_, made) = mkdir(uri(&numbered_folders(level - 1)), &level.to_string()).await;
        assert_eq!(made["status"], "ok", "level {level}: {made}");
    }
    let deepest = numbered_folders(15);
    let (_, refused) = mkdir(uri(&deepest), "16").await;
    assert_eq!(refused["status"], "error", "{refused}");
    assert_eq!(
        refused["message"],
        too_deep_refusal(&format!("{deepest}/16"))
    );
    assert!(!library_object_path(dir.path(), &uri(&format!("{deepest}/16"))).exists());

    // A file in the deepest folder is saved; one that needs a 16th folder is
    // refused, and no folder is made for it.
    let (_, saved) = write(format!("{deepest}/a.txt")).await;
    assert_eq!(saved["status"], "ok", "{saved}");
    let (_, refused) = write(format!("{deepest}/16/a.txt")).await;
    assert_eq!(refused["status"], "error", "{refused}");
    assert_eq!(
        refused["message"],
        too_deep_refusal(&format!("{deepest}/16/a.txt"))
    );
    assert!(!library_object_path(dir.path(), &uri(&format!("{deepest}/16"))).exists());

    // Another spelling of the same folder gets the same answer: empty
    // segments, which the writer skips, and another case, which a
    // case-insensitive volume folds.
    let (_, refused) = write(format!("/{}", deepest.replace('/', "//") + "//16/a.txt")).await;
    assert_eq!(refused["status"], "error", "{refused}");
    assert_eq!(
        refused["message"],
        too_deep_refusal(&format!("{deepest}/16/a.txt"))
    );
    let folded = deepest.replacen("Documents", "dOCUMENTS", 1);
    let (_, refused) = mkdir(uri(&folded), "16").await;
    assert_eq!(refused["status"], "error", "{refused}");
    assert_eq!(
        refused["message"],
        too_deep_refusal(&format!("{folded}/16"))
    );
    assert!(!library_object_path(dir.path(), &uri(&format!("{deepest}/16"))).exists());

    // Copy and move check the whole folder before writing: Tree/x/y moved
    // under 14 folders would put x 16 deep.
    for (parent, name) in [
        ("Documents", "Tree"),
        ("Documents/Tree", "x"),
        ("Documents/Tree/x", "y"),
    ] {
        let (_, made) = mkdir(uri(parent), name).await;
        assert_eq!(made["status"], "ok", "{made}");
    }
    let (_, saved) = write("Documents/Tree/x/y/b.txt".to_string()).await;
    assert_eq!(saved["status"], "ok", "{saved}");
    let too_deep_parent = numbered_folders(14);
    for op in ["copy", "move"] {
        let (_, refused) = post_library(
            app.clone(),
            &token,
            op,
            json!({ "uri": uri("Documents/Tree"), "target_parent_uri": uri(&too_deep_parent) }),
        )
        .await;
        assert_eq!(refused["status"], "error", "{op}: {refused}");
        assert_eq!(
            refused["message"],
            too_deep_refusal(&format!("{too_deep_parent}/Tree/x")),
            "{op}"
        );
        assert!(
            !library_object_path(dir.path(), &uri(&format!("{too_deep_parent}/Tree"))).exists()
        );
        assert!(library_object_path(dir.path(), &uri("Documents/Tree/x/y/b.txt")).is_file());
    }
    // Two folders up, y is 15 deep: allowed.
    let (_, copied) = post_library(
        app.clone(),
        &token,
        "copy",
        json!({ "uri": uri("Documents/Tree"), "target_parent_uri": uri(&numbered_folders(12)) }),
    )
    .await;
    assert_eq!(copied["status"], "ok", "{copied}");
}

#[tokio::test]
async fn test_library_archive_extract_refuses_folders_deeper_than_home_starts_with_and_too_many_entries(
) {
    use std::io::Write as _;

    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = |relative: &str| format!("{root}/{relative}");
    for (parent, name) in [(root.clone(), "Documents"), (uri("Documents"), "Imports")] {
        let (_, made) = post_library(
            app.clone(),
            &token,
            "mkdir",
            json!({ "parent_uri": parent, "name": name }),
        )
        .await;
        assert_eq!(made["status"], "ok", "{made}");
    }
    let entry = |folders: usize, file: &str| {
        let mut name = String::new();
        for level in 1..=folders {
            name.push_str(&format!("{level}/"));
        }
        name + file
    };
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let archive_of = |format: &str, names: &[String]| {
        if format == "zip" {
            let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
            for name in names {
                writer.start_file(name.as_str(), options).unwrap();
                writer.write_all(b"x").unwrap();
            }
            return writer.finish().unwrap().into_inner();
        }
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        for name in names {
            let mut header = tar::Header::new_gnu();
            header.set_size(1);
            header.set_mode(0o644);
            builder.append_data(&mut header, name, &b"x"[..]).unwrap();
        }
        builder.into_inner().unwrap().finish().unwrap()
    };
    let upload = |relative: String, bytes: Vec<u8>| {
        let (app, token, target) = (app.clone(), token.clone(), uri(&relative));
        async move { put_library_upload(app, &token, &target, Vec::leak(bytes)).await }
    };
    let extract = |relative: &str| {
        post_library(
            app.clone(),
            &token,
            "extract_archive",
            json!({ "uri": uri(relative) }),
        )
    };

    for format in ["zip", "tar.gz"] {
        // Extracted into Documents/Deep, 15 archive folders put the last one
        // 16 deep: refused by name, and no folder or file is left behind.
        let deep = format!("Deep-{}", format.replace('.', "-"));
        let (status, _, uploaded) = upload(
            format!("Documents/{deep}.{format}"),
            archive_of(format, &[entry(2, "shallow.txt"), entry(15, "deep.txt")]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{uploaded}");
        let (_, refused) = extract(&format!("Documents/{deep}.{format}")).await;
        assert_eq!(refused["status"], "error", "{format}: {refused}");
        assert_eq!(
            refused["message"],
            too_deep_refusal(&format!("Documents/{deep}/{}", entry(15, "deep.txt"))),
            "{format}"
        );
        assert!(!library_object_path(dir.path(), &uri(&format!("Documents/{deep}"))).exists());

        // A selected extract lists that entry as blocked and writes the rest.
        let (_, selected) = post_library(
            app.clone(),
            &token,
            "archive_extract_entries",
            json!({
                "uri": uri(&format!("Documents/{deep}.{format}")),
                "destination_uri": uri("Documents/Imports"),
                "entries": [entry(2, "shallow.txt"), entry(15, "deep.txt")],
            }),
        )
        .await;
        assert_eq!(selected["status"], "ok", "{format}: {selected}");
        assert_eq!(
            selected["data"]["receipt"]["status"],
            "completed_with_blocked_entries"
        );
        let blocked = selected["data"]["blocked"].as_array().unwrap();
        assert_eq!(blocked.len(), 1, "{selected}");
        assert_eq!(blocked[0]["path"], entry(15, "deep.txt"));
        assert_eq!(
            blocked[0]["reason"],
            too_deep_refusal(&format!("Documents/Imports/{}", entry(15, "deep.txt")))
        );
        assert!(!library_object_path(
            dir.path(),
            &uri(&format!("Documents/Imports/{}", entry(14, "15")))
        )
        .exists());

        // 14 archive folders are allowed.
        let allowed = format!("Allowed-{}", format.replace('.', "-"));
        let (status, _, uploaded) = upload(
            format!("Documents/{allowed}.{format}"),
            archive_of(format, &[entry(14, "ok.txt")]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{uploaded}");
        let (_, extracted) = extract(&format!("Documents/{allowed}.{format}")).await;
        assert_eq!(extracted["status"], "ok", "{format}: {extracted}");
        assert!(library_object_path(
            dir.path(),
            &uri(&format!("Documents/{allowed}/{}", entry(14, "ok.txt")))
        )
        .is_file());

        // More than 10000 entries: refused by the archive's name, whole and
        // selected, before anything is written.
        let many = format!("Many-{}", format.replace('.', "-"));
        let names: Vec<String> = (0..=10_000).map(|index| format!("f{index}")).collect();
        let (status, _, uploaded) = upload(
            format!("Documents/{many}.{format}"),
            archive_of(format, &names),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{uploaded}");
        let (_, refused) = extract(&format!("Documents/{many}.{format}")).await;
        assert_eq!(refused["status"], "error", "{format}: {refused}");
        assert_eq!(
            refused["message"],
            format!(
                "Documents/{many}.{format} holds more than 10000 entries; Library extracts from \
                 archives of up to 10000 entries."
            )
        );
        assert!(!library_object_path(dir.path(), &uri(&format!("Documents/{many}"))).exists());
        let (_, refused) = post_library(
            app.clone(),
            &token,
            "archive_extract_entries",
            json!({
                "uri": uri(&format!("Documents/{many}.{format}")),
                "destination_uri": uri("Documents/Imports"),
                "entries": ["f0"],
            }),
        )
        .await;
        assert_eq!(refused["status"], "error", "{format}: {refused}");
        assert!(
            refused["message"]
                .as_str()
                .unwrap()
                .starts_with(&format!("{many}.{format} holds more than 10000 entries")),
            "{refused}"
        );
        assert!(!library_object_path(dir.path(), &uri("Documents/Imports/f0")).exists());
    }
}

/// #449: an archive is refused by what it expands to, by its declared sizes
/// before anything is read; a whole extraction that fails while writing
/// says so and that what it extracted before stays.
#[tokio::test]
async fn test_library_archive_extract_bounds_expansion_and_reports_a_stopped_extraction() {
    use std::io::{Read as _, Write as _};

    const MIB: u64 = 1024 * 1024;
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = |relative: &str| format!("{root}/{relative}");
    for (parent, name) in [(root.clone(), "Documents"), (uri("Documents"), "Imports")] {
        let (_, made) = post_library(
            app.clone(),
            &token,
            "mkdir",
            json!({ "parent_uri": parent, "name": name }),
        )
        .await;
        assert_eq!(made["status"], "ok", "{made}");
    }
    let upload = |relative: &str, bytes: Vec<u8>| {
        let (app, token, target) = (app.clone(), token.clone(), uri(relative));
        async move {
            let (status, _, uploaded) =
                put_library_upload(app, &token, &target, Vec::leak(bytes)).await;
            assert_eq!(status, StatusCode::OK, "{uploaded}");
        }
    };
    let extract = |relative: &str| {
        post_library(
            app.clone(),
            &token,
            "extract_archive",
            json!({ "uri": uri(relative) }),
        )
    };
    let deflated = zip::write::SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated);
    let zeros_zip = |name: &str, len: u64| {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        writer.start_file(name, deflated).unwrap();
        std::io::copy(&mut std::io::repeat(0).take(len), &mut writer).unwrap();
        writer.finish().unwrap().into_inner()
    };

    // One entry of 100 MiB + 1 byte, a few hundred KiB compressed: refused
    // by name, whole and selected, and nothing is written.
    upload("Documents/Big.zip", zeros_zip("big.bin", 100 * MIB + 1)).await;
    let (_, refused) = extract("Documents/Big.zip").await;
    assert_eq!(
        refused["message"],
        "big.bin in Documents/Big.zip would be more than 100 MiB once extracted; Library \
         extracts files of up to 100 MiB from an archive.",
        "{refused}"
    );
    assert!(!library_object_path(dir.path(), &uri("Documents/Big")).exists());
    let (_, refused) = post_library(
        app.clone(),
        &token,
        "archive_extract_entries",
        json!({
            "uri": uri("Documents/Big.zip"),
            "destination_uri": uri("Documents/Imports"),
            "entries": ["big.bin"],
        }),
    )
    .await;
    assert_eq!(
        refused["message"],
        "big.bin in Big.zip would be more than 100 MiB once extracted; Library extracts files \
         of up to 100 MiB from an archive.",
        "{refused}"
    );
    assert!(!library_object_path(dir.path(), &uri("Documents/Imports/big.bin")).exists());

    // The same entry in a tar.gz: its header is refused before its body is
    // expanded.
    let tar_gz = {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        let mut header = tar::Header::new_gnu();
        header.set_size(100 * MIB + 1);
        header.set_mode(0o644);
        builder
            .append_data(
                &mut header,
                "big.bin",
                std::io::repeat(0).take(100 * MIB + 1),
            )
            .unwrap();
        builder.into_inner().unwrap().finish().unwrap()
    };
    upload("Documents/BigTar.tar.gz", tar_gz).await;
    let (_, refused) = extract("Documents/BigTar.tar.gz").await;
    assert_eq!(
        refused["message"],
        "big.bin in Documents/BigTar.tar.gz would be more than 100 MiB once extracted; Library \
         extracts files of up to 100 MiB from an archive.",
        "{refused}"
    );
    assert!(!library_object_path(dir.path(), &uri("Documents/BigTar")).exists());

    // A 2 MiB GNU long name, held in memory by the tar reader before the
    // entry it names: refused once 1 MiB of it is read.
    let long_name = {
        let mut builder = tar::Builder::new(flate2::write::GzEncoder::new(
            Vec::new(),
            flate2::Compression::default(),
        ));
        let mut header = tar::Header::new_gnu();
        header.set_entry_type(tar::EntryType::GNULongName);
        header.set_size(2 * MIB);
        header.set_mode(0o644);
        header.as_gnu_mut().unwrap().name[..13].copy_from_slice(b"././@LongLink");
        header.set_cksum();
        builder
            .append(&header, std::io::repeat(b'a').take(2 * MIB))
            .unwrap();
        let mut file = tar::Header::new_gnu();
        file.set_size(1);
        file.set_mode(0o644);
        builder.append_data(&mut file, "x.txt", &b"x"[..]).unwrap();
        builder.into_inner().unwrap().finish().unwrap()
    };
    upload("Documents/LongName.tar.gz", long_name).await;
    let (_, refused) = extract("Documents/LongName.tar.gz").await;
    assert_eq!(
        refused["message"],
        "Documents/LongName.tar.gz holds an entry name or header of more than 1 MiB; Library \
         does not open archives like that.",
        "{refused}"
    );
    assert!(!library_object_path(dir.path(), &uri("Documents/LongName")).exists());

    // Eleven entries of 100 MiB each, 1100 MiB in all: refused as a whole.
    let many = {
        let base = zeros_zip("f0", 100 * MIB);
        let mut source = zip::ZipArchive::new(std::io::Cursor::new(base)).unwrap();
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for index in 0..11 {
            let file = source.by_name("f0").unwrap();
            writer
                .raw_copy_file_rename(file, format!("f{index}"))
                .unwrap();
        }
        writer.finish().unwrap().into_inner()
    };
    upload("Documents/Many.zip", many).await;
    let (_, refused) = extract("Documents/Many.zip").await;
    assert_eq!(
        refused["message"],
        "Documents/Many.zip would be more than 1024 MiB once extracted; Library extracts up to \
         1024 MiB from one archive.",
        "{refused}"
    );
    assert!(!library_object_path(dir.path(), &uri("Documents/Many")).exists());

    // Failures the first pass cannot see stop the extraction; the message
    // says the files extracted before stay, and they do.
    let stored =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let zip_of = |entries: &[(&str, &[u8])]| {
        let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, body) in entries {
            writer.start_file(*name, stored).unwrap();
            writer.write_all(body).unwrap();
        }
        writer.finish().unwrap().into_inner()
    };
    upload(
        "Documents/Clash.zip",
        zip_of(&[
            ("ok.txt", b"ok".as_slice()),
            ("a", b"file".as_slice()),
            ("a/b", b"inside".as_slice()),
        ]),
    )
    .await;
    let (_, failed) = extract("Documents/Clash.zip").await;
    assert_eq!(failed["status"], "error", "{failed}");
    let message = failed["message"].as_str().unwrap();
    assert!(message.starts_with("Extraction stopped: "), "{message}");
    assert!(
        message.ends_with(". Files extracted before this stay in Documents/Clash."),
        "{message}"
    );
    assert!(library_object_path(dir.path(), &uri("Documents/Clash/ok.txt")).is_file());

    let mut damaged = zip_of(&[
        ("ok.txt", b"ok".as_slice()),
        ("x.txt", b"0123456789abcdef".as_slice()),
    ]);
    let body = damaged
        .windows(16)
        .position(|window| window == b"0123456789abcdef")
        .unwrap();
    damaged[body] = b'X';
    upload("Documents/Damaged.zip", damaged).await;
    let (_, failed) = extract("Documents/Damaged.zip").await;
    let message = failed["message"].as_str().unwrap();
    assert!(message.starts_with("Extraction stopped: "), "{failed}");
    assert!(
        message.ends_with(". Files extracted before this stay in Documents/Damaged."),
        "{message}"
    );
    assert!(library_object_path(dir.path(), &uri("Documents/Damaged/ok.txt")).is_file());
    assert!(!library_object_path(dir.path(), &uri("Documents/Damaged/x.txt")).exists());
}

/// #432 (display only): an entry name with a line break or a bidi override
/// is shown escaped, on one line and in order; its raw `path` stays the key
/// that preview and extract take.
#[tokio::test]
async fn test_library_archive_entry_names_with_control_or_bidi_characters_are_shown_escaped() {
    use std::io::Write as _;

    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let (_, made) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({ "parent_uri": root, "name": "Documents" }),
    )
    .await;
    assert_eq!(made["status"], "ok", "{made}");

    let reversed = "Notes/evil\u{202e}txt.exe";
    let broken = "a\nError: forged.txt";
    let blocked = "../\u{202e}up.txt";
    let options =
        zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
    let mut writer = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for name in [reversed, broken, blocked] {
        writer.start_file(name, options).unwrap();
        writer.write_all(b"text").unwrap();
    }
    let zip_uri = format!("{documents_uri}/Names.zip");
    let (_, written) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": zip_uri,
            "data": base64::engine::general_purpose::STANDARD
                .encode(writer.finish().unwrap().into_inner()),
        }),
    )
    .await;
    assert_eq!(written["status"], "ok", "{written}");

    let (_, listed) = post_library(
        app.clone(),
        &token,
        "archive_entries",
        json!({ "uri": zip_uri }),
    )
    .await;
    let rows = listed["data"]["entries"].as_array().unwrap();
    let row = |path: &str| {
        rows.iter()
            .find(|row| row["path"] == path || row["display_path"] == path)
            .unwrap_or_else(|| panic!("no row for {path:?}: {listed}"))
    };
    assert_eq!(row(reversed)["display_path"], "Notes/evil\\u{202e}txt.exe");
    assert_eq!(row(reversed)["name"], "evil\\u{202e}txt.exe");
    assert_eq!(row(broken)["display_path"], "a\\u{a}Error: forged.txt");
    assert_eq!(row(broken)["name"], "a\\u{a}Error: forged.txt");
    let refused = row("../\\u{202e}up.txt");
    assert_eq!(refused["kind"], "blocked");
    assert_eq!(refused["path"], "../\\u{202e}up.txt");
    for entry in rows {
        for field in ["display_path", "name"] {
            let shown = entry[field].as_str().unwrap();
            assert!(!shown.contains(['\n', '\u{202e}']), "{field}: {shown:?}");
        }
    }

    // The raw path still previews and extracts the entry.
    let (_, preview) = post_library(
        app.clone(),
        &token,
        "archive_preview_entry",
        json!({ "uri": zip_uri, "entry": reversed }),
    )
    .await;
    assert_eq!(preview["status"], "ok", "{preview}");
    assert_eq!(
        preview["data"]["entry"]["display_path"],
        "Notes/evil\\u{202e}txt.exe"
    );
    assert_eq!(preview["data"]["entry"]["name"], "evil\\u{202e}txt.exe");
    let (_, extracted) = post_library(
        app.clone(),
        &token,
        "archive_extract_entries",
        json!({
            "uri": zip_uri,
            "destination_uri": documents_uri,
            "entries": [reversed],
        }),
    )
    .await;
    assert_eq!(extracted["status"], "ok", "{extracted}");
    assert!(library_object_path(dir.path(), &format!("{documents_uri}/{reversed}")).is_file());
}

#[tokio::test]
async fn test_library_gateway_reads_webspace_files_through_runtime_provider() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_webspace_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);

    let uri = format!("localhost://WebSpaces/Elastos/content/{TEST_CIDV1}");
    let (read_status, read) = post_library(
        app.clone(),
        &token,
        "read",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(read_status, StatusCode::OK);
    assert_eq!(read["status"], "ok");
    assert_eq!(read["data"]["object"]["kind"], "file");
    assert_eq!(
        read["data"]["object"]["metadata"]["target_uri"],
        format!("elastos://{TEST_CIDV1}")
    );
    assert_eq!(
        read["data"]["object"]["metadata"]["provider"],
        "content-provider"
    );
    assert_eq!(
        read["data"]["object"]["metadata"]["webspace_kind"],
        "file-endpoint"
    );
    assert_eq!(read["data"]["object"]["metadata"]["resolver"], "builtin");
    assert_eq!(read["data"]["encoding"], "base64");
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(read["data"]["data"].as_str().unwrap())
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["target_uri"], format!("elastos://{TEST_CIDV1}"));

    let (download_status, headers, download_bytes) = get_library_download(app, &token, &uri).await;
    assert_eq!(download_status, StatusCode::OK);
    assert_eq!(download_bytes, bytes);
    assert_eq!(
        headers
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("application/json"),
    );
    let expected_disposition = format!("attachment; filename=\"{TEST_CIDV1}\"");
    assert_eq!(
        headers
            .get(axum::http::header::CONTENT_DISPOSITION)
            .and_then(|value| value.to_str().ok()),
        Some(expected_disposition.as_str()),
    );
}

#[tokio::test]
async fn test_library_gateway_reads_external_webspace_file_through_adapter_cache() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_webspace_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);

    let uri = "localhost://WebSpaces/Cloud/Drive/Project X/file.pdf";
    let (read_status, read) = post_library(
        app,
        &token,
        "read",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(read_status, StatusCode::OK);
    assert_eq!(read["status"], "ok");
    assert_eq!(read["data"]["object"]["kind"], "file");
    assert_eq!(
        read["data"]["object"]["metadata"]["resolver"],
        "cloud-drive"
    );
    assert_eq!(
        read["data"]["object"]["metadata"]["target_uri"],
        "cloud://drive/Drive/Project X/file.pdf"
    );
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(read["data"]["data"].as_str().unwrap())
        .unwrap();
    assert_eq!(bytes, b"cloud adapter bytes");
}

#[tokio::test]
async fn test_library_gateway_operator_webspace_adapter_caches_bytes_and_viewer() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_webspace_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    write_test_static_capsule(
        dir.path(),
        DOCUMENTS_CAPSULE_ID,
        "viewer",
        "Test Documents viewer",
        "<!doctype html><title>Documents Viewer</title>",
    );

    let uri = "localhost://WebSpaces/Operator/Projects/Brief.md";
    let (read_status, read) = post_library(
        app.clone(),
        &token,
        "read",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(read_status, StatusCode::OK);
    assert_eq!(read["status"], "ok");
    let object = &read["data"]["object"];
    assert_eq!(object["kind"], "file");
    assert_eq!(object["mime"], "text/plain");
    assert_eq!(object["viewer"], "documents");
    assert_eq!(object["viewers"][0]["id"], "documents");
    assert_eq!(object["metadata"]["resolver"], "operator-drive");
    assert_eq!(
        object["metadata"]["target_uri"],
        "operator://drive/Projects/Brief.md"
    );
    assert_eq!(object["metadata"]["cache_state"], "content_cached");
    assert_eq!(object["metadata"]["resolver_state"], "materialized-local");
    assert_eq!(object["metadata"]["webspace_kind"], "materialized-file");
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(read["data"]["data"].as_str().unwrap())
        .unwrap();
    assert_eq!(bytes, b"# Operator Brief\n\nAdapter-backed bytes.\n");

    let (stat_status, stat) = post_library(
        app.clone(),
        &token,
        "stat",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(stat_status, StatusCode::OK);
    assert_eq!(stat["status"], "ok");
    assert_eq!(
        stat["data"]["object"]["metadata"]["cache_state"],
        "content_cached"
    );
    assert_eq!(stat["data"]["object"]["viewer"], "documents");

    let (second_read_status, second_read) = post_library(
        app,
        &token,
        "read",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(second_read_status, StatusCode::OK);
    let second_bytes = base64::engine::general_purpose::STANDARD
        .decode(second_read["data"]["data"].as_str().unwrap())
        .unwrap();
    assert_eq!(second_bytes, bytes);
    assert_eq!(
        second_read["data"]["object"]["metadata"]["cache_state"],
        "content_cached"
    );
}

#[tokio::test]
async fn test_library_gateway_lists_external_webspace_archive_entries_without_resolver_leak() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_webspace_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let archive_token = app_token_for_authority(dir.path(), "archive-manager", &authority);
    write_test_static_capsule(
        dir.path(),
        "archive-manager",
        "viewer",
        "Test Archive viewer",
        "<!doctype html><title>Archive</title>",
    );

    let uri = "localhost://WebSpaces/Operator/Projects/Bundle.zip";
    let encoded_uri = uri.replace(':', "%3A").replace('/', "%2F");
    let viewer_entries = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("GET")
                .uri(format!(
                    "/api/viewers/archive-manager/library-object?uri={encoded_uri}&entries=true"
                ))
                .header("x-elastos-home-token", archive_token.clone())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let viewer_entries_status = viewer_entries.status();
    let viewer_body = axum::body::to_bytes(viewer_entries.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        viewer_entries_status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&viewer_body)
    );
    let viewer_entries: serde_json::Value = serde_json::from_slice(&viewer_body).unwrap();
    assert_eq!(viewer_entries["status"], "ok");
    assert_eq!(
        viewer_entries["data"]["schema"],
        "elastos.library.archive-entries/v1"
    );
    assert_eq!(viewer_entries["data"]["family"], "zip");
    assert_eq!(
        viewer_entries["data"]["object"]["metadata"]["resolver_target_redacted"],
        true
    );
    assert_eq!(
        viewer_entries["data"]["object"]["metadata"]["target_uri"],
        serde_json::Value::Null
    );
    assert!(viewer_entries["data"]["entries"]
        .as_array()
        .unwrap()
        .iter()
        .any(|entry| entry["path"] == "Nested/deep.txt" && entry["safety"]["status"] == "safe"));
    assert!(!serde_json::to_string(&viewer_entries)
        .unwrap()
        .contains("operator://"));

    let viewer_preview = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("GET")
                .uri(format!(
                    "/api/viewers/archive-manager/library-object?uri={encoded_uri}&preview_entry=Nested%2Fdeep.txt"
                ))
                .header("x-elastos-home-token", archive_token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let viewer_preview_status = viewer_preview.status();
    let viewer_preview_body = axum::body::to_bytes(viewer_preview.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        viewer_preview_status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&viewer_preview_body)
    );
    let viewer_preview: serde_json::Value = serde_json::from_slice(&viewer_preview_body).unwrap();
    assert_eq!(
        viewer_preview["data"]["schema"],
        "elastos.library.archive-preview-entry/v1"
    );
    assert_eq!(viewer_preview["data"]["preview"]["text"], "zip nested");
    assert!(!serde_json::to_string(&viewer_preview)
        .unwrap()
        .contains("operator://"));

    let (provider_status, provider_entries) = post_library(
        app,
        &token,
        "archive_entries",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(provider_status, StatusCode::OK);
    assert_eq!(provider_entries["status"], "ok");
    assert!(!serde_json::to_string(&provider_entries)
        .unwrap()
        .contains("operator://"));
}

#[tokio::test]
async fn test_library_gateway_imports_external_webspace_archive_entries_to_local_library() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_webspace_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let archive_token = app_token_for_authority(dir.path(), "archive-manager", &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let imports_uri = format!("{documents_uri}/Imports");
    let source_uri = "localhost://WebSpaces/Operator/Projects/Bundle.zip";
    let encoded_source_uri = source_uri.replace(':', "%3A").replace('/', "%2F");
    write_test_static_capsule(
        dir.path(),
        "archive-manager",
        "viewer",
        "Test Archive viewer",
        "<!doctype html><title>Archive</title>",
    );

    let (mkdir_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": root,
            "name": "Documents",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);
    let (imports_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": documents_uri,
            "name": "Imports",
        }),
    )
    .await;
    assert_eq!(imports_status, StatusCode::OK);

    let viewer_extract = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri(format!(
                    "/api/viewers/archive-manager/library-object?uri={encoded_source_uri}"
                ))
                .header("x-elastos-home-token", archive_token)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "destination_uri": imports_uri,
                        "entries": ["Nested/deep.txt"],
                        "conflict_policy": "replace",
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let viewer_extract_status = viewer_extract.status();
    let viewer_body = axum::body::to_bytes(viewer_extract.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        viewer_extract_status,
        StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&viewer_body)
    );
    let viewer_extract: serde_json::Value = serde_json::from_slice(&viewer_body).unwrap();
    assert_eq!(viewer_extract["status"], "ok");
    assert_eq!(
        viewer_extract["data"]["schema"],
        "elastos.library.archive-extract-entries/v1"
    );
    assert_eq!(viewer_extract["data"]["receipt"]["status"], "completed");
    assert_eq!(
        viewer_extract["data"]["written"][0]["uri"],
        format!("{imports_uri}/Nested/deep.txt")
    );
    assert!(!serde_json::to_string(&viewer_extract)
        .unwrap()
        .contains("operator://"));

    let (read_status, read) = post_library(
        app,
        &token,
        "read",
        json!({
            "uri": format!("{imports_uri}/Nested/deep.txt"),
        }),
    )
    .await;
    assert_eq!(read_status, StatusCode::OK);
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(read["data"]["data"].as_str().unwrap())
        .unwrap();
    assert_eq!(String::from_utf8(bytes).unwrap(), "zip nested");
}

#[tokio::test]
async fn test_library_gateway_webspace_archive_writeback_requires_mutable_write_adapter() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_webspace_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let source_uri = "localhost://WebSpaces/Operator/Projects/Bundle.zip";

    let (readonly_status, readonly) = post_library(
        app.clone(),
        &token,
        "archive_extract_entries",
        json!({
            "uri": source_uri,
            "destination_uri": "localhost://WebSpaces/Operator/Projects",
            "entries": ["alpha.txt"],
            "conflict_policy": "replace",
        }),
    )
    .await;
    assert_eq!(readonly_status, StatusCode::OK);
    assert_eq!(readonly["status"], "error");
    assert!(
        readonly["message"]
            .as_str()
            .unwrap()
            .contains("mutable destination Space"),
        "{readonly}"
    );

    let (writeback_status, writeback) = post_library(
        app.clone(),
        &token,
        "archive_extract_entries",
        json!({
            "uri": source_uri,
            "destination_uri": "localhost://WebSpaces/OperatorMutable/Folder",
            "entries": ["alpha.txt"],
            "conflict_policy": "replace",
        }),
    )
    .await;
    assert_eq!(writeback_status, StatusCode::OK);
    assert_eq!(writeback["status"], "ok");
    assert_eq!(writeback["data"]["receipt"]["status"], "completed");
    assert_eq!(
        writeback["data"]["written"][0]["webspace"]["write_back"],
        "resolver_synced"
    );
    assert_eq!(
        writeback["data"]["written"][0]["uri"],
        "localhost://WebSpaces/OperatorMutable/Folder/alpha.txt"
    );
    assert!(!serde_json::to_string(&writeback)
        .unwrap()
        .contains("operator://"));

    let (read_status, read) = post_library(
        app,
        &token,
        "read",
        json!({
            "uri": "localhost://WebSpaces/OperatorMutable/Folder/alpha.txt",
        }),
    )
    .await;
    assert_eq!(read_status, StatusCode::OK);
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(read["data"]["data"].as_str().unwrap())
        .unwrap();
    assert_eq!(String::from_utf8(bytes).unwrap(), "zip alpha");
}

#[tokio::test]
async fn test_library_gateway_webspace_sync_caches_adapter_bytes_without_foreground_read() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_webspace_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    write_test_static_capsule(
        dir.path(),
        DOCUMENTS_CAPSULE_ID,
        "viewer",
        "Test Documents viewer",
        "<!doctype html><title>Documents Viewer</title>",
    );

    let uri = "localhost://WebSpaces/Operator/Projects/Brief.md";
    let expected = b"# Operator Brief\n\nAdapter-backed bytes.\n";
    let (sync_status, sync) = post_library(
        app.clone(),
        &token,
        "sync",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(sync_status, StatusCode::OK);
    assert_eq!(sync["status"], "ok");
    let receipt = &sync["data"]["receipt"];
    assert_eq!(receipt["schema"], "elastos.webspace.byte-sync-receipt/v1");
    assert_eq!(receipt["action"], "bytes_cached_from_adapter");
    assert_eq!(receipt["foreground_read"], false);
    assert_eq!(receipt["bytes_exposed"], false);
    assert_eq!(receipt["content_synced"], true);
    assert_eq!(receipt["bytes_cached"], expected.len());
    assert_eq!(
        receipt["availability_hint"]["schema"],
        "elastos.webspace.availability-hint/v1"
    );
    assert_eq!(receipt["availability_hint"]["status"], "resolver_cached");
    assert_eq!(
        receipt["availability_hint"]["target_uri"],
        "operator://drive/Projects/Brief.md"
    );
    assert_eq!(
        receipt["availability_hint"]["not_content_availability"],
        true
    );
    assert!(receipt.get("data").is_none());
    assert_eq!(sync["data"]["object"]["availability"], "resolver-cached");
    assert_eq!(
        sync["data"]["object"]["metadata"]["cache_state"],
        "content_cached"
    );
    assert_eq!(
        sync["data"]["object"]["metadata"]["availability_hint"]["status"],
        "resolver_cached"
    );
    assert_eq!(sync["data"]["object"]["viewer"], "documents");

    let (stat_status, stat) = post_library(
        app.clone(),
        &token,
        "stat",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(stat_status, StatusCode::OK);
    assert_eq!(
        stat["data"]["object"]["metadata"]["cache_state"],
        "content_cached"
    );
    assert_eq!(
        stat["data"]["object"]["metadata"]["webspace_kind"],
        "materialized-file"
    );
    assert_eq!(stat["data"]["object"]["availability"], "resolver-cached");
    assert_eq!(
        stat["data"]["object"]["metadata"]["availability_hint"]["scope"],
        "resolver"
    );

    let (read_status, read) = post_library(
        app,
        &token,
        "read",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(read_status, StatusCode::OK);
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(read["data"]["data"].as_str().unwrap())
        .unwrap();
    assert_eq!(bytes, expected);
    assert_eq!(
        read["data"]["object"]["metadata"]["cache_state"],
        "content_cached"
    );
    assert_eq!(read["data"]["object"]["availability"], "resolver-cached");
}

#[tokio::test]
async fn test_library_gateway_syncs_operator_mutable_webspace_file_to_resolver() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_webspace_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let uri = "localhost://WebSpaces/OperatorMutable/Folder/note.txt";

    let (write_status, write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"operator mutable bytes"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    assert_eq!(write["status"], "ok");
    assert_eq!(
        write["data"]["object"]["metadata"]["sync_state"],
        "manual_pending"
    );
    assert_eq!(
        write["data"]["object"]["metadata"]["target_uri"],
        "operator://drive/Writable/Folder/note.txt"
    );

    let (sync_status, sync) = post_library(
        app.clone(),
        &token,
        "sync",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(sync_status, StatusCode::OK);
    assert_eq!(sync["status"], "ok");
    let receipt = &sync["data"]["receipt"];
    assert_eq!(
        receipt["schema"],
        "elastos.webspace.resolver-sync-receipt/v1"
    );
    assert_eq!(receipt["action"], "resolver_write_synced");
    assert_eq!(receipt["resolver_synced"], true);
    assert_eq!(receipt["content_synced"], true);
    assert_eq!(receipt["fail_closed"], false);
    assert_eq!(receipt["conflict"], false);
    assert_eq!(receipt["bytes_exposed"], false);
    assert_eq!(receipt["bytes_synced"], b"operator mutable bytes".len());
    assert_eq!(receipt["provider"], "operator-drive-adapter");
    assert_eq!(
        receipt["availability_hint"]["schema"],
        "elastos.webspace.availability-hint/v1"
    );
    assert_eq!(receipt["availability_hint"]["status"], "resolver_synced");
    assert_eq!(
        receipt["availability_hint"]["not_content_availability"],
        true
    );
    assert_eq!(
        receipt["target_uri"],
        "operator://drive/Writable/Folder/note.txt"
    );
    assert_eq!(
        receipt["adapter_receipt"]["schema"],
        "elastos.webspace.adapter.write-bytes-receipt/v1"
    );
    assert_eq!(
        sync["data"]["object"]["metadata"]["sync_state"],
        "manual_synced"
    );
    assert_eq!(sync["data"]["object"]["availability"], "resolver-synced");
    assert_eq!(
        sync["data"]["object"]["metadata"]["availability_hint"]["status"],
        "resolver_synced"
    );

    let (stat_status, stat) = post_library(
        app,
        &token,
        "stat",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(stat_status, StatusCode::OK);
    assert_eq!(
        stat["data"]["object"]["metadata"]["sync_state"],
        "manual_synced"
    );
    assert_eq!(stat["data"]["object"]["availability"], "resolver-synced");
}

#[tokio::test]
async fn test_library_gateway_webspace_sync_fails_closed_without_write_adapter() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_webspace_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let uri = "localhost://WebSpaces/Mutable/Folder/no-adapter.txt";

    let (write_status, write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"local mutable bytes"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    assert_eq!(write["status"], "ok");
    assert_eq!(
        write["data"]["object"]["metadata"]["sync_state"],
        "manual_pending"
    );

    let (sync_status, sync) = post_library(
        app,
        &token,
        "sync",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(sync_status, StatusCode::OK);
    assert_eq!(sync["status"], "ok");
    let receipt = &sync["data"]["receipt"];
    assert_eq!(
        receipt["schema"],
        "elastos.webspace.resolver-sync-receipt/v1"
    );
    assert_eq!(receipt["action"], "resolver_write_unavailable");
    assert_eq!(receipt["resolver_synced"], false);
    assert_eq!(receipt["content_synced"], false);
    assert_eq!(receipt["fail_closed"], true);
    assert_eq!(receipt["conflict"], false);
    assert_eq!(receipt["bytes_exposed"], false);
    assert_eq!(
        sync["data"]["object"]["metadata"]["sync_state"],
        "manual_pending"
    );
}

#[tokio::test]
async fn test_library_gateway_unmounted_operator_webspace_is_not_configured() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_unmounted_operator_webspace_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);

    let (status, stat) = post_library(
        app,
        &token,
        "stat",
        json!({
            "uri": "localhost://WebSpaces/Operator",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(stat["status"], "error");
    assert_eq!(stat["code"], "library_error");
    let message = stat["message"].as_str().unwrap();
    assert!(
        message.contains("unknown WebSpace moniker: Operator"),
        "{stat}"
    );
    assert!(message.contains("stat_failed"), "{stat}");
    assert!(!serde_json::to_string(&stat)
        .unwrap()
        .contains("operator://"));
}

#[tokio::test]
async fn test_library_gateway_webspace_sync_reports_resolver_conflict() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_webspace_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let uri = "localhost://WebSpaces/OperatorMutable/Conflict/stale.txt";

    let (write_status, write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"stale fork bytes"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    assert_eq!(write["status"], "ok");

    let (sync_status, sync) = post_library(
        app,
        &token,
        "sync",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(sync_status, StatusCode::OK);
    assert_eq!(sync["status"], "ok");
    let receipt = &sync["data"]["receipt"];
    assert_eq!(
        receipt["schema"],
        "elastos.webspace.resolver-sync-receipt/v1"
    );
    assert_eq!(receipt["action"], "resolver_write_conflict");
    assert_eq!(receipt["resolver_synced"], false);
    assert_eq!(receipt["content_synced"], false);
    assert_eq!(receipt["fail_closed"], true);
    assert_eq!(receipt["conflict"], true);
    assert_eq!(receipt["provider"], "operator-drive-adapter");
    assert_eq!(
        receipt["adapter_response"]["data"]["schema"],
        "elastos.webspace.adapter.write-conflict/v1"
    );
    assert_eq!(
        sync["data"]["object"]["metadata"]["sync_state"],
        "manual_pending"
    );
}

#[tokio::test]
async fn test_library_gateway_rejects_webspace_mutation_as_read_only() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_webspace_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);

    let (write_status, write) = post_library(
        app,
        &token,
        "write",
        json!({
            "uri": "localhost://WebSpaces/Elastos/not-allowed.txt",
            "data": base64::engine::general_purpose::STANDARD.encode(b"must fail"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    assert_eq!(write["status"], "error");
    assert!(write["message"]
        .as_str()
        .unwrap()
        .contains("resolver-owned and read-only"));
}

#[tokio::test]
async fn test_library_gateway_mutates_writable_webspace_through_runtime_provider() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_webspace_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);

    let (list_status, list) = post_library(
        app.clone(),
        &token,
        "list",
        json!({
            "uri": "localhost://WebSpaces/Mutable",
        }),
    )
    .await;
    assert_eq!(list_status, StatusCode::OK);
    assert_eq!(list["status"], "ok");
    assert_eq!(list["data"]["object"]["metadata"]["readonly"], false);
    assert_eq!(
        list["data"]["object"]["metadata"]["access_policy"],
        "owner-writable"
    );

    let (mkdir_status, mkdir) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": "localhost://WebSpaces/Mutable",
            "name": "Folder",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);
    assert_eq!(mkdir["status"], "ok");
    assert_eq!(
        mkdir["data"]["receipt"]["schema"],
        "elastos.webspace.mkdir-receipt/v1"
    );
    assert_eq!(mkdir["data"]["object"]["metadata"]["readonly"], false);

    let note_uri = "localhost://WebSpaces/Mutable/Folder/note.txt";
    let (write_status, write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": note_uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"mutable bytes"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    assert_eq!(write["status"], "ok");
    assert_eq!(
        write["data"]["receipt"]["schema"],
        "elastos.webspace.write-receipt/v1"
    );
    assert_eq!(
        write["data"]["object"]["metadata"]["webspace_kind"],
        "materialized-file"
    );
    assert_eq!(write["data"]["object"]["metadata"]["readonly"], false);
    assert!(write["data"]["object"]["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|capability| capability == "delete_permanently"));

    let (read_status, read) = post_library(
        app.clone(),
        &token,
        "read",
        json!({
            "uri": note_uri,
        }),
    )
    .await;
    assert_eq!(read_status, StatusCode::OK);
    assert_eq!(read["status"], "ok");
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(read["data"]["data"].as_str().unwrap())
        .unwrap();
    assert_eq!(bytes, b"mutable bytes");

    let upload_uri = "localhost://WebSpaces/Mutable/Folder/upload.txt";
    let (upload_status, _upload_headers, upload) =
        put_library_upload(app.clone(), &token, upload_uri, b"uploaded bytes").await;
    assert_eq!(upload_status, StatusCode::OK);
    assert_eq!(upload["status"], "ok");
    assert_eq!(
        upload["data"]["receipt"]["schema"],
        "elastos.object.transfer.receipt/v1"
    );
    assert_eq!(
        upload["data"]["provider_receipt"]["schema"],
        "elastos.webspace.write-receipt/v1"
    );
    assert_eq!(
        upload["data"]["object"]["metadata"]["webspace_kind"],
        "materialized-file"
    );

    let (delete_status, deleted) = post_library(
        app,
        &token,
        "delete_permanently",
        json!({
            "uri": note_uri,
        }),
    )
    .await;
    assert_eq!(delete_status, StatusCode::OK);
    assert_eq!(deleted["status"], "ok");
    assert_eq!(
        deleted["data"]["receipt"]["schema"],
        "elastos.webspace.delete-receipt/v1"
    );
    assert_eq!(deleted["data"]["deleted_uri"], note_uri);
}

#[tokio::test]
async fn test_library_provider_move_is_principal_scoped_and_audited() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let target_uri = format!("{documents_uri}/Moved");
    let source_uri = format!("{documents_uri}/move-me.txt");

    let (mkdir_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": documents_uri,
            "name": "Moved",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);

    let (write_status, write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": source_uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"moved bytes"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    let revision = write["data"]["object"]["revision"].as_str().unwrap();

    let (move_status, moved) = post_library(
        app.clone(),
        &token,
        "move",
        json!({
            "uri": source_uri,
            "target_parent_uri": target_uri,
            "if_revision": revision,
        }),
    )
    .await;
    assert_eq!(move_status, StatusCode::OK);
    let moved_uri = moved["data"]["object"]["uri"].as_str().unwrap();
    assert_eq!(moved_uri, format!("{target_uri}/move-me.txt"));

    let (read_status, read) = post_library(
        app.clone(),
        &token,
        "read",
        json!({
            "uri": moved_uri,
        }),
    )
    .await;
    assert_eq!(read_status, StatusCode::OK);
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(read["data"]["data"].as_str().unwrap())
            .unwrap(),
        b"moved bytes"
    );

    let (events_status, events) = post_library(
        app,
        &token,
        "events",
        json!({
            "uri": target_uri,
        }),
    )
    .await;
    assert_eq!(events_status, StatusCode::OK);
    assert!(events["data"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|event| event["op"] == "move" && event["details"]["old_uri"] == source_uri));
}

#[tokio::test]
async fn test_library_provider_copy_preserves_source_and_audits() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let target_uri = format!("{documents_uri}/Copied");
    let source_uri = format!("{documents_uri}/copy-me.txt");

    let (mkdir_status, _) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": documents_uri,
            "name": "Copied",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);

    let (write_status, write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": source_uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"copied bytes"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    let revision = write["data"]["object"]["revision"].as_str().unwrap();

    let (copy_status, copied) = post_library(
        app.clone(),
        &token,
        "copy",
        json!({
            "uri": source_uri,
            "target_parent_uri": target_uri,
            "if_revision": revision,
        }),
    )
    .await;
    assert_eq!(copy_status, StatusCode::OK);
    let copied_uri = copied["data"]["object"]["uri"].as_str().unwrap();
    assert_eq!(copied_uri, format!("{target_uri}/copy-me.txt"));

    for uri in [&source_uri, copied_uri] {
        let (read_status, read) = post_library(
            app.clone(),
            &token,
            "read",
            json!({
                "uri": uri,
            }),
        )
        .await;
        assert_eq!(read_status, StatusCode::OK);
        assert_eq!(
            base64::engine::general_purpose::STANDARD
                .decode(read["data"]["data"].as_str().unwrap())
                .unwrap(),
            b"copied bytes"
        );
    }

    let (events_status, events) = post_library(
        app,
        &token,
        "events",
        json!({
            "uri": target_uri,
        }),
    )
    .await;
    assert_eq!(events_status, StatusCode::OK);
    assert!(events["data"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .any(|event| event["op"] == "copy" && event["details"]["source_uri"] == source_uri));
}

#[tokio::test]
async fn test_library_provider_events_returns_typed_object_events() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let notes_uri = format!("{root}/Documents/events.txt");

    let (write_status, write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": notes_uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"evented"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    assert_eq!(write["status"], "ok");

    let (mkdir_status, mkdir) = post_library(
        app.clone(),
        &token,
        "mkdir",
        json!({
            "parent_uri": root,
            "name": "Event Folder",
        }),
    )
    .await;
    assert_eq!(mkdir_status, StatusCode::OK);
    assert_eq!(mkdir["status"], "ok");

    let (events_status, events) = post_library(app.clone(), &token, "events", json!({})).await;
    assert_eq!(events_status, StatusCode::OK);
    assert_eq!(events["status"], "ok");
    assert_eq!(events["data"]["schema"], "elastos.library.events/v1");
    let events = events["data"]["events"].as_array().unwrap();
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|event| {
        event["schema"] == "elastos.library.event/v1"
            && event["event_id"]
                .as_str()
                .unwrap()
                .starts_with("library:event:")
    }));
    assert_eq!(events[0]["op"], "write");
    assert_eq!(events[0]["uri"], notes_uri);
    assert_eq!(events[0]["details"]["object"]["name"], "events.txt");
    assert_eq!(events[1]["op"], "mkdir");

    let (filtered_status, filtered) = post_library(
        app.clone(),
        &token,
        "events",
        json!({
            "uri": notes_uri,
        }),
    )
    .await;
    assert_eq!(filtered_status, StatusCode::OK);
    let filtered_events = filtered["data"]["events"].as_array().unwrap();
    assert_eq!(filtered_events.len(), 1);
    assert_eq!(filtered_events[0]["op"], "write");

    let (limited_status, limited) = post_library(
        app,
        &token,
        "events",
        json!({
            "limit": 1,
        }),
    )
    .await;
    assert_eq!(limited_status, StatusCode::OK);
    let limited_events = limited["data"]["events"].as_array().unwrap();
    assert_eq!(limited_events.len(), 1);
    assert_eq!(limited_events[0]["op"], "mkdir");
}

#[tokio::test]
async fn test_library_provider_events_stream_requires_library_token_and_serves_sse() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);

    let unauthorized = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .uri("/api/provider/object/events/stream")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauthorized.status(), StatusCode::FORBIDDEN);

    let query_authority = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .uri(format!(
                    "/api/provider/object/events/stream?home_token={token}"
                ))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(query_authority.status(), StatusCode::FORBIDDEN);

    let authorized = app
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .uri("/api/provider/object/events/stream")
                .header("x-elastos-home-token", token)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(authorized.status(), StatusCode::OK);
    assert!(
        authorized
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/event-stream")),
        "Library event stream should be served as SSE"
    );
    assert_eq!(
        authorized
            .headers()
            .get(axum::http::header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-cache, no-transform"),
        "Library SSE must not be cached or transformed by proxies"
    );
    assert_eq!(
        authorized
            .headers()
            .get("x-accel-buffering")
            .and_then(|value| value.to_str().ok()),
        Some("no"),
        "nginx must not buffer realtime Library events"
    );
}

#[tokio::test]
async fn test_library_provider_viewers_only_include_installed_viewer_capsules() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Documents/view-me.txt");

    let (write_status, write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"viewer routing"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    assert_eq!(write["status"], "ok");

    let (without_viewer_status, without_viewer) = post_library(
        app.clone(),
        &token,
        "stat",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(without_viewer_status, StatusCode::OK);
    assert!(without_viewer["data"]["object"]["viewer"].is_null());
    assert!(without_viewer["data"]["object"]["viewers"].is_null());

    write_test_static_capsule(
        dir.path(),
        DOCUMENTS_CAPSULE_ID,
        "viewer",
        "Test Documents viewer",
        "<!doctype html><title>Documents Viewer</title>",
    );

    let (with_viewer_status, with_viewer) = post_library(
        app.clone(),
        &token,
        "stat",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(with_viewer_status, StatusCode::OK);
    assert_eq!(
        with_viewer["data"]["object"]["viewer"],
        DOCUMENTS_CAPSULE_ID
    );
    assert_eq!(
        with_viewer["data"]["object"]["viewers"][0]["id"],
        DOCUMENTS_CAPSULE_ID
    );
    assert_eq!(
        with_viewer["data"]["object"]["viewers"][0]["label"],
        "Documents"
    );

    let rom_uri = format!("{root}/Documents/game.gba");
    let (rom_write_status, _) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": rom_uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"rom bytes"),
        }),
    )
    .await;
    assert_eq!(rom_write_status, StatusCode::OK);

    write_test_static_capsule(
        dir.path(),
        GBA_EMULATOR_CAPSULE_ID,
        "viewer",
        "Test GBA emulator",
        "<!doctype html><title>GBA Emulator</title>",
    );

    let (rom_viewer_status, rom_viewer) = post_library(
        app,
        &token,
        "stat",
        json!({
            "uri": rom_uri,
        }),
    )
    .await;
    assert_eq!(rom_viewer_status, StatusCode::OK);
    assert_eq!(
        rom_viewer["data"]["object"]["viewer"],
        GBA_EMULATOR_CAPSULE_ID
    );
    assert_eq!(
        rom_viewer["data"]["object"]["viewers"][0]["label"],
        "GBA Emulator"
    );
}

#[tokio::test]
async fn test_library_provider_rejects_traversal_segments() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);

    let (status, payload) = post_library(
        app,
        &token,
        "read",
        json!({
            "uri": format!("{root}/Documents/../Secrets.txt"),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(payload["status"], "error");
    assert!(payload["message"].as_str().unwrap().contains("traversal"));
}

#[tokio::test]
async fn test_library_provider_scopes_to_launch_principal() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let admin = passkey_authority_with_name(dir.path(), Some("admin"));
    let guest = passkey_authority_with_name_role(
        dir.path(),
        Some("guest"),
        crate::auth::RuntimePrincipalRole::Guest,
    );
    let admin_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &admin);
    let guest_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &guest);
    let admin_root = crate::auth::principal_localhost_root(&admin.principal_id);
    let guest_root = crate::auth::principal_localhost_root(&guest.principal_id);
    let admin_uri = format!("{admin_root}/Documents/private.txt");

    let (write_status, write) = post_library(
        app.clone(),
        &admin_token,
        "write",
        json!({
            "uri": admin_uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"admin only"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    assert_eq!(write["status"], "ok");

    let (guest_status, guest_read) = post_library(
        app,
        &guest_token,
        "read",
        json!({
            "uri": admin_uri,
        }),
    )
    .await;
    assert_eq!(guest_status, StatusCode::OK);
    assert_eq!(guest_read["status"], "error");
    assert!(guest_read["message"]
        .as_str()
        .unwrap()
        .contains("outside the active principal root"));
    assert_ne!(admin_root, guest_root);
}

#[tokio::test]
async fn test_library_provider_audits_provider_operations() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);

    let (status, payload) = post_library(app, &token, "roots", json!({})).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(payload["status"], "ok");

    let auth_state = crate::auth::load_auth_state(dir.path()).unwrap();
    let library_events: Vec<_> = auth_state
        .audit
        .iter()
        .filter(|event| event.event_type.starts_with("object.provider."))
        .collect();
    assert_eq!(library_events.len(), 2);
    assert_eq!(library_events[0].event_type, "object.provider.requested");
    assert_eq!(library_events[0].result, "requested");
    assert_eq!(library_events[1].event_type, "object.provider.completed");
    assert_eq!(library_events[1].result, "completed");
    assert_eq!(
        library_events[0].challenge_id,
        library_events[1].challenge_id
    );
    assert_eq!(
        library_events[0].capsule_id.as_deref(),
        Some(LIBRARY_CAPSULE_ID)
    );
    assert!(library_events[0].reason.contains("roots"));
}

#[tokio::test]
async fn test_library_provider_writes_protected_principal_objects() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    crate::auth::store_test_principal_root_protection(dir.path(), &authority.principal_id);
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Documents/protected.txt");

    let (write_status, write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"encrypted object"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    assert_eq!(write["status"], "ok");

    let raw_path = rooted_localhost_fs_path(dir.path(), &uri).unwrap();
    let raw = std::fs::read_to_string(raw_path).unwrap();
    assert!(!raw.contains("encrypted object"));
    assert!(raw.contains("elastos.principal-root.object/v1"));

    let (read_status, read) = post_library(
        app,
        &token,
        "read",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(read_status, StatusCode::OK);
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(read["data"]["data"].as_str().unwrap())
        .unwrap();
    assert_eq!(decoded, b"encrypted object");
}

#[tokio::test]
async fn test_library_provider_auto_protects_plaintext_legacy_objects() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    crate::auth::store_test_principal_root_protection(dir.path(), &authority.principal_id);
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    let secret_uri = format!("{documents_uri}/secret.md");
    let secret_path =
        elastos_common::localhost::rooted_localhost_fs_path(dir.path(), &secret_uri).unwrap();
    std::fs::create_dir_all(secret_path.parent().unwrap()).unwrap();
    std::fs::write(&secret_path, b"plaintext from an older runtime").unwrap();

    let (list_status, list) = post_library(
        app.clone(),
        &token,
        "list",
        json!({
            "uri": documents_uri,
        }),
    )
    .await;
    assert_eq!(list_status, StatusCode::OK);
    assert_eq!(list["status"], "ok");
    let object = list["data"]["objects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|object| object["uri"] == secret_uri)
        .expect("legacy object should still appear in folder listing");
    assert!(object["blocked_reason"].is_null());
    assert_eq!(object["availability"], "local-only");
    assert!(object["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|capability| capability == "read"));
    assert_ne!(
        std::fs::read(&secret_path).unwrap(),
        b"plaintext from an older runtime",
        "listing should migrate protected-root plaintext to encrypted storage",
    );

    let (read_status, read) = post_library(
        app,
        &token,
        "read",
        json!({
            "uri": secret_uri,
        }),
    )
    .await;
    assert_eq!(read_status, StatusCode::OK);
    assert_eq!(read["status"], "ok");
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(read["data"]["data"].as_str().unwrap())
        .unwrap();
    assert_eq!(decoded, b"plaintext from an older runtime");
}

fn library_listed_object<'a>(list: &'a Value, uri: &str) -> &'a Value {
    list["data"]["objects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|object| object["uri"] == uri)
        .unwrap_or_else(|| panic!("{uri} is listed"))
}

#[tokio::test]
async fn listing_blocks_damaged_items_and_lists_the_rest() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    crate::auth::store_test_principal_root_protection(dir.path(), &authority.principal_id);
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let folder = format!("{root}/Documents/mixed");
    let names = [
        "good-1.txt",
        "good-2.txt",
        "good-3.txt",
        "flipped.txt",
        "header.txt",
        "forged.txt",
        "padded.txt",
    ];
    for name in names {
        write_library_bytes(&app, &token, &format!("{folder}/{name}"), name.as_bytes()).await;
    }
    let path_of =
        |name: &str| rooted_localhost_fs_path(dir.path(), &format!("{folder}/{name}")).unwrap();
    let mut envelope: Value =
        serde_json::from_slice(&std::fs::read(path_of("flipped.txt")).unwrap()).unwrap();
    let ciphertext = envelope["ciphertext"].as_str().unwrap().to_string();
    let replacement = if ciphertext.starts_with('A') {
        "B"
    } else {
        "A"
    };
    envelope["ciphertext"] = Value::String(format!("{replacement}{}", &ciphertext[1..]));
    std::fs::write(
        path_of("flipped.txt"),
        serde_json::to_vec_pretty(&envelope).unwrap(),
    )
    .unwrap();
    let mut header = std::fs::read(path_of("header.txt")).unwrap();
    header[9] = 0xff;
    std::fs::write(path_of("header.txt"), &header).unwrap();
    let mut forged: Value =
        serde_json::from_slice(&std::fs::read(path_of("forged.txt")).unwrap()).unwrap();
    let forged_len = forged["ciphertext"].as_str().unwrap().len();
    forged["ciphertext"] = Value::String("Q".repeat(forged_len));
    std::fs::write(
        path_of("forged.txt"),
        serde_json::to_vec_pretty(&forged).unwrap(),
    )
    .unwrap();
    let mut padded = std::fs::read(path_of("padded.txt")).unwrap();
    padded.extend_from_slice(b"\n\n");
    std::fs::write(path_of("padded.txt"), &padded).unwrap();
    let before: Vec<Vec<u8>> = names
        .iter()
        .map(|name| std::fs::read(path_of(name)).unwrap())
        .collect();

    let (list_status, list) =
        post_library(app.clone(), &token, "list", json!({ "uri": folder })).await;
    assert_eq!(list_status, StatusCode::OK, "{list}");
    assert_eq!(list["status"], "ok");
    assert_eq!(list["data"]["objects"].as_array().unwrap().len(), 7);
    for name in ["flipped.txt", "header.txt", "forged.txt"] {
        let object = library_listed_object(&list, &format!("{folder}/{name}"));
        assert_eq!(
            object["blocked_reason"], "protected_principal_root_object_damaged",
            "{name}"
        );
        assert_eq!(object["capabilities"], json!(["properties"]), "{name}");
        assert!(object["content_cid"].is_null(), "{name}");
        let (_, read) = post_library(
            app.clone(),
            &token,
            "read",
            json!({ "uri": format!("{folder}/{name}") }),
        )
        .await;
        assert_ne!(read["status"], "ok", "{name}");
        let message = read["message"].as_str().unwrap();
        assert!(message.contains(name), "{name}: {read}");
        assert!(
            message.contains("move") || message.contains("Restore"),
            "{read}"
        );
        assert!(
            !message.contains(&dir.path().display().to_string()),
            "{read}"
        );
    }
    for name in ["good-1.txt", "good-2.txt", "good-3.txt", "padded.txt"] {
        let uri = format!("{folder}/{name}");
        assert!(library_listed_object(&list, &uri)["blocked_reason"].is_null());
        let (read_status, read) =
            post_library(app.clone(), &token, "read", json!({ "uri": uri })).await;
        assert_eq!(read_status, StatusCode::OK, "{name}: {read}");
        let decoded = base64::engine::general_purpose::STANDARD
            .decode(read["data"]["data"].as_str().unwrap())
            .unwrap();
        assert_eq!(decoded, name.as_bytes());
    }
    let after: Vec<Vec<u8>> = names
        .iter()
        .map(|name| std::fs::read(path_of(name)).unwrap())
        .collect();
    assert_eq!(after, before, "List and Read change no bytes");
}

#[tokio::test]
async fn lazy_protection_bounds_size_and_class() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    crate::auth::store_test_principal_root_protection(dir.path(), &authority.principal_id);
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let folder = format!("{root}/Documents");
    let small_uri = format!("{folder}/legacy-2mib.bin");
    let large_uri = format!("{folder}/legacy-17mib.bin");
    let small_path = rooted_localhost_fs_path(dir.path(), &small_uri).unwrap();
    let large_path = rooted_localhost_fs_path(dir.path(), &large_uri).unwrap();
    std::fs::create_dir_all(small_path.parent().unwrap()).unwrap();
    let small = vec![0x42u8; 2 * 1024 * 1024];
    std::fs::write(&small_path, &small).unwrap();
    let large = std::fs::File::create(&large_path).unwrap();
    large.set_len(17 * 1024 * 1024).unwrap();
    drop(large);

    let (list_status, list) =
        post_library(app.clone(), &token, "list", json!({ "uri": folder })).await;
    assert_eq!(list_status, StatusCode::OK, "{list}");
    assert!(library_listed_object(&list, &small_uri)["blocked_reason"].is_null());
    assert_ne!(
        std::fs::read(&small_path).unwrap(),
        small,
        "2 MiB is encrypted"
    );
    let (read_status, read) =
        post_library(app.clone(), &token, "read", json!({ "uri": small_uri })).await;
    assert_eq!(read_status, StatusCode::OK);
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(read["data"]["data"].as_str().unwrap())
        .unwrap();
    assert_eq!(decoded, small);

    let large_object = library_listed_object(&list, &large_uri);
    assert_eq!(
        large_object["blocked_reason"],
        "protected_principal_root_object_not_encrypted"
    );
    let (_, read) = post_library(app.clone(), &token, "read", json!({ "uri": large_uri })).await;
    assert_eq!(read["status"], "error", "{read}");
    let message = read["message"].as_str().unwrap();
    assert!(message.contains("Documents/legacy-17mib.bin"), "{read}");
    assert!(message.contains("upload it again in Library"), "{read}");
    assert!(
        !read.to_string().contains(&dir.path().display().to_string()),
        "{read}"
    );
    let metadata = std::fs::metadata(&large_path).unwrap();
    assert_eq!(metadata.len(), 17 * 1024 * 1024);
    let mut head = vec![0u8; 4096];
    std::io::Read::read_exact(&mut std::fs::File::open(&large_path).unwrap(), &mut head).unwrap();
    assert!(head.iter().all(|byte| *byte == 0), "17 MiB file unchanged");
}

/// Download and Compress refuse before reading content above their archive
/// budgets (#481). Sparse files keep the fixture free; a refused archive
/// never reads them, and an admitted one stops at their unencrypted bytes.
#[tokio::test]
async fn archive_creation_refuses_above_its_budget_before_reading() {
    const DOWNLOAD_REFUSAL: &str = "Too large to download at once (limit 1 GB, and no file \
                                    over 100 MB). Choose fewer or smaller items.";
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    crate::auth::store_test_principal_root_protection(dir.path(), &authority.principal_id);
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let sparse = |uri: &str, stored_mib: u64| {
        let path = rooted_localhost_fs_path(dir.path(), uri).unwrap();
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::File::create(&path)
            .unwrap()
            .set_len(stored_mib * 1024 * 1024)
            .unwrap();
    };
    let compress = |body: serde_json::Value| {
        let app = app.clone();
        let token = token.clone();
        async move {
            let (_, compressed) = post_library(app, &token, "compress_archive", body).await;
            assert_eq!(compressed["status"], "error", "{compressed}");
            compressed["message"].as_str().unwrap().to_string()
        }
    };
    let download = |uris: Vec<String>, archive: Option<&'static str>| {
        let app = app.clone();
        let token = token.clone();
        async move {
            let (status, _, body) =
                get_library_download_many_with_archive(app, &token, &uris, archive).await;
            (status, String::from_utf8_lossy(&body).to_string())
        }
    };
    // These files are not envelopes, so each counts its whole length. One
    // of 101 MiB is over Compress's 100 MB and over one download entry.
    let trip = format!("{root}/Videos/Trip");
    sparse(&format!("{trip}/a.mp4"), 101);
    // Eleven of 96 MiB: each fits, 1056 MiB in all does not.
    let many_folder = format!("{root}/Videos/Many");
    let many: Vec<String> = (0..11)
        .map(|i| format!("{many_folder}/{i:02}.mp4"))
        .collect();
    for uri in &many {
        sparse(uri, 96);
    }

    for body in [
        json!({ "uri": trip }),
        json!({ "uri": many_folder }),
        json!({ "uris": [many[0], many[1]] }),
    ] {
        assert!(compress(body).await.contains(ARCHIVE_COMPRESS_REFUSAL));
    }
    for uris in [vec![trip.clone()], vec![many_folder.clone()], many.clone()] {
        for archive in [None, Some("zip")] {
            let (status, body) = download(uris.clone(), archive).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
            assert_eq!(body, DOWNLOAD_REFUSAL);
        }
    }
    for (folder, count) in [(&trip, 1), (&many_folder, 11)] {
        let path = rooted_localhost_fs_path(dir.path(), folder).unwrap();
        assert_eq!(
            std::fs::read_dir(path).unwrap().count(),
            count,
            "no archive written"
        );
    }

    // Within budget the archive is attempted: 96 MiB to compress, 960 MiB
    // to download. It then stops at the first unencrypted sparse file.
    assert!(!compress(json!({ "uri": many[0] }))
        .await
        .contains("Too large"));
    let (status, body) = download(many[..10].to_vec(), Some("zip")).await;
    assert_ne!(status, StatusCode::OK);
    assert!(!body.contains("Too large"), "{body}");
}

const ARCHIVE_COMPRESS_REFUSAL: &str =
    "Too large to compress at once (limit 100 MB). Choose fewer or smaller items.";
const MIB: u64 = 1024 * 1024;

fn sparse_library_file(data_dir: &std::path::Path, uri: &str, len: u64) -> std::path::PathBuf {
    let path = rooted_localhost_fs_path(data_dir, uri).unwrap();
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::File::create(&path).unwrap().set_len(len).unwrap();
    path
}

fn opened_among(data_dir: &std::path::Path, uris: &[String]) -> Vec<String> {
    crate::auth::principal_root_object_opens(data_dir)
        .into_iter()
        .filter(|uri| uris.contains(uri))
        .collect()
}

/// Legacy plaintext of up to 16 MiB is read whole, so the archive budget
/// counts its whole length, not an envelope's three quarters (#481).
#[tokio::test]
async fn archive_budget_counts_legacy_plaintext_whole_without_reading_it() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    crate::auth::store_test_principal_root_protection(dir.path(), &authority.principal_id);
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    // Nine readable legacy plaintext files of 12 MiB: 108 MiB of content.
    let folder = format!("{root}/Documents/Legacy");
    let legacy: Vec<String> = (0..9).map(|i| format!("{folder}/{i}.bin")).collect();
    let paths: Vec<_> = legacy
        .iter()
        .map(|uri| sparse_library_file(dir.path(), uri, 12 * MIB))
        .collect();

    for body in [json!({ "uri": folder }), json!({ "uris": legacy })] {
        let (_, compressed) = post_library(app.clone(), &token, "compress_archive", body).await;
        assert_eq!(compressed["status"], "error", "{compressed}");
        let message = compressed["message"].as_str().unwrap();
        assert!(message.contains(ARCHIVE_COMPRESS_REFUSAL), "{compressed}");
    }
    assert_eq!(opened_among(dir.path(), &legacy), Vec::<String>::new());
    for path in &paths {
        assert_eq!(
            std::fs::metadata(path).unwrap().len(),
            12 * MIB,
            "unchanged"
        );
    }
    let folder_path = rooted_localhost_fs_path(dir.path(), &folder).unwrap();
    assert_eq!(
        std::fs::read_dir(folder_path).unwrap().count(),
        9,
        "no archive"
    );
}

/// The UI sends a revision with a single-item Compress; checking it reads the
/// whole object, so the archive budget refuses first (#481).
#[tokio::test]
async fn compress_checks_the_archive_budget_before_reading_for_the_revision() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    crate::auth::store_test_principal_root_protection(dir.path(), &authority.principal_id);
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let big = format!("{root}/Videos/big.mp4");
    sparse_library_file(dir.path(), &big, 101 * MIB);

    let (_, compressed) = post_library(
        app,
        &token,
        "compress_archive",
        json!({ "uri": big, "if_revision": "rev:stale" }),
    )
    .await;
    assert_eq!(compressed["status"], "error", "{compressed}");
    let message = compressed["message"].as_str().unwrap();
    assert!(message.contains(ARCHIVE_COMPRESS_REFUSAL), "{compressed}");
    assert_eq!(opened_among(dir.path(), &[big]), Vec::<String>::new());
}

/// An envelope counts three quarters of its length, never less than its
/// content; anything else counts its whole length (#481).
#[tokio::test]
async fn archive_content_bound_never_undercounts() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    crate::auth::store_test_principal_root_protection(dir.path(), &authority.principal_id);
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let note = format!("{root}/Documents/note.txt");
    let content = vec![b'n'; 4096];
    let (status, _) = post_library(
        app,
        &token,
        "write",
        json!({
            "uri": note,
            "mime": "text/plain",
            "data": base64::engine::general_purpose::STANDARD.encode(&content),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let plain = format!("{root}/Documents/plain.bin");
    sparse_library_file(dir.path(), &plain, 12 * MIB);
    let protection =
        crate::auth::load_principal_root_protection(dir.path(), &authority.principal_id, &root)
            .unwrap()
            .unwrap();
    let bound = |uri: &str, data_key_id: Option<&str>| {
        let path = rooted_localhost_fs_path(dir.path(), uri).unwrap();
        crate::auth::principal_root_object_content_bound(
            &authority.principal_id,
            &root,
            uri,
            &path,
            data_key_id,
        )
        .unwrap()
    };
    let key = Some(protection.data_key_id.as_str());
    let stored = std::fs::metadata(rooted_localhost_fs_path(dir.path(), &note).unwrap())
        .unwrap()
        .len();
    assert_eq!(bound(&note, key), stored / 4 * 3);
    assert!(bound(&note, key) >= content.len() as u64);
    // Without protection an envelope is read raw, so it counts whole.
    assert_eq!(bound(&note, None), stored);
    assert_eq!(bound(&plain, key), 12 * MIB);
}

#[tokio::test]
async fn test_library_provider_publish_fails_closed_without_content_provider() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state_without_content(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Documents/no-content.txt");

    let (write_status, write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"publish me"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    assert_eq!(write["status"], "ok");

    let (publish_status, publish) = post_library(
        app,
        &token,
        "publish",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(publish_status, StatusCode::OK);
    assert_eq!(publish["status"], "error");
    assert_eq!(publish["code"], "unavailable");
    assert_eq!(
        publish["message"],
        "Publishing isn't available right now. Try again."
    );
}

#[tokio::test]
async fn test_library_provider_publish_uses_content_provider() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Documents/publish.txt");

    let (write_status, write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"publish me"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    let local_cid = write["data"]["object"]["content_cid"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(local_cid.starts_with("bafkrei"));
    assert_eq!(write["data"]["object"].get("published_cid"), None);
    assert_eq!(write["data"]["object"]["published"], false);

    let (publish_status, publish) = post_library(
        app.clone(),
        &token,
        "publish",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(publish_status, StatusCode::OK);
    assert_eq!(publish["status"], "ok");
    assert_eq!(publish["data"]["cid"], TEST_CIDV1);
    assert_eq!(publish["data"]["uri"], format!("elastos://{TEST_CIDV1}"));
    assert_eq!(publish["data"]["object"]["content_cid"], local_cid);
    assert_eq!(publish["data"]["object"]["published_cid"], TEST_CIDV1);

    let (status_code, status) = post_library(
        app,
        &token,
        "status",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(status_code, StatusCode::OK);
    assert_eq!(status["data"]["object"]["published"], true);
    assert_eq!(status["data"]["object"]["content_cid"], local_cid);
    assert_eq!(status["data"]["object"]["published_cid"], TEST_CIDV1);
    assert_eq!(status["data"]["published"]["cid"], TEST_CIDV1);
}

#[tokio::test]
async fn test_library_gateway_coordinates_content_for_external_provider() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_external_provider_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Documents/external-publish.txt");

    let (write_status, write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"publish me externally"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);
    assert_eq!(write["status"], "ok");

    let (publish_status, publish) = post_library(
        app.clone(),
        &token,
        "publish",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(publish_status, StatusCode::OK);
    assert_eq!(publish["status"], "ok");
    assert_eq!(publish["data"]["cid"], TEST_CIDV1);

    let (status_code, status) = post_library(
        app,
        &token,
        "status",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(status_code, StatusCode::OK);
    assert_eq!(status["status"], "ok");
    assert_eq!(status["data"]["object"]["published"], true);
    assert_eq!(status["data"]["published"]["cid"], TEST_CIDV1);
}

#[tokio::test]
async fn test_library_provider_share_requires_active_publish_record() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Documents/share.txt");

    let (write_status, _) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"share me"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);

    let (share_draft_status, share_draft) = post_library(
        app.clone(),
        &token,
        "share",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(share_draft_status, StatusCode::OK);
    assert_eq!(share_draft["status"], "error");
    assert!(share_draft["message"]
        .as_str()
        .unwrap()
        .contains("published object"));

    let (publish_status, _) = post_library(
        app.clone(),
        &token,
        "publish",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(publish_status, StatusCode::OK);

    let (share_status, share) = post_library(
        app.clone(),
        &token,
        "share",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(share_status, StatusCode::OK);
    assert_eq!(share["status"], "ok");
    assert_eq!(share["data"]["schema"], "elastos.library.share/v1");
    assert_eq!(share["data"]["uri"], format!("elastos://{TEST_CIDV1}"));
    assert_eq!(share["data"]["policy"], "public_link");
    assert!(share["data"]["recipients"].as_array().unwrap().is_empty());
    assert!(share["data"]["grants"].as_array().unwrap().is_empty());
    assert_eq!(share["data"]["object"]["shared"], true);
}

#[tokio::test]
async fn test_library_provider_records_recipient_scoped_share_grants() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Documents/scoped-share.txt");

    let (write_status, _) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"share me to a recipient"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);

    let (publish_status, _) = post_library(
        app.clone(),
        &token,
        "publish",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(publish_status, StatusCode::OK);

    let (share_status, share) = post_library(
        app.clone(),
        &token,
        "share",
        json!({
            "uri": uri,
            "recipients": [
                authority.principal_id,
                "did:key:z6MkRecipient111111111111111111111111111111111",
                "did:key:z6MkRecipient111111111111111111111111111111111",
                "person:local:alice"
            ]
        }),
    )
    .await;
    assert_eq!(share_status, StatusCode::OK);
    assert_eq!(share["status"], "ok");
    assert_eq!(share["data"]["policy"], "recipient_scoped");
    assert_eq!(share["data"]["recipients"].as_array().unwrap().len(), 3);
    assert_eq!(share["data"]["grants"].as_array().unwrap().len(), 3);
    assert_eq!(
        share["data"]["grants"][0]["schema"],
        "elastos.library.share-grant/v1"
    );
    assert_eq!(share["data"]["grants"][0]["cid"], TEST_CIDV1);
    assert_eq!(share["data"]["grants"][0]["policy"], "recipient_scoped");
    assert_eq!(
        share["data"]["content_security"]["schema"],
        "elastos.library.published-content-security/v1"
    );
    assert_eq!(
        share["data"]["content_security"]["published_payload"],
        "plain_content"
    );
    assert_eq!(
        share["data"]["key_release"]["schema"],
        "elastos.library.key-release/v1"
    );
    assert_eq!(share["data"]["key_release"]["required"], false);
    assert_eq!(
        share["data"]["grants"][0]["key_release"]["status"],
        "not_required_for_plain_published_content"
    );
    assert!(
        share["data"]["remote_enforcement"]
            .get("required_providers")
            .is_none(),
        "the retired provisional provider requirement projection must be gone"
    );
    assert!(
        share["data"]["remote_enforcement"]
            .get("provider_invocation")
            .is_none(),
        "the retired provisional provider chain must not be projected"
    );
    assert!(
        share["data"].get("protected_content").is_none(),
        "share must not project provisional protected-content provider readiness"
    );
    assert_eq!(
        share["data"]["remote_enforcement"]["status"],
        "recipient_proof_enforced_by_runtime"
    );
    assert_eq!(
        share["data"]["key_release"]["protected_content"],
        "runtime_custody_publish_only"
    );

    let (status_status, status) = post_library(
        app.clone(),
        &token,
        "status",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(status_status, StatusCode::OK);
    assert_eq!(status["status"], "ok");
    assert!(
        status["data"].get("protected_content").is_none(),
        "status must not project provisional protected-content provider readiness"
    );
    assert!(
        status["data"]["published"]
            .get("protected_content")
            .is_none(),
        "published record must not carry provisional provider readiness"
    );

    let (access_status, access) = post_library(
        app.clone(),
        &token,
        "shared_access",
        json!({
            "uri": uri,
            "recipient": authority.principal_id,
        }),
    )
    .await;
    assert_eq!(access_status, StatusCode::OK);
    assert_eq!(access["status"], "ok");
    assert_eq!(access["data"]["schema"], "elastos.library.shared-access/v1");
    assert_eq!(access["data"]["uri"], format!("elastos://{TEST_CIDV1}"));
    assert_eq!(access["data"]["access"]["policy"], "recipient_scoped");
    assert_eq!(
        access["data"]["access"]["recipient"],
        authority.principal_id
    );
    assert_eq!(
        access["data"]["access"]["recipient_proof"]["schema"],
        "elastos.library.recipient-proof-state/v1"
    );
    assert_eq!(
        access["data"]["access"]["recipient_proof"]["verified"],
        true
    );
    assert_eq!(
        access["data"]["access"]["recipient_proof"]["source"],
        "runtime-launch-grant"
    );
    assert_eq!(
        access["data"]["access"]["recipient_proof"]["proof_binding_id"],
        authority.proof_binding_id
    );
    assert_eq!(access["data"]["access"]["decision"]["allowed"], true);
    assert_eq!(
        access["data"]["access"]["decision"]["schema"],
        "elastos.library.access-decision/v1"
    );
    assert_eq!(
        access["data"]["access"]["open"]["schema"],
        "elastos.library.shared-open/v1"
    );
    assert_eq!(
        access["data"]["access"]["open"]["provider"],
        "content-provider"
    );
    assert_eq!(
        access["data"]["access"]["open"]["transport"],
        "runtime-provider-fetch"
    );
    assert_eq!(
        access["data"]["access"]["open"]["status"],
        "ready_for_plain_content_fetch"
    );
    assert_eq!(
        access["data"]["access"]["open"]["key_release_required"],
        false
    );
    assert_eq!(
        access["data"]["access"]["open"]["recipient_proof_verified"],
        true
    );
    for retired in [
        "drm_provider_required",
        "rights_provider_required",
        "key_provider_required",
        "decrypt_provider_required",
        "required_providers",
    ] {
        assert!(
            access["data"]["access"]["open"].get(retired).is_none(),
            "shared-open must not project {retired} after the cutover"
        );
    }
    assert_eq!(
        access["data"]["access"]["open"]["status"],
        "ready_for_plain_content_fetch"
    );
    assert!(
        access["data"].get("protected_content").is_none(),
        "shared_access must not project provisional provider readiness"
    );
    assert_eq!(
        access["data"]["access"]["key_release"]["status"],
        "not_required_for_plain_published_content"
    );
    assert_eq!(
        access["data"]["access"]["content_security"]["published_payload"],
        "plain_content"
    );

    let (missing_proof_status, missing_proof) = post_library(
        app.clone(),
        &token,
        "shared_access",
        json!({
            "uri": uri,
            "recipient": "person:local:alice",
            "recipient_proof": {
                "schema": "elastos.library.recipient-proof/v1",
                "source": "runtime-launch-grant",
                "recipient": "person:local:alice"
            }
        }),
    )
    .await;
    assert_eq!(missing_proof_status, StatusCode::OK);
    assert_eq!(missing_proof["status"], "error");
    assert!(missing_proof["message"]
        .as_str()
        .unwrap()
        .contains("requires Runtime recipient_proof"));

    let (blocked_status, blocked) = post_library(
        app.clone(),
        &token,
        "shared_access",
        json!({
            "uri": uri,
            "recipient": "person:local:bob",
        }),
    )
    .await;
    assert_eq!(blocked_status, StatusCode::OK);
    assert_eq!(blocked["status"], "error");
    assert!(blocked["message"]
        .as_str()
        .unwrap()
        .contains("not authorized"));

    let (events_status, events) = post_library(
        app.clone(),
        &token,
        "events",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(events_status, StatusCode::OK);
    assert_eq!(events["status"], "ok");
    let shared_access_events = events["data"]["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["op"] == "shared_access")
        .collect::<Vec<_>>();
    assert!(shared_access_events.iter().any(|event| {
        event["details"]["recipient"] == authority.principal_id
            && event["details"]["allowed"] == true
            && event["details"]["open"]["status"] == "ready_for_plain_content_fetch"
            && event["details"]["open"]["recipient_proof_verified"] == true
            && event["details"]["key_release"]["required"] == false
    }));
    assert!(shared_access_events.iter().any(|event| {
        event["details"]["recipient"] == "person:local:bob"
            && event["details"]["allowed"] == false
            && event["details"]["reason"]
                .as_str()
                .unwrap_or_default()
                .contains("not authorized")
    }));
    assert!(shared_access_events.iter().any(|event| {
        event["details"]["recipient"] == "person:local:alice"
            && event["details"]["allowed"] == false
            && event["details"]["reason"]
                .as_str()
                .unwrap_or_default()
                .contains("requires Runtime recipient_proof")
    }));

    let (status_code, status) = post_library(
        app,
        &token,
        "status",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(status_code, StatusCode::OK);
    assert_eq!(status["status"], "ok");
    assert_eq!(
        status["data"]["published"]["share_policy"],
        "recipient_scoped"
    );
    assert_eq!(
        status["data"]["published"]["share_grants"]
            .as_array()
            .unwrap()
            .len(),
        3
    );
}

#[tokio::test]
async fn test_library_provider_rejects_recipient_key_release_share_policy() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Documents/protected-share.txt");

    let (write_status, _) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"share with key release"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);

    let (publish_status, _) = post_library(
        app.clone(),
        &token,
        "publish",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(publish_status, StatusCode::OK);

    let (share_status, share) = post_library(
        app,
        &token,
        "share",
        json!({
            "uri": uri,
            "recipients": ["person:local:alice"],
            "key_release_policy": "recipient_key_release",
        }),
    )
    .await;
    assert_eq!(share_status, StatusCode::OK);
    assert_eq!(share["status"], "error");
    assert!(
        share["message"]
            .as_str()
            .unwrap()
            .contains("published through Runtime custody publish"),
        "unexpected message: {}",
        share["message"]
    );
}

#[tokio::test]
async fn test_library_provider_publish_rejects_removed_fixture_and_unknown_protection_fields() {
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let app = gateway_router(library_test_state_without_content(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    crate::auth::store_test_principal_root_protection(dir.path(), &authority.principal_id);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Documents/rejected-protected-input");
    create_runtime_custody_publish_directory(dir.path(), &app, &token, &uri, 0x40).await;

    let rejection_cases = [
        (
            json!({
                "uri": uri,
                "protected_content_fixture": true,
            }),
            "protected_content_fixture",
        ),
        (
            json!({
                "uri": uri,
                "protection": {
                    "mode": "fixture"
                }
            }),
            "unknown variant `fixture`",
        ),
        (
            json!({
                "uri": uri,
                "protection": {
                    "mode": "runtime_custody",
                    // Every mint names the channel it publishes into.
                    "channel": "0x0000000000000000000000000000000000000022",
                    "copies": "0x1",
                    "price": "1",
                    "extra": true
                }
            }),
            "unknown field `extra`",
        ),
    ];

    for (body, expected_fragment) in rejection_cases {
        let (publish_status, publish) = post_library(app.clone(), &token, "publish", body).await;
        assert_eq!(publish_status, StatusCode::OK);
        assert_eq!(publish["status"], "error");
        let message = publish["message"].as_str().unwrap();
        assert!(message.contains(expected_fragment), "{publish}");
        assert!(!message.contains(&uri));
        assert!(!message.contains(&dir.path().display().to_string()));
        assert_no_publish_records(dir.path(), &authority.principal_id);
    }

    for (field, value, expected_message) in [
        (
            "wallet_account_id",
            "wallet-account-1",
            "unknown field `wallet_account_id`",
        ),
        ("mime_type", "", "unknown field `mime_type`"),
        ("mime_type", "video/mp4", "unknown field `mime_type`"),
        ("codecs", "", "unknown field `codecs`"),
        ("codecs", "avc1.64001f,mp4a.40.2", "unknown field `codecs`"),
    ] {
        assert_rejected_runtime_custody_protection_field(
            dir.path(),
            &app,
            &token,
            &authority.principal_id,
            &uri,
            field,
            value,
            expected_message,
        )
        .await;
    }
}

#[tokio::test]
async fn test_library_provider_runtime_custody_publish_fails_closed_without_composition_or_mint_record(
) {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let protected_content_root = dir.path().join("protected-content");
    std::fs::create_dir_all(&protected_content_root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            &protected_content_root,
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    registry
        .register_sub_provider(
            "object",
            std::sync::Arc::new(crate::library::ObjectProvider::new(
                dir.path().to_path_buf(),
                std::sync::Arc::downgrade(&registry),
            )),
        )
        .await
        .unwrap();
    let _media_fixture = crate::protected_content_runtime::tests::register_runtime_custody_mock_media_provider_for_test_registry(
        dir.path(),
        &registry,
    )
    .await;
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal(&authority.principal_id)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:8453",
        &wallet_account_id,
        10,
    )
    .await;
    let app = gateway_router(state);
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    crate::auth::store_test_principal_root_protection(dir.path(), &authority.principal_id);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Documents/protected-clear-media.mp4");
    write_library_bytes(&app, &token, &uri, b"media").await;

    assert_runtime_custody_publish_error(
        dir.path(),
        &app,
        &token,
        &authority.principal_id,
        &uri,
        // Plan B S7-lite T7.6: a Home with no pool to mint into is told so
        // plainly, before any media is processed.
        crate::protected_content_runtime::RUNTIME_CUSTODY_MINT_NO_POOL_MESSAGE,
    )
    .await;
    let mint_root = dir.path().join("protected-content/runtime-mint");
    let prepared = std::fs::read_dir(mint_root)
        .map(|entries| {
            entries
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|name| name.starts_with("prepare-"))
                .count()
        })
        .unwrap_or(0);
    assert_eq!(prepared, 0, "no media preparation without a pool");
}

#[tokio::test]
async fn test_runtime_custody_creator_tail_wallet_or_transient_chain_pending_never_persists_listing(
) {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    registry
        .register_sub_provider("content", std::sync::Arc::new(MockContentProvider))
        .await
        .unwrap();
    reset_mock_content_publish_requests();
    set_mock_runtime_listing_publish_failure(false);
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();

    let authority = passkey_authority_with_profile(dir.path(), "admin");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let runtime_authority =
        runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, &token);
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal(&authority.principal_id)
        .await;
    let uri = format!(
        "{}/Documents/protected-tail-pending",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let input =
        runtime_custody_creator_test_input(&authority.principal_id, &uri, 0x81, &wallet_account_id);
    let facts = seed_completed_runtime_custody_mint(dir.path(), &input);
    let mint_id = facts.mint_id;

    let err = runtime_custody_publish_creator_tail_for_test(
        &state,
        &runtime_authority,
        registry.clone(),
        input.clone(),
        recovery_facts(&facts),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "Runtime custody creator mint is pending exact Wallet or Chain settlement"
    );
    // The wait carries how far the publish actually got, as fields. Without
    // this the tail could stop attaching progress entirely and every other
    // assertion in the suite would still pass, because nothing else reads it.
    let pending = err
        .downcast_ref::<crate::protected_content_runtime::RuntimeCustodyEffectPending>()
        .expect("a wait must reach the caller as data, not as prose");
    assert_eq!(
        pending.as_json()["progress"]["stages"],
        serde_json::json!([
            { "id": "escrow", "state": "done" },
            { "id": "publish", "state": "done" },
            { "id": "public_metadata", "state": "done" },
            { "id": "listing", "state": "active" },
        ]),
        "custody and availability are durable here; only the listing is still running"
    );
    assert_eq!(mock_content_publish_request_count(), 1);
    assert!(
        crate::protected_content_runtime::load_runtime_custody_listing(dir.path(), mint_id)
            .unwrap()
            .is_none()
    );

    let approval_request_id = wallet_provider
        .provider
        .latest_transaction_approval_request_id()
        .await
        .unwrap();
    let _tx_hash = wallet_provider
        .provider
        .complete_latest_transaction_approval()
        .await;
    set_mock_protected_content_chain_receipt_error();
    let replay_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let replay_authority =
        runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, &replay_token);
    let err = runtime_custody_publish_creator_tail_for_test(
        &state,
        &replay_authority,
        registry,
        input,
        recovery_facts(&facts),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "Runtime custody creator mint is pending exact Wallet or Chain settlement"
    );
    assert_eq!(
        wallet_provider
            .provider
            .latest_transaction_approval_request_id()
            .await
            .as_deref(),
        Some(approval_request_id.as_str())
    );
    assert_eq!(mock_content_publish_request_count(), 1);
    assert!(
        crate::protected_content_runtime::load_runtime_custody_listing(dir.path(), mint_id)
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn test_runtime_custody_creator_tail_raises_exactly_one_wallet_effect() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    registry
        .register_sub_provider("content", std::sync::Arc::new(MockContentProvider))
        .await
        .unwrap();
    reset_mock_content_publish_requests();
    set_mock_runtime_listing_publish_failure(false);
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_creator_operator_unapproved();
    let authority = passkey_authority_with_profile(dir.path(), "admin");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let runtime_authority =
        runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, &token);
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal(&authority.principal_id)
        .await;
    let uri = format!(
        "{}/Documents/protected-tail-operator-approval",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let input =
        runtime_custody_creator_test_input(&authority.principal_id, &uri, 0x83, &wallet_account_id);
    let facts = seed_completed_runtime_custody_mint(dir.path(), &input);
    let mint_id = facts.mint_id;
    let facts_for_shot =
        |facts: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishFacts| {
            crate::protected_content_runtime::RuntimeCustodyLibraryPublishFacts {
                content_cid: facts.content_cid.clone(),
                mint_id: facts.mint_id,
                content_id: facts.content_id.clone(),
                display_name: facts.display_name.clone(),
                availability: facts.availability.clone(),
                receipt: facts.receipt.clone(),
                content_security: facts.content_security.clone(),
                listing_uri: facts.listing_uri.clone(),
                capsule_uri: facts.capsule_uri.clone(),
            }
        };

    // First shot: the mint transaction awaits its wallet approval.
    let pending = runtime_custody_publish_creator_tail_for_test(
        &state,
        &runtime_authority,
        registry.clone(),
        input.clone(),
        facts_for_shot(&facts),
    )
    .await
    .unwrap_err();
    assert_eq!(
        pending.to_string(),
        "Runtime custody creator mint is pending exact Wallet or Chain settlement"
    );
    let mint_request_id = wallet_provider
        .provider
        .latest_transaction_approval_request_id()
        .await
        .unwrap();
    wallet_provider
        .provider
        .complete_latest_transaction_approval()
        .await;

    // Second shot: the mint settled and the listing finalizes. No further
    // wallet effect is raised -- the market gateway moves the copies without a
    // separate ERC-1155 operator approval, so the mint transaction is the ONLY
    // thing the creator ever approves. The tail used to raise a second
    // `setApprovalForAll` here, gated on an `isApprovedForAll` probe that read
    // any undecodable answer as "not approved" and so re-asked on every mint.
    let finalized = runtime_custody_publish_creator_tail_for_test(
        &state,
        &runtime_authority,
        registry.clone(),
        input,
        facts,
    )
    .await
    .unwrap();
    assert!(finalized.listing_uri.is_some());
    let journal = crate::protected_content_runtime::runtime_mint_journal(dir.path());
    let creator_state = journal
        .load(mint_id)
        .unwrap()
        .creator_state()
        .cloned()
        .unwrap();
    assert!(creator_state.terminal().is_some());
    assert_eq!(
        wallet_provider
            .provider
            .latest_transaction_approval_request_id()
            .await
            .unwrap(),
        mint_request_id,
        "the creator tail must raise exactly one wallet effect: the mint"
    );
    // That one effect is the mint itself. An ERC-1155 operator approval was
    // the only effect that ever targeted the operative, so its absence there
    // is what proves the second prompt is gone.
    assert_ne!(
        wallet_provider
            .provider
            .latest_transaction_approval_to()
            .await
            .unwrap()
            .to_ascii_lowercase(),
        MOCK_PROTECTED_CONTENT_OPERATIVE.to_ascii_lowercase(),
        "the creator tail must not raise an ERC-1155 operator approval"
    );
}

#[tokio::test]
async fn test_runtime_custody_creator_tail_confirmed_replay_is_exact_and_immutable() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    registry
        .register_sub_provider("content", std::sync::Arc::new(MockContentProvider))
        .await
        .unwrap();
    reset_mock_content_publish_requests();
    set_mock_runtime_listing_publish_failure(false);
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();

    let authority = passkey_authority_with_profile(dir.path(), "admin");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let runtime_authority =
        runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, &token);
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal(&authority.principal_id)
        .await;
    let uri = format!(
        "{}/Documents/protected-tail-confirmed",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let input =
        runtime_custody_creator_test_input(&authority.principal_id, &uri, 0x82, &wallet_account_id);
    let facts = seed_completed_runtime_custody_mint(dir.path(), &input);
    let mint_id = facts.mint_id;

    let pending = runtime_custody_publish_creator_tail_for_test(
        &state,
        &runtime_authority,
        registry.clone(),
        input.clone(),
        recovery_facts(&facts),
    )
    .await
    .unwrap_err();
    assert_eq!(
        pending.to_string(),
        "Runtime custody creator mint is pending exact Wallet or Chain settlement"
    );
    let approval_request_id = wallet_provider
        .provider
        .latest_transaction_approval_request_id()
        .await
        .unwrap();
    let _tx_hash = wallet_provider
        .provider
        .complete_latest_transaction_approval()
        .await;

    let replay_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let replay_authority =
        runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, &replay_token);
    set_mock_runtime_listing_publish_failure(true);
    let publish_error = runtime_custody_publish_creator_tail_for_test(
        &state,
        &replay_authority,
        registry.clone(),
        input.clone(),
        recovery_facts(&facts),
    )
    .await
    .unwrap_err();
    assert!(
        format!("{publish_error:#}").contains("mock protected content listing publish failed"),
        "{publish_error:#}"
    );
    assert!(
        crate::protected_content_runtime::load_runtime_custody_listing(dir.path(), mint_id)
            .unwrap()
            .is_none()
    );
    set_mock_runtime_listing_publish_failure(false);
    let replay_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let replay_authority =
        runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, &replay_token);
    let ok = runtime_custody_publish_creator_tail_for_test(
        &state,
        &replay_authority,
        registry.clone(),
        input.clone(),
        recovery_facts(&facts),
    )
    .await
    .unwrap();
    assert_eq!(ok.mint_id, mint_id);
    assert_eq!(ok.listing_uri, Some(format!("elastos://{TEST_CIDV1}")));
    // This call settled nothing -- the mint was already terminal when it
    // arrived, so no effect was raised and no transaction was sent. The answer
    // has to say so, or a replay is indistinguishable from a fresh mint and
    // the Creator reports "Listed for sale" for work done earlier.
    assert_eq!(ok.content_security["settled_before_this_request"], true);
    assert!(
        ok.content_security["settled_at"].as_u64().unwrap_or(0) > 0,
        "a settled mint must carry when it settled: {}",
        ok.content_security
    );
    assert_eq!(
        ok.content_security["transaction_hash"]
            .as_str()
            .unwrap_or_default(),
        crate::protected_content_runtime::runtime_mint_journal(dir.path())
            .load(mint_id)
            .unwrap()
            .creator_state()
            .unwrap()
            .terminal()
            .unwrap()
            .transaction_hash(),
        "the hash named must be the one the mint actually settled with"
    );
    // Which account it minted on. A settled mint is never refused over a
    // changed default, so naming the seller is the only way a creator who has
    // switched wallets since can see the listing is not on today's account.
    assert_eq!(
        ok.content_security["settled_seller_address"],
        MOCK_MANAGED_EVM_ADDRESS.to_ascii_lowercase()
    );
    let listing =
        crate::protected_content_runtime::load_runtime_custody_listing(dir.path(), mint_id)
            .unwrap()
            .unwrap();
    assert_eq!(listing.package.content_cid, facts.content_cid);
    assert_eq!(listing.package.content_id, facts.content_id);
    assert_eq!(listing.package.display_name, "protected-tail.mp4");
    assert_eq!(listing.package.quantity, "0x2");
    assert_eq!(
        listing.package.seller_address,
        MOCK_MANAGED_EVM_ADDRESS.to_ascii_lowercase()
    );
    assert_eq!(listing.package.chain_namespace, "eip155:8453");
    assert_eq!(listing.package.network, "base-mainnet");
    // The channel the creator chose, which is what the mint settled on -- not
    // whatever channel the deployment happens to name.
    assert_eq!(
        listing.package.ledger,
        "0x0000000000000000000000000000000000000022"
    );
    assert_eq!(listing.package.token_id, MOCK_PROTECTED_CONTENT_TOKEN_ID);
    assert_eq!(
        listing.package.operative,
        MOCK_PROTECTED_CONTENT_OPERATIVE.to_ascii_lowercase()
    );
    assert_eq!(listing.package.price, MOCK_PROTECTED_CONTENT_LISTING_PRICE);
    assert_eq!(
        listing.package.pay_token,
        MOCK_PROTECTED_CONTENT_PAY_TOKEN.to_ascii_lowercase()
    );
    let publish_requests = mock_content_publish_requests().lock().unwrap().clone();
    assert_eq!(publish_requests.len(), 3);
    let listing_publish = &publish_requests[2];
    assert_eq!(listing_publish["object_kind"], "protected-content-listing");
    assert_eq!(listing_publish["object_did"], listing.package.content_id);
    assert_eq!(
        listing_publish["publisher_did"],
        listing.package.publisher_profile_did
    );
    assert_eq!(
        listing_publish["availability_requirements"],
        json!({"min_replicas": 3, "require_live_multi_peer_proof": true})
    );
    assert_eq!(
        listing_publish["links"],
        json!([
            {"rel": "metadata", "cid": listing.package.metadata_cid},
            {"rel": "encrypted-content", "cid": listing.package.content_cid},
        ])
    );

    let replay_again_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let replay_again_authority =
        runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, &replay_again_token);
    let replay = runtime_custody_publish_creator_tail_for_test(
        &state,
        &replay_again_authority,
        registry,
        input,
        facts,
    )
    .await
    .unwrap();
    assert_eq!(replay.mint_id, mint_id);
    assert_eq!(replay.listing_uri, ok.listing_uri);
    let replayed_listing =
        crate::protected_content_runtime::load_runtime_custody_listing(dir.path(), mint_id)
            .unwrap()
            .unwrap();
    assert_eq!(replayed_listing, listing);
    {
        let publish_requests = mock_content_publish_requests().lock().unwrap();
        assert_eq!(publish_requests.len(), 4);
        assert_eq!(publish_requests[2], publish_requests[3]);
    }
    assert_eq!(
        wallet_provider
            .provider
            .latest_transaction_approval_request_id()
            .await
            .as_deref(),
        Some(approval_request_id.as_str())
    );
}

/// Publish progress is read from the mint journal, so it cannot claim a phase
/// the server has not actually reached.
///
/// The Creator used to drive four dots itself and label two "(not tracked)",
/// because the whole server pipeline ran inside one request and the client had
/// no way to know. Every state asserted here is evidence the journal already
/// holds -- and the ordering is the journal's own, not this projection's:
/// `bind_creator_state` refuses outright unless custody is provisioned and the
/// content availability evidence is present, so "listing" cannot report before
/// "escrow" and "publish" have.
#[tokio::test]
async fn test_runtime_custody_creator_progress_is_read_from_the_mint_journal() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let _ = &state;
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();

    let authority = passkey_authority_with_profile(dir.path(), "admin");
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal(&authority.principal_id)
        .await;
    let uri = format!(
        "{}/Documents/protected-progress",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let input =
        runtime_custody_creator_test_input(&authority.principal_id, &uri, 0x8d, &wallet_account_id);
    let facts = seed_completed_runtime_custody_mint(dir.path(), &input);
    let mint_id = facts.mint_id;
    let journal = crate::protected_content_runtime::runtime_mint_journal(dir.path());

    // Custody provisioned and the ciphertext verifiably available, but no
    // creator terms recorded yet.
    let progress = crate::protected_content_runtime::runtime_custody_creator_progress(
        &journal.load(mint_id).unwrap(),
    );
    assert_eq!(
        progress["schema"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_CREATOR_PROGRESS_SCHEMA_V1
    );
    let stage = |value: &serde_json::Value, id: &str| -> String {
        value["stages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == id)
            .unwrap_or_else(|| panic!("progress must carry the {id} stage"))["state"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_eq!(stage(&progress, "escrow"), "done");
    assert_eq!(stage(&progress, "publish"), "done");
    assert_eq!(
        stage(&progress, "listing"),
        "pending",
        "nothing is recorded against the chain yet"
    );

    // Terms recorded, nothing raised: the listing phase is under way.
    journal
        .bind_creator_state(
            mint_id,
            elastos_protected_content_runtime::RuntimeMintCreatorState::new(
                elastos_protected_content_runtime::RuntimeMintCreatorDesiredTerms::new(
                    wallet_account_id.clone(),
                    input.copies.clone(),
                    MOCK_PROTECTED_CONTENT_LISTING_PRICE.to_string(),
                    Vec::new(),
                    elastos_protected_content_runtime::RuntimeMintAccessMethod::BuyOnce,
                    None,
                    "0x0000000000000000000000000000000000000022".to_string(),
                    String::new(),
                )
                .unwrap(),
                "bafyprogresscid",
                "ipfs://bafyprogresscid/metadata.json",
            )
            .unwrap(),
        )
        .unwrap();
    let progress = crate::protected_content_runtime::runtime_custody_creator_progress(
        &journal.load(mint_id).unwrap(),
    );
    assert_eq!(stage(&progress, "escrow"), "done");
    assert_eq!(stage(&progress, "publish"), "done");
    assert_eq!(stage(&progress, "listing"), "active");
}

/// A terminal custody state is not a successful one.
///
/// `custody_terminal()` is `Some` for `AbortedPartialProvision` as much as for
/// The page can read a publish's progress from the object alone, while the
/// publish request that would eventually report it is still outstanding.
///
/// Without this the Creator can only guess, and it guesses the first stage --
/// which is why publishing and replicating for the better part of a minute
/// showed as a stalled "Encrypt & escrow" when escrow had finished in
/// milliseconds. The journal knew the truth the whole time; nothing asked it.
#[tokio::test]
async fn test_runtime_custody_publish_progress_is_readable_from_the_object_uri() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let _ = &state;
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();

    let authority = passkey_authority_with_profile(dir.path(), "admin");
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal(&authority.principal_id)
        .await;
    let uri = format!(
        "{}/Documents/publish-progress-by-uri",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let input =
        runtime_custody_creator_test_input(&authority.principal_id, &uri, 0x9c, &wallet_account_id);
    let facts = seed_completed_runtime_custody_mint(dir.path(), &input);

    // Found from the object path, with no mint id supplied by the caller --
    // the same derivation the publish itself uses.
    let progress = crate::protected_content_runtime::runtime_custody_publish_progress(
        dir.path(),
        &authority.principal_id,
        &uri,
        &input.source_storage,
    )
    .expect("reading publish progress must not fail")
    .expect("a seeded mint must report progress");
    assert_eq!(
        progress["schema"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_CREATOR_PROGRESS_SCHEMA_V1
    );
    // Identical to what the blocking response would carry for the same record,
    // so the page is never shown two different accounts of one publish.
    let journal = crate::protected_content_runtime::runtime_mint_journal(dir.path());
    assert_eq!(
        progress,
        crate::protected_content_runtime::runtime_custody_creator_progress(
            &journal.load(facts.mint_id).unwrap()
        )
    );

    // An object that was never protected has no progress, which is an answer,
    // not a failure.
    let untouched = format!(
        "{}/Documents/never-protected",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    assert!(
        crate::protected_content_runtime::runtime_custody_publish_progress(
            dir.path(),
            &authority.principal_id,
            &untouched,
            &input.source_storage,
        )
        .expect("an unprotected object must not error")
        .is_none()
    );
}

/// `CustodyProvisioned`, and the projection used to read it as a bare
/// `is_some()`. The result told a creator their escrow had completed at the
/// exact moment their mint became unrecoverable, and nothing downstream of
/// escrow had begun or ever would.
#[tokio::test]
async fn test_runtime_custody_creator_progress_reports_an_aborted_mint_as_failed() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let _ = &state;
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();

    let authority = passkey_authority_with_profile(dir.path(), "admin");
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal(&authority.principal_id)
        .await;
    let uri = format!(
        "{}/Documents/protected-aborted",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let input =
        runtime_custody_creator_test_input(&authority.principal_id, &uri, 0x8e, &wallet_account_id);
    let mint_id = seed_aborted_runtime_custody_mint(dir.path(), &input);
    let journal = crate::protected_content_runtime::runtime_mint_journal(dir.path());
    let record = journal.load(mint_id).unwrap();
    assert_eq!(
        record.custody_terminal(),
        Some(
            elastos_protected_content_runtime::RuntimeCustodyTerminalKind::AbortedPartialProvision
        )
    );
    assert_eq!(
        record.accepted_orphans().len(),
        1,
        "the fixture must be the shape a real abort leaves: one share stranded"
    );

    let progress = crate::protected_content_runtime::runtime_custody_creator_progress(&record);
    let stage = |value: &serde_json::Value, id: &str| -> String {
        value["stages"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["id"] == id)
            .unwrap_or_else(|| panic!("progress must carry the {id} stage"))["state"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert_ne!(
        stage(&progress, "escrow"),
        "done",
        "an aborted partial provision is not a completed escrow"
    );
    assert_eq!(stage(&progress, "escrow"), "failed");
    assert_eq!(
        stage(&progress, "publish"),
        "pending",
        "availability work never started and never will under this mint"
    );
    assert_eq!(stage(&progress, "listing"), "pending");
}

/// A mint that has recorded its terms and raised nothing yet is refused when
/// the wallet's transaction default has moved on, and the refusal names both
/// accounts.
///
/// Recorded is the only stage where this is safe. `EffectRaised` has an
/// approval out that may already be signed or broadcast, so refusing would
/// strand a transaction in flight rather than prevent one; `Settled` is a
/// replay whose chain effect is done, and refusing would leave the listing
/// permanently unpublishable. Both of those keep their account, and the
/// end-to-end journeys in this file cover exactly that: they change the
/// default mid-mint and must still complete.
#[tokio::test]
async fn test_runtime_custody_creator_tail_refuses_recorded_terms_when_the_default_drifted() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    registry
        .register_sub_provider("content", std::sync::Arc::new(MockContentProvider))
        .await
        .unwrap();
    reset_mock_content_publish_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();

    let authority = passkey_authority_with_profile(dir.path(), "admin");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let runtime_authority =
        runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, &token);
    let bound_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&authority.principal_id, 1)
        .await;
    let drifted_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&authority.principal_id, 2)
        .await;
    let uri = format!(
        "{}/Documents/protected-tail-drifted-default",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let input =
        runtime_custody_creator_test_input(&authority.principal_id, &uri, 0x8c, &bound_account_id);
    let facts = seed_completed_runtime_custody_mint(dir.path(), &input);
    let mint_id = facts.mint_id;
    // Terms on record, nothing raised: stage Recorded.
    crate::protected_content_runtime::runtime_mint_journal(dir.path())
        .bind_creator_state(
            mint_id,
            elastos_protected_content_runtime::RuntimeMintCreatorState::new(
                elastos_protected_content_runtime::RuntimeMintCreatorDesiredTerms::new(
                    bound_account_id.clone(),
                    input.copies.clone(),
                    MOCK_PROTECTED_CONTENT_LISTING_PRICE.to_string(),
                    Vec::new(),
                    elastos_protected_content_runtime::RuntimeMintAccessMethod::BuyOnce,
                    None,
                    "0x0000000000000000000000000000000000000022".to_string(),
                    String::new(),
                )
                .unwrap(),
                "bafydriftedcreatorcid",
                "ipfs://bafydriftedcreatorcid/metadata.json",
            )
            .unwrap(),
        )
        .unwrap();
    // The creator changed their mind before anything was raised.
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:8453",
        &drifted_account_id,
        20,
    )
    .await;

    let refusal = runtime_custody_publish_creator_tail_for_test(
        &state,
        &runtime_authority,
        registry.clone(),
        input,
        facts,
    )
    .await
    .unwrap_err();

    // The stable sentence stays outermost, so nothing matching on it breaks.
    assert_eq!(
        refusal.to_string(),
        "Runtime custody creator mint is unavailable"
    );
    let drift = refusal
        .downcast_ref::<crate::protected_content_runtime::RuntimeCustodyCreatorWalletDrift>()
        .expect("the refusal must carry the typed drift answer");
    let answer = drift.as_json();
    assert_eq!(
        answer["schema"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_CREATOR_WALLET_DRIFT_SCHEMA_V1
    );
    assert_eq!(answer["chain_namespace"], "eip155:8453");
    assert_eq!(
        answer["bound_address"],
        mock_managed_evm_address(1).unwrap()
    );
    assert_eq!(
        answer["default_address"],
        mock_managed_evm_address(2).unwrap()
    );
    // Refused before raising anything: no approval, and the mint is still at
    // Recorded so the creator can discard and start over on their new default.
    assert!(wallet_provider
        .provider
        .latest_transaction_approval_request_id()
        .await
        .is_none());
    assert_eq!(
        crate::protected_content_runtime::runtime_mint_journal(dir.path())
            .load(mint_id)
            .unwrap()
            .creator_state()
            .unwrap()
            .stage(),
        elastos_protected_content_runtime::RuntimeMintCreatorStage::Recorded
    );
}

/// One creator with one managed Wallet account, on a gateway whose chain and
/// content providers are mocks. Every creator-recovery test starts here so
/// they all exercise the same mint shapes.
struct CreatorRecoveryFixture {
    dir: tempfile::TempDir,
    state: GatewayState,
    wallet_provider: Arc<RecordingWalletProvider>,
    registry: Arc<ProviderRegistry>,
    authority: TestPasskeyAuthority,
    wallet_account_id: String,
    creator_token: String,
}

impl CreatorRecoveryFixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        enable_protected_content(dir.path());
        crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
        let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
        let registry = state.provider_registry.as_ref().unwrap().clone();
        registry
            .register_sub_provider("content", Arc::new(MockContentProvider))
            .await
            .unwrap();
        reset_mock_content_publish_requests();
        set_mock_runtime_listing_publish_failure(false);
        reset_mock_protected_content_chain_mode();
        reset_mock_protected_content_purchase_fixture();
        let authority = passkey_authority_with_profile(dir.path(), "admin");
        let wallet_account_id = wallet_provider
            .provider
            .seed_managed_evm_account_for_principal(&authority.principal_id)
            .await;
        set_mock_wallet_transaction_default(
            &wallet_provider.provider,
            &authority.principal_id,
            "eip155:8453",
            &wallet_account_id,
            10,
        )
        .await;
        let creator_token = app_token_for_authority(dir.path(), CREATOR_CAPSULE_ID, &authority);
        Self {
            dir,
            state,
            wallet_provider,
            registry,
            authority,
            wallet_account_id,
            creator_token,
        }
    }

    fn wallet_authority(&self) -> RuntimeWalletAuthority {
        runtime_wallet_authority_for_app_token(
            self.dir.path(),
            CREATOR_CAPSULE_ID,
            &self.creator_token,
        )
    }

    fn input(
        &self,
        name: &str,
        seed: u8,
    ) -> crate::protected_content_runtime::RuntimeCustodyLibraryPublishInput {
        let uri = format!(
            "{}/Creator/{name}",
            crate::auth::principal_localhost_root(&self.authority.principal_id)
        );
        let mut input = runtime_custody_creator_test_input(
            &self.authority.principal_id,
            &uri,
            seed,
            &self.wallet_account_id,
        );
        // The storage the Library itself names for this principal's root, so
        // a mint seeded here is the one a Library request finds.
        let root = crate::auth::principal_localhost_root(&self.authority.principal_id);
        input.source_storage = if crate::auth::load_principal_root_protection(
            self.dir.path(),
            &self.authority.principal_id,
            &root,
        )
        .unwrap()
        .is_some()
        {
            "protected_principal_root"
        } else {
            "plain_localhost_root"
        }
        .to_string();
        input
    }

    async fn tail(
        &self,
        input: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishInput,
        facts: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishFacts,
    ) -> anyhow::Result<crate::protected_content_runtime::RuntimeCustodyLibraryPublishFacts> {
        runtime_custody_publish_creator_tail_for_test(
            &self.state,
            &self.wallet_authority(),
            self.registry.clone(),
            input.clone(),
            recovery_facts(facts),
        )
        .await
    }

    async fn resume(
        &self,
        input: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishInput,
        facts: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishFacts,
    ) -> anyhow::Result<crate::protected_content_runtime::RuntimeCustodyLibraryPublishFacts> {
        crate::api::gateway::runtime_custody_resume_creator_tail_for_test(
            &self.state,
            &self.wallet_authority(),
            self.registry.clone(),
            input.clone(),
            recovery_facts(facts),
        )
        .await
    }

    async fn unfinished(
        &self,
        input: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishInput,
    ) -> crate::api::gateway::RuntimeCustodyUnfinishedMintOutcome {
        crate::api::gateway::runtime_custody_unfinished_mint_via_gateway(
            &self.state,
            &self.wallet_authority(),
            &input.principal_id,
            &input.object_uri,
            &input.source_storage,
        )
        .await
        .unwrap()
    }

    fn current_attempt(
        &self,
        input: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishInput,
    ) -> elastos_protected_content_runtime::RuntimeMintAttemptV1 {
        crate::protected_content_runtime::runtime_mint_journal(self.dir.path())
            .current_attempt(
                &input.principal_id,
                &input.object_uri,
                &input.source_storage,
            )
            .unwrap()
    }

    /// Make the creator's account an external, connector-linked one at the
    /// same account id, so the approvals it raises carry the connector.
    async fn link_account_to_connector(&self, connector: &str) {
        let mut accounts = self.wallet_provider.provider.accounts.lock().await;
        let account = accounts
            .iter_mut()
            .find(|account| {
                account.get("account_id").and_then(Value::as_str)
                    == Some(self.wallet_account_id.as_str())
            })
            .expect("the seeded account");
        account["connector_id"] = json!(connector);
        account["proof_type"] = json!("siwe");
        account["signing_status"] = json!("external_connector_available");
    }

    fn is_in_journal(&self, mint_id: elastos_protected_content_contracts::Digest32) -> bool {
        crate::protected_content_runtime::runtime_mint_journal(self.dir.path())
            .load(mint_id)
            .is_ok()
    }

    fn mint(
        &self,
        mint_id: elastos_protected_content_contracts::Digest32,
    ) -> elastos_protected_content_runtime::PersistedRuntimeMint {
        crate::protected_content_runtime::runtime_mint_journal(self.dir.path())
            .load(mint_id)
            .unwrap()
    }

    fn bind_recorded_terms(
        &self,
        mint_id: elastos_protected_content_contracts::Digest32,
        copies: &str,
        price: &str,
    ) -> elastos_protected_content_runtime::RuntimeMintCreatorState {
        let recorded = elastos_protected_content_runtime::RuntimeMintCreatorState::new(
            elastos_protected_content_runtime::RuntimeMintCreatorDesiredTerms::new(
                self.wallet_account_id.clone(),
                copies,
                price,
                Vec::new(),
                elastos_protected_content_runtime::RuntimeMintAccessMethod::BuyOnce,
                None,
                "0x0000000000000000000000000000000000000022".to_string(),
                String::new(),
            )
            .unwrap(),
            "bafystalledcreatorcid",
            "ipfs://bafystalledcreatorcid/metadata.json",
        )
        .unwrap();
        crate::protected_content_runtime::runtime_mint_journal(self.dir.path())
            .bind_creator_state(mint_id, recorded.clone())
            .unwrap();
        recorded
    }
}

fn recovery_facts(
    facts: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishFacts,
) -> crate::protected_content_runtime::RuntimeCustodyLibraryPublishFacts {
    crate::protected_content_runtime::RuntimeCustodyLibraryPublishFacts {
        content_cid: facts.content_cid.clone(),
        mint_id: facts.mint_id,
        content_id: facts.content_id.clone(),
        display_name: facts.display_name.clone(),
        availability: facts.availability.clone(),
        receipt: facts.receipt.clone(),
        content_security: facts.content_security.clone(),
        listing_uri: None,
        capsule_uri: None,
    }
}

/// The note filed beside an archived attempt, found by the request id it was
/// archived under, together with the directory its records were moved into.
fn archived_attempt(
    data_dir: &std::path::Path,
    request_id: elastos_protected_content_contracts::Digest32,
) -> (std::path::PathBuf, serde_json::Value) {
    let name = hex::encode(request_id.as_bytes());
    for entry in std::fs::read_dir(data_dir.join("protected-content")).unwrap() {
        let entry = entry.unwrap();
        if !entry
            .file_name()
            .to_string_lossy()
            .starts_with("runtime-mint-set-aside-")
        {
            continue;
        }
        let directory = entry.path().join(&name);
        if directory.is_dir() {
            let note =
                serde_json::from_slice(&std::fs::read(directory.join("archive.json")).unwrap())
                    .unwrap();
            return (directory, note);
        }
    }
    panic!("no archived attempt {name}");
}

const RECOVERY_PENDING_MESSAGE: &str =
    "Runtime custody creator mint is pending exact Wallet or Chain settlement";

/// The rule, one stage at a time: what a creator is offered back and what is
/// dropped. Nothing about the Wallet is consulted here -- the effect's state
/// is an input -- so this pins the rule itself rather than the plumbing.
#[tokio::test]
async fn test_runtime_custody_unfinished_mint_classification_per_stage() {
    use crate::protected_content_runtime::{
        classify_runtime_custody_unfinished_mint as classify,
        RuntimeCustodyCreatorEffectProgress as Effect, RuntimeCustodyUnfinishedMintStage as Stage,
    };
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let fx = CreatorRecoveryFixture::new().await;
    let journal = crate::protected_content_runtime::runtime_mint_journal(fx.dir.path());

    // The fan-out to the custody nodes never settled: shares may be out there.
    let escrowing =
        seed_runtime_custody_mint_draft(fx.dir.path(), &fx.input("escrowing.mp4", 0x90));
    let mint = journal.load(escrowing.draft.mint_id()).unwrap();
    assert_eq!(classify(&mint, None, false), Some(Stage::EscrowIncomplete));

    // Escrowed, and "Publish to storage" never verified.
    let publishing =
        seed_provisioned_runtime_custody_mint(fx.dir.path(), &fx.input("publishing.mp4", 0x91));
    let mint = journal.load(publishing.draft.mint_id()).unwrap();
    assert_eq!(classify(&mint, None, false), Some(Stage::PublishIncomplete));

    // Escrowed and published with no terms yet: nothing waits on anyone, and
    // the next protect of the file continues from it.
    let facts = seed_completed_runtime_custody_mint(fx.dir.path(), &fx.input("terms.mp4", 0x92));
    let mint_id = facts.mint_id;
    assert_eq!(classify(&fx.mint(mint_id), None, false), None);

    let recorded = fx.bind_recorded_terms(mint_id, "0x2", "0xde0b6b3a7640000");
    assert_eq!(
        classify(&fx.mint(mint_id), None, false),
        Some(Stage::RecordedOnly)
    );

    journal
        .bind_creator_effect(
            mint_id,
            &recorded,
            elastos_protected_content_runtime::RuntimeMintCreatorEffectBinding::new(
                "creator-effect-1",
                "approval-request-1",
                "request-sha256",
                fx.wallet_account_id.clone(),
                "0x1111111111111111111111111111111111111111",
                "eip155:8453",
                "base-mainnet",
            )
            .unwrap(),
        )
        .unwrap();
    let raised = fx.mint(mint_id);
    for (effect, expected) in [
        (Some(Effect::AwaitingApproval), Stage::ApprovalPending),
        (
            Some(Effect::ClosedWithoutTransaction),
            Stage::ApprovalClosed,
        ),
        (Some(Effect::Sent), Stage::TransactionSent),
        (Some(Effect::Mined), Stage::TransactionMined),
        (
            Some(Effect::InConnector {
                connector: "metamask".to_string(),
            }),
            Stage::ApprovalInConnector,
        ),
        (
            Some(Effect::WalletUnreachable),
            Stage::TransactionUnconfirmed,
        ),
        (Some(Effect::NotOnRecord), Stage::TransactionUnconfirmed),
        // A raised effect nobody could ask about is never read as closed.
        (None, Stage::TransactionUnconfirmed),
    ] {
        assert_eq!(
            classify(&raised, effect.clone(), false),
            Some(expected),
            "{effect:?}"
        );
    }

    journal
        .mark_creator_completed(
            mint_id,
            elastos_protected_content_runtime::RuntimeMintCreatorTerminalEvidence::new(
                "bafystalledcreatorcid",
                "ipfs://bafystalledcreatorcid/metadata.json",
                "0x1111111111111111111111111111111111111111",
                "eip155:8453",
                "base-mainnet",
                "0x0000000000000000000000000000000000000022",
                "0x0a",
                "0x2222222222222222222222222222222222222222",
                "0x2",
                "0xde0b6b3a7640000",
                "0x3333333333333333333333333333333333333333",
                None,
                "0x5555555555555555555555555555555555555555555555555555555555555555",
                123,
            )
            .unwrap(),
        )
        .unwrap();
    let settled = fx.mint(mint_id);
    assert_eq!(
        classify(&settled, Some(Effect::Mined), false),
        Some(Stage::ListingNotAssembled)
    );
    assert_eq!(classify(&settled, Some(Effect::Mined), true), None);

    // Which attempts are offered back: all but the two nothing irreversible
    // came of, which are archived without asking.
    for stage in [
        Stage::EscrowIncomplete,
        Stage::PublishIncomplete,
        Stage::ApprovalPending,
        Stage::ApprovalInConnector,
        Stage::TransactionSent,
        Stage::TransactionMined,
        Stage::TransactionUnconfirmed,
        Stage::ListingNotAssembled,
    ] {
        assert!(stage.recoverable(), "{stage:?}");
    }
    assert!(!Stage::RecordedOnly.recoverable());
    assert!(!Stage::ApprovalClosed.recoverable());

    // The never-block rule, one place: what may be set aside, and Start over
    // follows it exactly.
    use crate::protected_content_runtime::RuntimeCustodyAttemptDisposition as Disposition;
    for (stage, disposition) in [
        (Stage::EscrowIncomplete, Disposition::SetAside),
        (Stage::PublishIncomplete, Disposition::SetAside),
        (Stage::RecordedOnly, Disposition::SetAside),
        (Stage::ApprovalClosed, Disposition::SetAside),
        (Stage::ApprovalPending, Disposition::SetAsideOnceDeclined),
        (Stage::ApprovalInConnector, Disposition::Refuse),
        (Stage::TransactionUnconfirmed, Disposition::Refuse),
        (Stage::TransactionSent, Disposition::Keep),
        (Stage::TransactionMined, Disposition::Keep),
        (Stage::ListingNotAssembled, Disposition::Keep),
    ] {
        assert_eq!(stage.disposition(), disposition, "{stage:?}");
        assert_eq!(
            stage.may_start_over(),
            matches!(
                disposition,
                Disposition::SetAside | Disposition::SetAsideOnceDeclined
            ),
            "{stage:?}"
        );
    }
}

/// The live defect: an earlier attempt kept refusing every new one -- "waiting
/// for approval in Wallet", even after that approval had expired -- and the
/// controller had to move the records aside by hand. Now a new mint at other
/// terms never waits on an attempt that sent nothing on chain: it is archived
/// (moved aside, never deleted) and the publish runs again as a new attempt.
/// An attempt whose transaction was sent or mined, or that is listed, keeps
/// its terms: the refusal names the ones that differ and Resume finishes it.
#[tokio::test]
async fn test_runtime_custody_creator_new_terms_archive_the_unfinished_attempt() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let fx = CreatorRecoveryFixture::new().await;
    let archived_error = |error: anyhow::Error| {
        assert!(
            error
                .downcast_ref::<crate::protected_content_runtime::RuntimeCustodyCreatorAttemptArchived>()
                .is_some(),
            "{error:#}"
        );
    };
    let other_terms =
        |input: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishInput| {
            let mut other = input.clone();
            other.copies = "0x64".to_string();
            other.price = "2".to_string();
            other
        };

    // Terms on record, nothing raised.
    let recorded = fx.input("recorded.mp4", 0x8b);
    let facts = seed_completed_runtime_custody_mint(fx.dir.path(), &recorded);
    fx.bind_recorded_terms(facts.mint_id, "0x2", "0xde0b6b3a7640000");
    let attempt = fx.current_attempt(&recorded);
    archived_error(fx.tail(&other_terms(&recorded), &facts).await.unwrap_err());
    assert!(!fx.is_in_journal(facts.mint_id));
    let (directory, note) = archived_attempt(fx.dir.path(), attempt.request_id());
    assert!(directory
        .join(hex::encode(facts.mint_id.as_bytes()))
        .is_file());
    assert!(directory
        .join(format!(
            "intent-{}",
            hex::encode(attempt.request_id().as_bytes())
        ))
        .is_file());
    assert_eq!(note["reason"], "new_attempt");
    assert_eq!(note["stage"], "recorded_only");
    assert_eq!(note["attempt"], 0);
    assert_eq!(note["terms"]["copies"], "0x2");
    assert_eq!(note["chain"]["transaction"], "none");
    let next = fx.current_attempt(&recorded);
    assert_eq!(next.attempt(), 1);
    assert_ne!(next.request_id(), attempt.request_id());

    // A Wallet approval is out: it is declined on the way, so the archived
    // attempt can never put a transaction on chain after the fact.
    let pending = fx.input("pending.mp4", 0x8c);
    let facts = seed_completed_runtime_custody_mint(fx.dir.path(), &pending);
    assert_eq!(
        fx.tail(&pending, &facts).await.unwrap_err().to_string(),
        RECOVERY_PENDING_MESSAGE
    );
    let attempt = fx.current_attempt(&pending);
    archived_error(fx.tail(&other_terms(&pending), &facts).await.unwrap_err());
    let (_, note) = archived_attempt(fx.dir.path(), attempt.request_id());
    assert_eq!(note["stage"], "approval_pending");
    assert_eq!(note["chain"]["approval_declined"], true);
    assert_eq!(note["chain"]["transaction"], "none");
    assert_eq!(
        fx.wallet_provider
            .provider
            .latest_transaction_approval_status()
            .await
            .as_deref(),
        Some("rejected")
    );

    // Sent, and mined: never archived. The refusal names the terms that
    // differ, and Resume finishes the attempt at its own terms.
    for (name, seed, mined) in [("sent.mp4", 0x8d, false), ("mined.mp4", 0x8f, true)] {
        let input = fx.input(name, seed);
        let facts = seed_completed_runtime_custody_mint(fx.dir.path(), &input);
        assert!(fx.tail(&input, &facts).await.is_err());
        fx.wallet_provider
            .provider
            .complete_latest_transaction_approval()
            .await;
        if mined {
            set_mock_protected_content_chain_receipt_error();
            assert!(fx.tail(&input, &facts).await.is_err());
            reset_mock_protected_content_chain_mode();
        }
        assert_kept_with_terms_named(&fx, &input, &facts, &other_terms(&input)).await;
        let resumed = fx.resume(&input, &facts).await.unwrap();
        assert!(resumed.listing_uri.is_some(), "{name}");
    }

    // A settled and listed mint is not an unfinished attempt: its terms stay,
    // and the refusal names the ones that differ.
    let listed = fx.input("listed.mp4", 0x8e);
    let facts = seed_completed_runtime_custody_mint(fx.dir.path(), &listed);
    assert!(fx.tail(&listed, &facts).await.is_err());
    fx.wallet_provider
        .provider
        .complete_latest_transaction_approval()
        .await;
    fx.tail(&listed, &facts).await.unwrap();
    let refusal = fx.tail(&other_terms(&listed), &facts).await.unwrap_err();
    let blocked = refusal
        .downcast_ref::<crate::protected_content_runtime::RuntimeCustodyCreatorMintBlocked>()
        .expect("the refusal carries its reason as data")
        .as_json();
    assert_eq!(blocked["state"], "already_minted");
    assert_eq!(blocked["differing_terms"], json!(["copies", "price"]));
    assert!(fx.is_in_journal(facts.mint_id));
    assert_eq!(fx.current_attempt(&listed).attempt(), 0);
}

/// Runs one creator tail up to its mint receipt and answers that receipt as a
/// reverted second mint of the same content id; `kid_bound` is whether the
/// chain then binds the KID. Returns the tail's refusal.
async fn reverted_duplicate_mint_refusal(
    fx: &CreatorRecoveryFixture,
    name: &str,
    seed: u8,
    kid_bound: bool,
) -> (
    anyhow::Error,
    crate::protected_content_runtime::RuntimeCustodyLibraryPublishFacts,
) {
    let input = fx.input(name, seed);
    let facts = seed_completed_runtime_custody_mint(fx.dir.path(), &input);
    // The first pass raises the Wallet approval and waits on it.
    assert!(fx.tail(&input, &facts).await.is_err());
    fx.wallet_provider
        .provider
        .complete_latest_transaction_approval()
        .await;
    set_mock_protected_content_chain_receipt_reverted_already_bound(kid_bound);
    let refusal = fx.tail(&input, &facts).await.unwrap_err();
    reset_mock_protected_content_chain_mode();
    (refusal, facts)
}

/// F3: a second mint of the same file reverts on chain (`IPAlreadyBound` or
/// `InvalidTokenId`). Once the chain's own binding confirms the KID is bound,
/// the attempt ends as `already_minted`, not as a generic failure.
#[tokio::test]
async fn reverted_duplicate_mint_settles_already_minted() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let fx = CreatorRecoveryFixture::new().await;
    let (refusal, facts) = reverted_duplicate_mint_refusal(&fx, "duplicate.mp4", 0x93, true).await;
    let blocked = refusal
        .downcast_ref::<crate::protected_content_runtime::RuntimeCustodyCreatorMintBlocked>()
        .unwrap_or_else(|| panic!("a reverted duplicate mint is already minted: {refusal:#}"))
        .as_json();
    assert_eq!(blocked["state"], "already_minted");
    assert_eq!(blocked["mint_id"], hex::encode(facts.mint_id.as_bytes()));
    assert!(fx.is_in_journal(facts.mint_id));
}

/// The revert alone never decides: when the chain does not bind the KID, the
/// attempt stays the failure it was.
#[tokio::test]
async fn already_bound_revert_without_chain_binding_stays_failed() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let fx = CreatorRecoveryFixture::new().await;
    let (refusal, facts) =
        reverted_duplicate_mint_refusal(&fx, "unconfirmed.mp4", 0x94, false).await;
    assert!(
        refusal
            .downcast_ref::<crate::protected_content_runtime::RuntimeCustodyCreatorMintBlocked>()
            .is_none(),
        "an unconfirmed duplicate stays failed: {refusal:#}"
    );
    assert!(fx.is_in_journal(facts.mint_id));
}

/// An attempt that ended as a reverted duplicate offers neither Start over nor
/// Resume: the file is minted, and nothing this attempt can do settles it.
#[tokio::test]
async fn already_minted_offers_no_start_over() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let fx = CreatorRecoveryFixture::new().await;
    let (refusal, _) = reverted_duplicate_mint_refusal(&fx, "minted.mp4", 0x95, true).await;
    let blocked = refusal
        .downcast_ref::<crate::protected_content_runtime::RuntimeCustodyCreatorMintBlocked>()
        .unwrap_or_else(|| panic!("a reverted duplicate mint is already minted: {refusal:#}"))
        .as_json();
    assert_eq!(blocked["state"], "already_minted");
    assert_eq!(blocked["can_start_over"], false);
    assert_eq!(blocked["can_resume"], false);
}

/// A kept attempt: the new terms are refused with the terms that differ, no
/// Start over is offered, and nothing moved.
async fn assert_kept_with_terms_named(
    fx: &CreatorRecoveryFixture,
    input: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishInput,
    facts: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishFacts,
    other: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishInput,
) {
    let attempt = fx.current_attempt(input);
    let refusal = fx.tail(other, facts).await.unwrap_err();
    let blocked = refusal
        .downcast_ref::<crate::protected_content_runtime::RuntimeCustodyCreatorMintBlocked>()
        .unwrap_or_else(|| panic!("a minted attempt is refused with its terms: {refusal:#}"))
        .as_json();
    assert_eq!(blocked["differing_terms"], json!(["copies", "price"]));
    assert_eq!(blocked["can_resume"], true);
    assert_eq!(blocked["can_start_over"], false);
    assert!(fx.is_in_journal(facts.mint_id));
    assert_eq!(fx.current_attempt(input).attempt(), attempt.attempt());
}

/// The money-safety rule: a Wallet approval left out by an attempt is declined
/// and confirmed closed before the attempt is set aside. Anything less moves
/// nothing.
#[tokio::test]
async fn test_runtime_custody_creator_attempt_is_archived_only_once_its_approval_is_confirmed_closed(
) {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let fx = CreatorRecoveryFixture::new().await;
    let other_terms =
        |input: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishInput| {
            let mut other = input.clone();
            other.copies = "0x64".to_string();
            other.price = "2".to_string();
            other
        };
    let pending_attempt = |name: &'static str, seed: u8| {
        let input = fx.input(name, seed);
        let facts = seed_completed_runtime_custody_mint(fx.dir.path(), &input);
        (input, facts)
    };
    let approval_open = |error: anyhow::Error, cause: &str, message: &str| {
        let value = crate::library::provider_error_from_for_test(&error);
        assert_eq!(
            value["attempt_conflict"]["reason"], "approval_open",
            "{value}"
        );
        assert_eq!(value["attempt_conflict"]["cause"], cause, "{value}");
        assert_eq!(value["attempt_conflict"]["can_start_over"], false);
        assert_eq!(value["attempt_conflict"]["can_resume"], true);
        assert_eq!(value["message"], message);
    };

    // The Wallet refuses the decline: the approval stays out, nothing moves.
    let (input, facts) = pending_attempt("refused.mp4", 0xb1);
    assert!(fx.tail(&input, &facts).await.is_err());
    *fx.wallet_provider.provider.reject_behaviour.lock().await = MockRejectBehaviour::Refuse;
    approval_open(
        fx.tail(&other_terms(&input), &facts).await.unwrap_err(),
        "still_open",
        "An earlier approval for this file is still open in Wallet. Decline it there, then try again.",
    );
    *fx.wallet_provider.provider.reject_behaviour.lock().await = MockRejectBehaviour::Decline;
    assert!(fx.is_in_journal(facts.mint_id));
    assert_eq!(fx.current_attempt(&input).attempt(), 0);
    assert_eq!(
        fx.wallet_provider
            .provider
            .latest_transaction_approval_status()
            .await
            .as_deref(),
        Some("pending")
    );

    // The Wallet cannot be asked at all: nothing moves.
    let (input, facts) = pending_attempt("unreachable.mp4", 0xb2);
    assert!(fx.tail(&input, &facts).await.is_err());
    *fx.wallet_provider
        .provider
        .approvals_unavailable
        .lock()
        .await = true;
    let refusal = fx.tail(&other_terms(&input), &facts).await.unwrap_err();
    *fx.wallet_provider
        .provider
        .approvals_unavailable
        .lock()
        .await = false;
    approval_open(
        refusal,
        "wallet_unreachable",
        "Wallet could not be reached to confirm the earlier approval for this file. Resume it to continue, or try again once Wallet is available.",
    );
    assert!(fx.is_in_journal(facts.mint_id));
    assert_eq!(fx.current_attempt(&input).attempt(), 0);

    // The person approves while the decline runs: the transaction is now
    // sent, so the attempt is kept with its terms and Resume finishes it.
    let (input, facts) = pending_attempt("raced.mp4", 0xb3);
    assert!(fx.tail(&input, &facts).await.is_err());
    *fx.wallet_provider.provider.reject_behaviour.lock().await = MockRejectBehaviour::ApprovedFirst;
    assert_kept_with_terms_named(&fx, &input, &facts, &other_terms(&input)).await;
    *fx.wallet_provider.provider.reject_behaviour.lock().await = MockRejectBehaviour::Decline;
    assert_eq!(
        fx.wallet_provider
            .provider
            .latest_transaction_approval_status()
            .await
            .as_deref(),
        Some("completed")
    );
    let resumed = fx.resume(&input, &facts).await.unwrap();
    assert!(resumed.listing_uri.is_some());

    // The approval is on record in the journal and nowhere else (a crash
    // between binding it and raising it, or an evicted record): it cannot be
    // shown closed, so nothing moves, and Resume is the way on.
    let (input, facts) = pending_attempt("unrecorded.mp4", 0xb5);
    let recorded = fx.bind_recorded_terms(facts.mint_id, "0x2", "0xde0b6b3a7640000");
    crate::protected_content_runtime::runtime_mint_journal(fx.dir.path())
        .bind_creator_effect(
            facts.mint_id,
            &recorded,
            elastos_protected_content_runtime::RuntimeMintCreatorEffectBinding::new(
                "creator-effect-never-raised",
                "approval-request-never-raised",
                "request-sha256",
                fx.wallet_account_id.clone(),
                "0x1111111111111111111111111111111111111111",
                "eip155:8453",
                "base-mainnet",
            )
            .unwrap(),
        )
        .unwrap();
    approval_open(
        fx.tail(&other_terms(&input), &facts).await.unwrap_err(),
        "not_on_record",
        "The earlier approval for this file is not on record here, so it cannot be confirmed closed. Resume it to continue.",
    );
    assert!(fx.is_in_journal(facts.mint_id));
    assert_eq!(fx.current_attempt(&input).attempt(), 0);
}

/// An approval that went to an external connector (MetaMask, WalletConnect)
/// may be signed and sent there without the Wallet knowing, so it is never
/// declined and its attempt never set aside -- pending, expired or declined.
/// The refusal names the connector, offers no Start over, and Resume stays
/// the way on.
#[tokio::test]
async fn test_runtime_custody_creator_connector_approval_is_never_declined_or_set_aside() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let fx = CreatorRecoveryFixture::new().await;
    fx.link_account_to_connector("metamask").await;
    let other_terms =
        |input: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishInput| {
            let mut other = input.clone();
            other.copies = "0x64".to_string();
            other
        };
    let in_connector = |error: anyhow::Error| {
        let value = crate::library::provider_error_from_for_test(&error);
        assert_eq!(
            value["attempt_conflict"]["reason"], "approval_in_connector",
            "{value}"
        );
        assert_eq!(value["attempt_conflict"]["connector"], "metamask");
        assert_eq!(value["attempt_conflict"]["can_start_over"], false);
        assert_eq!(value["attempt_conflict"]["can_resume"], true);
        assert_eq!(
            value["message"],
            "The earlier approval for this file went to metamask. Runtime cannot tell whether it was signed there, so that attempt is kept. Resume it to finish."
        );
    };

    let mut attempts = Vec::new();
    for (name, seed, status) in [
        ("pending.mp4", 0xc1, "pending"),
        ("expired.mp4", 0xc2, "expired"),
        ("declined.mp4", 0xc3, "rejected"),
    ] {
        let input = fx.input(name, seed);
        let facts = seed_completed_runtime_custody_mint(fx.dir.path(), &input);
        assert!(fx.tail(&input, &facts).await.is_err(), "{name}");
        fx.wallet_provider
            .provider
            .set_latest_transaction_approval_status(status)
            .await;

        // Offered back with Resume only.
        match fx.unfinished(&input).await {
            crate::api::gateway::RuntimeCustodyUnfinishedMintOutcome::Unfinished(entry) => {
                assert_eq!(entry["stage"], "approval_in_connector", "{name}");
                assert_eq!(entry["can_start_over"], false, "{name}");
            }
            other => panic!("{name}: expected an offered attempt, got {other:?}"),
        }
        assert!(
            !crate::api::gateway::runtime_custody_attempt_may_start_over(
                &fx.state,
                &fx.wallet_authority(),
                &input.principal_id,
                &input.object_uri,
                &input.source_storage,
            )
            .await,
            "{name}"
        );

        // A new mint at other terms: refused, nothing declined, nothing moved.
        in_connector(fx.tail(&other_terms(&input), &facts).await.unwrap_err());
        assert_eq!(
            fx.wallet_provider
                .provider
                .latest_transaction_approval_status()
                .await
                .as_deref(),
            Some(status),
            "{name}: never declined"
        );
        assert!(fx.is_in_journal(facts.mint_id), "{name}");
        assert_eq!(fx.current_attempt(&input).attempt(), 0, "{name}");
        attempts.push((name, input, facts));
    }

    // Resume is the way on: a pending approval waits for the person, and an
    // expired one is asked again. A declined one stays closed -- the known
    // limitation recorded in the report.
    for (name, input, facts) in &attempts {
        if *name == "declined.mp4" {
            continue;
        }
        assert_eq!(
            fx.resume(input, facts).await.unwrap_err().to_string(),
            RECOVERY_PENDING_MESSAGE,
            "{name}"
        );
    }
}

/// Creator Start over archives an expired external handoff, then Protect
/// raises a new approval for the same file. A waiting WalletConnect stays live.
#[tokio::test]
async fn test_creator_same_file_after_expired_handoff_and_waiting_walletconnect() {
    struct ExternalMintChain {
        hash: String,
        from: String,
    }

    #[async_trait::async_trait]
    impl Provider for ExternalMintChain {
        async fn handle(
            &self,
            request: ResourceRequest,
        ) -> Result<ResourceResponse, ProviderError> {
            MockChainProvider.handle(request).await
        }

        fn schemes(&self) -> Vec<&'static str> {
            vec!["elastos"]
        }

        fn name(&self) -> &'static str {
            "external-mint-chain"
        }

        async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
            let mut answer = MockChainProvider.send_raw(request).await?;
            if request["op"] == "transaction" && request["hash"] == self.hash {
                answer["data"]["transaction"]["from"] = json!(self.from);
            }
            Ok(answer)
        }
    }

    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let fx = CreatorRecoveryFixture::new().await;
    enable_protected_content(fx.dir.path());
    fx.registry
        .register_sub_provider(
            "object",
            Arc::new(crate::library::ObjectProvider::new(
                fx.dir.path().to_path_buf(),
                Arc::downgrade(&fx.registry),
            )),
        )
        .await
        .unwrap();
    let token = fx.creator_token.clone();
    let app = gateway_router(fx.state.clone());
    let mut seeded = Vec::new();
    for (name, seed, connector, status) in [
        ("expired-send.mp4", 0xd1, "wallet-metamask", "expired"),
        ("waiting-send.mp4", 0xd2, "wallet-walletconnect", "approved"),
    ] {
        fx.link_account_to_connector(connector).await;
        let input = fx.input(name, seed);
        let (status_code, _, upload) =
            put_library_upload(app.clone(), &token, &input.object_uri, b"media").await;
        assert_eq!(status_code, StatusCode::OK, "{upload}");
        let facts = seed_completed_runtime_custody_mint(fx.dir.path(), &input);
        assert_eq!(
            fx.tail(&input, &facts).await.unwrap_err().to_string(),
            RECOVERY_PENDING_MESSAGE
        );
        let old_id = fx
            .wallet_provider
            .provider
            .latest_transaction_approval_request_id()
            .await
            .unwrap();
        {
            let mut approvals = fx.wallet_provider.provider.approvals.lock().await;
            let approval = approvals
                .iter_mut()
                .find(|a| a["request_id"] == old_id)
                .unwrap();
            approval["status"] = json!(status);
            approval["approved_at"] = json!(crate::auth::now_ts() - 2);
        }
        seeded.push((input, facts, old_id, connector));
    }
    let _process_fixture = crate::protected_content_runtime::tests::register_runtime_custody_process_providers_for_test_registry(fx.dir.path(), &fx.registry).await;
    crate::protected_content_runtime::tests::register_runtime_custody_mock_media_provider_for_test_registry(fx.dir.path(), &fx.registry).await;
    for (input, facts, old_id, connector) in seeded {
        fx.link_account_to_connector(connector).await;
        if connector == "wallet-walletconnect" {
            match fx.unfinished(&input).await {
                crate::api::gateway::RuntimeCustodyUnfinishedMintOutcome::Unfinished(entry) => {
                    assert_eq!(entry["stage"], "approval_in_connector", "{entry}");
                    assert_eq!(entry["can_start_over"], false);
                }
                other => panic!("waiting WalletConnect must be offered: {other:?}"),
            }
            let (_, refused) = post_library(
                app.clone(),
                &token,
                "discard_protection",
                json!({"uri": input.object_uri}),
            )
            .await;
            assert_eq!(
                refused["attempt_conflict"]["reason"], "approval_in_connector",
                "{refused}"
            );
            assert_eq!(fx.current_attempt(&input).attempt(), 0);
            // The Wallet provider's own suite proves late connector receipt acceptance;
            // here its completed answer must still finish the original mint.
            {
                let mut approvals = fx.wallet_provider.provider.approvals.lock().await;
                let index = approvals
                    .iter()
                    .position(|a| a["request_id"] == old_id)
                    .unwrap();
                let last = approvals.len() - 1;
                approvals.swap(index, last);
            }
            let external_hash = fx
                .wallet_provider
                .provider
                .complete_latest_transaction_approval()
                .await;
            fx.registry.unregister_sub_provider("chain").await.unwrap();
            fx.registry
                .register_sub_provider(
                    "chain",
                    Arc::new(ExternalMintChain {
                        hash: external_hash,
                        from: input.wallet_account_address.clone(),
                    }),
                )
                .await
                .unwrap();
            {
                let mut approvals = fx.wallet_provider.provider.approvals.lock().await;
                let approval = approvals
                    .iter_mut()
                    .find(|a| a["request_id"] == old_id)
                    .unwrap();
                let result = approval["signed_result"].as_object_mut().unwrap();
                result.remove("signed_transaction");
                result.insert(
                    "schema".into(),
                    json!("elastos.wallet.external-transaction-result/v1"),
                );
                result.insert("connector_id".into(), json!(connector));
            }
            assert!(fx
                .resume(&input, &facts)
                .await
                .unwrap()
                .listing_uri
                .is_some());
            continue;
        }
        assert_eq!(
            fx.resume(&input, &facts).await.unwrap_err().to_string(),
            crate::protected_content_runtime::RUNTIME_CUSTODY_APPROVAL_HANDOFF_EXPIRED_MESSAGE
        );
        let old_attempt = fx.current_attempt(&input);
        let (_, discarded) = post_library(
            app.clone(),
            &token,
            "discard_protection",
            json!({"uri": input.object_uri}),
        )
        .await;
        assert_eq!(discarded["data"]["discarded"], true, "{discarded}");
        assert!(!fx.is_in_journal(facts.mint_id));
        let (_, note) = archived_attempt(fx.dir.path(), old_attempt.request_id());
        assert_eq!(note["stage"], "approval_handoff_expired");
        assert_eq!(note["chain"]["transaction"], "unknown");
        let (_, fresh) = post_library(app.clone(), &token, "publish", json!({
            "uri": input.object_uri,
            "protection": {"mode": "runtime_custody", "channel": input.channel, "copies": input.copies, "price": input.price, "new_attempt": true},
        })).await;
        assert_eq!(fresh["message"], RECOVERY_PENDING_MESSAGE, "{fresh}");
        assert!(fx.current_attempt(&input).attempt() > 0);
        let new_id = fx
            .wallet_provider
            .provider
            .latest_transaction_approval_request_id()
            .await
            .unwrap();
        assert_ne!(new_id, old_id);
        let approvals = fx.wallet_provider.provider.approvals.lock().await;
        assert_eq!(
            approvals
                .iter()
                .find(|a| a["request_id"] == old_id)
                .unwrap()["status"],
            "expired"
        );
        assert_eq!(
            approvals
                .iter()
                .find(|a| a["request_id"] == new_id)
                .unwrap()["status"],
            "pending"
        );
    }
}

/// A settled mint whose listing file cannot be read is never taken for an
/// unfinished one: nothing is archived and the refusal says why.
#[tokio::test]
async fn test_runtime_custody_creator_unreadable_listing_is_never_archived() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let fx = CreatorRecoveryFixture::new().await;
    let input = fx.input("listed.mp4", 0xb4);
    let facts = seed_completed_runtime_custody_mint(fx.dir.path(), &input);
    assert!(fx.tail(&input, &facts).await.is_err());
    fx.wallet_provider
        .provider
        .complete_latest_transaction_approval()
        .await;
    fx.tail(&input, &facts).await.unwrap();
    let listing = crate::protected_content_runtime::runtime_listing_path_for_test(
        fx.dir.path(),
        facts.mint_id,
    );
    assert!(listing.is_file());
    std::fs::write(&listing, b"not a listing").unwrap();

    let mut other = input.clone();
    other.copies = "0x64".to_string();
    let refusal = fx.tail(&other, &facts).await.unwrap_err();
    let value = crate::library::provider_error_from_for_test(&refusal);
    assert_eq!(
        value["attempt_conflict"]["reason"], "listing_unreadable",
        "{value}"
    );
    assert!(fx.is_in_journal(facts.mint_id));
    assert_eq!(fx.current_attempt(&input).attempt(), 0);
}

/// Pending approval, signed transaction, mined transaction, settled mint with
/// no listing: each is offered back with its recorded terms to resume or start
/// over, and looking at them never archives them.
#[tokio::test]
async fn test_runtime_custody_recoverable_attempts_are_offered_and_never_dropped() {
    use crate::api::gateway::RuntimeCustodyUnfinishedMintOutcome as Outcome;
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let fx = CreatorRecoveryFixture::new().await;
    let input = fx.input("recoverable.mp4", 0x93);
    let facts = seed_completed_runtime_custody_mint(fx.dir.path(), &input);
    let mint_id = facts.mint_id;
    let mint_hex = hex::encode(mint_id.as_bytes());
    let assert_offered = |outcome: Outcome, stage: &str| match outcome {
        Outcome::Unfinished(entry) => {
            assert_eq!(entry["stage"], stage, "{entry}");
            assert_eq!(entry["mint_id"], mint_hex);
            assert_eq!(entry["resume"], "recorded_terms");
            // Start over only while nothing went on chain.
            assert_eq!(
                entry["can_start_over"],
                stage == "approval_pending",
                "{stage}"
            );
            assert_eq!(entry["terms"]["copies"], "0x2");
            assert_eq!(
                entry["terms"]["channel"],
                "0x0000000000000000000000000000000000000022"
            );
        }
        other => panic!("{stage}: expected an offered attempt, got {other:?}"),
    };

    // A Wallet approval is out.
    assert_eq!(
        fx.tail(&input, &facts).await.unwrap_err().to_string(),
        RECOVERY_PENDING_MESSAGE
    );
    assert_offered(fx.unfinished(&input).await, "approval_pending");
    let raised = fx.mint(mint_id).creator_state().cloned().unwrap();

    // Signed in the Wallet: a transaction may be on its way.
    fx.wallet_provider
        .provider
        .complete_latest_transaction_approval()
        .await;
    assert_offered(fx.unfinished(&input).await, "transaction_sent");
    assert!(fx.mint(mint_id).creator_state() == Some(&raised));

    // Mined, and the mint receipt could not be read yet.
    set_mock_protected_content_chain_receipt_error();
    assert!(fx.tail(&input, &facts).await.is_err());
    reset_mock_protected_content_chain_mode();
    assert_offered(fx.unfinished(&input).await, "transaction_mined");
    assert!(fx.mint(mint_id).creator_state() == Some(&raised));

    // Settled on chain, and the listing never published.
    set_mock_runtime_listing_publish_failure(true);
    assert!(fx.tail(&input, &facts).await.is_err());
    set_mock_runtime_listing_publish_failure(false);
    let settled = fx.mint(mint_id).creator_state().cloned().unwrap();
    assert!(settled.terminal().is_some());
    assert_offered(fx.unfinished(&input).await, "listing_not_assembled");
    assert!(fx.mint(mint_id).creator_state() == Some(&settled));
    // The tail can publish the listing without filing the Library copy.
    // Recording publication alone must leave the sealed mint recoverable.
    let unfiled = fx.resume(&input, &facts).await.unwrap();
    assert!(unfiled.capsule_uri.is_none());
    crate::library::record_runtime_custody_publication_for_test(
        fx.dir.path(),
        &input.principal_id,
        &input.object_uri,
        &unfiled,
    )
    .unwrap();
    assert_offered(fx.unfinished(&input).await, "listing_not_assembled");

    mock_published_protected_content()
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .files
        .insert(
            "metadata.json".to_string(),
            serde_json::to_vec(&json!({
                "name": "recoverable.mp4",
                "media": { "mimeType": "video/mp4" },
                "properties": { "authority": MOCK_PROTECTED_CONTENT_AUTHORITY_GATEWAY },
            }))
            .unwrap(),
        );
    let filed = fx.resume(&input, &facts).await.unwrap();
    assert_eq!(filed.listing_uri, unfiled.listing_uri);
    assert!(filed
        .capsule_uri
        .as_deref()
        .is_some_and(|uri| uri.contains("/Videos/")));
    assert!(matches!(fx.unfinished(&input).await, Outcome::Nothing));

    // Before any terms: the escrow and the failed publish are offered too, as
    // attempts whose terms the creator enters again.
    let publishing = fx.input("publish-failed.mp4", 0x94);
    seed_provisioned_runtime_custody_mint(fx.dir.path(), &publishing);
    match fx.unfinished(&publishing).await {
        Outcome::Unfinished(entry) => {
            assert_eq!(entry["stage"], "publish_incomplete");
            assert_eq!(entry["resume"], "enter_terms");
            assert_eq!(entry["terms"], json!(null));
        }
        other => panic!("expected an offered attempt, got {other:?}"),
    }
}

/// Resume re-runs the attempt at its RECORDED terms, whatever the request
/// carries: an approval that lapsed is raised again for the same transaction,
/// and nothing about the terms moves.
#[tokio::test]
async fn test_runtime_custody_creator_resume_raises_an_expired_approval_again() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let fx = CreatorRecoveryFixture::new().await;
    let input = fx.input("resume-expired.mp4", 0x95);
    let facts = seed_completed_runtime_custody_mint(fx.dir.path(), &input);
    let mint_id = facts.mint_id;
    assert_eq!(
        fx.tail(&input, &facts).await.unwrap_err().to_string(),
        RECOVERY_PENDING_MESSAGE
    );
    let approval = fx
        .wallet_provider
        .provider
        .latest_transaction_approval_request_id()
        .await
        .unwrap();
    let raised = fx.mint(mint_id).creator_state().cloned().unwrap();
    fx.wallet_provider
        .provider
        .expire_latest_transaction_approval()
        .await;

    // What a resume carries for terms is ignored; the record decides.
    let mut ignored = input.clone();
    ignored.copies = "0x9".to_string();
    ignored.price = "9".to_string();
    assert_eq!(
        fx.resume(&ignored, &facts).await.unwrap_err().to_string(),
        RECOVERY_PENDING_MESSAGE
    );
    assert_eq!(
        fx.wallet_provider
            .provider
            .latest_transaction_approval_request_id()
            .await
            .unwrap(),
        approval,
        "the same transaction is asked for again"
    );
    assert_eq!(
        fx.wallet_provider
            .provider
            .latest_transaction_approval_status()
            .await
            .as_deref(),
        Some("pending")
    );
    assert!(fx.mint(mint_id).creator_state() == Some(&raised));
}

/// A mint that settled on chain but whose listing never published is finished
/// by Resume from the record: nothing new is sent to the chain.
#[tokio::test]
async fn test_runtime_custody_creator_resume_assembles_the_listing_of_a_settled_mint() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let fx = CreatorRecoveryFixture::new().await;
    let input = fx.input("resume-listing.pdf", 0x96);
    let facts = seed_completed_runtime_custody_mint(fx.dir.path(), &input);
    assert!(fx.tail(&input, &facts).await.is_err());
    fx.wallet_provider
        .provider
        .complete_latest_transaction_approval()
        .await;
    *mock_protected_content_chain_mode().lock().unwrap() =
        MockProtectedContentChainMode::MintSealNotFinal;
    let waiting = fx.tail(&input, &facts).await.unwrap_err();
    reset_mock_protected_content_chain_mode();
    let pending = waiting
        .downcast_ref::<crate::protected_content_runtime::RuntimeCustodyEffectPending>()
        .expect("a mint whose seal is waiting on finality must remain pending");
    assert_eq!(pending.reason_label(), "chain_settlement");
    assert!(!pending.awaits_person());
    assert!(fx
        .mint(facts.mint_id)
        .creator_state()
        .unwrap()
        .terminal()
        .is_some());
    set_mock_runtime_listing_publish_failure(true);
    assert!(fx.tail(&input, &facts).await.is_err());
    set_mock_runtime_listing_publish_failure(false);

    let mint = fx.mint(facts.mint_id);
    let terminal = mint.creator_state().unwrap().terminal().unwrap();
    let seals = elastos_protected_content_runtime::RuntimeSealedPolicyStoreV1::new(
        crate::protected_content_runtime::protected_content_root(fx.dir.path())
            .join("policy-seals"),
    );
    let seal = seals
        .load_for_mint(&mint, terminal.seller())
        .unwrap()
        .unwrap();
    assert!(
        crate::protected_content_runtime::load_runtime_custody_listing(
            fx.dir.path(),
            facts.mint_id
        )
        .unwrap()
        .is_none()
    );

    let mut ignored = input.clone();
    ignored.price = "9".to_string();
    let unfiled = fx.resume(&ignored, &facts).await.unwrap();
    assert_eq!(unfiled.listing_uri, Some(format!("elastos://{TEST_CIDV1}")));
    assert_eq!(
        unfiled.capsule_uri, None,
        "metadata is unavailable on the first Resume"
    );
    let load_owned = || {
        crate::protected_content_runtime::load_runtime_custody_purchase(
            fx.dir.path(),
            &input.principal_id,
            facts.mint_id,
        )
        .unwrap()
        .expect("the settled mint retains its ownership record")
    };
    let unfiled_owned = load_owned();
    assert_eq!(
        unfiled_owned.acquisition,
        crate::protected_content_runtime::RuntimeCustodyAcquisitionV1::Minted
    );
    assert_eq!(unfiled_owned.capsule_uri, None);
    let original_approval = fx
        .wallet_provider
        .provider
        .latest_transaction_approval_request_id()
        .await
        .unwrap();
    let published = crate::protected_content_runtime::load_runtime_custody_listing(
        fx.dir.path(),
        facts.mint_id,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        published.package.sealed_rights_policy_base64,
        Some(
            base64::engine::general_purpose::STANDARD
                .encode(seal.sealed_policy().canonical_bytes().unwrap())
        ),
    );
    assert_eq!(
        unfiled.content_security["settled_before_this_request"],
        true
    );
    crate::library::record_runtime_custody_publication_for_test(
        fx.dir.path(),
        &input.principal_id,
        &input.object_uri,
        &unfiled,
    )
    .unwrap();
    let is_finished = || {
        crate::protected_content_runtime::runtime_custody_mint_is_finished(
            fx.dir.path(),
            &fx.mint(facts.mint_id),
        )
        .unwrap()
    };
    assert!(
        !is_finished(),
        "a published mint without a Library file can still Resume"
    );

    mock_published_protected_content()
        .lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .files
        .insert(
            "metadata.json".to_string(),
            serde_json::to_vec(&json!({
                "name": "resume-listing.pdf",
                "media": { "mimeType": "application/pdf" },
                "properties": { "authority": MOCK_PROTECTED_CONTENT_AUTHORITY_GATEWAY },
            }))
            .unwrap(),
        );
    let resumed = fx.resume(&ignored, &facts).await.unwrap();
    assert_eq!(resumed.listing_uri, unfiled.listing_uri);
    let capsule_uri = resumed.capsule_uri.as_deref().expect("Library copy URI");
    assert!(
        capsule_uri.ends_with("/Documents/protected-tail.ddrm"),
        "PDF must be filed under Documents: {capsule_uri}"
    );
    let mut expected_owned = unfiled_owned;
    expected_owned.capsule_uri = resumed.capsule_uri.clone();
    assert_eq!(
        load_owned(),
        expected_owned,
        "only the Library file URI changes"
    );
    assert_eq!(
        fx.wallet_provider
            .provider
            .latest_transaction_approval_request_id()
            .await
            .as_deref(),
        Some(original_approval.as_str())
    );
    assert!(fx.mint(facts.mint_id).creator_state() == mint.creator_state());
    assert!(is_finished());
    // Reproduce a Home that already published its listing but never wrote an
    // owned-copy record. Recovery offers Resume and reuses the Library file.
    use sha2::Digest as _;
    let owner = hex::encode(sha2::Sha256::digest(input.principal_id.as_bytes()));
    std::fs::remove_file(
        fx.dir
            .path()
            .join("protected-content/runtime-purchases")
            .join(owner)
            .join(format!("{}.json", hex::encode(facts.mint_id.as_bytes()))),
    )
    .unwrap();
    assert!(!is_finished());
    let repaired = fx.resume(&ignored, &facts).await.unwrap();
    assert_eq!(repaired.capsule_uri, resumed.capsule_uri);
    assert!(is_finished());
}

/// Resume has nothing to run from before terms were recorded, and says so
/// rather than inventing terms.
#[tokio::test]
async fn test_runtime_custody_creator_resume_without_recorded_terms_is_refused() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let fx = CreatorRecoveryFixture::new().await;
    let input = fx.input("resume-nothing.mp4", 0x97);
    let facts = seed_completed_runtime_custody_mint(fx.dir.path(), &input);
    let refusal = fx.resume(&input, &facts).await.unwrap_err();
    assert_eq!(
        refusal.to_string(),
        crate::protected_content_runtime::RUNTIME_CUSTODY_CREATOR_NOTHING_TO_RESUME_MESSAGE
    );
    assert!(fx.mint(facts.mint_id).creator_state().is_none());
}

/// Creator asks once, on open, for the unfinished mints in its folder: the
/// recoverable ones come back to offer, the unrecoverable ones are archived
/// on the way, and a finished one is not mentioned at all. Start over then
/// archives an offered one, and is refused for a mint that is listed.
#[tokio::test]
async fn test_creator_unfinished_protections_offers_recoverable_and_archives_the_rest() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let fx = CreatorRecoveryFixture::new().await;
    fx.registry
        .register_sub_provider(
            "object",
            Arc::new(crate::library::ObjectProvider::new(
                fx.dir.path().to_path_buf(),
                Arc::downgrade(&fx.registry),
            )),
        )
        .await
        .unwrap();
    let app = gateway_router(fx.state.clone());
    let creator_token = fx.creator_token.clone();
    let root = crate::auth::principal_localhost_root(&fx.authority.principal_id);

    let pending = fx.input("pending.mp4", 0x98);
    let stale = fx.input("stale.mp4", 0x99);
    for input in [&pending, &stale] {
        let (status, _, upload) =
            put_library_upload(app.clone(), &creator_token, &input.object_uri, b"media").await;
        assert_eq!(status, StatusCode::OK, "{upload}");
    }
    let pending_facts = seed_completed_runtime_custody_mint(fx.dir.path(), &pending);
    assert!(fx.tail(&pending, &pending_facts).await.is_err());
    let stale_facts = seed_completed_runtime_custody_mint(fx.dir.path(), &stale);
    fx.bind_recorded_terms(stale_facts.mint_id, "0x2", "0xde0b6b3a7640000");

    let (status, answer) = post_library(
        app.clone(),
        &creator_token,
        "unfinished_protections",
        json!({ "uri": format!("{root}/Creator") }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["status"], "ok", "{answer}");
    let data = &answer["data"];
    assert_eq!(data["schema"], "elastos.library.unfinished-protections/v1");
    assert_eq!(data["archived"], 1, "{data}");
    let unfinished = data["unfinished"].as_array().unwrap();
    assert_eq!(unfinished.len(), 1, "{data}");
    assert_eq!(unfinished[0]["uri"], pending.object_uri);
    assert_eq!(unfinished[0]["name"], "pending.mp4");
    assert_eq!(unfinished[0]["stage"], "approval_pending");
    assert_eq!(unfinished[0]["can_start_over"], true);
    assert!(!fx.is_in_journal(stale_facts.mint_id));
    assert_eq!(fx.current_attempt(&stale).attempt(), 1);
    assert!(fx.mint(pending_facts.mint_id).creator_state().is_some());

    // Start over: the offered attempt is archived and the file is on a new
    // attempt.
    let (status, answer) = post_library(
        app.clone(),
        &creator_token,
        "discard_protection",
        json!({ "uri": pending.object_uri }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(answer["data"]["discarded"], true, "{answer}");
    assert_eq!(answer["data"]["archived_attempt"], 0);
    assert!(!fx.is_in_journal(pending_facts.mint_id));
    assert_eq!(fx.current_attempt(&pending).attempt(), 1);

    // An attempt that sent its transaction, and a listed mint, are never
    // started over: the refusal offers Resume, with nothing moved.
    for (name, seed, settle) in [("sent.mp4", 0x9b, false), ("listed.mp4", 0x9a, true)] {
        let kept = fx.input(name, seed);
        let kept_facts = seed_completed_runtime_custody_mint(fx.dir.path(), &kept);
        assert!(fx.tail(&kept, &kept_facts).await.is_err());
        fx.wallet_provider
            .provider
            .complete_latest_transaction_approval()
            .await;
        if settle {
            fx.tail(&kept, &kept_facts).await.unwrap();
        }
        let (_, answer) = post_library(
            app.clone(),
            &creator_token,
            "discard_protection",
            json!({ "uri": kept.object_uri }),
        )
        .await;
        assert_eq!(answer["status"], "error", "{answer}");
        assert_eq!(answer["creator_mint"]["can_resume"], true, "{answer}");
        assert_eq!(answer["creator_mint"]["can_start_over"], false, "{answer}");
        assert!(fx.is_in_journal(kept_facts.mint_id), "{name}");
        assert_eq!(fx.current_attempt(&kept).attempt(), 0, "{name}");
    }

    // Only the app that mints from that folder asks.
    let library_token = app_token_for_authority(fx.dir.path(), LIBRARY_CAPSULE_ID, &fx.authority);
    let response = app
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/provider/object/unfinished_protections")
                .header("x-elastos-home-token", &library_token)
                .header(CONTENT_TYPE, "application/json")
                .body(provider_body(json!({ "uri": format!("{root}/Creator") })))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_runtime_custody_creator_tail_transient_listing_error_stays_pending_without_duplicates(
) {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    registry
        .register_sub_provider("content", std::sync::Arc::new(MockContentProvider))
        .await
        .unwrap();
    reset_mock_content_publish_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();

    let authority = passkey_authority_with_profile(dir.path(), "admin");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let runtime_authority =
        runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, &token);
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal(&authority.principal_id)
        .await;
    let uri = format!(
        "{}/Documents/protected-tail-listing-error",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let input =
        runtime_custody_creator_test_input(&authority.principal_id, &uri, 0x83, &wallet_account_id);
    let facts = seed_completed_runtime_custody_mint(dir.path(), &input);
    let mint_id = facts.mint_id;

    let pending = runtime_custody_publish_creator_tail_for_test(
        &state,
        &runtime_authority,
        registry.clone(),
        input.clone(),
        recovery_facts(&facts),
    )
    .await
    .unwrap_err();
    assert_eq!(
        pending.to_string(),
        "Runtime custody creator mint is pending exact Wallet or Chain settlement"
    );
    let approval_request_id = wallet_provider
        .provider
        .latest_transaction_approval_request_id()
        .await
        .unwrap();
    let initial_mint = crate::protected_content_runtime::runtime_mint_journal(dir.path())
        .load(mint_id)
        .unwrap();
    let initial_effect = initial_mint
        .creator_state()
        .and_then(|state| state.effect())
        .cloned()
        .expect("creator effect bound after pending result");
    let _tx_hash = wallet_provider
        .provider
        .complete_latest_transaction_approval()
        .await;
    let signed_transaction = wallet_provider
        .provider
        .latest_transaction_signed_transaction()
        .await
        .expect("completed mock transaction");
    reset_mock_chain_broadcast_count(&signed_transaction);
    assert_eq!(mock_chain_broadcast_count(&signed_transaction), 0);
    set_mock_protected_content_chain_listing_error();

    let replay_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let replay_authority =
        runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, &replay_token);
    let err = runtime_custody_publish_creator_tail_for_test(
        &state,
        &replay_authority,
        registry.clone(),
        input.clone(),
        recovery_facts(&facts),
    )
    .await
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "Runtime custody creator mint is pending exact Wallet or Chain settlement"
    );
    assert!(
        crate::protected_content_runtime::load_runtime_custody_listing(dir.path(), mint_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(mock_content_publish_request_count(), 1);
    assert_eq!(
        wallet_provider
            .provider
            .latest_transaction_approval_request_id()
            .await
            .as_deref(),
        Some(approval_request_id.as_str())
    );
    assert_eq!(mock_chain_broadcast_count(&signed_transaction), 1);
    let errored_mint = crate::protected_content_runtime::runtime_mint_journal(dir.path())
        .load(mint_id)
        .unwrap();
    let errored_effect = errored_mint
        .creator_state()
        .and_then(|state| state.effect())
        .cloned()
        .expect("creator effect still bound after listing error");
    assert_eq!(errored_effect.effect_id(), initial_effect.effect_id());
    assert_eq!(
        errored_effect.approval_request_id(),
        initial_effect.approval_request_id()
    );
    assert_eq!(
        errored_effect.request_sha256(),
        initial_effect.request_sha256()
    );

    let replay_again_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let replay_again_authority =
        runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, &replay_again_token);
    let err = runtime_custody_publish_creator_tail_for_test(
        &state,
        &replay_again_authority,
        registry,
        input,
        facts,
    )
    .await
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "Runtime custody creator mint is pending exact Wallet or Chain settlement"
    );
    assert!(
        crate::protected_content_runtime::load_runtime_custody_listing(dir.path(), mint_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(mock_content_publish_request_count(), 1);
    assert_eq!(
        wallet_provider
            .provider
            .latest_transaction_approval_request_id()
            .await
            .as_deref(),
        Some(approval_request_id.as_str())
    );
    assert_eq!(mock_chain_broadcast_count(&signed_transaction), 1);
    let replayed_mint = crate::protected_content_runtime::runtime_mint_journal(dir.path())
        .load(mint_id)
        .unwrap();
    let replayed_effect = replayed_mint
        .creator_state()
        .and_then(|state| state.effect())
        .cloned()
        .expect("creator effect still bound after listing error replay");
    assert_eq!(replayed_effect.effect_id(), initial_effect.effect_id());
    assert_eq!(
        replayed_effect.approval_request_id(),
        initial_effect.approval_request_id()
    );
    assert_eq!(
        replayed_effect.request_sha256(),
        initial_effect.request_sha256()
    );
}

/// The finality watcher resumes through Library, just like the creator does.
/// Hold the mint lock after the watcher has entered Library's source critical
/// section: a foreground Resume must stay outside that section until the
/// watcher finishes, then replay the completed publication without sending the
/// transaction again.
#[cfg(unix)]
#[tokio::test]
async fn test_creator_finality_watcher_and_foreground_resume_share_library_source_lock() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let fx = CreatorRecoveryFixture::new().await;
    enable_protected_content(fx.dir.path());
    let state = fx.state.clone();
    let wallet_provider = Arc::clone(&fx.wallet_provider);
    let registry = fx.registry.clone();
    reset_mock_content_publish_requests();
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_runtime_listing_publish_failure(false);
    registry
        .register_sub_provider(
            "object",
            Arc::new(crate::library::ObjectProvider::new(
                fx.dir.path().to_path_buf(),
                Arc::downgrade(&registry),
            )),
        )
        .await
        .unwrap();
    let creator_token = fx.creator_token.clone();
    let app = gateway_router(state.clone());
    let input = fx.input("finality-source-lock.mp4", 0xd1);
    let uri = input.object_uri.clone();
    let (upload_status, _, upload) =
        put_library_upload(app.clone(), &creator_token, &uri, b"media").await;
    assert_eq!(upload_status, StatusCode::OK, "{upload}");
    let facts = seed_completed_runtime_custody_mint(fx.dir.path(), &input);
    // Library Resume starts at media preparation. Model the crash window in
    // which this completed mint still has its prepared record, so Library
    // adopts it and reaches the creator tail without invoking a test binary.
    let journal = crate::protected_content_runtime::runtime_mint_journal(fx.dir.path());
    let preparation = elastos_protected_content_runtime::RuntimeMediaPreparationRecord::new(
        &input.principal_id,
        &input.object_uri,
        &input.source_storage,
        elastos_protected_content_contracts::Digest32::new(
            <sha2::Sha256 as sha2::Digest>::digest(b"media").into(),
        ),
        crate::protected_content_runtime::MEDIA_PROVIDER_ID,
        input.wallet_account_id.clone(),
        input.wallet_account_address.clone(),
        input.creator_mint_source_digest,
    )
    .unwrap();
    journal.persist_media_preparation(&preparation).unwrap();
    journal
        .mark_media_preparation_effect_started(preparation.request_id())
        .unwrap();
    journal
        .mark_media_preparation_prepared(
            preparation.request_id(),
            elastos_protected_content_contracts::Digest32::new([0xd1; 32]),
        )
        .unwrap();
    let protected_root = fx.dir.path().join("protected-content");
    let media_root = protected_root.join("media-provider");
    let staging_root = media_root.join("staging");
    let operation_root = staging_root.join(hex::encode(preparation.operation_id().as_bytes()));
    use std::os::unix::fs::PermissionsExt as _;
    for path in [&protected_root, &media_root, &staging_root, &operation_root] {
        std::fs::create_dir_all(path).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    assert_eq!(
        fx.tail(&input, &facts).await.unwrap_err().to_string(),
        RECOVERY_PENDING_MESSAGE
    );
    let mint_id = facts.mint_id;
    let source_storage = input.source_storage.as_str();
    wallet_provider
        .provider
        .complete_latest_transaction_approval()
        .await;
    let signed_transaction = wallet_provider
        .provider
        .latest_transaction_signed_transaction()
        .await
        .expect("the signed creator transaction");
    reset_mock_chain_broadcast_count(&signed_transaction);
    set_mock_runtime_listing_publish_failure(true);
    fx.tail(&input, &facts)
        .await
        .expect_err("the seeded listing failure leaves final publication to Resume");
    set_mock_runtime_listing_publish_failure(false);
    assert_eq!(mock_chain_broadcast_count(&signed_transaction), 1);

    let watch_path = fx
        .dir
        .path()
        .join("protected-content/pending-finality")
        .join(format!("{}.json", hex::encode(mint_id.as_bytes())));
    let watch: crate::protected_content_runtime::CreatorFinalityWatchV1 =
        serde_json::from_slice(&std::fs::read(watch_path).unwrap()).unwrap();
    let attempt_lock = crate::protected_content_runtime::runtime_custody_creator_attempt_lock(
        fx.dir.path(),
        mint_id,
    );
    let attempt_guard = attempt_lock.lock().await;
    let source_lock = crate::protected_content_runtime::runtime_custody_source_lock(
        fx.dir.path(),
        &fx.authority.principal_id,
        &uri,
        source_storage,
    )
    .unwrap();

    let watcher = {
        let state = state.clone();
        tokio::spawn(async move {
            crate::api::gateway::advance_runtime_custody_creator_finality_watch(&state, &watch)
                .await
        })
    };
    let watcher_entered = tokio::time::timeout(std::time::Duration::from_secs(2), async {
        while let Ok(guard) = source_lock.try_lock() {
            drop(guard);
            tokio::task::yield_now().await;
        }
    })
    .await;
    if watcher_entered.is_err() {
        let watcher_result = watcher.await;
        panic!("the finality watcher did not enter the Library source lock: {watcher_result:?}");
    }

    let foreground_started = Arc::new(tokio::sync::Notify::new());
    let foreground = {
        let app = app.clone();
        let creator_token = creator_token.clone();
        let uri = uri.clone();
        let foreground_started = Arc::clone(&foreground_started);
        tokio::spawn(async move {
            foreground_started.notify_one();
            post_library(
                app,
                &creator_token,
                "publish",
                json!({
                    "uri": uri,
                    "protection": { "mode": "runtime_custody_resume" },
                }),
            )
            .await
        })
    };
    foreground_started.notified().await;
    tokio::task::yield_now().await;
    assert!(
        !foreground.is_finished(),
        "foreground Resume advanced while the watcher held the source lock"
    );
    assert!(
        source_lock.try_lock().is_err(),
        "the watcher must retain the source lock while it waits for the mint"
    );

    drop(attempt_guard);
    assert_eq!(
        watcher.await.unwrap().unwrap(),
        crate::protected_content_runtime::CreatorFinalityAdvance::Completed
    );
    let (foreground_status, foreground) = foreground.await.unwrap();
    assert_eq!(foreground_status, StatusCode::OK, "{foreground}");
    assert_eq!(foreground["status"], "ok", "{foreground}");
    assert_ne!(
        foreground["data"]["content_security"]["settled_before_this_request"], true,
        "the foreground poll belongs to the publish the watcher just completed"
    );
    let (_, replay) = post_library(
        app,
        &creator_token,
        "publish",
        json!({"uri": uri, "protection": {"mode": "runtime_custody_resume"}}),
    )
    .await;
    assert_eq!(
        replay["data"]["content_security"]["settled_before_this_request"],
        true
    );
    assert_eq!(mock_chain_broadcast_count(&signed_transaction), 1);
    assert!(
        crate::library::listing_publication_recorded(
            fx.dir.path(),
            &fx.authority.principal_id,
            foreground["data"]["listing_uri"].as_str().unwrap(),
        ),
        "the serialized foreground replay must observe the watcher's publication"
    );
}

#[tokio::test]
async fn test_library_provider_runtime_custody_buy_is_denied_before_purchase() {
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let app = gateway_router(library_test_state_without_content(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let (status, payload) =
        post_library(app, &token, "buy", json!({ "mint_id": "00".repeat(32) })).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(payload["status"], "error");
    assert_eq!(
        payload["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_DENIED_MESSAGE
    );
}

#[tokio::test]
async fn test_library_provider_runtime_custody_marketplace_buy_is_denied_before_purchase() {
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let app = gateway_router(library_test_state_without_content(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), MARKETPLACE_CAPSULE_ID, &authority);
    let (status, payload) =
        post_library(app, &token, "buy", json!({ "mint_id": "00".repeat(32) })).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(payload["status"], "error");
    assert_eq!(
        payload["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_DENIED_MESSAGE
    );
}

#[tokio::test]
async fn test_library_provider_runtime_custody_buy_rejects_caller_supplied_purchase_authority_fields(
) {
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let app = gateway_router(library_test_state_without_content(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), MARKETPLACE_CAPSULE_ID, &authority);
    let (status, payload) = post_library(
        app,
        &token,
        "buy",
        json!({
            "mint_id": "00".repeat(32),
            "account_id": "wallet:eip155:8453:0x19e7e376e7c213b7e7e7e46cc70a5dd086daff2a",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(payload["status"], "error");
    assert!(
        payload["message"]
            .as_str()
            .unwrap_or_default()
            .contains("unknown field"),
        "{payload}"
    );
}

#[tokio::test]
async fn test_runtime_custody_buy_raw_provider_call_requires_gateway_wallet_authority() {
    let dir = tempfile::tempdir().unwrap();
    let response = crate::library::handle_object_provider_runtime_request_with_gateway(crate::library::ObjectProviderRuntimeRequest {
data_dir: dir.path(),
registry: Arc::new(ProviderRegistry::new()),
request: &json!({ "op": "buy", "principal_id": "person:local:raw-provider-buy", "mint_id": "00".repeat(32), }),
gateway_authority: None,
route: crate::library::LibraryRequestRoute::UnverifiedCaller,
})
    .await;
    assert_eq!(response["status"], "error");
    assert_eq!(
        response["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_DENIED_MESSAGE
    );
}

#[tokio::test]
async fn test_runtime_custody_buy_fails_before_effects_when_fresh_availability_is_unavailable() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    reset_mock_chain_raw_requests();

    let authority = passkey_authority_with_profile(dir.path(), "buyer");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal(&authority.principal_id)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:8453",
        &wallet_account_id,
        10,
    )
    .await;
    let uri = format!(
        "{}/Documents/protected-buy-no-availability",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let publish_input =
        runtime_custody_creator_test_input(&authority.principal_id, &uri, 0x91, &wallet_account_id);
    let facts = seed_completed_runtime_custody_mint(dir.path(), &publish_input);
    seed_runtime_custody_creator_listing_for_buy(
        dir.path(),
        &authority.principal_id,
        &facts,
        MOCK_MANAGED_EVM_ADDRESS,
        false,
    );
    let app = gateway_router(state);
    let (status, payload) = post_library(
        app,
        &token,
        "buy",
        json!({
            "mint_id": hex::encode(facts.mint_id.as_bytes()),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(payload["status"], "error");
    assert_eq!(
        payload["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_DENIED_MESSAGE
    );
    assert_eq!(
        wallet_provider
            .provider
            .latest_transaction_approval_request_id()
            .await,
        None
    );
    assert!(
        crate::protected_content_runtime::load_runtime_custody_purchase(
            dir.path(),
            &authority.principal_id,
            facts.mint_id,
        )
        .unwrap()
        .is_none()
    );
}

#[tokio::test]
async fn test_runtime_custody_buy_native_terminal_replay_is_exact_and_listing_stays_immutable() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    registry
        .register_sub_provider("content", Arc::new(MockContentProvider))
        .await
        .unwrap();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();
    reset_mock_chain_raw_requests();

    let authority = passkey_authority_with_profile(dir.path(), "buyer");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal(&authority.principal_id)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:8453",
        &wallet_account_id,
        10,
    )
    .await;
    let uri = format!(
        "{}/Documents/protected-buy-native",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let publish_input =
        runtime_custody_creator_test_input(&authority.principal_id, &uri, 0x92, &wallet_account_id);
    let facts = seed_completed_runtime_custody_mint(dir.path(), &publish_input);
    seed_runtime_custody_creator_listing_for_buy(
        dir.path(),
        &authority.principal_id,
        &facts,
        MOCK_MANAGED_EVM_ADDRESS,
        true,
    );
    let listing_path = runtime_custody_listing_path_for_test(dir.path(), facts.mint_id);
    let listing_before = std::fs::read(&listing_path).unwrap();
    let app = gateway_router(state);

    let (pending_status, pending_payload) = post_library(
        app.clone(),
        &token,
        "buy",
        json!({
            "mint_id": hex::encode(facts.mint_id.as_bytes()),
        }),
    )
    .await;
    assert_eq!(pending_status, StatusCode::OK);
    assert_eq!(pending_payload["status"], "error");
    assert_eq!(
        pending_payload["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_PENDING_MESSAGE
    );
    let approval_request_id = wallet_provider
        .provider
        .latest_transaction_approval_request_id()
        .await
        .unwrap();
    let _tx_hash = wallet_provider
        .provider
        .complete_latest_transaction_approval()
        .await;
    let signed_transaction = wallet_provider
        .provider
        .latest_transaction_signed_transaction()
        .await
        .expect("completed mock transaction");
    reset_mock_chain_broadcast_count(&signed_transaction);
    let replay_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let (ok_status, ok_payload) = post_library(
        app.clone(),
        &replay_token,
        "buy",
        json!({
            "mint_id": hex::encode(facts.mint_id.as_bytes()),
        }),
    )
    .await;
    assert_eq!(ok_status, StatusCode::OK);
    assert_eq!(ok_payload["status"], "ok");
    assert_eq!(ok_payload["data"]["availability"]["status"], "buyer_owned");
    assert_eq!(
        mock_chain_raw_request_count("resolve_protected_content_purchase"),
        1
    );
    assert_eq!(
        mock_chain_raw_request_count("resolve_protected_content_purchase_access"),
        1
    );
    assert_eq!(mock_chain_broadcast_count(&signed_transaction), 1);
    let purchase = crate::protected_content_runtime::load_runtime_custody_purchase(
        dir.path(),
        &authority.principal_id,
        facts.mint_id,
    )
    .unwrap()
    .unwrap();
    let purchase_json = serde_json::to_string(&purchase).unwrap();
    assert!(!purchase_json.contains(&signed_transaction));
    assert!(!purchase_json.contains("\"signed_result\""));
    assert!(!purchase_json.contains("session_id"));
    assert!(!purchase_json.contains("grant_id"));
    assert!(!purchase_json.contains("http://"));

    set_mock_protected_content_listing_quantity("0x0");
    let replacement_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&authority.principal_id, 2)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:8453",
        &replacement_account_id,
        20,
    )
    .await;
    let replay_again_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let (replay_status, replay_payload) = post_library(
        app,
        &replay_again_token,
        "buy",
        json!({
            "mint_id": hex::encode(facts.mint_id.as_bytes()),
        }),
    )
    .await;
    assert_eq!(replay_status, StatusCode::OK);
    assert_eq!(replay_payload["status"], "ok");
    assert_eq!(
        replay_payload["data"]["availability"]["status"],
        "buyer_owned"
    );
    assert_eq!(
        wallet_provider
            .provider
            .latest_transaction_approval_request_id()
            .await
            .as_deref(),
        Some(approval_request_id.as_str())
    );
    assert_eq!(
        mock_chain_raw_request_count("resolve_protected_content_purchase"),
        1
    );
    assert_eq!(mock_chain_broadcast_count(&signed_transaction), 1);
    assert_eq!(std::fs::read(listing_path).unwrap(), listing_before);
    let replayed_purchase = crate::protected_content_runtime::load_runtime_custody_purchase(
        dir.path(),
        &authority.principal_id,
        facts.mint_id,
    )
    .unwrap()
    .unwrap();
    assert_eq!(replayed_purchase.account_id, wallet_account_id);
}

/// A purchase approved under one launch is completed by a later launch of the
/// same principal: a re-issued Home token (new grant and session) after a
/// Runtime restart, as the ELACITY-2298 live proof drove it. The wallet binds
/// the validated Chain outcome to the approval's ORIGINAL authority, so the
/// Runtime must project the outcome under the effect's persisted authority
/// rather than the caller's; otherwise the wallet refuses it as a conflict
/// and the purchase parks in completion_pending forever.
#[tokio::test]
async fn test_runtime_custody_buy_completion_projects_outcome_under_the_approval_authority() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    registry
        .register_sub_provider("content", Arc::new(MockContentProvider))
        .await
        .unwrap();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();
    reset_mock_chain_raw_requests();

    let authority = passkey_authority_with_profile(dir.path(), "buyer");
    let first_launch_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal(&authority.principal_id)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:8453",
        &wallet_account_id,
        10,
    )
    .await;
    let uri = format!(
        "{}/Documents/protected-buy-relaunch",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let publish_input =
        runtime_custody_creator_test_input(&authority.principal_id, &uri, 0x93, &wallet_account_id);
    let facts = seed_completed_runtime_custody_mint(dir.path(), &publish_input);
    seed_runtime_custody_creator_listing_for_buy(
        dir.path(),
        &authority.principal_id,
        &facts,
        MOCK_MANAGED_EVM_ADDRESS,
        true,
    );
    let app = gateway_router(state.clone());
    let buy_body = json!({ "mint_id": hex::encode(facts.mint_id.as_bytes()) });

    // The wallet binding a launch carries, exactly as the mock wallet derives
    // it for the approval it stores and for the outcome it is later asked to
    // attach.
    let binding_for_launch = |token: &str| {
        let launch_authority =
            runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, token);
        let probe = WalletProviderRequestV2::new(
            launch_authority.verified_context(),
            "wallet-request:00000000000000000000000000000001",
            1,
            2,
            WalletProviderOperationV2::ListApprovals {
                include_resolved: false,
            },
        )
        .unwrap();
        mock_wallet_authority_binding(&probe.authority)
    };

    let (pending_status, pending_payload) =
        post_library(app.clone(), &first_launch_token, "buy", buy_body.clone()).await;
    assert_eq!(pending_status, StatusCode::OK);
    assert_eq!(pending_payload["status"], "error");
    assert_eq!(
        pending_payload["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_PENDING_MESSAGE
    );
    let approval_request_id = wallet_provider
        .provider
        .latest_transaction_approval_request_id()
        .await
        .unwrap();
    {
        let approvals = wallet_provider.provider.approvals.lock().await;
        let approval = approvals
            .iter()
            .find(|approval| {
                approval.get("request_id").and_then(Value::as_str)
                    == Some(approval_request_id.as_str())
            })
            .expect("purchase approval raised under the first launch");
        assert_eq!(
            approval["authority_binding"],
            binding_for_launch(&first_launch_token),
            "the approval is bound to the first launch's authority"
        );
    }
    wallet_provider
        .provider
        .complete_latest_transaction_approval()
        .await;

    // A later launch of the same principal drives completion; its wallet
    // binding differs from the one the approval carries.
    let relaunch_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    assert_ne!(
        binding_for_launch(&relaunch_token),
        binding_for_launch(&first_launch_token)
    );
    let (ok_status, ok_payload) = post_library(app, &relaunch_token, "buy", buy_body).await;
    assert_eq!(ok_status, StatusCode::OK);
    assert_eq!(ok_payload["status"], "ok", "{ok_payload}");
    assert_eq!(ok_payload["data"]["availability"]["status"], "buyer_owned");

    // The validated Chain outcome is attached to the approval under its own
    // authority, and the effect is complete with nothing left pending.
    {
        let approvals = wallet_provider.provider.approvals.lock().await;
        let approval = approvals
            .iter()
            .find(|approval| {
                approval.get("request_id").and_then(Value::as_str)
                    == Some(approval_request_id.as_str())
            })
            .unwrap();
        assert!(
            approval.get("validated_chain_outcome").is_some(),
            "validated Chain outcome attached to the approval: {approval}"
        );
    }
    let effect_store = transaction_effect_store_for_test(&state, &authority.principal_id);
    let effect = effect_store["effects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|effect| effect["approval_request_id"] == approval_request_id.as_str())
        .expect("purchase transaction effect");
    assert_eq!(effect["state"], "complete", "{effect}");
    assert!(
        effect.get("completion_error").is_none(),
        "no completion error: {effect}"
    );
}

/// A settled buy's terminal facts, as a completed purchase records them.
pub(super) fn completed_market_terminal_for_test(
) -> crate::protected_content_runtime::RuntimeCustodyTerminalPurchaseRecord {
    let now = crate::auth::now_ts();
    crate::protected_content_runtime::RuntimeCustodyTerminalPurchaseRecord {
        chain_transaction: format!("0x{}", hex::encode([0xaa; 32])),
        wallet_binding: elastos_wallet_contract::ValidatedChainOutcomeBindingV1::ManagedSigned {
            signed_transaction_sha256: format!("sha256:{}", hex::encode([0xab; 32])),
        },
        chain_observation: json!({ "schema": "elastos.chain.broadcast_receipt/v1" }),
        access_evidence: Some(
            crate::protected_content_runtime::RuntimeCustodyPurchaseAccessEvidenceRecord {
                schema: "elastos.chain.protected-content-purchase-access/v1".to_string(),
                request_id: "purchase-access:test".to_string(),
                network: "base-mainnet".to_string(),
                chain_id: 8453,
                wallet: MOCK_MANAGED_EVM_ADDRESS.to_ascii_lowercase(),
                content_access_id: Some(format!("0x{}", "00".repeat(16))),
                ledger: None,
                token_id: None,
                has_access: true,
                finalized_block_number: 44,
                finalized_block_hash: format!("0x{}", hex::encode([0xad; 32])),
                finalized_block_timestamp: now,
                observed_at: now,
            },
        ),
        confirmed_at: now,
        acquired_at: now,
    }
}

/// R29 (SM-I2), the `buy` half: one purchase per item across both paths. A
/// market purchase of the item under way refuses a listing-package buy before
/// any Wallet request or purchase record; a completed one is `already_owned`.
#[tokio::test]
async fn test_runtime_custody_buy_refuses_an_item_a_market_purchase_holds() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    registry
        .register_sub_provider("content", Arc::new(MockContentProvider))
        .await
        .unwrap();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    reset_mock_chain_raw_requests();

    let authority = passkey_authority_with_profile(dir.path(), "buyer");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal(&authority.principal_id)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:8453",
        &wallet_account_id,
        10,
    )
    .await;
    let uri = format!(
        "{}/Documents/protected-buy-market-held",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let publish_input =
        runtime_custody_creator_test_input(&authority.principal_id, &uri, 0x94, &wallet_account_id);
    let facts = seed_completed_runtime_custody_mint(dir.path(), &publish_input);
    let listing = seed_runtime_custody_creator_listing_for_buy(
        dir.path(),
        &authority.principal_id,
        &facts,
        MOCK_MANAGED_EVM_ADDRESS,
        true,
    );
    let kid = crate::protected_content_market::normalize_runtime_market_kid(
        &listing.package.content_access_id,
    )
    .unwrap();
    let (item, offer) =
        crate::protected_content_market::market_terms_from_package(&listing.package, &kid);
    let mut market = crate::protected_content_market::RuntimeMarketPurchaseRecord {
        schema: crate::protected_content_market::RUNTIME_MARKET_PURCHASE_SCHEMA_V1.to_string(),
        principal_id: authority.principal_id.clone(),
        account_id: wallet_account_id.clone(),
        address: MOCK_MANAGED_EVM_ADDRESS.to_ascii_lowercase(),
        item: item.clone(),
        asset_uri: format!("elastos://{}", listing.package.metadata_cid),
        offer: crate::protected_content_market::RuntimeMarketOffer {
            quantity: "0x1".to_string(),
            ..offer
        },
        attempt_id: "0123456789abcdef0123456789abcdef".to_string(),
        approval_stage: None,
        acquisition_stage: crate::protected_content_runtime::RuntimeCustodyPurchaseStageRecord {
            stage: "buy".to_string(),
            effect_id: "runtime-effect:33333333333333333333333333333333".to_string(),
            approval_request_id: "wallet-request:33333333333333333333333333333333".to_string(),
            request_sha256: format!("sha256:{}", "77".repeat(32)),
            chain_namespace: item.chain_namespace.clone(),
            network: item.network.clone(),
            to: MOCK_PROTECTED_CONTENT_AUTHORITY_GATEWAY.to_ascii_lowercase(),
            value: "0x0".to_string(),
            data: "0x".to_string(),
        },
        progress: crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Pending {
            confirmed_approval: None,
            confirmed_buy: None,
        },
        adopted_mint_id: None,
        created_at: 1,
        updated_at: 1,
    };
    crate::protected_content_market::persist_runtime_market_purchase(dir.path(), &market).unwrap();
    let app = gateway_router(state);
    let buy_body = json!({ "mint_id": hex::encode(facts.mint_id.as_bytes()) });

    let (status, payload) = post_library(app.clone(), &token, "buy", buy_body.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(payload["status"], "error", "{payload}");
    assert_eq!(payload["code"], "attempt_in_progress", "{payload}");
    assert_eq!(
        payload["current"]["seller"], market.offer.seller,
        "{payload}"
    );
    assert!(wallet_provider
        .provider
        .latest_transaction_approval_request_id()
        .await
        .is_none());
    assert!(
        crate::protected_content_runtime::load_runtime_custody_purchase(
            dir.path(),
            &authority.principal_id,
            facts.mint_id,
        )
        .unwrap()
        .is_none()
    );

    // A market purchase that completed: this person owns the item.
    market.progress = crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Complete {
        terminal: completed_market_terminal_for_test(),
    };
    crate::protected_content_market::persist_runtime_market_purchase(dir.path(), &market).unwrap();
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let (_, payload) = post_library(app, &token, "buy", buy_body).await;
    assert_eq!(payload["code"], "already_owned", "{payload}");
    assert!(wallet_provider
        .provider
        .latest_transaction_approval_request_id()
        .await
        .is_none());
}

#[tokio::test]
async fn test_runtime_custody_buy_erc20_orders_approval_then_buy_without_duplicate_plan() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    registry
        .register_sub_provider("content", Arc::new(MockContentProvider))
        .await
        .unwrap();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    reset_mock_chain_raw_requests();

    let authority = passkey_authority_with_profile(dir.path(), "buyer");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal(&authority.principal_id)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:8453",
        &wallet_account_id,
        10,
    )
    .await;
    let uri = format!(
        "{}/Documents/protected-buy-erc20",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let publish_input =
        runtime_custody_creator_test_input(&authority.principal_id, &uri, 0x93, &wallet_account_id);
    let facts = seed_completed_runtime_custody_mint(dir.path(), &publish_input);
    seed_runtime_custody_creator_listing_for_buy(
        dir.path(),
        &authority.principal_id,
        &facts,
        MOCK_MANAGED_EVM_ADDRESS,
        false,
    );
    let app = gateway_router(state);

    let (pending_one_status, pending_one_payload) = post_library(
        app.clone(),
        &token,
        "buy",
        json!({
            "mint_id": hex::encode(facts.mint_id.as_bytes()),
        }),
    )
    .await;
    assert_eq!(pending_one_status, StatusCode::OK);
    assert_eq!(pending_one_payload["status"], "error");
    assert_eq!(
        pending_one_payload["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_PENDING_MESSAGE
    );
    let approval_request_one = wallet_provider
        .provider
        .latest_transaction_approval_request_id()
        .await
        .unwrap();
    let _approval_tx_hash = wallet_provider
        .provider
        .complete_latest_transaction_approval()
        .await;
    let signed_approval = wallet_provider
        .provider
        .latest_transaction_signed_transaction()
        .await
        .expect("completed approval transaction");
    reset_mock_chain_broadcast_count(&signed_approval);

    let replay_one_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let (pending_two_status, pending_two_payload) = post_library(
        app.clone(),
        &replay_one_token,
        "buy",
        json!({
            "mint_id": hex::encode(facts.mint_id.as_bytes()),
        }),
    )
    .await;
    assert_eq!(pending_two_status, StatusCode::OK);
    assert_eq!(pending_two_payload["status"], "error");
    assert_eq!(
        pending_two_payload["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_PENDING_MESSAGE
    );
    let approval_request_two = wallet_provider
        .provider
        .latest_transaction_approval_request_id()
        .await
        .unwrap();
    assert_ne!(approval_request_one, approval_request_two);
    assert_eq!(mock_chain_broadcast_count(&signed_approval), 1);
    assert_eq!(
        mock_chain_raw_request_count("resolve_protected_content_purchase"),
        1
    );
    let _buy_tx_hash = wallet_provider
        .provider
        .complete_latest_transaction_approval()
        .await;
    let signed_buy = wallet_provider
        .provider
        .latest_transaction_signed_transaction()
        .await
        .expect("completed buy transaction");
    reset_mock_chain_broadcast_count(&signed_buy);

    let replay_two_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let (ok_status, ok_payload) = post_library(
        app.clone(),
        &replay_two_token,
        "buy",
        json!({
            "mint_id": hex::encode(facts.mint_id.as_bytes()),
        }),
    )
    .await;
    assert_eq!(ok_status, StatusCode::OK);
    assert_eq!(ok_payload["status"], "ok");
    assert_eq!(ok_payload["data"]["availability"]["status"], "buyer_owned");
    assert_eq!(mock_chain_broadcast_count(&signed_approval), 1);
    assert_eq!(mock_chain_broadcast_count(&signed_buy), 1);
    assert_eq!(
        mock_chain_raw_request_count("resolve_protected_content_purchase"),
        1
    );

    let replay_again_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let (replay_status, replay_payload) = post_library(
        app,
        &replay_again_token,
        "buy",
        json!({
            "mint_id": hex::encode(facts.mint_id.as_bytes()),
        }),
    )
    .await;
    assert_eq!(replay_status, StatusCode::OK);
    assert_eq!(replay_payload["status"], "ok");
    assert_eq!(mock_chain_broadcast_count(&signed_approval), 1);
    assert_eq!(mock_chain_broadcast_count(&signed_buy), 1);
    assert_eq!(
        mock_chain_raw_request_count("resolve_protected_content_purchase"),
        1
    );
}

/// Once the ERC-20 approval stage has confirmed on chain, a retried `buy`
/// must not re-drive it: no extra Wallet lookup for the already-confirmed
/// approval effect, and the persisted record remembers the confirmation so
/// it can be skipped instead of re-derived from scratch on every call.
#[tokio::test]
async fn test_runtime_custody_buy_confirmed_approval_stage_is_not_redriven() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    registry
        .register_sub_provider("content", Arc::new(MockContentProvider))
        .await
        .unwrap();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    reset_mock_chain_raw_requests();

    let authority = passkey_authority_with_profile(dir.path(), "buyer");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal(&authority.principal_id)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:8453",
        &wallet_account_id,
        10,
    )
    .await;
    let uri = format!(
        "{}/Documents/protected-buy-approval-idempotent",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let publish_input =
        runtime_custody_creator_test_input(&authority.principal_id, &uri, 0x93, &wallet_account_id);
    let facts = seed_completed_runtime_custody_mint(dir.path(), &publish_input);
    seed_runtime_custody_creator_listing_for_buy(
        dir.path(),
        &authority.principal_id,
        &facts,
        MOCK_MANAGED_EVM_ADDRESS,
        false,
    );
    let app = gateway_router(state.clone());
    let buy_body = json!({ "mint_id": hex::encode(facts.mint_id.as_bytes()) });

    // Priming call: creates the approval and buy stages; approval pending.
    let (priming_status, priming_payload) =
        post_library(app.clone(), &token, "buy", buy_body.clone()).await;
    assert_eq!(priming_status, StatusCode::OK);
    assert_eq!(priming_payload["status"], "error");
    assert_eq!(
        priming_payload["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_PENDING_MESSAGE,
        "{priming_payload}"
    );
    wallet_provider
        .provider
        .complete_latest_transaction_approval()
        .await;

    // First counted call: the approval stage's transaction confirms on chain
    // within this call; the buy stage raises its own (still pending)
    // approval and the purchase stays pending overall.
    let first_token = token.clone();
    let (first_status, first_payload) =
        post_library(app.clone(), &first_token, "buy", buy_body.clone()).await;
    assert_eq!(first_status, StatusCode::OK);
    assert_eq!(first_payload["status"], "error");
    assert_eq!(
        first_payload["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_PENDING_MESSAGE,
        "{first_payload}"
    );

    let purchase_after_first = crate::protected_content_runtime::load_runtime_custody_purchase(
        dir.path(),
        &authority.principal_id,
        facts.mint_id,
    )
    .unwrap()
    .unwrap();
    match &purchase_after_first.progress {
        crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Pending {
            confirmed_approval,
            confirmed_buy,
        } => {
            assert!(
                confirmed_approval.is_some(),
                "approval stage must be confirmed after the first call"
            );
            assert!(
                confirmed_buy.is_none(),
                "buy stage must still be pending after the first call"
            );
        }
        other => panic!("expected a pending purchase, got {other:?}"),
    }

    // Second counted call: the already-confirmed approval stage must not be
    // re-driven. Only the buy stage's still-pending Wallet approval should
    // be looked up (two `ListApprovals` reads: one from the exact-effect
    // recovery, one from the completion check) -- not a third for approval.
    wallet_provider.clear_requests().await;
    let second_token = token.clone();
    let (second_status, second_payload) = post_library(app, &second_token, "buy", buy_body).await;
    assert_eq!(second_status, StatusCode::OK);
    assert_eq!(second_payload["status"], "error");
    assert_eq!(
        second_payload["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_PENDING_MESSAGE,
        "{second_payload}"
    );
    let second_call_ops = wallet_provider.recorded_v2_operation_kinds().await;
    let list_approvals_count = second_call_ops
        .iter()
        .filter(|kind| **kind == WalletOperationKind::ListApprovals)
        .count();
    assert_eq!(
        list_approvals_count, 2,
        "confirmed approval stage must not be re-driven: {second_call_ops:?}"
    );

    let purchase_after_second = crate::protected_content_runtime::load_runtime_custody_purchase(
        dir.path(),
        &authority.principal_id,
        facts.mint_id,
    )
    .unwrap()
    .unwrap();
    assert!(
        matches!(
            &purchase_after_second.progress,
            crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Pending {
                confirmed_approval: Some(_),
                confirmed_buy: None,
            }
        ),
        "approval stays confirmed and buy stays pending: {:?}",
        purchase_after_second.progress
    );
}

#[tokio::test]
async fn test_runtime_custody_buy_access_corroboration_stays_nonterminal_until_allow() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    registry
        .register_sub_provider("content", Arc::new(MockContentProvider))
        .await
        .unwrap();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();
    reset_mock_chain_raw_requests();

    let authority = passkey_authority_with_profile(dir.path(), "buyer");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal(&authority.principal_id)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:8453",
        &wallet_account_id,
        10,
    )
    .await;
    let uri = format!(
        "{}/Documents/protected-buy-access-pending",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let publish_input =
        runtime_custody_creator_test_input(&authority.principal_id, &uri, 0x94, &wallet_account_id);
    let facts = seed_completed_runtime_custody_mint(dir.path(), &publish_input);
    seed_runtime_custody_creator_listing_for_buy(
        dir.path(),
        &authority.principal_id,
        &facts,
        MOCK_MANAGED_EVM_ADDRESS,
        true,
    );
    let app = gateway_router(state);
    let _ = post_library(
        app.clone(),
        &token,
        "buy",
        json!({
            "mint_id": hex::encode(facts.mint_id.as_bytes()),
        }),
    )
    .await;
    let _tx_hash = wallet_provider
        .provider
        .complete_latest_transaction_approval()
        .await;
    let signed_transaction = wallet_provider
        .provider
        .latest_transaction_signed_transaction()
        .await
        .expect("completed mock transaction");
    reset_mock_chain_broadcast_count(&signed_transaction);

    for set_mode in [
        set_mock_protected_content_purchase_access_denied as fn(),
        set_mock_protected_content_purchase_access_error as fn(),
    ] {
        reset_mock_protected_content_purchase_fixture();
        set_mock_protected_content_purchase_native();
        set_mode();
        let replay_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
        let (status, payload) = post_library(
            app.clone(),
            &replay_token,
            "buy",
            json!({
                "mint_id": hex::encode(facts.mint_id.as_bytes()),
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(payload["status"], "error");
        assert_eq!(
            payload["message"],
            crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_PENDING_MESSAGE
        );
        let purchase = crate::protected_content_runtime::load_runtime_custody_purchase(
            dir.path(),
            &authority.principal_id,
            facts.mint_id,
        )
        .unwrap()
        .unwrap();
        assert!(matches!(
            purchase.progress,
            crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Pending {
                confirmed_buy: Some(_),
                ..
            }
        ));
    }

    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();
    let replay_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let (ok_status, ok_payload) = post_library(
        app,
        &replay_token,
        "buy",
        json!({
            "mint_id": hex::encode(facts.mint_id.as_bytes()),
        }),
    )
    .await;
    assert_eq!(ok_status, StatusCode::OK);
    assert_eq!(ok_payload["status"], "ok");
    assert_eq!(ok_payload["data"]["availability"]["status"], "buyer_owned");
}

/// #49 item 3: chain-provider answers `unknown_protected_content_object`
/// when the content access id the buy is resolving is not bound on chain at
/// all — distinct from `Error`'s transient/stale-observation failure, which
/// stays the ordinary "pending" retry above. An unbound target can never
/// become bound by retrying, so it must surface as a real buy failure
/// instead of parking behind the pending message forever. The ledger keeps
/// its `Pending` semantics untouched (no new terminal state): the buy stage
/// the chain confirmed earlier stays recorded, only the access check fails.
#[tokio::test]
async fn buy_reports_unbound_content_access_id() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    registry
        .register_sub_provider("content", Arc::new(MockContentProvider))
        .await
        .unwrap();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();
    reset_mock_chain_raw_requests();

    let authority = passkey_authority_with_profile(dir.path(), "buyer");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal(&authority.principal_id)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:8453",
        &wallet_account_id,
        10,
    )
    .await;
    let uri = format!(
        "{}/Documents/protected-buy-unbound",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let publish_input =
        runtime_custody_creator_test_input(&authority.principal_id, &uri, 0x97, &wallet_account_id);
    let facts = seed_completed_runtime_custody_mint(dir.path(), &publish_input);
    seed_runtime_custody_creator_listing_for_buy(
        dir.path(),
        &authority.principal_id,
        &facts,
        MOCK_MANAGED_EVM_ADDRESS,
        true,
    );
    let app = gateway_router(state);

    // First call raises the Wallet approval for the (native, single-step)
    // buy transaction; the purchase record is created as
    // `Pending { confirmed_buy: None }`.
    let _ = post_library(
        app.clone(),
        &token,
        "buy",
        json!({
            "mint_id": hex::encode(facts.mint_id.as_bytes()),
        }),
    )
    .await;
    let _tx_hash = wallet_provider
        .provider
        .complete_latest_transaction_approval()
        .await;
    let signed_transaction = wallet_provider
        .provider
        .latest_transaction_signed_transaction()
        .await
        .expect("completed mock transaction");
    reset_mock_chain_broadcast_count(&signed_transaction);

    // The replay call completes the buy transaction (confirmed_buy becomes
    // `Some`) and then resolves purchase access, which the mock now answers
    // unbound.
    set_mock_protected_content_purchase_access_unbound();
    let replay_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let (status, payload) = post_library(
        app,
        &replay_token,
        "buy",
        json!({
            "mint_id": hex::encode(facts.mint_id.as_bytes()),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(payload["status"], "error");
    assert_eq!(
        payload["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_UNBOUND_MESSAGE
    );

    let purchase = crate::protected_content_runtime::load_runtime_custody_purchase(
        dir.path(),
        &authority.principal_id,
        facts.mint_id,
    )
    .unwrap()
    .unwrap();
    assert!(
        matches!(
            purchase.progress,
            crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Pending {
                confirmed_buy: Some(_),
                ..
            }
        ),
        "the confirmed buy stage stays recorded and the ledger never \
         advances to Complete on an unbound access check: {purchase:?}"
    );
}

#[tokio::test]
async fn test_runtime_custody_buy_selects_latest_chain_transaction_default() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    registry
        .register_sub_provider("content", Arc::new(MockContentProvider))
        .await
        .unwrap();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();
    reset_mock_chain_raw_requests();

    let authority = passkey_authority_with_profile(dir.path(), "buyer");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let older_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&authority.principal_id, 1)
        .await;
    let latest_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&authority.principal_id, 2)
        .await;
    let other_chain_address = mock_managed_evm_address(3).unwrap();
    let other_chain_account_id = format!("wallet:eip155:20:{other_chain_address}");
    wallet_provider.provider.accounts.lock().await.push(json!({
        "account_id": other_chain_account_id,
        "principal_id": authority.principal_id,
        "proof_binding_id": format!("proof:wallet:managed:eip155:20:{other_chain_address}"),
        "chain_namespace": "eip155:20",
        "address": other_chain_address,
        "proof_type": "managed_evm",
        "signing_available": true,
        "signing_status": "managed_key_available",
        "label": "Managed",
        "linked_at": crate::auth::now_ts()
    }));
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:20",
        &other_chain_account_id,
        30,
    )
    .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:8453",
        &older_account_id,
        10,
    )
    .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:8453",
        &latest_account_id,
        20,
    )
    .await;
    let uri = format!(
        "{}/Documents/protected-buy-select-default",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let publish_input =
        runtime_custody_creator_test_input(&authority.principal_id, &uri, 0x95, &older_account_id);
    let facts = seed_completed_runtime_custody_mint(dir.path(), &publish_input);
    seed_runtime_custody_creator_listing_for_buy(
        dir.path(),
        &authority.principal_id,
        &facts,
        MOCK_MANAGED_EVM_ADDRESS,
        true,
    );
    let app = gateway_router(state);

    let (pending_status, pending_payload) = post_library(
        app,
        &token,
        "buy",
        json!({
            "mint_id": hex::encode(facts.mint_id.as_bytes()),
        }),
    )
    .await;
    assert_eq!(pending_status, StatusCode::OK);
    assert_eq!(pending_payload["status"], "error");
    assert_eq!(
        pending_payload["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_PENDING_MESSAGE
    );
    let purchase = crate::protected_content_runtime::load_runtime_custody_purchase(
        dir.path(),
        &authority.principal_id,
        facts.mint_id,
    )
    .unwrap()
    .unwrap();
    assert_eq!(purchase.account_id, latest_account_id);
    assert_eq!(purchase.chain_namespace, "eip155:8453");
}

/// A fresh Home's Wallet holds one EVM account, the native one on Elastos
/// Smart Chain, and the Wallet keeps a single EVM default for every EVM chain.
/// With no default set on Base itself, that account is the creator's Base
/// account; requiring an exact Base default left Creator with nobody to mint as.
#[tokio::test]
async fn test_runtime_custody_creator_publish_binding_uses_the_wallet_evm_default_without_a_base_one(
) {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    reset_mock_chain_raw_requests();

    let authority = passkey_authority_with_profile(dir.path(), "creator");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let runtime_authority =
        runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, &token);
    let native_address = mock_managed_evm_address(3).unwrap();
    let native_account_id = format!("wallet:eip155:20:{native_address}");
    wallet_provider.provider.accounts.lock().await.push(json!({
        "account_id": native_account_id,
        "principal_id": authority.principal_id,
        "proof_binding_id": format!("proof:wallet:managed:eip155:20:{native_address}"),
        "chain_namespace": "eip155:20",
        "address": native_address,
        "proof_type": "managed_evm",
        "signing_available": true,
        "signing_status": "managed_key_available",
        "label": "EVM Account",
        "linked_at": crate::auth::now_ts()
    }));
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:20",
        &native_account_id,
        10,
    )
    .await;

    let binding = crate::api::gateway::resolve_runtime_custody_creator_publish_binding(
        &state,
        &runtime_authority,
        &authority.principal_id,
        &format!(
            "{}/Documents/protected-native-default",
            crate::auth::principal_localhost_root(&authority.principal_id)
        ),
        "plain_localhost_root",
    )
    .await
    .unwrap();
    assert_eq!(binding.account_id, native_account_id);
    assert_eq!(binding.address, native_address.to_ascii_lowercase());
}

/// The Wallet's Network choice records the default on the chosen chain while
/// the account stays on the chain it was created on. One EVM key is one
/// address everywhere, so a Base default naming the native Elastos Smart Chain
/// account is the creator's Base account.
#[tokio::test]
async fn test_runtime_custody_creator_publish_binding_uses_a_base_default_naming_a_native_evm_account(
) {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    reset_mock_chain_raw_requests();

    let authority = passkey_authority_with_profile(dir.path(), "creator");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let runtime_authority =
        runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, &token);
    let native_address = mock_managed_evm_address(3).unwrap();
    let native_account_id = format!("wallet:eip155:20:{native_address}");
    wallet_provider.provider.accounts.lock().await.push(json!({
        "account_id": native_account_id,
        "principal_id": authority.principal_id,
        "proof_binding_id": format!("proof:wallet:managed:eip155:20:{native_address}"),
        "chain_namespace": "eip155:20",
        "address": native_address,
        "proof_type": "managed_evm",
        "signing_available": true,
        "signing_status": "managed_key_available",
        "label": "EVM Account",
        "linked_at": crate::auth::now_ts()
    }));
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:8453",
        &native_account_id,
        10,
    )
    .await;

    let binding = crate::api::gateway::resolve_runtime_custody_creator_publish_binding(
        &state,
        &runtime_authority,
        &authority.principal_id,
        &format!(
            "{}/Documents/protected-native-base-default",
            crate::auth::principal_localhost_root(&authority.principal_id)
        ),
        "plain_localhost_root",
    )
    .await
    .expect("a Base default naming the native EVM account must back a Base mint");
    assert_eq!(binding.account_id, native_account_id);
    assert_eq!(binding.address, native_address.to_ascii_lowercase());
}

/// A contract account exists only on the chain it was deployed to. Its
/// Elastos Smart Chain default must never become the creator's Base account,
/// while an externally owned account in the same place still does.
#[tokio::test]
async fn test_runtime_custody_creator_publish_binding_never_reuses_a_contract_account_default_for_another_chain(
) {
    use crate::protected_content_runtime::{
        RuntimeCustodyWalletDefaultReason, RuntimeCustodyWalletDefaultUnusable,
    };
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    reset_mock_chain_raw_requests();

    let authority = passkey_authority_with_profile(dir.path(), "creator");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let runtime_authority =
        runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, &token);
    let linked_address = mock_managed_evm_address(4).unwrap();
    let linked_account_id = format!("wallet:eip155:20:{linked_address}");
    let linked_account = |proof_type: &str| {
        json!({
            "account_id": linked_account_id,
            "principal_id": authority.principal_id,
            "proof_binding_id": format!("proof:wallet:connector:eip155:20:{linked_address}"),
            "chain_namespace": "eip155:20",
            "address": linked_address,
            "proof_type": proof_type,
            "connector_id": "metamask",
            "signing_available": true,
            "signing_status": "external_connector_available",
            "label": "Linked",
            "linked_at": crate::auth::now_ts()
        })
    };
    wallet_provider
        .provider
        .accounts
        .lock()
        .await
        .push(linked_account("siwe_erc1271"));
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:20",
        &linked_account_id,
        10,
    )
    .await;
    let object_uri = format!(
        "{}/Documents/protected-contract-default",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );

    let refusal = crate::api::gateway::resolve_runtime_custody_creator_publish_binding(
        &state,
        &runtime_authority,
        &authority.principal_id,
        &object_uri,
        "plain_localhost_root",
    )
    .await
    .expect_err("a contract account default must not serve another chain");
    assert!(
        refusal.chain().any(|cause| cause
            .downcast_ref::<RuntimeCustodyWalletDefaultUnusable>()
            .is_some_and(|unusable| unusable.reason()
                == RuntimeCustodyWalletDefaultReason::NoTransactionDefaultForChainNamespace)),
        "{refusal:#}"
    );

    *wallet_provider
        .provider
        .accounts
        .lock()
        .await
        .iter_mut()
        .find(|account| {
            account.get("account_id").and_then(Value::as_str) == Some(linked_account_id.as_str())
        })
        .unwrap() = linked_account("siwe");
    let binding = crate::api::gateway::resolve_runtime_custody_creator_publish_binding(
        &state,
        &runtime_authority,
        &authority.principal_id,
        &object_uri,
        "plain_localhost_root",
    )
    .await
    .expect("an externally owned account default serves every EVM chain");
    assert_eq!(binding.account_id, linked_account_id);
}

#[tokio::test]
async fn test_runtime_custody_creator_publish_binding_selects_latest_chain_transaction_default() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    reset_mock_chain_raw_requests();

    let authority = passkey_authority_with_profile(dir.path(), "creator");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let runtime_authority =
        runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, &token);
    let older_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&authority.principal_id, 1)
        .await;
    let latest_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&authority.principal_id, 2)
        .await;
    let latest_address = mock_managed_evm_address(2).unwrap();
    let other_chain_address = mock_managed_evm_address(3).unwrap();
    let other_chain_account_id = format!("wallet:eip155:20:{other_chain_address}");
    wallet_provider.provider.accounts.lock().await.push(json!({
        "account_id": other_chain_account_id,
        "principal_id": authority.principal_id,
        "proof_binding_id": format!("proof:wallet:managed:eip155:20:{other_chain_address}"),
        "chain_namespace": "eip155:20",
        "address": other_chain_address,
        "proof_type": "managed_evm",
        "signing_available": true,
        "signing_status": "managed_key_available",
        "label": "Managed",
        "linked_at": crate::auth::now_ts()
    }));
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:20",
        &other_chain_account_id,
        30,
    )
    .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:8453",
        &older_account_id,
        10,
    )
    .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:8453",
        &latest_account_id,
        20,
    )
    .await;

    let binding = crate::api::gateway::resolve_runtime_custody_creator_publish_binding(
        &state,
        &runtime_authority,
        &authority.principal_id,
        &format!(
            "{}/Documents/protected-select-default",
            crate::auth::principal_localhost_root(&authority.principal_id)
        ),
        "plain_localhost_root",
    )
    .await
    .unwrap();
    assert_eq!(binding.account_id, latest_account_id);
    assert_eq!(binding.address, latest_address.to_ascii_lowercase());
}

#[tokio::test]
async fn test_runtime_custody_creator_publish_binding_reuses_media_preparation_authority() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    reset_mock_chain_raw_requests();

    let authority = passkey_authority_with_profile(dir.path(), "creator");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let runtime_authority =
        runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, &token);
    let bound_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&authority.principal_id, 1)
        .await;
    let newer_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&authority.principal_id, 2)
        .await;
    // Deliberately NOT the bound account: the binding layer pins to what the
    // preparation recorded regardless of what the wallet defaults to now, which
    // is what keeps an effect identity durable across retries. Whether that pin
    // is still wanted is a question for the creator tail, which knows the
    // mint's stage -- see the drift test there.
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:8453",
        &newer_account_id,
        20,
    )
    .await;
    let object_uri = format!(
        "{}/Documents/protected-media-bound-default",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let protected_content_root = dir.path().join("protected-content");
    std::fs::create_dir_all(&protected_content_root).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            &protected_content_root,
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
    }
    let preparation = elastos_protected_content_runtime::RuntimeMediaPreparationRecord::new(
        &authority.principal_id,
        &object_uri,
        "plain_localhost_root",
        elastos_protected_content_contracts::Digest32::new([0x51; 32]),
        "media",
        &bound_account_id,
        mock_managed_evm_address(1).unwrap(),
        runtime_custody_creator_source_digest(),
    )
    .unwrap();
    crate::protected_content_runtime::runtime_mint_journal(dir.path())
        .persist_media_preparation(&preparation)
        .unwrap();

    let binding = crate::api::gateway::resolve_runtime_custody_creator_publish_binding(
        &state,
        &runtime_authority,
        &authority.principal_id,
        &object_uri,
        "plain_localhost_root",
    )
    .await
    .unwrap();
    assert_eq!(binding.account_id, bound_account_id);
    assert_eq!(binding.address, mock_managed_evm_address(1).unwrap());
    // `newer_account_id` exists in the wallet throughout: merely holding
    // another account must not disturb a mint already under way.
    assert_ne!(binding.account_id, newer_account_id);
}

#[tokio::test]
async fn test_runtime_custody_creator_publish_binding_requires_a_valid_chain_transaction_default() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    reset_mock_chain_raw_requests();

    let authority = passkey_authority_with_profile(dir.path(), "creator");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let runtime_authority =
        runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, &token);
    let valid_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&authority.principal_id, 1)
        .await;
    let other_valid_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&authority.principal_id, 2)
        .await;
    let object_uri = format!(
        "{}/Documents/protected-invalid-default",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );

    let cases = [
        ("missing", vec![], None),
        (
            // A contract account lives on one chain; its default there never
            // serves Base. (An externally owned account would: one key, one
            // address on every EVM chain.)
            "contract_on_another_chain",
            vec![json!({
                "schema": "elastos.wallet.default_account/v1",
                "principal_id": authority.principal_id,
                "chain_namespace": "eip155:20",
                "intent": "transaction_intent",
                "account_id": valid_account_id,
                "set_at": 10,
            })],
            Some(json!({
                "account_id": valid_account_id,
                "principal_id": authority.principal_id,
                "proof_binding_id": format!("proof:wallet:connector:eip155:20:{}", mock_managed_evm_address(1).unwrap()),
                "chain_namespace": "eip155:20",
                "address": mock_managed_evm_address(1).unwrap(),
                "proof_type": "siwe_erc1271",
                "connector_id": "metamask",
                "signing_available": true,
                "signing_status": "external_connector_available",
                "label": "Contract",
                "linked_at": crate::auth::now_ts(),
            })),
        ),
        (
            "stale",
            vec![json!({
                "schema": "elastos.wallet.default_account/v1",
                "principal_id": authority.principal_id,
                "chain_namespace": "eip155:8453",
                "intent": "transaction_intent",
                "account_id": "wallet:eip155:8453:0x0000000000000000000000000000000000000000",
                "set_at": 10,
            })],
            None,
        ),
        (
            "ambiguous",
            vec![
                json!({
                    "schema": "elastos.wallet.default_account/v1",
                    "principal_id": authority.principal_id,
                    "chain_namespace": "eip155:8453",
                    "intent": "transaction_intent",
                    "account_id": valid_account_id,
                    "set_at": 10,
                }),
                json!({
                    "schema": "elastos.wallet.default_account/v1",
                    "principal_id": authority.principal_id,
                    "chain_namespace": "eip155:8453",
                    "intent": "transaction_intent",
                    "account_id": other_valid_account_id,
                    "set_at": 10,
                }),
            ],
            None,
        ),
        (
            "external_only",
            vec![json!({
                "schema": "elastos.wallet.default_account/v1",
                "principal_id": authority.principal_id,
                "chain_namespace": "eip155:8453",
                "intent": "transaction_intent",
                "account_id": valid_account_id,
                "set_at": 10,
            })],
            Some(json!({
                "account_id": valid_account_id,
                "principal_id": authority.principal_id,
                "proof_binding_id": format!("proof:wallet:connector:eip155:8453:{}", mock_managed_evm_address(1).unwrap()),
                "chain_namespace": "eip155:8453",
                "address": mock_managed_evm_address(1).unwrap(),
                "proof_type": "connector_evm",
                "signing_available": false,
                "signing_status": "connector_only",
                "label": "External",
                "linked_at": crate::auth::now_ts(),
            })),
        ),
    ];

    for (label, defaults, replacement_account) in cases {
        wallet_provider.provider.defaults.lock().await.clear();
        wallet_provider
            .provider
            .accounts
            .lock()
            .await
            .retain(|account| account["proof_type"].as_str() != Some("connector_evm"));
        wallet_provider
            .provider
            .defaults
            .lock()
            .await
            .extend(defaults);
        if let Some(account) = replacement_account {
            let mut accounts = wallet_provider.provider.accounts.lock().await;
            if let Some(existing) = accounts.iter_mut().find(|existing| {
                existing.get("account_id").and_then(Value::as_str)
                    == account.get("account_id").and_then(Value::as_str)
            }) {
                *existing = account;
            }
        }
        let error = crate::api::gateway::resolve_runtime_custody_creator_publish_binding(
            &state,
            &runtime_authority,
            &authority.principal_id,
            &object_uri,
            "plain_localhost_root",
        )
        .await
        .expect_err("invalid creator default must fail closed");
        assert_eq!(
            error.to_string(),
            "Runtime custody creator mint is unavailable",
            "{label}"
        );
    }
}

/// A MetaMask account that is linked to a connector CAN back a protected-content
/// mint, and the creator binding must accept it.
///
/// This is the capability nothing covered. The gate that used to reject it
/// tested the proof type -- `is_managed_wallet_proof_type` -- alongside the
/// real precondition, so every external wallet was refused whether or not it
/// could sign. Removing the proof-type half is only safe if something proves
/// the accepted shape actually is accepted; otherwise the path is enabled and
/// unexercised, which PRINCIPLES.md 11 forbids more strongly than refusing.
///
/// The fixture is the shape wallet-provider really produces: a non-managed
/// proof type with a `connector_id`, which its `account_signing_status` reports
/// as `signing_available: true` / `external_connector_available`. The sibling
/// case in `..._requires_a_valid_chain_transaction_default` covers the other
/// half -- an external account with no connector still fails closed -- so the
/// two together pin the rule: signability decides, not proof type.
///
/// The buyer path is the same gate, not a parallel one: both creator and buyer
/// reach `resolve_runtime_custody_wallet_default_account`, so there is one
/// place where proof type could creep back in and this is it.
#[tokio::test]
async fn test_runtime_custody_creator_publish_binding_accepts_a_connector_linked_external_account()
{
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    reset_mock_chain_raw_requests();

    let authority = passkey_authority_with_profile(dir.path(), "creator");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let runtime_authority =
        runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, &token);
    let account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&authority.principal_id, 1)
        .await;
    let external_address = mock_managed_evm_address(1).unwrap();

    // Replace the seeded managed account with the external, connector-linked
    // shape at the same account id, so the default below names it.
    {
        let mut accounts = wallet_provider.provider.accounts.lock().await;
        let existing = accounts
            .iter_mut()
            .find(|existing| {
                existing.get("account_id").and_then(Value::as_str) == Some(account_id.as_str())
            })
            .expect("the seeded account must exist");
        *existing = json!({
            "account_id": account_id,
            "principal_id": authority.principal_id,
            "proof_binding_id": format!(
                "proof:wallet:connector:eip155:8453:{external_address}"
            ),
            "chain_namespace": "eip155:8453",
            "address": external_address,
            // The real MetaMask proof type: external, never managed.
            "proof_type": "siwe",
            "connector_id": "metamask",
            "signing_available": true,
            "signing_status": "external_connector_available",
            "label": "External",
            "linked_at": crate::auth::now_ts(),
        });
    }
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:8453",
        &account_id,
        10,
    )
    .await;
    let object_uri = format!(
        "{}/Documents/protected-connector-default",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );

    let binding = crate::api::gateway::resolve_runtime_custody_creator_publish_binding(
        &state,
        &runtime_authority,
        &authority.principal_id,
        &object_uri,
        "plain_localhost_root",
    )
    .await
    .expect("a connector-linked external account must be able to back a mint");
    assert_eq!(binding.account_id, account_id);
    assert_eq!(binding.address, external_address);
}

#[tokio::test]
async fn test_runtime_custody_buy_requires_a_valid_chain_transaction_default() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    reset_mock_chain_raw_requests();

    let authority = passkey_authority_with_profile(dir.path(), "buyer");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let valid_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&authority.principal_id, 1)
        .await;
    let other_valid_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&authority.principal_id, 2)
        .await;
    let uri = format!(
        "{}/Documents/protected-buy-invalid-default",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let publish_input =
        runtime_custody_creator_test_input(&authority.principal_id, &uri, 0x96, &valid_account_id);
    let facts = seed_completed_runtime_custody_mint(dir.path(), &publish_input);
    seed_runtime_custody_creator_listing_for_buy(
        dir.path(),
        &authority.principal_id,
        &facts,
        MOCK_MANAGED_EVM_ADDRESS,
        true,
    );
    let app = gateway_router(state);

    let cases = [
        ("missing", vec![], None),
        (
            // A contract account lives on one chain; its default there never
            // serves Base. (An externally owned account would: one key, one
            // address on every EVM chain.)
            "contract_on_another_chain",
            vec![json!({
                "schema": "elastos.wallet.default_account/v1",
                "principal_id": authority.principal_id,
                "chain_namespace": "eip155:20",
                "intent": "transaction_intent",
                "account_id": valid_account_id,
                "set_at": 10,
            })],
            Some(json!({
                "account_id": valid_account_id,
                "principal_id": authority.principal_id,
                "proof_binding_id": format!("proof:wallet:connector:eip155:20:{}", mock_managed_evm_address(1).unwrap()),
                "chain_namespace": "eip155:20",
                "address": mock_managed_evm_address(1).unwrap(),
                "proof_type": "siwe_erc1271",
                "connector_id": "metamask",
                "signing_available": true,
                "signing_status": "external_connector_available",
                "label": "Contract",
                "linked_at": crate::auth::now_ts(),
            })),
        ),
        (
            "stale",
            vec![json!({
                "schema": "elastos.wallet.default_account/v1",
                "principal_id": authority.principal_id,
                "chain_namespace": "eip155:8453",
                "intent": "transaction_intent",
                "account_id": "wallet:eip155:8453:0x0000000000000000000000000000000000000000",
                "set_at": 10,
            })],
            None,
        ),
        (
            "ambiguous",
            vec![
                json!({
                    "schema": "elastos.wallet.default_account/v1",
                    "principal_id": authority.principal_id,
                    "chain_namespace": "eip155:8453",
                    "intent": "transaction_intent",
                    "account_id": valid_account_id,
                    "set_at": 10,
                }),
                json!({
                    "schema": "elastos.wallet.default_account/v1",
                    "principal_id": authority.principal_id,
                    "chain_namespace": "eip155:8453",
                    "intent": "transaction_intent",
                    "account_id": other_valid_account_id,
                    "set_at": 10,
                }),
            ],
            None,
        ),
        (
            "external_only",
            vec![json!({
                "schema": "elastos.wallet.default_account/v1",
                "principal_id": authority.principal_id,
                "chain_namespace": "eip155:8453",
                "intent": "transaction_intent",
                "account_id": valid_account_id,
                "set_at": 10,
            })],
            Some(json!({
                "account_id": valid_account_id,
                "principal_id": authority.principal_id,
                "proof_binding_id": format!("proof:wallet:connector:eip155:8453:{}", mock_managed_evm_address(1).unwrap()),
                "chain_namespace": "eip155:8453",
                "address": mock_managed_evm_address(1).unwrap(),
                "proof_type": "connector_evm",
                "signing_available": false,
                "signing_status": "connector_only",
                "label": "External",
                "linked_at": crate::auth::now_ts(),
            })),
        ),
    ];

    for (_name, defaults, replacement_account) in cases {
        {
            let mut stored_defaults = wallet_provider.provider.defaults.lock().await;
            stored_defaults.clear();
            stored_defaults.extend(defaults);
        }
        if let Some(replacement_account) = replacement_account.clone() {
            let mut accounts = wallet_provider.provider.accounts.lock().await;
            if let Some(existing) = accounts.iter_mut().find(|account| {
                account.get("account_id").and_then(Value::as_str)
                    == replacement_account
                        .get("account_id")
                        .and_then(Value::as_str)
            }) {
                *existing = replacement_account;
            }
        }
        wallet_provider.clear_requests().await;
        let (status, payload) = post_library(
            app.clone(),
            &token,
            "buy",
            json!({
                "mint_id": hex::encode(facts.mint_id.as_bytes()),
            }),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(payload["status"], "error");
        assert_eq!(
            payload["message"],
            crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_DENIED_MESSAGE
        );
        assert_eq!(
            wallet_provider
                .provider
                .latest_transaction_approval_request_id()
                .await,
            None
        );
        assert!(
            crate::protected_content_runtime::load_runtime_custody_purchase(
                dir.path(),
                &authority.principal_id,
                facts.mint_id,
            )
            .unwrap()
            .is_none()
        );
    }
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum RuntimePortableListingMismatch {
    None,
    Package,
    Links,
    Cid,
    Publisher,
    /// The package states none of the facts a published package states (no
    /// mint transaction, no publication time), as only an adopted one may.
    UnpublishedFacts,
}

/// `MockContentProvider`, remembering every request it was sent.
struct RecordingMockContentProvider(std::sync::Mutex<Vec<Value>>);

#[async_trait::async_trait]
impl Provider for RecordingMockContentProvider {
    async fn handle(&self, request: ResourceRequest) -> Result<ResourceResponse, ProviderError> {
        MockContentProvider.handle(request).await
    }

    fn schemes(&self) -> Vec<&'static str> {
        vec!["content"]
    }

    fn name(&self) -> &'static str {
        "recording-mock-content-provider"
    }

    async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
        self.0.lock().unwrap().push(request.clone());
        MockContentProvider.send_raw(request).await
    }
}

#[cfg(unix)]
async fn run_runtime_custody_portable_listing_import(
    mismatch: RuntimePortableListingMismatch,
    refresh_availability: bool,
    buy_imported: bool,
) {
    #[derive(serde::Serialize)]
    struct PortableMetadataFixture<'a> {
        schema: &'static str,
        name: &'a str,
        mime_type: &'a str,
        codecs: &'a str,
        encrypted_content_cid: &'a str,
        content_access_id: &'a str,
        protected_content_identity: &'a str,
        mint_id: &'a str,
        publisher_profile_did: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        media_identity_base64: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        content_identity_base64: Option<&'a str>,
        key_envelope_identity_base64: &'a str,
        rights_policy_identity_base64: &'a str,
        content_key_commitment_base64: &'a str,
    }

    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_immutable_content_objects();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    if buy_imported {
        set_mock_protected_content_purchase_native();
    }
    let creator_dir = tempfile::tempdir().unwrap();
    let creator = passkey_authority_with_profile_role_credential(
        creator_dir.path(),
        "portable-listing-creator",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-portable-listing-creator",
    );
    let input = runtime_custody_creator_test_input(
        &creator.principal_id,
        "localhost://Users/creator/Documents/protected-tail.mp4",
        0x82,
        "wallet-account:0x1111111111111111111111111111111111111111",
    );
    let facts = seed_completed_runtime_custody_mint(creator_dir.path(), &input);
    let listing = seed_runtime_custody_creator_listing_for_buy(
        creator_dir.path(),
        &creator.principal_id,
        &facts,
        MOCK_MANAGED_EVM_ADDRESS,
        buy_imported,
    );
    seed_mock_immutable_content_object(
        TEST_CIDV0,
        "directory",
        "metadata.json",
        serde_json::to_vec(&PortableMetadataFixture {
            schema: "elastos.protected-content.metadata/v1",
            name: &listing.package.display_name,
            mime_type: SEEDED_V1_MIME_TYPE,
            codecs: SEEDED_V1_CODECS,
            encrypted_content_cid: &listing.package.content_cid,
            content_access_id: &listing.package.content_access_id,
            protected_content_identity: &listing.package.content_id,
            mint_id: &listing.package.mint_id,
            publisher_profile_did: &listing.package.publisher_profile_did,
            media_identity_base64: listing.package.media_identity_base64.as_deref(),
            content_identity_base64: listing.package.content_identity_base64.as_deref(),
            key_envelope_identity_base64: &listing.package.key_envelope_identity_base64,
            rights_policy_identity_base64: &listing.package.rights_policy_identity_base64,
            content_key_commitment_base64: &listing.package.content_key_commitment_base64,
        })
        .unwrap(),
        None,
        None,
        Vec::new(),
    );
    let mut portable_package = listing.package.clone();
    if mismatch == RuntimePortableListingMismatch::Package {
        portable_package.content_key_commitment_base64 =
            base64::engine::general_purpose::STANDARD.encode([0x7d; 32]);
    }
    if mismatch == RuntimePortableListingMismatch::UnpublishedFacts {
        portable_package.mint_transaction_hash = None;
        portable_package.published_at = None;
    }
    let mut links = vec![
        crate::content::ContentObjectLink {
            rel: "encrypted-content".to_string(),
            cid: portable_package.content_cid.clone(),
        },
        crate::content::ContentObjectLink {
            rel: "metadata".to_string(),
            cid: portable_package.metadata_cid.clone(),
        },
    ];
    if mismatch == RuntimePortableListingMismatch::Links {
        links.pop();
    }
    let manifest_publisher = if mismatch == RuntimePortableListingMismatch::Publisher {
        mock_protected_content_provider_signer_did()
    } else {
        portable_package.publisher_profile_did.clone()
    };
    seed_mock_immutable_content_object(
        RUNTIME_PORTABLE_LISTING_TEST_CID,
        "protected-content-listing",
        "listing.json",
        serde_json::to_vec(&portable_package).unwrap(),
        Some(&portable_package.content_id),
        Some(&manifest_publisher),
        links,
    );

    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    crate::protected_content_runtime::tests::write_library_publish_test_composition(dir.path());
    let composition = "protected-content/custody-composition.json";
    std::fs::copy(
        creator_dir.path().join(composition),
        dir.path().join(composition),
    )
    .unwrap();
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    let content = std::sync::Arc::new(RecordingMockContentProvider(std::sync::Mutex::new(
        Vec::new(),
    )));
    registry
        .register_sub_provider("content", content.clone())
        .await
        .unwrap();
    let buyer = passkey_authority_with_profile_role_credential(
        dir.path(),
        "portable-listing-buyer",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-portable-listing-buyer",
    );
    if buy_imported {
        let account_id = wallet_provider
            .provider
            .seed_managed_evm_account_for_principal(&buyer.principal_id)
            .await;
        set_mock_wallet_transaction_default(
            &wallet_provider.provider,
            &buyer.principal_id,
            "eip155:8453",
            &account_id,
            10,
        )
        .await;
    }
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &buyer);
    let app = gateway_router(state);

    assert!(!dir.path().join("protected-content/runtime-mint").exists());
    let listing_uri = format!(
        "elastos://{}",
        if mismatch == RuntimePortableListingMismatch::Cid {
            TEST_CIDV0
        } else {
            RUNTIME_PORTABLE_LISTING_TEST_CID
        }
    );
    let (status, imported) = post_library(
        app.clone(),
        &token,
        "import_runtime_custody",
        json!({ "listing_uri": listing_uri }),
    )
    .await;

    assert_eq!(status, StatusCode::OK);
    let listing_path = runtime_custody_listing_path_for_test(dir.path(), facts.mint_id);
    if mismatch == RuntimePortableListingMismatch::UnpublishedFacts {
        // T8-M4: the origin's facts are checked before any network
        // verification -- nothing beyond the listing's own folder is read.
        let elsewhere = content
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|request| request["cid"] != RUNTIME_PORTABLE_LISTING_TEST_CID)
            .cloned()
            .collect::<Vec<_>>();
        assert!(elsewhere.is_empty(), "{elsewhere:#?}");
    }
    if mismatch != RuntimePortableListingMismatch::None {
        assert_eq!(imported["status"], "error", "{imported}");
        assert!(!listing_path.exists());
        reset_mock_immutable_content_objects();
        return;
    }
    assert_eq!(imported["status"], "ok", "{imported}");
    assert_eq!(
        imported["data"]["schema"],
        "elastos.library.runtime-custody-import/v1"
    );
    assert_eq!(imported["data"]["listing_uri"], listing_uri);
    assert_eq!(imported["data"]["status"], "verified");
    let imported_record =
        crate::protected_content_runtime::load_runtime_custody_listing(dir.path(), facts.mint_id)
            .unwrap()
            .unwrap();
    assert_eq!(imported_record.package, listing.package);
    let persisted = std::fs::read(&listing_path).unwrap();
    let immutable_before = serde_json::to_vec(&(
        &imported_record.schema,
        &imported_record.origin,
        &imported_record.package,
    ))
    .unwrap();
    if refresh_availability {
        advance_mock_published_protected_content_receipt();
    }
    let (_, replay) = post_library(
        app.clone(),
        &token,
        "import_runtime_custody",
        json!({ "listing_uri": listing_uri }),
    )
    .await;
    assert_eq!(replay, imported);
    let replayed =
        crate::protected_content_runtime::load_runtime_custody_listing(dir.path(), facts.mint_id)
            .unwrap()
            .unwrap();
    if refresh_availability {
        assert_eq!(
            serde_json::to_vec(&(&replayed.schema, &replayed.origin, &replayed.package)).unwrap(),
            immutable_before
        );
        let before = serde_json::to_value(&imported_record.availability).unwrap();
        let after = serde_json::to_value(&replayed.availability).unwrap();
        assert!(after["checked_at"].as_u64() > before["checked_at"].as_u64());
        assert_ne!(after["receipt_digest"], before["receipt_digest"]);
    } else {
        assert_eq!(std::fs::read(&listing_path).unwrap(), persisted);
    }
    assert!(!dir.path().join("protected-content/runtime-mint").exists());
    if buy_imported {
        let (_, listed) =
            post_library(app.clone(), &token, "list_runtime_custody", json!({})).await;
        assert_eq!(listed["status"], "ok", "{listed}");
        assert_eq!(
            listed["data"]["listings"][0]["mint_id"],
            portable_package.mint_id
        );
        assert_eq!(listed["data"]["listings"][0]["access_state"], "available");
        let (_, pending) = post_library(
            app.clone(),
            &token,
            "buy",
            json!({"mint_id": portable_package.mint_id}),
        )
        .await;
        assert_eq!(
            pending["message"],
            crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_PENDING_MESSAGE
        );
        assert!(!dir.path().join("protected-content/runtime-mint").exists());
        let approval_request_id = wallet_provider
            .provider
            .latest_transaction_approval_request_id()
            .await
            .unwrap();
        advance_mock_published_protected_content_receipt();
        let (_, refreshed) = post_library(
            app.clone(),
            &token,
            "import_runtime_custody",
            json!({"listing_uri": listing_uri}),
        )
        .await;
        assert_eq!(refreshed, imported);
        let refreshed_record = crate::protected_content_runtime::load_runtime_custody_listing(
            dir.path(),
            facts.mint_id,
        )
        .unwrap()
        .unwrap();
        assert_eq!(
            serde_json::to_vec(&(
                &refreshed_record.schema,
                &refreshed_record.origin,
                &refreshed_record.package,
            ))
            .unwrap(),
            immutable_before
        );
        let availability_before = serde_json::to_value(&replayed.availability).unwrap();
        let availability_after = serde_json::to_value(&refreshed_record.availability).unwrap();
        assert!(
            availability_after["checked_at"].as_u64() > availability_before["checked_at"].as_u64()
        );
        assert_ne!(
            availability_after["receipt_digest"],
            availability_before["receipt_digest"]
        );
        let _ = wallet_provider
            .provider
            .complete_latest_transaction_approval()
            .await;
        let signed_transaction = wallet_provider
            .provider
            .latest_transaction_signed_transaction()
            .await
            .unwrap();
        reset_mock_chain_broadcast_count(&signed_transaction);
        let (_, bought) = post_library(
            app.clone(),
            &token,
            "buy",
            json!({"mint_id": portable_package.mint_id}),
        )
        .await;
        assert_eq!(bought["status"], "ok", "{bought}");
        let (_, replayed) = post_library(
            app.clone(),
            &token,
            "buy",
            json!({"mint_id": portable_package.mint_id}),
        )
        .await;
        assert_eq!(replayed, bought);
        let (_, listed) = post_library(app, &token, "list_runtime_custody", json!({})).await;
        assert_eq!(listed["data"]["listings"][0]["access_state"], "purchased");
        assert_eq!(mock_chain_broadcast_count(&signed_transaction), 1);
        assert_eq!(
            wallet_provider
                .provider
                .latest_transaction_approval_request_id()
                .await
                .as_deref(),
            Some(approval_request_id.as_str())
        );
        assert!(!dir.path().join("protected-content/runtime-mint").exists());
    }
    reset_mock_immutable_content_objects();
}

#[cfg(unix)]
#[tokio::test]
async fn test_runtime_custody_imports_verified_projection_without_creator_mint_journal() {
    run_runtime_custody_portable_listing_import(RuntimePortableListingMismatch::None, false, false)
        .await;
}

#[cfg(unix)]
#[tokio::test]
async fn test_runtime_custody_import_advances_verified_availability_summary() {
    run_runtime_custody_portable_listing_import(RuntimePortableListingMismatch::None, true, false)
        .await;
}

#[cfg(unix)]
#[tokio::test]
async fn test_runtime_custody_imported_listing_lists_and_buys_without_creator_mint_journal() {
    run_runtime_custody_portable_listing_import(RuntimePortableListingMismatch::None, false, true)
        .await;
}

#[cfg(unix)]
#[tokio::test]
async fn test_runtime_custody_import_rejects_manifest_and_package_mismatch() {
    for mismatch in [
        RuntimePortableListingMismatch::Package,
        RuntimePortableListingMismatch::Links,
        RuntimePortableListingMismatch::Cid,
        RuntimePortableListingMismatch::Publisher,
        RuntimePortableListingMismatch::UnpublishedFacts,
    ] {
        run_runtime_custody_portable_listing_import(mismatch, false, false).await;
    }
}

#[cfg(unix)]
#[tokio::test]
async fn test_runtime_custody_typed_publish_buy_open_read_segment_and_close() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    reset_mock_content_publish_requests();
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    registry
        .register_sub_provider("content", std::sync::Arc::new(MockContentProvider))
        .await
        .unwrap();
    registry
        .register_sub_provider(
            "object",
            std::sync::Arc::new(crate::library::ObjectProvider::new(
                dir.path().to_path_buf(),
                std::sync::Arc::downgrade(&registry),
            )),
        )
        .await
        .unwrap();

    let _process_fixture = crate::protected_content_runtime::tests::register_runtime_custody_process_providers_for_test_registry(
        dir.path(),
        &registry,
    )
    .await;
    crate::protected_content_runtime::tests::register_runtime_custody_mock_media_provider_for_test_registry(
        dir.path(),
        &registry,
    )
    .await;
    let creator = passkey_authority_with_profile_role_credential(
        dir.path(),
        "creator",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-creator",
    );
    let buyer = passkey_authority_with_profile_role_credential(
        dir.path(),
        "buyer",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-buyer",
    );
    let creator_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &creator);
    let buyer_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &buyer);
    let player_token = projection_launch_token_for_authority_context(
        dir.path(),
        ELACITY_PLAYER_CAPSULE_ID_FOR_TEST,
        &buyer,
    );
    let creator_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&creator.principal_id, 1)
        .await;
    let replacement_creator_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&creator.principal_id, 3)
        .await;
    let buyer_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&buyer.principal_id, 2)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &creator.principal_id,
        "eip155:8453",
        &creator_account_id,
        10,
    )
    .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &buyer.principal_id,
        "eip155:8453",
        &buyer_account_id,
        10,
    )
    .await;
    let app = gateway_router(state.clone());

    let creator_root = crate::auth::principal_localhost_root(&creator.principal_id);
    let uri = format!("{creator_root}/Documents/protected-runtime-proof.mp4");
    write_library_bytes(&app, &creator_token, &uri, b"media").await;
    let publish_body = json!({
        "uri": uri,
        "protection": {
            "mode": "runtime_custody",
            // Every mint names the channel it publishes into.
            "channel": "0x0000000000000000000000000000000000000022",
            "copies": "0x2",
            // The amount a creator types; the host scales it into the
            // token's base units, which is what the listing then reports.
            "price": MOCK_PROTECTED_CONTENT_LISTING_AMOUNT,
        },
    });
    let (publish_pending_status, publish_pending) =
        post_library(app.clone(), &creator_token, "publish", publish_body.clone()).await;
    assert_eq!(publish_pending_status, StatusCode::OK);
    assert_eq!(publish_pending["status"], "error");
    assert_eq!(
        publish_pending["message"],
        "Runtime custody creator mint is pending exact Wallet or Chain settlement"
    );
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &creator.principal_id,
        "eip155:8453",
        &replacement_creator_account_id,
        20,
    )
    .await;
    let creator_signed_transaction = {
        let _ = wallet_provider
            .provider
            .complete_latest_transaction_approval()
            .await;
        wallet_provider
            .provider
            .latest_transaction_signed_transaction()
            .await
            .expect("completed creator transaction")
    };
    reset_mock_chain_broadcast_count(&creator_signed_transaction);

    let (publish_ok_status, publish_ok) =
        post_library(app.clone(), &creator_token, "publish", publish_body).await;
    assert_eq!(publish_ok_status, StatusCode::OK);
    assert_eq!(publish_ok["status"], "ok", "{publish_ok}");
    let mint_id_hex = publish_ok["data"]["content_security"]["mint_id"]
        .as_str()
        .unwrap()
        .to_string();
    let mint_id = elastos_protected_content_contracts::Digest32::new(
        hex::decode(&mint_id_hex).unwrap().try_into().unwrap(),
    );
    let persisted_mint = crate::protected_content_runtime::runtime_mint_journal(dir.path())
        .load(mint_id)
        .unwrap();
    assert_eq!(
        persisted_mint
            .creator_state()
            .unwrap()
            .desired_terms()
            .wallet_account_id(),
        creator_account_id
    );
    let listing_path = runtime_custody_listing_path_for_test(dir.path(), mint_id);
    let listing_before_buy = std::fs::read(&listing_path).unwrap();
    assert_eq!(mock_content_publish_request_count(), 3);
    assert_eq!(mock_chain_broadcast_count(&creator_signed_transaction), 1);

    let (buy_pending_status, buy_pending) = post_library(
        app.clone(),
        &buyer_token,
        "buy",
        json!({
            "mint_id": mint_id_hex,
        }),
    )
    .await;
    assert_eq!(buy_pending_status, StatusCode::OK);
    assert_eq!(buy_pending["status"], "error");
    assert_eq!(
        buy_pending["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_PENDING_MESSAGE
    );
    let buyer_approval_request_one = wallet_provider
        .provider
        .latest_transaction_approval_request_id()
        .await
        .unwrap();
    let buyer_signed_approval = {
        let _ = wallet_provider
            .provider
            .complete_latest_transaction_approval()
            .await;
        wallet_provider
            .provider
            .latest_transaction_signed_transaction()
            .await
            .expect("completed buyer approval transaction")
    };
    reset_mock_chain_broadcast_count(&buyer_signed_approval);

    let (buy_pending_two_status, buy_pending_two) = post_library(
        app.clone(),
        &buyer_token,
        "buy",
        json!({
            "mint_id": hex::encode(mint_id.as_bytes()),
        }),
    )
    .await;
    assert_eq!(buy_pending_two_status, StatusCode::OK);
    assert_eq!(buy_pending_two["status"], "error");
    assert_eq!(
        buy_pending_two["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_PENDING_MESSAGE
    );
    let buyer_approval_request_two = wallet_provider
        .provider
        .latest_transaction_approval_request_id()
        .await
        .unwrap();
    assert_ne!(buyer_approval_request_one, buyer_approval_request_two);
    assert_eq!(mock_chain_broadcast_count(&buyer_signed_approval), 1);

    let buyer_signed_transaction = {
        let _ = wallet_provider
            .provider
            .complete_latest_transaction_approval()
            .await;
        wallet_provider
            .provider
            .latest_transaction_signed_transaction()
            .await
            .expect("completed buyer transaction")
    };
    reset_mock_chain_broadcast_count(&buyer_signed_transaction);

    let (buy_ok_status, buy_ok) = post_library(
        app.clone(),
        &buyer_token,
        "buy",
        json!({
            "mint_id": hex::encode(mint_id.as_bytes()),
        }),
    )
    .await;
    assert_eq!(buy_ok_status, StatusCode::OK);
    assert_eq!(buy_ok["status"], "ok", "{buy_ok}");
    assert_eq!(buy_ok["data"]["availability"]["status"], "buyer_owned");
    assert_eq!(mock_chain_broadcast_count(&buyer_signed_approval), 1);
    assert_eq!(mock_chain_broadcast_count(&buyer_signed_transaction), 1);
    assert_eq!(std::fs::read(&listing_path).unwrap(), listing_before_buy);

    let purchase = crate::protected_content_runtime::load_runtime_custody_purchase(
        dir.path(),
        &buyer.principal_id,
        mint_id,
    )
    .unwrap()
    .expect("terminal purchase record");
    assert_eq!(purchase.principal_id, buyer.principal_id);
    assert_eq!(
        purchase.account_id,
        format!(
            "wallet:eip155:8453:{}",
            mock_managed_evm_address(2).unwrap()
        )
    );
    assert!(matches!(
        purchase.progress,
        crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Complete { .. }
    ));

    wallet_provider.clear_requests().await;
    let (open_status, open_payload) = post_library(
        app.clone(),
        &player_token,
        "open_viewer",
        json!({
            "mint_id": hex::encode(mint_id.as_bytes()),
            "principal_id": "person:substituted",
            "launch_id": "launch:ffffffffffffffffffffffffffffffff",
            "proof_binding_id": "proof:substituted",
            "session_id": "runtime-session:substituted",
            "grant_id": "grant:substituted",
        }),
    )
    .await;
    let open_wallet_ops = wallet_provider.recorded_v2_operation_kinds().await;
    assert_eq!(open_status, StatusCode::OK);
    assert_eq!(
        open_payload["status"], "ok",
        "wallet_ops={open_wallet_ops:?} payload={open_payload}"
    );
    assert_eq!(
        open_wallet_ops,
        vec![WalletOperationKind::RequestProtectedContentRightsSignature]
    );
    let viewer_handle = open_payload["data"]["viewer_session_handle"]
        .as_str()
        .unwrap()
        .to_string();
    let open_keys = open_payload["data"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    // The v2 answer: the five kind-independent keys and one entry per
    // rendition, video first.
    assert_eq!(
        open_keys,
        std::collections::BTreeSet::from([
            "content_kind",
            "expires_at",
            "mint_id",
            "renditions",
            "schema",
            "viewer_session_handle",
        ])
    );
    assert_eq!(
        open_payload["data"]["schema"],
        "elastos.library.runtime-custody-viewer/v2"
    );
    assert_eq!(
        open_payload["data"]["content_kind"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_VIEWER_CONTENT_KIND_MEDIA
    );
    assert_eq!(
        open_payload["data"]["renditions"],
        json!([
            {
                "rendition": "video",
                "mime_type": "video/mp4",
                "codecs": "avc1.640028",
                "segment_count": 2,
            },
            {
                "rendition": "audio",
                "mime_type": "audio/mp4",
                "codecs": "mp4a.40.2",
                "segment_count": 2,
            },
        ])
    );

    let substituted_player_token = projection_launch_token_for_authority_context(
        dir.path(),
        ELACITY_PLAYER_CAPSULE_ID_FOR_TEST,
        &buyer,
    );
    let (substituted_launch_status, substituted_launch_payload) = post_library(
        app.clone(),
        &substituted_player_token,
        "read_viewer",
        json!({
            "mint_id": hex::encode(mint_id.as_bytes()),
            "viewer_session_handle": viewer_handle.clone(),
        }),
    )
    .await;
    assert_eq!(substituted_launch_status, StatusCode::OK);
    assert_eq!(substituted_launch_payload["status"], "error");
    assert_eq!(
        substituted_launch_payload["message"],
        "Runtime custody viewer session is unavailable"
    );

    // D6 allows the first read to start at a later segment. An out-of-range
    // part still fails before any fetch or decrypt and leaves the viewer fresh.
    let (early_status, early_payload) = post_library(
        app.clone(),
        &player_token,
        "read_viewer",
        json!({
            "mint_id": hex::encode(mint_id.as_bytes()),
            "viewer_session_handle": viewer_handle.clone(),
            "segment_index": 2,
        }),
    )
    .await;
    assert_eq!(early_status, StatusCode::OK);
    assert_eq!(early_payload["status"], "error", "{early_payload}");
    assert_eq!(
        early_payload["message"],
        "Runtime custody viewer media part is invalid"
    );
    // Then every part in the interleave, each decrypting to the clear part.
    // The substituted identity fields in the request are ignored.
    assert_runtime_custody_dash_media_reads(
        &app,
        &player_token,
        &hex::encode(mint_id.as_bytes()),
        &viewer_handle,
        json!({
            "principal_id": "person:substituted",
            "proof_binding_id": "proof:substituted",
            "session_id": "runtime-session:substituted",
            "grant_id": "grant:substituted",
        }),
    )
    .await;

    let (close_status, close_payload) = post_library(
        app.clone(),
        &player_token,
        "close_viewer",
        json!({
            "mint_id": hex::encode(mint_id.as_bytes()),
            "viewer_session_handle": open_payload["data"]["viewer_session_handle"],
            "principal_id": "person:substituted",
            "proof_binding_id": "proof:substituted",
            "session_id": "runtime-session:substituted",
            "grant_id": "grant:substituted",
        }),
    )
    .await;
    assert_eq!(close_status, StatusCode::OK);
    assert_eq!(close_payload["status"], "ok", "{close_payload}");

    let viewer_record_path =
        runtime_custody_viewer_record_path_for_test(dir.path(), &buyer.principal_id, mint_id);
    let viewer_record: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&viewer_record_path).unwrap()).unwrap();
    assert_eq!(viewer_record["lifecycle_status"], "closed");
    assert!(viewer_record["pending_close_result"].is_null());
    assert!(viewer_record["pending_cancel_result"].is_null());
    assert_eq!(std::fs::read(&listing_path).unwrap(), listing_before_buy);

    crate::protected_content_runtime::tests::make_runtime_custody_listing_imported_without_creator_mint(
        dir.path(),
        mint_id,
    );
    let imported_player_token = projection_launch_token_for_authority_context(
        dir.path(),
        ELACITY_PLAYER_CAPSULE_ID_FOR_TEST,
        &buyer,
    );
    let (_, imported_open) = post_library(
        app.clone(),
        &imported_player_token,
        "open_viewer",
        json!({"mint_id": mint_id_hex}),
    )
    .await;
    assert_eq!(imported_open["status"], "ok", "{imported_open}");
    let (_, imported_replay) = post_library(
        app.clone(),
        &imported_player_token,
        "open_viewer",
        json!({"mint_id": mint_id_hex}),
    )
    .await;
    assert_eq!(imported_replay, imported_open);
    let imported_handle = imported_open["data"]["viewer_session_handle"]
        .as_str()
        .unwrap();
    assert_runtime_custody_dash_media_reads(
        &app,
        &imported_player_token,
        &mint_id_hex,
        imported_handle,
        json!({}),
    )
    .await;
    let (_, imported_close) = post_library(
        app,
        &imported_player_token,
        "close_viewer",
        json!({"mint_id": mint_id_hex, "viewer_session_handle": imported_handle}),
    )
    .await;
    assert_eq!(imported_close["status"], "ok", "{imported_close}");
    assert!(!dir.path().join("protected-content/runtime-mint").exists());
}

/// An audio file protects and lists through the media path, carrying the AAC
/// fMP4 rendition pair rather than the H.264 one. Before audio was accepted
/// the media path refused the source outright, so no `.mp3` could reach a
/// listing at all.
#[cfg(unix)]
#[tokio::test]
async fn test_runtime_custody_audio_publish_lists_the_aac_rendition() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    reset_mock_content_publish_requests();
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    registry
        .register_sub_provider("content", std::sync::Arc::new(MockContentProvider))
        .await
        .unwrap();
    registry
        .register_sub_provider(
            "object",
            std::sync::Arc::new(crate::library::ObjectProvider::new(
                dir.path().to_path_buf(),
                std::sync::Arc::downgrade(&registry),
            )),
        )
        .await
        .unwrap();
    let _process_fixture = crate::protected_content_runtime::tests::register_runtime_custody_process_providers_for_test_registry(
        dir.path(),
        &registry,
    )
    .await;
    crate::protected_content_runtime::tests::register_runtime_custody_mock_audio_media_provider_for_test_registry(
        dir.path(),
        &registry,
    )
    .await;
    let creator = passkey_authority_with_profile_role_credential(
        dir.path(),
        "audio-creator",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-audio-creator",
    );
    let buyer = passkey_authority_with_profile_role_credential(
        dir.path(),
        "audio-buyer",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-audio-buyer",
    );
    let creator_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &creator);
    let buyer_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &buyer);
    let creator_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&creator.principal_id, 1)
        .await;
    let buyer_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&buyer.principal_id, 2)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &creator.principal_id,
        "eip155:8453",
        &creator_account_id,
        10,
    )
    .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &buyer.principal_id,
        "eip155:8453",
        &buyer_account_id,
        10,
    )
    .await;
    let app = gateway_router(state.clone());

    let creator_root = crate::auth::principal_localhost_root(&creator.principal_id);
    let uri = format!("{creator_root}/Documents/protected-audio-proof.mp3");
    write_library_bytes(&app, &creator_token, &uri, b"audio source").await;
    let publish_body = json!({
        "uri": uri,
        "protection": {
            "mode": "runtime_custody",
            // Every mint names the channel it publishes into.
            "channel": "0x0000000000000000000000000000000000000022",
            "copies": "0x2",
            // The amount a creator types; the host scales it into the
            // token's base units, which is what the listing then reports.
            "price": MOCK_PROTECTED_CONTENT_LISTING_AMOUNT,
        },
    });
    let (publish_pending_status, publish_pending) =
        post_library(app.clone(), &creator_token, "publish", publish_body.clone()).await;
    assert_eq!(publish_pending_status, StatusCode::OK);
    assert_eq!(publish_pending["status"], "error", "{publish_pending}");
    assert_eq!(
        publish_pending["message"],
        "Runtime custody creator mint is pending exact Wallet or Chain settlement"
    );
    let creator_signed_transaction = {
        let _ = wallet_provider
            .provider
            .complete_latest_transaction_approval()
            .await;
        wallet_provider
            .provider
            .latest_transaction_signed_transaction()
            .await
            .expect("completed creator transaction")
    };
    reset_mock_chain_broadcast_count(&creator_signed_transaction);
    let (publish_ok_status, publish_ok) =
        post_library(app.clone(), &creator_token, "publish", publish_body).await;
    assert_eq!(publish_ok_status, StatusCode::OK);
    assert_eq!(publish_ok["status"], "ok", "{publish_ok}");
    let mint_id_hex = publish_ok["data"]["content_security"]["mint_id"]
        .as_str()
        .unwrap()
        .to_string();

    let (_, listed) =
        post_library(app.clone(), &buyer_token, "list_runtime_custody", json!({})).await;
    let summary = listed["data"]["listings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["mint_id"] == mint_id_hex.as_str())
        .expect("the audio listing must be listed");
    assert_eq!(summary["mime_type"], "audio/mp4");
    assert_eq!(summary["codecs"], "mp4a.40.2");
}

#[cfg(unix)]
#[tokio::test]
async fn test_runtime_custody_object_publish_buy_open_read_chunk_and_close() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    // This journey reads back the metadata document it published, the way an
    // owned capsule does. Scoped to this test so no other one can see it.
    let _recording = record_mock_published_content();
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    reset_mock_content_publish_requests();
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    registry
        .register_sub_provider("content", std::sync::Arc::new(MockContentProvider))
        .await
        .unwrap();
    // Watches what owning a copy keeps on this machine.
    let ipfs = MockPinRecordingIpfsProvider::default();
    registry
        .register_sub_provider("ipfs", std::sync::Arc::new(ipfs.clone()))
        .await
        .unwrap();
    registry
        .register_sub_provider(
            "object",
            std::sync::Arc::new(crate::library::ObjectProvider::new(
                dir.path().to_path_buf(),
                std::sync::Arc::downgrade(&registry),
            )),
        )
        .await
        .unwrap();
    let _process_fixture = crate::protected_content_runtime::tests::register_runtime_custody_process_providers_for_test_registry(
        dir.path(),
        &registry,
    )
    .await;
    let creator = passkey_authority_with_profile_role_credential(
        dir.path(),
        "object-creator",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-object-creator",
    );
    let buyer = passkey_authority_with_profile_role_credential(
        dir.path(),
        "object-buyer",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-object-buyer",
    );
    let creator_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &creator);
    let buyer_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &buyer);
    let reader_token = projection_launch_token_for_authority_context(
        dir.path(),
        ELACITY_READER_CAPSULE_ID_FOR_TEST,
        &buyer,
    );
    let player_token = projection_launch_token_for_authority_context(
        dir.path(),
        ELACITY_PLAYER_CAPSULE_ID_FOR_TEST,
        &buyer,
    );
    let creator_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&creator.principal_id, 1)
        .await;
    let buyer_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&buyer.principal_id, 2)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &creator.principal_id,
        "eip155:8453",
        &creator_account_id,
        10,
    )
    .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &buyer.principal_id,
        "eip155:8453",
        &buyer_account_id,
        10,
    )
    .await;
    let app = gateway_router(state.clone());

    // A non-media file: `mime_for_name` routes `.pdf` to the EPC1 object
    // path, not to the media provider (which is deliberately not registered
    // in this test at all -- if the dispatch regressed to media, publish
    // would fail on a missing media provider rather than silently pass).
    // Deliberately MULTI-chunk (1 MiB + 4 KiB → a full chunk and a short
    // final one): a single-chunk object would never exercise the framed-chunk
    // slicing offsets, the in-order chunk sequence, or the short last chunk.
    let clear_object = (0u32..(1_048_576 + 4096))
        .map(|value| (value % 251) as u8)
        .collect::<Vec<u8>>();
    let creator_root = crate::auth::principal_localhost_root(&creator.principal_id);
    let uri = format!("{creator_root}/Documents/protected-object-proof.pdf");
    write_library_bytes(&app, &creator_token, &uri, &clear_object).await;
    let publish_body = json!({
        "uri": uri,
        "protection": {
            "mode": "runtime_custody",
            // Every mint names the channel it publishes into.
            "channel": "0x0000000000000000000000000000000000000022",
            "copies": "0x2",
            // The amount a creator types; the host scales it into the
            // token's base units, which is what the listing then reports.
            "price": MOCK_PROTECTED_CONTENT_LISTING_AMOUNT,
        },
    });
    let (publish_pending_status, publish_pending) =
        post_library(app.clone(), &creator_token, "publish", publish_body.clone()).await;
    assert_eq!(publish_pending_status, StatusCode::OK);
    assert_eq!(publish_pending["status"], "error", "{publish_pending}");
    assert_eq!(
        publish_pending["message"],
        "Runtime custody creator mint is pending exact Wallet or Chain settlement"
    );
    let creator_signed_transaction = {
        let _ = wallet_provider
            .provider
            .complete_latest_transaction_approval()
            .await;
        wallet_provider
            .provider
            .latest_transaction_signed_transaction()
            .await
            .expect("completed creator transaction")
    };
    reset_mock_chain_broadcast_count(&creator_signed_transaction);
    let (publish_ok_status, publish_ok) =
        post_library(app.clone(), &creator_token, "publish", publish_body).await;
    assert_eq!(publish_ok_status, StatusCode::OK);
    assert_eq!(publish_ok["status"], "ok", "{publish_ok}");
    let mint_id_hex = publish_ok["data"]["content_security"]["mint_id"]
        .as_str()
        .unwrap()
        .to_string();
    let mint_id = elastos_protected_content_contracts::Digest32::new(
        hex::decode(&mint_id_hex).unwrap().try_into().unwrap(),
    );
    // The minted item is a `.ddrm` capsule filed by the asset's own kind -- a
    // PDF belongs on the Documents shelf -- and it, not the source file, is
    // what the publish hands back as the Library object.
    let capsule_uri = publish_ok["data"]["object"]["uri"].as_str().unwrap();
    assert_eq!(
        capsule_uri,
        format!("{creator_root}/Documents/protected-object-proof.ddrm"),
        "{publish_ok}"
    );
    // The capsule's extension cannot say what it protects, so the viewer routes
    // on the mime the gateway recorded instead.
    assert_eq!(
        publish_ok["data"]["object"]["metadata"]["protected_content"]["asset_mime"],
        "application/pdf",
        "{publish_ok}"
    );
    // Publishing is not a reason to move or delete the creator's own file --
    // and the source keeps a marker of its own, so it still reads as minted
    // and the Library will not offer to mint the same bytes a second time.
    let (source_status, source) =
        post_library(app.clone(), &creator_token, "stat", json!({ "uri": uri })).await;
    assert_eq!(source_status, StatusCode::OK);
    assert_eq!(
        source["status"], "ok",
        "the source object must survive its own publish: {source}"
    );
    assert_eq!(source["data"]["object"]["published"], true, "{source}");
    assert_eq!(
        source["data"]["object"]["metadata"]["protected_content"]["mint_id"],
        serde_json::Value::String(
            publish_ok["data"]["content_security"]["mint_id"]
                .as_str()
                .unwrap()
                .to_string()
        ),
        "{source}"
    );
    // An object publish now runs the SAME creator tail as media: encrypted
    // content, metadata document and portable listing are all published.
    assert_eq!(mock_content_publish_request_count(), 3);

    // The creator holds a copy from the moment the mint lands, so they open it
    // the way anyone holding one does -- without buying their own asset. That
    // is the point of recording the minted copy: below the entitlement check a
    // minted copy and a bought one are the same thing, and the right itself is
    // the chain's answer for the creator's wallet.
    let creator_reader_token = projection_launch_token_for_authority_context(
        dir.path(),
        ELACITY_READER_CAPSULE_ID_FOR_TEST,
        &creator,
    );
    let (creator_open_status, creator_open) = post_library(
        app.clone(),
        &creator_reader_token,
        "open_viewer",
        json!({"mint_id": mint_id_hex}),
    )
    .await;
    assert_eq!(creator_open_status, StatusCode::OK);
    assert_eq!(
        creator_open["status"], "ok",
        "a creator must be able to open the asset they minted: {creator_open}"
    );

    // An asset minted before minted copies were recorded as owned has a
    // listing, a terminal and no owned copy -- exactly what deleting the record
    // leaves behind. Opening it restores the record from what was already
    // written down, without the creator being asked to do anything.
    let owned_copy_path =
        runtime_custody_owned_copy_path_for_test(dir.path(), &creator.principal_id, mint_id);
    assert!(
        owned_copy_path.is_file(),
        "the mint must have recorded a copy"
    );
    std::fs::remove_file(&owned_copy_path).unwrap();
    let (repaired_status, repaired) = post_library(
        app.clone(),
        &creator_reader_token,
        "open_viewer",
        json!({"mint_id": mint_id_hex}),
    )
    .await;
    assert_eq!(repaired_status, StatusCode::OK);
    assert_eq!(
        repaired["status"], "ok",
        "a copy minted before it was recorded must repair itself on open: {repaired}"
    );
    assert!(
        owned_copy_path.is_file(),
        "the restored copy must be durable, not rebuilt on every open"
    );
    let listing_path = runtime_custody_listing_path_for_test(dir.path(), mint_id);
    let listing_before_buy = std::fs::read(&listing_path).unwrap();
    let listing_json: serde_json::Value = serde_json::from_slice(&listing_before_buy).unwrap();
    assert!(
        listing_json["package"]["media_identity_base64"].is_null(),
        "an object listing must not carry a media identity"
    );
    assert!(listing_json["package"]["content_identity_base64"].is_string());

    let (_, listed) =
        post_library(app.clone(), &buyer_token, "list_runtime_custody", json!({})).await;
    let summary = listed["data"]["listings"]
        .as_array()
        .unwrap()
        .iter()
        .find(|entry| entry["mint_id"] == mint_id_hex.as_str())
        .expect("the object listing must be listed");
    assert_eq!(summary["mime_type"], "application/pdf");
    assert_eq!(summary["codecs"], "");

    // Buy: identical flow to media (approval, then the buy transaction).
    for _ in 0..2 {
        let (buy_status, buy_pending) = post_library(
            app.clone(),
            &buyer_token,
            "buy",
            json!({"mint_id": mint_id_hex}),
        )
        .await;
        assert_eq!(buy_status, StatusCode::OK);
        assert_eq!(buy_pending["status"], "error", "{buy_pending}");
        assert_eq!(
            buy_pending["message"],
            crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_PENDING_MESSAGE
        );
        let _ = wallet_provider
            .provider
            .complete_latest_transaction_approval()
            .await;
    }
    let (buy_ok_status, buy_ok) = post_library(
        app.clone(),
        &buyer_token,
        "buy",
        json!({"mint_id": mint_id_hex}),
    )
    .await;
    assert_eq!(buy_ok_status, StatusCode::OK);
    assert_eq!(buy_ok["status"], "ok", "{buy_ok}");
    assert_eq!(buy_ok["data"]["availability"]["status"], "buyer_owned");
    // A bought copy is filed exactly like a minted one: the buyer gets their own
    // `.ddrm` on the shelf its kind belongs to, describing the same asset. This
    // is what makes "owned" one thing rather than two.
    let buyer_root = crate::auth::principal_localhost_root(&buyer.principal_id);
    let (buyer_documents_status, buyer_documents) = post_library(
        app.clone(),
        &buyer_token,
        "list",
        json!({ "uri": format!("{buyer_root}/Documents") }),
    )
    .await;
    assert_eq!(buyer_documents_status, StatusCode::OK);
    let buyer_capsule = buyer_documents["data"]["objects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|object| {
            object["name"]
                .as_str()
                .is_some_and(|name| name.ends_with(".ddrm"))
        })
        .unwrap_or_else(|| panic!("a bought copy must be filed as a capsule: {buyer_documents}"));
    assert_eq!(
        buyer_capsule["metadata"]["protected_content"]["mint_id"], mint_id_hex,
        "{buyer_capsule}"
    );
    assert_eq!(
        buyer_capsule["metadata"]["protected_content"]["asset_mime"], "application/pdf",
        "{buyer_capsule}"
    );
    assert_eq!(
        buyer_capsule["metadata"]["protected_content"]["acquisition"], "bought",
        "{buyer_capsule}"
    );

    // Owning a copy keeps its material here: the encrypted content and the
    // metadata document are pinned locally, so reads come off this machine
    // rather than going back to custody for every chunk. Pinned, not merely
    // fetched -- an unpinned block is collectable, and reads would drift back
    // onto the network without anything saying so.
    let pinned = ipfs.pinned();
    assert!(
        pinned.contains(&TEST_CIDV1.to_string()),
        "an owned copy must keep its material locally: {pinned:?}"
    );

    // Kind <-> viewer: the media player must not be able to open an object.
    let (_, player_open) = post_library(
        app.clone(),
        &player_token,
        "open_viewer",
        json!({"mint_id": mint_id_hex}),
    )
    .await;
    assert_eq!(player_open["status"], "error", "{player_open}");
    assert_eq!(
        player_open["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_OPEN_DENIED_MESSAGE
    );

    let (open_status, open_payload) = post_library(
        app.clone(),
        &reader_token,
        "open_viewer",
        json!({"mint_id": mint_id_hex}),
    )
    .await;
    assert_eq!(open_status, StatusCode::OK);
    assert_eq!(open_payload["status"], "ok", "{open_payload}");
    let open_keys = open_payload["data"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        open_keys,
        std::collections::BTreeSet::from([
            "chunk_count",
            "chunk_plaintext_bytes",
            "content_kind",
            "content_type",
            "expires_at",
            "mint_id",
            "plaintext_bytes",
            "schema",
            "viewer_session_handle",
        ])
    );
    assert_eq!(
        open_payload["data"]["content_kind"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_VIEWER_CONTENT_KIND_OBJECT
    );
    assert_eq!(open_payload["data"]["content_type"], "application/pdf");
    assert_eq!(
        open_payload["data"]["plaintext_bytes"].as_u64(),
        Some(clear_object.len() as u64)
    );
    assert_eq!(open_payload["data"]["chunk_count"].as_u64(), Some(2));
    assert_eq!(
        open_payload["data"]["chunk_plaintext_bytes"].as_u64(),
        Some(1_048_576),
        "the reader needs the plaintext chunk size to size its buffer"
    );
    let viewer_handle = open_payload["data"]["viewer_session_handle"]
        .as_str()
        .unwrap()
        .to_string();

    // A replayed open returns the identical object response, not a media one.
    let (_, open_replay) = post_library(
        app.clone(),
        &reader_token,
        "open_viewer",
        json!({"mint_id": mint_id_hex}),
    )
    .await;
    assert_eq!(open_replay, open_payload);

    // The open staged the verified object, so every chunk read seeks into it
    // rather than fetching and re-hashing the whole file again. Without this
    // the cleanup assertion at the end of the test would pass on a file that
    // was never written.
    let staged_during_session =
        runtime_custody_viewer_record_path_for_test(dir.path(), &buyer.principal_id, mint_id)
            .with_extension("framed");
    assert!(
        staged_during_session.exists(),
        "an open object session must stage its verified object at {staged_during_session:?}"
    );

    // Media's selector on an object session is refused, not ignored.
    let (_, wrong_selector) = post_library(
        app.clone(),
        &reader_token,
        "read_viewer",
        json!({
            "mint_id": mint_id_hex,
            "viewer_session_handle": viewer_handle,
            "segment_index": 0,
        }),
    )
    .await;
    assert_eq!(wrong_selector["status"], "error", "{wrong_selector}");
    // An object read must name its chunk; there is no init-part default.
    let (_, missing_selector) = post_library(
        app.clone(),
        &reader_token,
        "read_viewer",
        json!({"mint_id": mint_id_hex, "viewer_session_handle": viewer_handle}),
    )
    .await;
    assert_eq!(missing_selector["status"], "error", "{missing_selector}");
    // Walk every chunk in order and reassemble, and verify out-of-order and
    // past-end chunk requests are refused once the session cursor advances.
    let mut reassembled: Vec<u8> = Vec::with_capacity(clear_object.len());
    for chunk_index in 0..2u32 {
        let (chunk_status, chunk_payload) = post_library(
            app.clone(),
            &reader_token,
            "read_viewer",
            json!({
                "mint_id": mint_id_hex,
                "viewer_session_handle": viewer_handle,
                "chunk_index": chunk_index,
            }),
        )
        .await;
        assert_eq!(chunk_status, StatusCode::OK);
        assert_eq!(chunk_payload["status"], "ok", "{chunk_payload}");
        assert_eq!(
            chunk_payload["data"]["content_kind"],
            crate::protected_content_runtime::RUNTIME_CUSTODY_VIEWER_CONTENT_KIND_OBJECT
        );
        assert_eq!(
            chunk_payload["data"]["chunk_index"].as_u64(),
            Some(u64::from(chunk_index))
        );
        let plaintext = base64::engine::general_purpose::STANDARD
            .decode(chunk_payload["data"]["data"].as_str().unwrap())
            .unwrap();
        assert_eq!(
            plaintext.len(),
            if chunk_index == 0 { 1_048_576 } else { 4096 },
            "chunk {chunk_index} must carry its own plaintext length"
        );
        reassembled.extend_from_slice(&plaintext);
        if chunk_index == 0 {
            // Replay of an earlier chunk after advancing the cursor is refused.
            let (_, out_of_order) = post_library(
                app.clone(),
                &reader_token,
                "read_viewer",
                json!({
                    "mint_id": mint_id_hex,
                    "viewer_session_handle": viewer_handle,
                    "chunk_index": 0,
                }),
            )
            .await;
            assert_eq!(out_of_order["status"], "error", "{out_of_order}");
        }
    }
    assert_eq!(
        reassembled, clear_object,
        "the reader must recover the exact clear object bytes"
    );

    // Every chunk has been released: replaying the last one is refused, so a
    // session cannot be milked for repeat decryptions of the same chunk.
    let (_, replayed_chunk) = post_library(
        app.clone(),
        &reader_token,
        "read_viewer",
        json!({
            "mint_id": mint_id_hex,
            "viewer_session_handle": viewer_handle,
            "chunk_index": 1,
        }),
    )
    .await;
    assert_eq!(replayed_chunk["status"], "error", "{replayed_chunk}");
    // ...and so is the one-past-the-end chunk, which the in-order counter
    // alone would admit on an exhausted session (`next` now equals the chunk
    // count): only the chunk-count ceiling refuses it.
    let (_, past_the_end_chunk) = post_library(
        app.clone(),
        &reader_token,
        "read_viewer",
        json!({
            "mint_id": mint_id_hex,
            "viewer_session_handle": viewer_handle,
            "chunk_index": 2,
        }),
    )
    .await;
    assert_eq!(
        past_the_end_chunk["status"], "error",
        "{past_the_end_chunk}"
    );

    let (close_status, close_payload) = post_library(
        app.clone(),
        &reader_token,
        "close_viewer",
        json!({"mint_id": mint_id_hex, "viewer_session_handle": viewer_handle}),
    )
    .await;
    assert_eq!(close_status, StatusCode::OK);
    assert_eq!(close_payload["status"], "ok", "{close_payload}");
    let viewer_record: serde_json::Value = serde_json::from_slice(
        &std::fs::read(runtime_custody_viewer_record_path_for_test(
            dir.path(),
            &buyer.principal_id,
            mint_id,
        ))
        .unwrap(),
    )
    .unwrap();
    assert_eq!(viewer_record["lifecycle_status"], "closed");
    assert_eq!(std::fs::read(&listing_path).unwrap(), listing_before_buy);

    // The object this session staged is gone with it. Staged ciphertext is
    // already published and secret from nobody, but it is session state, and
    // session state that outlives its session is a leak whatever it contains.
    let staged =
        runtime_custody_viewer_record_path_for_test(dir.path(), &buyer.principal_id, mint_id)
            .with_extension("framed");
    assert!(
        !staged.exists(),
        "a closed session must leave no staged object at {staged:?}"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn test_runtime_custody_two_runtime_portable_listing_gateway_journey() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let shared_content = std::sync::Arc::new(std::sync::Mutex::new(BTreeMap::new()));
    let runtime_a = tempfile::tempdir().unwrap();
    enable_protected_content(runtime_a.path());
    crate::protected_content_runtime::tests::write_device_key(runtime_a.path(), 0x5a);
    let content_a = TwoRuntimeContentProvider::new(0x5a, shared_content.clone());
    let (state_a, wallet_a) = wallet_chain_test_state_with_observer(runtime_a.path()).await;
    let registry_a = state_a.provider_registry.as_ref().unwrap().clone();
    registry_a
        .register_sub_provider("content", content_a.clone())
        .await
        .unwrap();
    registry_a
        .register_sub_provider(
            "object",
            std::sync::Arc::new(crate::library::ObjectProvider::new(
                runtime_a.path().to_path_buf(),
                std::sync::Arc::downgrade(&registry_a),
            )),
        )
        .await
        .unwrap();
    let process_fixture = crate::protected_content_runtime::tests::register_runtime_custody_process_providers_for_test_registry(
        runtime_a.path(),
        &registry_a,
    )
    .await;
    crate::protected_content_runtime::tests::register_runtime_custody_mock_media_provider_for_test_registry(
        runtime_a.path(),
        &registry_a,
    )
    .await;
    let creator = passkey_authority_with_profile_role_credential(
        runtime_a.path(),
        "two-runtime-creator",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-two-runtime-creator",
    );
    let creator_token = app_token_for_authority(runtime_a.path(), LIBRARY_CAPSULE_ID, &creator);
    let creator_account = wallet_a
        .provider
        .seed_managed_evm_account_for_principal_with_index(&creator.principal_id, 1)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_a.provider,
        &creator.principal_id,
        "eip155:8453",
        &creator_account,
        10,
    )
    .await;
    let app_a = gateway_router(state_a);
    let creator_uri = format!(
        "{}/Documents/two-runtime-proof.mp4",
        crate::auth::principal_localhost_root(&creator.principal_id)
    );
    write_library_bytes(&app_a, &creator_token, &creator_uri, b"media").await;
    let publish_body = json!({
        "uri": creator_uri,
        "protection": {
            "mode": "runtime_custody",
            // Every mint names the channel it publishes into.
            "channel": "0x0000000000000000000000000000000000000022",
            "copies": "0x1",
            // The amount a creator types; the host scales it into the
            // token's base units, which is what the listing then reports.
            "price": MOCK_PROTECTED_CONTENT_LISTING_AMOUNT,
        },
    });
    let (_, publish_pending) = post_library(
        app_a.clone(),
        &creator_token,
        "publish",
        publish_body.clone(),
    )
    .await;
    assert_eq!(
        publish_pending["message"],
        "Runtime custody creator mint is pending exact Wallet or Chain settlement"
    );
    let creator_approval_id = wallet_a
        .provider
        .latest_transaction_approval_request_id()
        .await
        .unwrap();
    let _ = wallet_a
        .provider
        .complete_latest_transaction_approval()
        .await;
    let creator_transaction = wallet_a
        .provider
        .latest_transaction_signed_transaction()
        .await
        .unwrap();
    reset_mock_chain_broadcast_count(&creator_transaction);
    let (_, published) = post_library(
        app_a.clone(),
        &creator_token,
        "publish",
        publish_body.clone(),
    )
    .await;
    assert_eq!(published["status"], "ok", "{published}");
    let mint_id_hex = published["data"]["content_security"]["mint_id"]
        .as_str()
        .unwrap()
        .to_string();
    let mint_id = elastos_protected_content_contracts::Digest32::new(
        hex::decode(&mint_id_hex).unwrap().try_into().unwrap(),
    );
    let listing_uri = published["data"]["listing_uri"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(listing_uri, format!("elastos://{TWO_RUNTIME_LISTING_CID}"));
    let listing_a =
        crate::protected_content_runtime::load_runtime_custody_listing(runtime_a.path(), mint_id)
            .unwrap()
            .unwrap();
    let package_digest_a = match &listing_a.origin {
        crate::protected_content_runtime::RuntimeCustodyListingOrigin::LocalCreator {
            package_sha256,
            ..
        } => package_sha256.clone(),
        _ => panic!("creator listing must retain local origin"),
    };
    let (_, publish_replay) =
        post_library(app_a.clone(), &creator_token, "publish", publish_body).await;
    assert_eq!(publish_replay["data"]["listing_uri"], listing_uri);
    assert_eq!(mock_chain_broadcast_count(&creator_transaction), 1);
    assert_eq!(
        wallet_a
            .provider
            .latest_transaction_approval_request_id()
            .await
            .as_deref(),
        Some(creator_approval_id.as_str())
    );
    let publish_requests = content_a
        .requests()
        .into_iter()
        .filter(|request| request["op"] == "publish")
        .collect::<Vec<_>>();
    assert_eq!(publish_requests.len(), 4);
    assert_eq!(publish_requests[2], publish_requests[3]);
    assert_eq!(
        publish_requests[2]["object_kind"],
        "protected-content-listing"
    );
    assert_eq!(
        publish_requests[2]["object_did"],
        listing_a.package.content_id
    );
    assert_eq!(
        publish_requests[2]["publisher_did"],
        listing_a.package.publisher_profile_did
    );
    assert_eq!(
        publish_requests[2]["availability_requirements"],
        json!({"min_replicas": 3, "require_live_multi_peer_proof": true})
    );
    assert_eq!(publish_requests[2]["links"].as_array().unwrap().len(), 2);

    let runtime_b = tempfile::tempdir().unwrap();
    enable_protected_content(runtime_b.path());
    crate::protected_content_runtime::tests::write_device_key(runtime_b.path(), 0x5b);
    let content_b = TwoRuntimeContentProvider::new(0x5b, shared_content);
    assert_ne!(content_a.signer_did(), content_b.signer_did());
    let (state_b, wallet_b) = wallet_chain_test_state_with_observer(runtime_b.path()).await;
    let registry_b = state_b.provider_registry.as_ref().unwrap().clone();
    registry_b
        .register_sub_provider("content", content_b.clone())
        .await
        .unwrap();
    registry_b
        .register_sub_provider(
            "object",
            std::sync::Arc::new(crate::library::ObjectProvider::new(
                runtime_b.path().to_path_buf(),
                std::sync::Arc::downgrade(&registry_b),
            )),
        )
        .await
        .unwrap();
    crate::protected_content_runtime::tests::attach_runtime_custody_process_providers_for_buyer_runtime(
        &process_fixture,
        runtime_b.path(),
        &registry_b,
    )
    .await;
    let buyer = passkey_authority_with_profile_role_credential(
        runtime_b.path(),
        "two-runtime-buyer",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-two-runtime-buyer",
    );
    assert_ne!(creator.principal_id, buyer.principal_id);
    let buyer_token = app_token_for_authority(runtime_b.path(), LIBRARY_CAPSULE_ID, &buyer);
    let buyer_account = wallet_b
        .provider
        .seed_managed_evm_account_for_principal_with_index(&buyer.principal_id, 2)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_b.provider,
        &buyer.principal_id,
        "eip155:8453",
        &buyer_account,
        10,
    )
    .await;
    let app_b = gateway_router(state_b);
    let (_, imported) = post_library(
        app_b.clone(),
        &buyer_token,
        "import_runtime_custody",
        json!({"listing_uri": listing_uri}),
    )
    .await;
    assert_eq!(imported["status"], "ok", "{imported}");
    assert_eq!(imported["data"]["listing_uri"], listing_uri);
    let listing_b =
        crate::protected_content_runtime::load_runtime_custody_listing(runtime_b.path(), mint_id)
            .unwrap()
            .unwrap();
    let package_digest_b = match &listing_b.origin {
        crate::protected_content_runtime::RuntimeCustodyListingOrigin::Imported {
            package_sha256,
            ..
        } => package_sha256.clone(),
        _ => panic!("buyer listing must retain imported origin"),
    };
    assert_eq!(listing_a.package, listing_b.package);
    assert_eq!(package_digest_a, package_digest_b);
    assert!(!runtime_b
        .path()
        .join("protected-content/runtime-mint")
        .exists());

    let prebuy_requests = content_b.requests().len();
    let prebuy_player = projection_launch_token_for_authority_context(
        runtime_b.path(),
        ELACITY_PLAYER_CAPSULE_ID_FOR_TEST,
        &buyer,
    );
    let (_, denied_open) = post_library(
        app_b.clone(),
        &prebuy_player,
        "open_viewer",
        json!({"mint_id": mint_id_hex}),
    )
    .await;
    assert_eq!(denied_open["status"], "error", "{denied_open}");
    assert_eq!(content_b.requests().len(), prebuy_requests);
    let viewer_record_path =
        runtime_custody_viewer_record_path_for_test(runtime_b.path(), &buyer.principal_id, mint_id);
    assert!(!viewer_record_path.exists());
    crate::protected_content_runtime::tests::assert_no_unresolved_runtime_custody_release_for_test(
        runtime_b.path(),
    );

    let (_, listed_before) = post_library(
        app_b.clone(),
        &buyer_token,
        "list_runtime_custody",
        json!({}),
    )
    .await;
    assert_eq!(
        listed_before["data"]["listings"][0]["access_state"],
        "available"
    );
    let (_, buy_pending) = post_library(
        app_b.clone(),
        &buyer_token,
        "buy",
        json!({"mint_id": mint_id_hex}),
    )
    .await;
    assert_eq!(
        buy_pending["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_PENDING_MESSAGE
    );
    let buyer_approval_id = wallet_b
        .provider
        .latest_transaction_approval_request_id()
        .await
        .unwrap();
    let _ = wallet_b
        .provider
        .complete_latest_transaction_approval()
        .await;
    let buyer_transaction = wallet_b
        .provider
        .latest_transaction_signed_transaction()
        .await
        .unwrap();
    reset_mock_chain_broadcast_count(&buyer_transaction);
    let (_, bought) = post_library(
        app_b.clone(),
        &buyer_token,
        "buy",
        json!({"mint_id": mint_id_hex}),
    )
    .await;
    assert_eq!(bought["status"], "ok", "{bought}");
    let (_, buy_replay) = post_library(
        app_b.clone(),
        &buyer_token,
        "buy",
        json!({"mint_id": mint_id_hex}),
    )
    .await;
    assert_eq!(buy_replay, bought);
    assert_eq!(mock_chain_broadcast_count(&buyer_transaction), 1);
    assert_eq!(
        wallet_b
            .provider
            .latest_transaction_approval_request_id()
            .await
            .as_deref(),
        Some(buyer_approval_id.as_str())
    );
    let (_, listed_after) = post_library(
        app_b.clone(),
        &buyer_token,
        "list_runtime_custody",
        json!({}),
    )
    .await;
    assert_eq!(
        listed_after["data"]["listings"][0]["access_state"],
        "purchased"
    );

    let player_token = projection_launch_token_for_authority_context(
        runtime_b.path(),
        ELACITY_PLAYER_CAPSULE_ID_FOR_TEST,
        &buyer,
    );
    let (_, opened) = post_library(
        app_b.clone(),
        &player_token,
        "open_viewer",
        json!({"mint_id": mint_id_hex}),
    )
    .await;
    assert_eq!(opened["status"], "ok", "{opened}");
    let viewer_handle = opened["data"]["viewer_session_handle"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, open_replay) = post_library(
        app_b.clone(),
        &player_token,
        "open_viewer",
        json!({"mint_id": mint_id_hex}),
    )
    .await;
    assert_eq!(open_replay, opened);
    assert_runtime_custody_dash_media_reads(
        &app_b,
        &player_token,
        &mint_id_hex,
        &viewer_handle,
        json!({}),
    )
    .await;
    let (_, closed) = post_library(
        app_b,
        &player_token,
        "close_viewer",
        json!({"mint_id": mint_id_hex, "viewer_session_handle": viewer_handle}),
    )
    .await;
    assert_eq!(closed["status"], "ok", "{closed}");
    let viewer: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&viewer_record_path).unwrap()).unwrap();
    assert_eq!(viewer["lifecycle_status"], "closed");
    let purchase = crate::protected_content_runtime::load_runtime_custody_purchase(
        runtime_b.path(),
        &buyer.principal_id,
        mint_id,
    )
    .unwrap()
    .unwrap();
    assert_eq!(purchase.listing_sha256, listing_b.portable_package_digest());
    assert!(matches!(
        purchase.progress,
        crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Complete { .. }
    ));
    crate::protected_content_runtime::tests::assert_no_unresolved_runtime_custody_release_for_test(
        runtime_b.path(),
    );
    assert!(!runtime_b
        .path()
        .join("protected-content/runtime-mint")
        .exists());
}

// --- Read after a buy: adoption from the shared document (D10) -------------

/// What the creator Home left behind for a buyer: the shared content plane
/// (IPFS, as both Homes see it), the custody process fixture both Homes use,
/// and the package the creator recorded -- which the buyer never receives.
struct TwoRuntimeMarketAsset {
    _runtime_a: tempfile::TempDir,
    registry_a: std::sync::Arc<ProviderRegistry>,
    shared_content: TwoRuntimeContentStore,
    process_fixture: crate::protected_content_runtime::tests::RuntimeCustodyProcessProviderFixture,
    package: crate::protected_content_runtime::RuntimePortableListingPackage,
}

/// The creator half of `test_runtime_custody_two_runtime_portable_listing_gateway_journey`:
/// Runtime A mints and publishes. Nothing is shared with a buyer but the
/// content plane and the chain.
async fn publish_two_runtime_market_asset() -> TwoRuntimeMarketAsset {
    publish_two_runtime_market_file("market-asset-proof.mp4", b"media").await
}

async fn publish_two_runtime_market_file(name: &str, bytes: &[u8]) -> TwoRuntimeMarketAsset {
    let shared_content = std::sync::Arc::new(std::sync::Mutex::new(BTreeMap::new()));
    let runtime_a = tempfile::tempdir().unwrap();
    enable_protected_content(runtime_a.path());
    crate::protected_content_runtime::tests::write_device_key(runtime_a.path(), 0x5a);
    let content_a = TwoRuntimeContentProvider::new(0x5a, shared_content.clone());
    let (state_a, wallet_a) = wallet_chain_test_state_with_observer(runtime_a.path()).await;
    let registry_a = state_a.provider_registry.as_ref().unwrap().clone();
    registry_a
        .register_sub_provider("content", content_a)
        .await
        .unwrap();
    registry_a
        .register_sub_provider(
            "object",
            std::sync::Arc::new(crate::library::ObjectProvider::new(
                runtime_a.path().to_path_buf(),
                std::sync::Arc::downgrade(&registry_a),
            )),
        )
        .await
        .unwrap();
    let process_fixture = crate::protected_content_runtime::tests::register_runtime_custody_process_providers_for_test_registry(
        runtime_a.path(),
        &registry_a,
    )
    .await;
    crate::protected_content_runtime::tests::register_runtime_custody_mock_media_provider_for_test_registry(
        runtime_a.path(),
        &registry_a,
    )
    .await;
    let creator = passkey_authority_with_profile_role_credential(
        runtime_a.path(),
        "market-asset-creator",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-market-asset-creator",
    );
    let creator_token = app_token_for_authority(runtime_a.path(), LIBRARY_CAPSULE_ID, &creator);
    let creator_account = wallet_a
        .provider
        .seed_managed_evm_account_for_principal_with_index(&creator.principal_id, 1)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_a.provider,
        &creator.principal_id,
        "eip155:8453",
        &creator_account,
        10,
    )
    .await;
    let app_a = gateway_router(state_a);
    let creator_uri = format!(
        "{}/Documents/{name}",
        crate::auth::principal_localhost_root(&creator.principal_id)
    );
    write_library_bytes(&app_a, &creator_token, &creator_uri, bytes).await;
    let publish_body = json!({
        "uri": creator_uri,
        "protection": {
            "mode": "runtime_custody",
            "channel": "0x0000000000000000000000000000000000000022",
            "copies": "0x1",
            "price": MOCK_PROTECTED_CONTENT_LISTING_AMOUNT,
        },
    });
    let (_, pending) = post_library(
        app_a.clone(),
        &creator_token,
        "publish",
        publish_body.clone(),
    )
    .await;
    assert_eq!(
        pending["message"],
        "Runtime custody creator mint is pending exact Wallet or Chain settlement"
    );
    let _ = wallet_a
        .provider
        .complete_latest_transaction_approval()
        .await;
    let (_, published) = post_library(app_a, &creator_token, "publish", publish_body).await;
    assert_eq!(published["status"], "ok", "{published}");
    let mint_id = elastos_protected_content_contracts::Digest32::new(
        hex::decode(
            published["data"]["content_security"]["mint_id"]
                .as_str()
                .unwrap(),
        )
        .unwrap()
        .try_into()
        .unwrap(),
    );
    let package =
        crate::protected_content_runtime::load_runtime_custody_listing(runtime_a.path(), mint_id)
            .unwrap()
            .unwrap()
            .package;
    TwoRuntimeMarketAsset {
        _runtime_a: runtime_a,
        registry_a,
        shared_content,
        process_fixture,
        package,
    }
}

/// The market as a buyer's chain states it for this one item: the item's
/// operative and token URI, and the KID bound to it. Everything else --
/// the offer, the Wallet effects, access -- is the shared mock's.
struct AdoptionMarketChain {
    ledger: String,
    token_id: String,
    operative: String,
    token_uri: String,
    kid: String,
    /// Every transaction receipt reads as mined and reverted (`status` 0x0).
    revert_receipts: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The chain cannot state the KID's binding.
    kid_binding_unavailable: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

#[async_trait::async_trait]
impl Provider for AdoptionMarketChain {
    async fn handle(&self, _request: ResourceRequest) -> Result<ResourceResponse, ProviderError> {
        Err(ProviderError::Provider("raw requests only".into()))
    }

    fn schemes(&self) -> Vec<&'static str> {
        vec!["elastos"]
    }

    fn name(&self) -> &'static str {
        "adoption-market-chain"
    }

    async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
        let network = request.get("network").cloned().unwrap_or(Value::Null);
        match request.get("op").and_then(Value::as_str) {
            Some("resolve_protected_content_item")
                if request["ledger"] == self.ledger.as_str()
                    && request["token_id"] == self.token_id.as_str() =>
            {
                Ok(json!({
                    "status": "ok",
                    "data": {
                        "schema": "elastos.chain.protected-content-item/v1",
                        "network": network,
                        "chain_id": 8453,
                        "ledger": self.ledger,
                        "token_id": self.token_id,
                        "operative": self.operative,
                        "token_uri": self.token_uri,
                        "finalized_block_number": 44,
                    }
                }))
            }
            // The listing object's offers read. The offers themselves are the
            // shared mock's business (`buy_offer` reads them through the
            // purchase plan); the object only needs an answer for the item.
            Some("resolve_protected_content_item_offers")
                if request["ledger"] == self.ledger.as_str()
                    && request["token_id"] == self.token_id.as_str() =>
            {
                Ok(json!({
                    "status": "ok",
                    "data": {
                        "schema": "elastos.chain.protected-content-item-offers/v1",
                        "network": network,
                        "chain_id": 8453,
                        "ledger": self.ledger,
                        "token_id": self.token_id,
                        "operative": self.operative,
                        "finalized_block_number": 44,
                        "truncated": false,
                        "offers": [],
                    }
                }))
            }
            Some("resolve_protected_content_kid_binding")
                if self
                    .kid_binding_unavailable
                    .load(std::sync::atomic::Ordering::SeqCst) =>
            {
                Ok(json!({
                    "status": "error",
                    "code": "upstream_rpc_error",
                    "message": "mock kid binding is unavailable"
                }))
            }
            Some("resolve_protected_content_kid_binding")
                if request["content_access_id"] == self.kid.as_str() =>
            {
                Ok(json!({
                    "status": "ok",
                    "data": {
                        "schema": "elastos.chain.protected-content-kid-binding/v1",
                        "network": network,
                        "chain_id": 8453,
                        "content_access_id": self.kid,
                        "ledger": self.ledger,
                        "token_id": self.token_id,
                        "finalized_block_number": 44,
                    }
                }))
            }
            Some("receipt")
                if self
                    .revert_receipts
                    .load(std::sync::atomic::Ordering::SeqCst) =>
            {
                let mut answer = MockChainProvider.send_raw(request).await?;
                if let Some(receipt) = answer.pointer_mut("/data/receipt") {
                    if receipt.is_object() {
                        receipt["status"] = json!("0x0");
                    }
                }
                Ok(answer)
            }
            _ => MockChainProvider.send_raw(request).await,
        }
    }
}

/// The buyer's content plane. Its `ensure` writes a receipt bound to the
/// publisher the request names, and `status` answers that latest receipt,
/// exactly as `ContentProvider::ensure` does (`effective_publisher_did`,
/// `write_receipt`). The shared two-Runtime mock always answers with the
/// publisher the object was first published under.
struct PublisherBindingContentProvider {
    inner: std::sync::Arc<TwoRuntimeContentProvider>,
    /// Match the real backend's held-folder/missing-path protocol in Add tests.
    typed_missing_paths: bool,
    /// `cid` -> the publisher its latest `ensure` named.
    ensured: std::sync::Mutex<BTreeMap<String, String>>,
}

#[async_trait::async_trait]
impl Provider for PublisherBindingContentProvider {
    async fn handle(&self, request: ResourceRequest) -> Result<ResourceResponse, ProviderError> {
        self.inner.handle(request).await
    }

    fn schemes(&self) -> Vec<&'static str> {
        vec!["content"]
    }

    fn name(&self) -> &'static str {
        "publisher-binding-content-provider"
    }

    async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
        if self.typed_missing_paths && request["op"] == "fetch" {
            let cid = required_test_str(request, "cid")?;
            let path = required_test_str(request, "path")?;
            if self
                .inner
                .objects
                .lock()
                .unwrap()
                .get(cid)
                .is_some_and(|files| !files.contains_key(path))
            {
                return Ok(json!({"status":"error","code":"not_found","message":"not_found"}));
            }
        }
        let mut answer = self.inner.send_raw(request).await?;
        let op = request.get("op").and_then(Value::as_str);
        let cid = request
            .get("cid")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string();
        if op == Some("ensure") {
            if let Some(publisher_did) = request.get("publisher_did").and_then(Value::as_str) {
                self.ensured
                    .lock()
                    .unwrap()
                    .insert(cid.clone(), publisher_did.to_string());
            }
        }
        let bound = self.ensured.lock().unwrap().get(&cid).cloned();
        if let (Some("ensure" | "status"), Some(publisher_did)) = (op, bound) {
            let mut receipt: crate::content::SignedAvailabilityReceipt =
                serde_json::from_value(answer["data"]["receipt"].clone())
                    .map_err(|error| ProviderError::Provider(error.to_string()))?;
            receipt.payload.publisher_did = publisher_did;
            let payload_bytes =
                serde_json::to_string(&serde_json::to_value(&receipt.payload).unwrap()).unwrap();
            let (signature, signer_did) = crate::crypto::domain_separated_sign(
                &self.inner.signing_key,
                "elastos.content.availability.receipt.v1",
                payload_bytes.as_bytes(),
            );
            receipt.signature = signature;
            receipt.signer_did = signer_did;
            answer["data"]["receipt"] = serde_json::to_value(receipt).unwrap();
        }
        Ok(answer)
    }
}

/// A buyer Home that has never seen the creator's listing: its own data dir,
/// device key and Wallet; the shared content plane; the market chain above.
struct AdoptionBuyer {
    runtime: tempfile::TempDir,
    registry: std::sync::Arc<ProviderRegistry>,
    app: axum::Router,
    content: std::sync::Arc<TwoRuntimeContentProvider>,
    wallet: std::sync::Arc<RecordingWalletProvider>,
    buyer: TestPasskeyAuthority,
    market_token: String,
    library_token: String,
    revert_receipts: std::sync::Arc<std::sync::atomic::AtomicBool>,
    kid_binding_unavailable: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// The buyer's own custody pool, when it has one: three more nodes that
    /// trust only this Home's Runtime, as every Home's own pool does.
    _own_pool:
        Option<crate::protected_content_runtime::tests::RuntimeCustodyProcessProviderFixture>,
}

/// The two-Runtime tests' buyer Home: it shares the creator's custody pool,
/// whose nodes also trust this Home's Runtime.
async fn adoption_buyer(asset: &TwoRuntimeMarketAsset) -> AdoptionBuyer {
    adoption_buyer_on(asset, BuyerPool::SharedWith(&asset.process_fixture)).await
}

/// Whose custody pool a test buyer Home runs.
enum BuyerPool<'a> {
    /// An independent reader that does not run or share a custody composition.
    None,
    /// This pool's, whose nodes also trust the buyer's Runtime.
    SharedWith(&'a crate::protected_content_runtime::tests::RuntimeCustodyProcessProviderFixture),
    /// Its own: three more nodes that trust only the buyer's Runtime.
    Own,
}

/// A buyer Home with its own custody pool, as every real Home has: the
/// creator's item is held by a pool this Home neither belongs to nor can
/// reach.
async fn adoption_buyer_with_own_pool(asset: &TwoRuntimeMarketAsset) -> AdoptionBuyer {
    adoption_buyer_on(asset, BuyerPool::Own).await
}

async fn adoption_buyer_on(asset: &TwoRuntimeMarketAsset, pool: BuyerPool<'_>) -> AdoptionBuyer {
    let runtime = tempfile::tempdir().unwrap();
    enable_protected_content(runtime.path());
    crate::protected_content_runtime::tests::write_device_key(runtime.path(), 0x5b);
    seed_test_browser_capsules(runtime.path());
    let content = TwoRuntimeContentProvider::new(0x5b, asset.shared_content.clone());
    let wallet = std::sync::Arc::new(RecordingWalletProvider::new(MockWalletProvider::default()));
    let registry = std::sync::Arc::new(ProviderRegistry::new());
    let revert_receipts = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let kid_binding_unavailable = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    registry
        .register_sub_provider("wallet", wallet.clone())
        .await
        .unwrap();
    registry
        .register_sub_provider(
            "chain",
            std::sync::Arc::new(AdoptionMarketChain {
                revert_receipts: revert_receipts.clone(),
                kid_binding_unavailable: kid_binding_unavailable.clone(),
                ledger: asset.package.ledger.clone(),
                token_id: asset.package.token_id.clone(),
                operative: asset.package.operative.clone(),
                token_uri: format!(
                    "ipfs://{}/0000000000000000000000000000000000000000000000000000000000000001.json",
                    asset.package.metadata_cid
                ),
                kid: asset.package.content_access_id.clone(),
            }),
        )
        .await
        .unwrap();
    registry
        .register_sub_provider(
            "content",
            std::sync::Arc::new(PublisherBindingContentProvider {
                inner: content.clone(),
                typed_missing_paths: matches!(&pool, BuyerPool::None),
                ensured: std::sync::Mutex::new(BTreeMap::new()),
            }),
        )
        .await
        .unwrap();
    registry
        .register_sub_provider(
            "object",
            std::sync::Arc::new(crate::library::ObjectProvider::new(
                runtime.path().to_path_buf(),
                std::sync::Arc::downgrade(&registry),
            )),
        )
        .await
        .unwrap();
    let own_pool = match pool {
        BuyerPool::None => { enable_protected_content(runtime.path()); None },
        BuyerPool::Own => Some(
            crate::protected_content_runtime::tests::register_runtime_custody_process_providers_for_test_registry(
                runtime.path(),
                &registry,
            )
            .await,
        ),
        BuyerPool::SharedWith(fixture) => {
            crate::protected_content_runtime::tests::attach_runtime_custody_process_providers_for_buyer_runtime(
                fixture,
                runtime.path(),
                &registry,
            )
            .await;
            None
        }
    };
    let buyer = passkey_authority_with_profile_role_credential(
        runtime.path(),
        "market-asset-buyer",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-market-asset-buyer",
    );
    let buyer_account = wallet
        .provider
        .seed_managed_evm_account_for_principal_with_index(&buyer.principal_id, 2)
        .await;
    set_mock_wallet_transaction_default(
        &wallet.provider,
        &buyer.principal_id,
        "eip155:8453",
        &buyer_account,
        10,
    )
    .await;
    let market_token = app_token_for_authority(runtime.path(), MARKETPLACE_CAPSULE_ID, &buyer);
    let library_token = app_token_for_authority(runtime.path(), LIBRARY_CAPSULE_ID, &buyer);
    let state = GatewayState {
        provider_registry: Some(registry.clone()),
        collaboration_chat_product_port: None,
        collaboration_presence_product_port: None,
        carrier_endpoint: None,
        collaboration_discovery_service: None,
        browser_internet: Default::default(),
        walletconnect: Default::default(),
        identity_manager: std::sync::Arc::new(std::sync::OnceLock::new()),
        cache_dir: runtime.path().to_path_buf(),
        data_dir: runtime.path().to_path_buf(),
    };
    AdoptionBuyer {
        app: gateway_router(state),
        runtime,
        registry,
        content,
        wallet,
        buyer,
        market_token,
        library_token,
        revert_receipts,
        kid_binding_unavailable,
        _own_pool: own_pool,
    }
}

/// Exactly what the Marketplace page sends for the creator's own offer.
fn adoption_buy_offer_body(
    package: &crate::protected_content_runtime::RuntimePortableListingPackage,
) -> Value {
    json!({
        "item": {
            "chain_namespace": package.chain_namespace,
            "network": package.network,
            "ledger": package.ledger,
            "token_id": package.token_id,
            "kid": package.content_access_id,
        },
        "asset_uri": format!("elastos://{}", package.metadata_cid),
        "seller": package.seller_address,
        "agreed": {
            "price": package.price,
            "pay_token": package.pay_token,
            "quantity": "0x1",
        },
    })
}

/// Buy the asset on the market and answer the completion. The chain says
/// "no access" until the buy settles, then "access".
async fn complete_adoption_market_purchase(
    buyer: &AdoptionBuyer,
    package: &crate::protected_content_runtime::RuntimePortableListingPackage,
) -> Value {
    complete_adoption_market_purchase_as(buyer, &buyer.market_token, package).await
}

/// [`complete_adoption_market_purchase`] for whichever person on the
/// buyer's Home `market_token` names.
async fn complete_adoption_market_purchase_as(
    buyer: &AdoptionBuyer,
    market_token: &str,
    package: &crate::protected_content_runtime::RuntimePortableListingPackage,
) -> Value {
    set_mock_protected_content_purchase_access_denied();
    let (_, pending) = post_library(
        buyer.app.clone(),
        market_token,
        "buy_offer",
        adoption_buy_offer_body(package),
    )
    .await;
    assert_eq!(
        pending["buy_progress"]["stage"], "purchase_approval",
        "{pending}"
    );
    let _ = buyer
        .wallet
        .provider
        .complete_latest_transaction_approval()
        .await;
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();
    let (_, complete) = post_library(
        buyer.app.clone(),
        market_token,
        "buy_offer",
        adoption_buy_offer_body(package),
    )
    .await;
    assert_eq!(complete["status"], "ok", "{complete}");
    complete["data"].clone()
}

/// Review focus 5 and D10: an asset bought on the market opens through the
/// existing open path, unchanged, fed only by what every marketplace reads.
/// The creator's ElastOS-only `manifest.json` is deleted before the buyer
/// ever looks, so nothing ElastOS-only can be what made it open.
#[tokio::test]
async fn adopted_listing_opens_through_the_existing_viewer_path() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let removed = asset
        .shared_content
        .lock()
        .unwrap()
        .get_mut(&package.metadata_cid)
        .expect("the creator published its metadata folder")
        .remove("manifest.json");
    assert!(
        removed.is_some(),
        "the folder carried a manifest.json to delete"
    );

    let buyer = adoption_buyer(&asset).await;
    let complete = complete_adoption_market_purchase(&buyer, &package).await;
    assert_eq!(
        complete["schema"],
        "elastos.marketplace.buy-offer-complete/v1"
    );
    assert_eq!(complete["adoption"], "adopted", "{complete}");

    // The mint was computed from the rebuilt draft; it is the creator's own.
    let market = crate::protected_content_market::load_completed_runtime_market_purchase_by_key(
        buyer.runtime.path(),
        &buyer.buyer.principal_id,
        &package.chain_namespace,
        &package.ledger,
        &package.token_id,
    )
    .unwrap()
    .expect("the market purchase is complete");
    assert_eq!(
        market.adopted_mint_id.as_deref(),
        Some(package.mint_id.as_str())
    );
    let mint_id = elastos_protected_content_contracts::Digest32::new(
        hex::decode(&package.mint_id).unwrap().try_into().unwrap(),
    );
    let listing = crate::protected_content_runtime::load_runtime_custody_listing(
        buyer.runtime.path(),
        mint_id,
    )
    .unwrap()
    .expect("adoption recorded a listing");
    assert_eq!(
        listing.origin,
        crate::protected_content_runtime::RuntimeCustodyListingOrigin::Asset {
            asset_uri: format!("elastos://{}", package.metadata_cid),
            source_listing: None,
        }
    );
    assert_eq!(listing.package.mint_transaction_hash, None);
    assert_eq!(listing.package.published_at, None);
    assert!(listing
        .package
        .publisher_profile_did
        .starts_with("did:pkh:eip155:8453:0x"));
    assert_eq!(listing.package.content_id, package.content_id);
    assert_eq!(listing.package.content_cid, package.content_cid);
    let purchase = crate::protected_content_runtime::load_runtime_custody_purchase(
        buyer.runtime.path(),
        &buyer.buyer.principal_id,
        mint_id,
    )
    .unwrap()
    .expect("adoption recorded a purchase");
    assert_eq!(
        purchase.acquisition,
        crate::protected_content_runtime::RuntimeCustodyAcquisitionV1::Market
    );
    assert_eq!(purchase.listing_sha256, listing.portable_package_digest());
    assert!(purchase.capsule_uri.is_some(), "the owned .ddrm was filed");

    // The unchanged open path.
    let player_token = projection_launch_token_for_authority_context(
        buyer.runtime.path(),
        ELACITY_PLAYER_CAPSULE_ID_FOR_TEST,
        &buyer.buyer,
    );
    let (_, opened) = post_library(
        buyer.app.clone(),
        &player_token,
        "open_viewer",
        json!({"mint_id": package.mint_id}),
    )
    .await;
    assert_eq!(opened["status"], "ok", "{opened}");
    let viewer_handle = opened["data"]["viewer_session_handle"]
        .as_str()
        .unwrap()
        .to_string();
    assert_runtime_custody_dash_media_reads(
        &buyer.app,
        &player_token,
        &package.mint_id,
        &viewer_handle,
        json!({}),
    )
    .await;
    let (_, closed) = post_library(
        buyer.app.clone(),
        &player_token,
        "close_viewer",
        json!({"mint_id": package.mint_id, "viewer_session_handle": viewer_handle}),
    )
    .await;
    assert_eq!(closed["status"], "ok", "{closed}");

    // Nothing ElastOS-only was ever asked for.
    let manifest_reads = buyer
        .content
        .requests()
        .into_iter()
        .filter(|request| request["path"] == "manifest.json")
        .count();
    assert_eq!(manifest_reads, 0);

    // A second press is the same completed purchase, still adopted, and the
    // item can be downloaded by its item alone.
    let (_, again) = post_library(
        buyer.app.clone(),
        &buyer.market_token,
        "buy_offer",
        adoption_buy_offer_body(&package),
    )
    .await;
    assert_eq!(again["data"], complete);
    let (_, downloaded) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "download_owned_copy",
        json!({"item": adoption_buy_offer_body(&package)["item"]}),
    )
    .await;
    assert_eq!(downloaded["status"], "ok", "{downloaded}");
    assert_eq!(downloaded["data"]["mint_id"], package.mint_id);
    assert_eq!(downloaded["data"]["acquisition"], "market");
    assert_eq!(
        downloaded["data"]["capsule_uri"],
        json!(purchase.capsule_uri)
    );
    crate::protected_content_runtime::tests::assert_no_unresolved_runtime_custody_release_for_test(
        buyer.runtime.path(),
    );
}

#[cfg(unix)]
async fn keep_market_asset_pool(
    asset: &TwoRuntimeMarketAsset,
    buyer: &AdoptionBuyer,
    now: u64,
) -> (
    elastos_protected_content_contracts::SignedPoolDescriptorAnyV1,
    String,
) {
    use elastos_protected_content_contracts::RuntimeOperationIssuerKeyV1;
    let descriptor =
        crate::protected_content_runtime::tests::process_fixture_pool_descriptor_for_test(
            &asset.process_fixture,
            RuntimeOperationIssuerKeyV1::new(
                ed25519_dalek::SigningKey::from_bytes(&[0x5a; 32])
                    .verifying_key()
                    .to_bytes(),
            )
            .unwrap(),
            now,
        );
    let verified = descriptor.verify(now).unwrap();
    let pool_address = crate::custody_pool_descriptor::encode_pool_address(
        &elastos_protected_content_contracts::PoolAddressV2::new(
            *descriptor.pool(),
            verified.members()[0].route().clone(),
        )
        .unwrap(),
    )
    .unwrap();
    let write = crate::custody_consent::lock_custody_writes().await;
    crate::custody_pool_resolver::keep_known_pool_for_test(
        &write,
        buyer.runtime.path(),
        &pool_address,
        &descriptor,
        now,
    )
    .unwrap();
    drop(write);
    (descriptor, pool_address)
}

#[cfg(unix)]
#[tokio::test]
async fn v2_pool_share_adoption_verifies_the_sealed_origin_for_video_and_pdf() {
    use elastos_protected_content_contracts::{
        KeyEnvelopeIdentityV1, PoolMintShareStatementV2, RightsPolicyBodyV1,
        RuntimeOperationIssuerKeyV1, SignedPoolMintShareV2,
    };
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    for (name, bytes) in [
        ("paid.mp4", b"media".as_slice()),
        ("paid.pdf", b"%PDF-1.4\nfixture"),
    ] {
        reset_mock_chain_raw_requests();
        reset_mock_protected_content_chain_mode();
        reset_mock_protected_content_purchase_fixture();
        set_mock_protected_content_purchase_native();
        let asset = publish_two_runtime_market_file(name, bytes).await;
        let package = &asset.package;
        let buyer = adoption_buyer_on(&asset, BuyerPool::None).await;
        let (descriptor, _) = keep_market_asset_pool(&asset, &buyer, crate::auth::now_ts()).await;
        let base64 = base64::engine::general_purpose::STANDARD;
        let envelope = KeyEnvelopeIdentityV1::from_canonical_bytes(
            &base64
                .decode(&package.key_envelope_identity_base64)
                .unwrap(),
        )
        .unwrap();
        let seal = RightsPolicyBodyV1::from_canonical_bytes(
            &base64
                .decode(package.sealed_rights_policy_base64.as_ref().unwrap())
                .unwrap(),
        )
        .unwrap();
        // The sale and KID stay the same. A valid signature for another rights
        // contract cannot authorize adoption of either content type.
        let set_signed_origin = |contract| {
            let minter = ed25519_dalek::SigningKey::from_bytes(&[0x5a; 32]);
            let statement = PoolMintShareStatementV2::new(
                *descriptor.pool(),
                RuntimeOperationIssuerKeyV1::new(minter.verifying_key().to_bytes()).unwrap(),
                envelope.clone(),
                seal.content_access_id(),
                seal.chain_id(),
                contract,
            )
            .unwrap();
            let signature = minter.sign(&statement.canonical_bytes().unwrap());
            let share =
                SignedPoolMintShareV2::new(statement, signature.to_bytes().to_vec()).unwrap();
            let mut folders = asset.shared_content.lock().unwrap();
            let folder = folders.get_mut(&package.metadata_cid).unwrap();
            let mut doc: Value = serde_json::from_slice(&folder["metadata.json"]).unwrap();
            let protection = &mut doc["asset"]["protections"][0];
            assert_eq!(protection["rights_policy_seal_required"], true);
            protection["pool_mint_share_base64"] =
                json!(base64.encode(share.canonical_bytes().unwrap()));
            folder.insert("metadata.json".into(), serde_json::to_vec(&doc).unwrap());
        };
        assert_ne!(*seal.contract_address().as_bytes(), [0xee; 20]);
        set_signed_origin([0xee; 20]);
        let paid = complete_adoption_market_purchase(&buyer, package).await;
        assert_eq!(paid["adoption"], "pending", "{name}: {paid}");
        let saved = || {
            crate::protected_content_market::load_completed_runtime_market_purchase_by_key(
                buyer.runtime.path(),
                &buyer.buyer.principal_id,
                &package.chain_namespace,
                &package.ledger,
                &package.token_id,
            )
            .unwrap()
            .unwrap()
        };
        let before = saved();
        assert!(before.adopted_mint_id.is_none());
        set_signed_origin(*seal.contract_address().as_bytes());
        let (_, copy) = post_library(
            buyer.app.clone(),
            &buyer.library_token,
            "download_owned_copy",
            json!({"item": adoption_buy_offer_body(package)["item"]}),
        )
        .await;
        assert_eq!(copy["status"], "ok", "{name}: {copy}");
        let after = saved();
        assert_eq!(after.progress, before.progress);
        let mint = after.adopted_mint_id.unwrap();
        assert_eq!(copy["data"]["mint_id"], mint);
        assert_eq!(copy["data"]["acquisition"], "market");
        assert_eq!(
            copy["data"]["content_kind"],
            if name.ends_with(".pdf") {
                "object"
            } else {
                "media"
            }
        );
        assert!(copy["data"]["capsule_uri"]
            .as_str()
            .is_some_and(|uri| !uri.is_empty()));
    }
}

/// R39 (T8-I1): a Home that already holds a listing of the mint -- imported
/// from the creator's published package -- on exactly the terms the market
/// purchase paid binds the purchase to that listing, instead of leaving the
/// purchase unopenable. The listing is not overwritten, and it opens.
#[tokio::test]
async fn adoption_binds_to_a_listing_already_held_on_the_same_terms() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let mint_id = elastos_protected_content_contracts::Digest32::new(
        hex::decode(&package.mint_id).unwrap().try_into().unwrap(),
    );
    let creator_record = crate::protected_content_runtime::load_runtime_custody_listing(
        asset._runtime_a.path(),
        mint_id,
    )
    .unwrap()
    .unwrap();
    let crate::protected_content_runtime::RuntimeCustodyListingOrigin::LocalCreator {
        listing_uri,
        package_sha256,
        ..
    } = creator_record.origin.clone()
    else {
        panic!("the creator's own listing is LocalCreator");
    };
    let imported = crate::protected_content_runtime::RuntimeCustodyListingRecord {
        origin: crate::protected_content_runtime::RuntimeCustodyListingOrigin::Imported {
            listing_uri,
            package_sha256,
        },
        ..creator_record
    };
    imported.validate().unwrap();

    let buyer = adoption_buyer(&asset).await;
    crate::protected_content_runtime::persist_runtime_custody_listing(
        buyer.runtime.path(),
        &imported,
    )
    .unwrap();
    let complete = complete_adoption_market_purchase(&buyer, &package).await;
    assert_eq!(complete["adoption"], "adopted", "{complete}");

    let held = crate::protected_content_runtime::load_runtime_custody_listing(
        buyer.runtime.path(),
        mint_id,
    )
    .unwrap()
    .unwrap();
    assert_eq!(held.origin, imported.origin, "the held listing is kept");
    assert_eq!(held.package, imported.package);
    let purchase = crate::protected_content_runtime::load_runtime_custody_purchase(
        buyer.runtime.path(),
        &buyer.buyer.principal_id,
        mint_id,
    )
    .unwrap()
    .expect("the purchase is bound to the held listing");
    assert_eq!(purchase.listing_sha256, imported.portable_package_digest());
    assert_eq!(
        purchase.acquisition,
        crate::protected_content_runtime::RuntimeCustodyAcquisitionV1::Market
    );

    let player_token = projection_launch_token_for_authority_context(
        buyer.runtime.path(),
        ELACITY_PLAYER_CAPSULE_ID_FOR_TEST,
        &buyer.buyer,
    );
    let (_, opened) = post_library(
        buyer.app.clone(),
        &player_token,
        "open_viewer",
        json!({"mint_id": package.mint_id}),
    )
    .await;
    assert_eq!(opened["status"], "ok", "{opened}");
    let viewer_handle = opened["data"]["viewer_session_handle"].clone();
    let (_, closed) = post_library(
        buyer.app.clone(),
        &player_token,
        "close_viewer",
        json!({"mint_id": package.mint_id, "viewer_session_handle": viewer_handle}),
    )
    .await;
    assert_eq!(closed["status"], "ok", "{closed}");
}

/// A buyer Home holding an imported copy of the creator's listing, so the
/// Library `buy` (the listing-package path) can buy the same item that
/// Marketplace `buy_offer` names.
async fn buyer_holding_an_imported_listing(
    asset: &TwoRuntimeMarketAsset,
) -> (AdoptionBuyer, elastos_protected_content_contracts::Digest32) {
    let mint_id = elastos_protected_content_contracts::Digest32::new(
        hex::decode(&asset.package.mint_id)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let creator_record = crate::protected_content_runtime::load_runtime_custody_listing(
        asset._runtime_a.path(),
        mint_id,
    )
    .unwrap()
    .unwrap();
    let crate::protected_content_runtime::RuntimeCustodyListingOrigin::LocalCreator {
        listing_uri,
        package_sha256,
        ..
    } = creator_record.origin.clone()
    else {
        panic!("the creator's own listing is LocalCreator");
    };
    let imported = crate::protected_content_runtime::RuntimeCustodyListingRecord {
        origin: crate::protected_content_runtime::RuntimeCustodyListingOrigin::Imported {
            listing_uri,
            package_sha256,
        },
        ..creator_record
    };
    imported.validate().unwrap();
    let buyer = adoption_buyer(asset).await;
    crate::protected_content_runtime::persist_runtime_custody_listing(
        buyer.runtime.path(),
        &imported,
    )
    .unwrap();
    (buyer, mint_id)
}

/// Start a Library `buy` of the imported item: its first press records the
/// listing-package purchase and raises the Wallet request.
async fn start_library_buy(
    buyer: &AdoptionBuyer,
    mint_id: elastos_protected_content_contracts::Digest32,
) -> crate::protected_content_runtime::RuntimeCustodyPurchaseRecord {
    let (_, pending) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "buy",
        json!({"mint_id": hex::encode(mint_id.as_bytes())}),
    )
    .await;
    assert_eq!(
        pending["buy_progress"]["stage"], "purchase_approval",
        "{pending}"
    );
    crate::protected_content_runtime::load_runtime_custody_purchase(
        buyer.runtime.path(),
        &buyer.buyer.principal_id,
        mint_id,
    )
    .unwrap()
    .expect("the first press records the purchase")
}

/// Marketplace's first press for the same item: a fresh attempt, and a fresh
/// Wallet request.
async fn assert_market_buy_starts(
    buyer: &AdoptionBuyer,
    package: &crate::protected_content_runtime::RuntimePortableListingPackage,
) {
    let (_, market) = post_library(
        buyer.app.clone(),
        &buyer.market_token,
        "buy_offer",
        adoption_buy_offer_body(package),
    )
    .await;
    assert_eq!(
        market["buy_progress"]["stage"], "purchase_approval",
        "{market}"
    );
    assert!(
        crate::protected_content_market::load_runtime_market_purchase_by_key(
            buyer.runtime.path(),
            &buyer.buyer.principal_id,
            &package.chain_namespace,
            &package.ledger,
            &package.token_id,
        )
        .unwrap()
        .is_some()
    );
}

/// R41 (NEW-I1): a Library `buy` the person declined is over -- nothing was
/// signed, so nothing can be paid -- and its record is retired, exactly as a
/// declined market attempt is (R25). The same item can then be bought from
/// Marketplace: R29 refuses only a purchase that is still under way.
#[tokio::test]
async fn declined_library_buy_does_not_block_a_market_purchase() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();
    set_mock_protected_content_purchase_access_denied();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let (buyer, mint_id) = buyer_holding_an_imported_listing(&asset).await;
    start_library_buy(&buyer, mint_id).await;
    {
        let mut approvals = buyer.wallet.provider.approvals.lock().await;
        let approval = approvals
            .iter_mut()
            .rev()
            .find(|approval| approval["intent"] == "transaction_intent")
            .unwrap();
        approval["status"] = json!("rejected");
    }
    let (_, declined) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "buy",
        json!({"mint_id": package.mint_id}),
    )
    .await;
    assert_eq!(declined["buy_progress"]["stage"], "declined", "{declined}");
    assert_eq!(declined["buy_progress"]["resumable"], false, "{declined}");
    assert!(
        crate::protected_content_runtime::load_runtime_custody_purchase(
            buyer.runtime.path(),
            &buyer.buyer.principal_id,
            mint_id,
        )
        .unwrap()
        .is_none(),
        "a declined listing purchase is retired"
    );

    assert_market_buy_starts(&buyer, &package).await;
}

/// The listing-package buy also retires an expired handoff before the same
/// item is bought again, with a new attempt and a new Wallet approval.
#[tokio::test]
async fn expired_handoff_library_buy_restarts_same_item() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();
    set_mock_protected_content_purchase_access_denied();
    let asset = publish_two_runtime_market_asset().await;
    let (buyer, mint_id) = buyer_holding_an_imported_listing(&asset).await;
    {
        let mut accounts = buyer.wallet.provider.accounts.lock().await;
        for account in accounts.iter_mut() {
            account["connector_id"] = json!("wallet-metamask");
            account["proof_type"] = json!("siwe");
            account["signing_status"] = json!("external_connector_available");
        }
    }
    let dead = start_library_buy(&buyer, mint_id).await;
    let old_id = buyer
        .wallet
        .provider
        .latest_transaction_approval_request_id()
        .await
        .unwrap();
    {
        let mut approvals = buyer.wallet.provider.approvals.lock().await;
        let approval = approvals
            .iter_mut()
            .find(|a| a["request_id"] == old_id)
            .unwrap();
        approval["status"] = json!("expired");
        approval["approved_at"] = json!(crate::auth::now_ts() - 2);
    }
    let (_, stopped) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "buy",
        json!({"mint_id": asset.package.mint_id}),
    )
    .await;
    assert_eq!(
        stopped["approval_closed"]["reason"], "handoff_expired",
        "{stopped}"
    );
    assert_eq!(
        stopped["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_APPROVAL_HANDOFF_EXPIRED_MESSAGE
    );
    let (next, concurrent) = tokio::join!(
        start_library_buy(&buyer, mint_id),
        start_library_buy(&buyer, mint_id),
    );
    assert_eq!(
        next.acquisition_stage.effect_id,
        concurrent.acquisition_stage.effect_id
    );
    assert_ne!(
        next.acquisition_stage.effect_id,
        dead.acquisition_stage.effect_id
    );
    let new_id = buyer
        .wallet
        .provider
        .latest_transaction_approval_request_id()
        .await
        .unwrap();
    assert_ne!(new_id, old_id);
    let approvals = buyer.wallet.provider.approvals.lock().await;
    let transaction_requests = approvals
        .iter()
        .filter(|approval| approval["intent"] == "transaction_intent")
        .count();
    assert_eq!(
        transaction_requests, 2,
        "concurrent presses must raise just one fresh approval"
    );
    assert_eq!(
        approvals
            .iter()
            .find(|a| a["request_id"] == old_id)
            .unwrap()["status"],
        "expired"
    );
    assert_eq!(
        approvals
            .iter()
            .find(|a| a["request_id"] == new_id)
            .unwrap()["status"],
        "pending"
    );
}

/// R41: a Library `buy` the chain mined and reverted is a spent effect that
/// paid nothing. Its record is retired (R21's discipline on the listing
/// path), so the item can be bought from Marketplace.
#[tokio::test]
async fn reverted_library_buy_does_not_block_a_market_purchase() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();
    set_mock_protected_content_purchase_access_denied();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let (buyer, mint_id) = buyer_holding_an_imported_listing(&asset).await;
    start_library_buy(&buyer, mint_id).await;
    let _ = buyer
        .wallet
        .provider
        .complete_latest_transaction_approval()
        .await;
    buyer
        .revert_receipts
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (_, reverted) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "buy",
        json!({"mint_id": package.mint_id}),
    )
    .await;
    assert_eq!(reverted["status"], "error", "{reverted}");
    assert_eq!(reverted["code"], "library_error", "{reverted}");
    assert!(
        crate::protected_content_runtime::load_runtime_custody_purchase(
            buyer.runtime.path(),
            &buyer.buyer.principal_id,
            mint_id,
        )
        .unwrap()
        .is_none(),
        "a reverted listing purchase is retired"
    );

    buyer
        .revert_receipts
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_market_buy_starts(&buyer, &package).await;
}

/// T8-M3: a shared document carrying a well-formed, decodable key envelope
/// that belongs to ANOTHER asset is not adopted: the purchase stays complete,
/// adoption is `pending`, and no read-side record is written.
#[tokio::test]
async fn adoption_refuses_a_decodable_envelope_from_another_asset() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let other = publish_two_runtime_market_asset().await;
    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    assert_ne!(
        other.package.key_envelope_identity_base64,
        package.key_envelope_identity_base64
    );
    {
        let mut shared = asset.shared_content.lock().unwrap();
        let folder = shared.get_mut(&package.metadata_cid).unwrap();
        let mut document: Value =
            serde_json::from_slice(folder.get("metadata.json").unwrap()).unwrap();
        document["asset"]["protections"][0]["key_envelope_identity_base64"] =
            json!(other.package.key_envelope_identity_base64);
        folder.insert(
            "metadata.json".to_string(),
            serde_json::to_vec(&document).unwrap(),
        );
    }
    // The buyer runs the pool the forged envelope names, so the custody
    // guard lets the purchase through and adoption's own check of the
    // envelope against the asset is what refuses it.
    let buyer = adoption_buyer_on(&asset, BuyerPool::SharedWith(&other.process_fixture)).await;
    let complete = complete_adoption_market_purchase(&buyer, &package).await;
    assert_eq!(complete["adoption"], "pending", "{complete}");
    // What refused it is the envelope's own check against the asset's
    // content identity (`decode_and_validate`), which runs before anything
    // is pinned: the custody guard would have answered `custody_elsewhere`,
    // and a later failure would have pinned the content first.
    assert_eq!(
        foreign_pool_ensures(&buyer, &package.content_cid),
        0,
        "refused before the rebuild pinned anything"
    );
    let root = buyer
        .runtime
        .path()
        .join("protected-content/runtime-listings");
    assert_eq!(
        std::fs::read_dir(root).map_or(0, |entries| entries.count()),
        0,
        "no listing for an envelope that is not this asset's"
    );
    let purchases = buyer
        .runtime
        .path()
        .join("protected-content/runtime-purchases");
    let purchase_files = std::fs::read_dir(&purchases)
        .map(|dirs| {
            dirs.flatten()
                .flat_map(|dir| {
                    std::fs::read_dir(dir.path())
                        .into_iter()
                        .flatten()
                        .flatten()
                })
                .filter(|file| file.path().extension().and_then(|ext| ext.to_str()) == Some("json"))
                .count()
        })
        .unwrap_or(0);
    assert_eq!(purchase_files, 0, "no read-side purchase record either");
}

/// A shared document whose identities do not verify is not adopted: the
/// purchase stays complete, and no read-side record is written. Once the
/// document is right again, the next press adopts it.
#[tokio::test]
async fn adoption_refuses_identities_that_do_not_verify() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let original = asset
        .shared_content
        .lock()
        .unwrap()
        .get(&package.metadata_cid)
        .unwrap()
        .get("metadata.json")
        .unwrap()
        .clone();
    let publish_tampered = |tamper: &dyn Fn(&mut Value)| {
        let mut document: Value = serde_json::from_slice(&original).unwrap();
        tamper(&mut document);
        asset
            .shared_content
            .lock()
            .unwrap()
            .get_mut(&package.metadata_cid)
            .unwrap()
            .insert(
                "metadata.json".to_string(),
                serde_json::to_vec(&document).unwrap(),
            );
    };
    let listings = |buyer: &AdoptionBuyer| {
        let root = buyer
            .runtime
            .path()
            .join("protected-content/runtime-listings");
        std::fs::read_dir(root).map_or(0, |entries| entries.count())
    };

    // 1. The content identity, tampered by one bit. The identity is bound to
    // its own ciphertext digest, so it no longer decodes as one.
    publish_tampered(&|document| {
        let identity = document["asset"]["protections"][0]["content_identity_base64"]
            .as_str()
            .unwrap()
            .to_string();
        let mut bytes = base64::engine::general_purpose::STANDARD
            .decode(identity)
            .unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 0x01;
        document["asset"]["protections"][0]["content_identity_base64"] =
            json!(base64::engine::general_purpose::STANDARD.encode(bytes));
    });
    let buyer = adoption_buyer(&asset).await;
    let complete = complete_adoption_market_purchase(&buyer, &package).await;
    assert_eq!(complete["adoption"], "pending", "{complete}");
    let market = crate::protected_content_market::load_completed_runtime_market_purchase_by_key(
        buyer.runtime.path(),
        &buyer.buyer.principal_id,
        &package.chain_namespace,
        &package.ledger,
        &package.token_id,
    )
    .unwrap()
    .expect("the purchase is complete whatever adoption says");
    assert_eq!(market.adopted_mint_id, None);
    assert_eq!(
        listings(&buyer),
        0,
        "no listing for an identity that does not decode"
    );

    // 2. Well-formed identities that do not verify: the document's content
    // is another published object than the one its identities describe. Only
    // verifying the content against the identity refuses this.
    publish_tampered(&|document| {
        document["media"]["uri"] = json!(format!("ipfs://{}", package.metadata_cid));
    });
    let (_, again) = post_library(
        buyer.app.clone(),
        &buyer.market_token,
        "buy_offer",
        adoption_buy_offer_body(&package),
    )
    .await;
    assert_eq!(again["status"], "ok", "{again}");
    assert_eq!(again["data"]["adoption"], "pending", "{again}");
    assert_eq!(
        listings(&buyer),
        0,
        "no listing for content that does not verify"
    );
    assert!(
        crate::protected_content_runtime::load_runtime_custody_purchase(
            buyer.runtime.path(),
            &buyer.buyer.principal_id,
            elastos_protected_content_contracts::Digest32::new(
                hex::decode(&package.mint_id).unwrap().try_into().unwrap(),
            ),
        )
        .unwrap()
        .is_none(),
        "no read-side purchase record either"
    );

    // The document restored, the next press adopts.
    publish_tampered(&|_| {});
    let (_, again) = post_library(
        buyer.app.clone(),
        &buyer.market_token,
        "buy_offer",
        adoption_buy_offer_body(&package),
    )
    .await;
    assert_eq!(again["data"]["adoption"], "adopted", "{again}");
    assert_eq!(listings(&buyer), 1);
}

#[tokio::test]
async fn test_runtime_custody_creator_tail_rejects_resolved_source_drift_before_chain_effect() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    registry
        .register_sub_provider("content", std::sync::Arc::new(MockContentProvider))
        .await
        .unwrap();
    reset_mock_content_publish_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    reset_mock_chain_raw_requests();

    let authority = passkey_authority_with_profile(dir.path(), "admin");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let runtime_authority =
        runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, &token);
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal(&authority.principal_id)
        .await;
    let uri = format!(
        "{}/Documents/protected-tail-source-drift",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let input =
        runtime_custody_creator_test_input(&authority.principal_id, &uri, 0x84, &wallet_account_id);
    let facts = seed_completed_runtime_custody_mint(dir.path(), &input);
    let mint_id = facts.mint_id;

    let pending = runtime_custody_publish_creator_tail_for_test(
        &state,
        &runtime_authority,
        registry.clone(),
        input.clone(),
        recovery_facts(&facts),
    )
    .await
    .unwrap_err();
    assert_eq!(
        pending.to_string(),
        "Runtime custody creator mint is pending exact Wallet or Chain settlement"
    );
    let approval_request_id = wallet_provider
        .provider
        .latest_transaction_approval_request_id()
        .await
        .unwrap();
    let initial_mint = crate::protected_content_runtime::runtime_mint_journal(dir.path())
        .load(mint_id)
        .unwrap();
    let initial_effect = initial_mint
        .creator_state()
        .and_then(|state| state.effect())
        .cloned()
        .expect("creator effect bound after pending result");
    let _tx_hash = wallet_provider
        .provider
        .complete_latest_transaction_approval()
        .await;
    let signed_transaction = wallet_provider
        .provider
        .latest_transaction_signed_transaction()
        .await
        .expect("completed mock transaction");
    reset_mock_chain_broadcast_count(&signed_transaction);
    assert_eq!(mock_chain_broadcast_count(&signed_transaction), 0);
    set_mock_protected_content_chain_creator_mint_resolve_drift();

    let replay_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let replay_authority =
        runtime_wallet_authority_for_app_token(dir.path(), LIBRARY_CAPSULE_ID, &replay_token);
    let err = runtime_custody_publish_creator_tail_for_test(
        &state,
        &replay_authority,
        registry.clone(),
        input,
        facts,
    )
    .await
    .unwrap_err();
    assert_eq!(
        err.to_string(),
        "Runtime custody creator mint is unavailable"
    );
    assert_eq!(mock_chain_broadcast_count(&signed_transaction), 0);
    assert_eq!(mock_content_publish_request_count(), 1);
    assert!(
        crate::protected_content_runtime::load_runtime_custody_listing(dir.path(), mint_id)
            .unwrap()
            .is_none()
    );
    let reloaded = crate::protected_content_runtime::runtime_mint_journal(dir.path())
        .load(mint_id)
        .unwrap();
    assert!(
        reloaded
            .creator_state()
            .and_then(|state| state.effect())
            .cloned()
            == Some(initial_effect)
    );
    assert_eq!(
        wallet_provider
            .provider
            .latest_transaction_approval_request_id()
            .await
            .as_deref(),
        Some(approval_request_id.as_str())
    );
}

#[tokio::test]
async fn test_library_provider_runtime_custody_open_is_denied_before_purchase() {
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let app = gateway_router(library_test_state_without_content(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), ELACITY_PLAYER_CAPSULE_ID_FOR_TEST, &authority);
    let (status, payload) = post_library(
        app,
        &token,
        "open_viewer",
        json!({
            "mint_id": "00".repeat(32),
            "proof_binding_id": "caller-selected-proof",
            "session_id": "caller-selected-session",
            "grant_id": "caller-selected-grant",
            "wallet_request_hex": "00",
            "wallet_response_hex": "00",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(payload["status"], "error");
    assert_eq!(
        payload["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_OPEN_DENIED_MESSAGE
    );
}

#[tokio::test]
async fn test_library_provider_runtime_custody_viewer_ops_require_player_launch_token() {
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let app = gateway_router(library_test_state_without_content(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let library_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let denied_message = "home launch token is not authorized for this provider";

    for (op, request) in [
        (
            "open_viewer",
            json!({
                "mint_id": "00".repeat(32),
            }),
        ),
        (
            "read_viewer",
            json!({
                "mint_id": "00".repeat(32),
                "viewer_session_handle": "00".repeat(32),
            }),
        ),
        (
            "close_viewer",
            json!({
                "mint_id": "00".repeat(32),
                "viewer_session_handle": "00".repeat(32),
            }),
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                test_browser_request("localhost:61180", "null")
                    .method("POST")
                    .uri(format!("/api/provider/object/{op}"))
                    .header("x-elastos-home-token", library_token.clone())
                    .header(CONTENT_TYPE, "application/json")
                    .body(provider_body(request))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8(bytes.to_vec()).unwrap();
        assert_eq!(status, StatusCode::FORBIDDEN, "{op} body={body}");
        assert_eq!(body, denied_message, "{op} body={body}");
    }

    let wrong_resource_token = issue_home_projection_launch_token_with_context(
        dir.path(),
        LIBRARY_CAPSULE_ID,
        ELACITY_PLAYER_CAPSULE_ID_FOR_TEST,
        &HomeLaunchTokenContext {
            principal_id: authority.principal_id.clone(),
            session_id: authority.session_id.clone(),
            proof_binding_id: Some(authority.proof_binding_id.clone()),
            grant_id: authority.grant_id.clone(),
        },
    )
    .unwrap();
    let wrong_resource = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/provider/object/open_viewer")
                .header("x-elastos-home-token", wrong_resource_token)
                .header(CONTENT_TYPE, "application/json")
                .body(provider_body(json!({ "mint_id": "00".repeat(32) })))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_resource.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        String::from_utf8(
            axum::body::to_bytes(wrong_resource.into_body(), usize::MAX)
                .await
                .unwrap()
                .to_vec()
        )
        .unwrap(),
        "home launch token is not authorized for this viewer"
    );

    // Session binding v3 admits a second viewer capsule. A reader launch token
    // whose `selected_resource` matches its `executable_actor` must clear the
    // proxy's viewer admission — it is then denied by the Runtime for the
    // ordinary reason (no purchase), not by the proxy's 403.
    let reader_token = projection_launch_token_for_authority_context(
        dir.path(),
        ELACITY_READER_CAPSULE_ID_FOR_TEST,
        &authority,
    );
    let (reader_status, reader_payload) = post_library(
        app.clone(),
        &reader_token,
        "open_viewer",
        json!({ "mint_id": "00".repeat(32) }),
    )
    .await;
    assert_eq!(reader_status, StatusCode::OK, "{reader_payload}");
    assert_eq!(reader_payload["status"], "error", "{reader_payload}");
    assert_eq!(
        reader_payload["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_OPEN_DENIED_MESSAGE,
        "{reader_payload}"
    );

    let player_token = projection_launch_token_for_authority_context(
        dir.path(),
        ELACITY_PLAYER_CAPSULE_ID_FOR_TEST,
        &authority,
    );
    let malformed_token = app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/provider/object/open_viewer")
                .header("x-elastos-home-token", "not-an-opaque-launch-token")
                .header(CONTENT_TYPE, "application/json")
                .body(provider_body(json!({ "mint_id": "00".repeat(32) })))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(malformed_token.status(), StatusCode::FORBIDDEN);

    let wrong_origin = app
        .oneshot(
            test_browser_request("localhost:61180", "https://example.invalid")
                .method("POST")
                .uri("/api/provider/object/open_viewer")
                .header("x-elastos-home-token", player_token)
                .header(CONTENT_TYPE, "application/json")
                .body(provider_body(json!({ "mint_id": "00".repeat(32) })))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_origin.status(), StatusCode::FORBIDDEN);
}

/// The protected-publish content-type gate.
///
/// `library_publish` routes `video/*`/`audio/*` to the unchanged media
/// transcode path and everything else to the EPC1 object path. Before
/// `mime_for_name` was widened, every media container but `.mp4`/`.mp3`
/// resolved to `application/octet-stream` and was sealed as an object instead
/// — un-openable, and poisoning the source's authority shape for any later
/// retry. Media families must now pass the gate, and a type the table does not
/// know must be refused outright rather than minted.
#[tokio::test]
async fn test_library_provider_runtime_custody_publish_gates_on_content_type() {
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let app = gateway_router(library_test_state_without_content(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    crate::auth::store_test_principal_root_protection(dir.path(), &authority.principal_id);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let unsupported = crate::library::RUNTIME_CUSTODY_PUBLISH_UNSUPPORTED_TYPE_MESSAGE;

    for name in [
        "clip.mkv",
        "clip.mov",
        "clip.webm",
        "clip.m4v",
        "clip.avi",
        "clip.ts",
        // `.ogv` (ffmpeg's `ogg` demuxer) and `.asf` (the same `asf` demuxer
        // `.wmv` already uses) were publishable before the media allowlist
        // landed and must stay so.
        "clip.ogv",
        "clip.asf",
        "song.m4a",
        "song.wav",
        "song.flac",
        "song.ogg",
        "song.opus",
        "notes.md",
        "shot.png",
        "book.pdf",
    ] {
        let uri = format!("{root}/Documents/gate-{name}");
        write_library_bytes(&app, &token, &uri, b"source-bytes").await;
        let (status, payload) = publish_runtime_custody(&app, &token, &uri).await;
        assert_eq!(status, StatusCode::OK);
        assert_ne!(
            payload["message"].as_str().unwrap_or_default(),
            unsupported,
            "{name} must pass the protected-publish content-type gate: {payload}"
        );
    }

    for name in ["archive.xyz", "blob.bin", "noextension", "shot.heic"] {
        let uri = format!("{root}/Documents/gate-{name}");
        write_library_bytes(&app, &token, &uri, b"source-bytes").await;
        assert_runtime_custody_publish_error(
            dir.path(),
            &app,
            &token,
            &authority.principal_id,
            &uri,
            unsupported,
        )
        .await;
    }
}

#[tokio::test]
async fn test_library_provider_refuses_protected_publish_until_protected_content_is_enabled() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state_without_content(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    crate::auth::store_test_principal_root_protection(dir.path(), &authority.principal_id);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Documents/protection-not-released");
    create_runtime_custody_publish_directory(dir.path(), &app, &token, &uri, 0x40).await;

    let (status, payload) = post_library(
        app,
        &token,
        "publish",
        json!({
            "uri": uri,
            "protection": {
                "mode": "runtime_custody",
                "channel": "0x0000000000000000000000000000000000000022",
                "copies": "0x2",
                "price": MOCK_PROTECTED_CONTENT_LISTING_AMOUNT,
            }
        }),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{payload}");
    assert_eq!(payload["code"], "protected_content_off", "{payload}");
    assert_no_publish_records(dir.path(), &authority.principal_id);
}

#[tokio::test]
async fn test_library_provider_runtime_custody_publish_rejects_invalid_input_layouts() {
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let app = gateway_router(library_test_state_without_content(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    crate::auth::store_test_principal_root_protection(dir.path(), &authority.principal_id);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let invalid_message = "Runtime custody publish input invalid";

    let file_uri = format!("{root}/Documents/protected-directory-target");
    std::fs::create_dir_all(library_object_path(dir.path(), &file_uri)).unwrap();
    assert_runtime_custody_publish_error(
        dir.path(),
        &app,
        &token,
        &authority.principal_id,
        &file_uri,
        invalid_message,
    )
    .await;

    let missing_init_uri = format!("{root}/Documents/protected-missing-init");
    let missing_init_path = library_object_path(dir.path(), &missing_init_uri);
    std::fs::create_dir_all(missing_init_path.join("segments")).unwrap();
    let (_, missing_init_segments) = clear_runtime_custody_media(0x52);
    write_library_bytes(
        &app,
        &token,
        &format!("{missing_init_uri}/segments/00000000.m4s"),
        &missing_init_segments[0],
    )
    .await;
    assert_runtime_custody_publish_error(
        dir.path(),
        &app,
        &token,
        &authority.principal_id,
        &missing_init_uri,
        invalid_message,
    )
    .await;

    let missing_segments_uri = format!("{root}/Documents/protected-missing-segments");
    let (missing_segments_init, _) = clear_runtime_custody_media(0x52);
    write_library_bytes(
        &app,
        &token,
        &format!("{missing_segments_uri}/init.mp4"),
        &missing_segments_init,
    )
    .await;
    assert_runtime_custody_publish_error(
        dir.path(),
        &app,
        &token,
        &authority.principal_id,
        &missing_segments_uri,
        invalid_message,
    )
    .await;

    let empty_segments_uri = format!("{root}/Documents/protected-empty-segments");
    let empty_segments_path = library_object_path(dir.path(), &empty_segments_uri);
    std::fs::create_dir_all(empty_segments_path.join("segments")).unwrap();
    let (empty_segments_init, _) = clear_runtime_custody_media(0x53);
    write_library_bytes(
        &app,
        &token,
        &format!("{empty_segments_uri}/init.mp4"),
        &empty_segments_init,
    )
    .await;
    assert_runtime_custody_publish_error(
        dir.path(),
        &app,
        &token,
        &authority.principal_id,
        &empty_segments_uri,
        invalid_message,
    )
    .await;

    let empty_segment_uri = format!("{root}/Documents/protected-empty-segment");
    create_runtime_custody_publish_directory(dir.path(), &app, &token, &empty_segment_uri, 0x54)
        .await;
    write_library_bytes(
        &app,
        &token,
        &format!("{empty_segment_uri}/segments/00000000.m4s"),
        &[],
    )
    .await;
    assert_runtime_custody_publish_error(
        dir.path(),
        &app,
        &token,
        &authority.principal_id,
        &empty_segment_uri,
        invalid_message,
    )
    .await;

    let gap_uri = format!("{root}/Documents/protected-gap");
    create_runtime_custody_publish_directory(dir.path(), &app, &token, &gap_uri, 0x55).await;
    std::fs::remove_file(library_object_path(
        dir.path(),
        &format!("{gap_uri}/segments/00000000.m4s"),
    ))
    .unwrap();
    assert_runtime_custody_publish_error(
        dir.path(),
        &app,
        &token,
        &authority.principal_id,
        &gap_uri,
        invalid_message,
    )
    .await;

    let wrong_name_uri = format!("{root}/Documents/protected-wrong-name");
    create_runtime_custody_publish_directory(dir.path(), &app, &token, &wrong_name_uri, 0x56).await;
    std::fs::rename(
        library_object_path(
            dir.path(),
            &format!("{wrong_name_uri}/segments/00000000.m4s"),
        ),
        library_object_path(
            dir.path(),
            &format!("{wrong_name_uri}/segments/segment0.m4s"),
        ),
    )
    .unwrap();
    assert_runtime_custody_publish_error(
        dir.path(),
        &app,
        &token,
        &authority.principal_id,
        &wrong_name_uri,
        invalid_message,
    )
    .await;

    let extra_root_uri = format!("{root}/Documents/protected-extra-root-entry");
    create_runtime_custody_publish_directory(dir.path(), &app, &token, &extra_root_uri, 0x57).await;
    write_library_bytes(
        &app,
        &token,
        &format!("{extra_root_uri}/notes.txt"),
        b"extra root entry",
    )
    .await;
    assert_runtime_custody_publish_error(
        dir.path(),
        &app,
        &token,
        &authority.principal_id,
        &extra_root_uri,
        invalid_message,
    )
    .await;

    let symlink_uri = format!("{root}/Documents/protected-symlink");
    create_runtime_custody_publish_directory(dir.path(), &app, &token, &symlink_uri, 0x58).await;
    let symlink_path =
        library_object_path(dir.path(), &format!("{symlink_uri}/segments/00000000.m4s"));
    std::fs::remove_file(&symlink_path).unwrap();
    let symlink_target = dir.path().join("symlink-target.bin");
    std::fs::write(&symlink_target, b"symlink-target").unwrap();
    std::os::unix::fs::symlink(&symlink_target, &symlink_path).unwrap();
    assert_runtime_custody_publish_error(
        dir.path(),
        &app,
        &token,
        &authority.principal_id,
        &symlink_uri,
        invalid_message,
    )
    .await;

    let non_file_uri = format!("{root}/Documents/protected-non-file");
    create_runtime_custody_publish_directory(dir.path(), &app, &token, &non_file_uri, 0x59).await;
    let non_file_path =
        library_object_path(dir.path(), &format!("{non_file_uri}/segments/00000000.m4s"));
    std::fs::remove_file(&non_file_path).unwrap();
    std::fs::create_dir_all(&non_file_path).unwrap();
    assert_runtime_custody_publish_error(
        dir.path(),
        &app,
        &token,
        &authority.principal_id,
        &non_file_uri,
        invalid_message,
    )
    .await;

    let oversize_uri = format!("{root}/Documents/protected-oversize");
    create_runtime_custody_publish_directory(dir.path(), &app, &token, &oversize_uri, 0x5a).await;
    let oversize_segment_path =
        library_object_path(dir.path(), &format!("{oversize_uri}/segments/00000000.m4s"));
    let oversize_file = std::fs::OpenOptions::new()
        .write(true)
        .truncate(true)
        .open(&oversize_segment_path)
        .unwrap();
    oversize_file
        .set_len(
            elastos_protected_content_provider_contracts::MAX_PROTECT_MEDIA_PART_BYTES_V1 as u64
                + 1,
        )
        .unwrap();
    assert_runtime_custody_publish_error(
        dir.path(),
        &app,
        &token,
        &authority.principal_id,
        &oversize_uri,
        invalid_message,
    )
    .await;

    let malformed_init_uri = format!("{root}/Documents/protected-malformed-init");
    create_runtime_custody_publish_directory(dir.path(), &app, &token, &malformed_init_uri, 0x5b)
        .await;
    write_library_bytes(
        &app,
        &token,
        &format!("{malformed_init_uri}/init.mp4"),
        b"not an mp4 init",
    )
    .await;
    assert_runtime_custody_publish_error(
        dir.path(),
        &app,
        &token,
        &authority.principal_id,
        &malformed_init_uri,
        invalid_message,
    )
    .await;

    let malformed_segment_uri = format!("{root}/Documents/protected-malformed-segment");
    create_runtime_custody_publish_directory(
        dir.path(),
        &app,
        &token,
        &malformed_segment_uri,
        0x5c,
    )
    .await;
    write_library_bytes(
        &app,
        &token,
        &format!("{malformed_segment_uri}/segments/00000000.m4s"),
        b"not a valid segment",
    )
    .await;
    assert_runtime_custody_publish_error(
        dir.path(),
        &app,
        &token,
        &authority.principal_id,
        &malformed_segment_uri,
        invalid_message,
    )
    .await;

    let unknown_track_uri = format!("{root}/Documents/protected-unknown-track");
    create_runtime_custody_publish_directory(dir.path(), &app, &token, &unknown_track_uri, 0x5d)
        .await;
    let unknown_track_segment = make_clear_segment(99, b"badsegxx");
    write_library_bytes(
        &app,
        &token,
        &format!("{unknown_track_uri}/segments/00000000.m4s"),
        &unknown_track_segment,
    )
    .await;
    assert_runtime_custody_publish_error(
        dir.path(),
        &app,
        &token,
        &authority.principal_id,
        &unknown_track_uri,
        invalid_message,
    )
    .await;
}

#[tokio::test]
async fn test_library_provider_runtime_custody_publish_passes_one_file_to_runtime_media_boundary() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    // The creator wallet/chain binding gate runs ahead of the media gate, so
    // the state must carry wallet + chain providers plus a seeded managed
    // default account for this test to reach the media preparation boundary
    // its name claims. No media provider is registered on purpose.
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    registry
        .register_sub_provider(
            "object",
            std::sync::Arc::new(crate::library::ObjectProvider::new(
                dir.path().to_path_buf(),
                std::sync::Arc::downgrade(&registry),
            )),
        )
        .await
        .unwrap();
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal(&authority.principal_id)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:8453",
        &wallet_account_id,
        10,
    )
    .await;
    let app = gateway_router(state);
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    crate::auth::store_test_principal_root_protection(dir.path(), &authority.principal_id);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Documents/source-video.mp4");
    write_library_bytes(&app, &token, &uri, b"source media bytes").await;

    let payload = assert_runtime_custody_publish_error(
        dir.path(),
        &app,
        &token,
        &authority.principal_id,
        &uri,
        // Plan B S7-lite T7.6: without a pool the refusal comes first.
        crate::protected_content_runtime::RUNTIME_CUSTODY_MINT_NO_POOL_MESSAGE,
    )
    .await;
    let text = payload.to_string();
    assert!(!text.contains("source-video.mp4"));
    assert!(!text.contains("input.bin"));
    assert!(!text.contains("staging"));
}

#[tokio::test]
async fn test_library_provider_unpublish_and_repair_update_status() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Documents/availability.txt");

    let (write_status, _) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"availability"),
        }),
    )
    .await;
    assert_eq!(write_status, StatusCode::OK);

    let (publish_status, publish) = post_library(
        app.clone(),
        &token,
        "publish",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(publish_status, StatusCode::OK);
    let revision = publish["data"]["object"]["revision"].as_str().unwrap();

    let (unpublish_status, unpublish) = post_library(
        app.clone(),
        &token,
        "unpublish",
        json!({
            "uri": uri,
            "if_revision": revision,
        }),
    )
    .await;
    assert_eq!(unpublish_status, StatusCode::OK);
    assert_eq!(unpublish["status"], "ok");
    assert_eq!(unpublish["data"]["object"]["published"], false);
    assert!(unpublish["data"]["object"]["content_cid"]
        .as_str()
        .unwrap()
        .starts_with("bafkrei"));
    assert_eq!(unpublish["data"]["object"].get("published_cid"), None);
    assert_eq!(unpublish["data"]["object"]["availability"], "withdrawn");

    let (repair_status, repair) = post_library(
        app.clone(),
        &token,
        "repair",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(repair_status, StatusCode::OK);
    assert_eq!(repair["status"], "ok");
    assert_eq!(repair["data"]["object"]["published"], true);
    assert_eq!(repair["data"]["object"]["availability"], "local_pinned");

    let (status_code, status) = post_library(
        app,
        &token,
        "status",
        json!({
            "uri": uri,
        }),
    )
    .await;
    assert_eq!(status_code, StatusCode::OK);
    assert_eq!(status["data"]["object"]["published"], true);
    assert_eq!(
        status["data"]["published"]["availability"]["status"],
        "local_pinned"
    );
}

// Task 7 (#42 gap 2): the `creator` app capsule uploads through the Library
// transport and protects-and-lists in one flow. These two tests prove the
// gateway allowlist change: a Creator launch token may reach the upload and
// publish routes Library already used, but stays refused everywhere else in
// the Library-only object surface.

#[cfg(unix)]
#[tokio::test]
async fn test_creator_token_can_upload_and_publish_runtime_custody() {
    // Mirrors test_runtime_custody_typed_publish_buy_open_read_segment_and_close's
    // protect-and-list happy path fixture-for-fixture. The only deliberate
    // differences are: (1) the creator's launch token is a Creator token, not
    // a Library token, and (2) the source file reaches Library through the
    // upload route Creator actually uses, not the "write" op. Creator's job
    // ends at a successful listing, so this test stops there (no buy/open).
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    reset_mock_content_publish_requests();
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    registry
        .register_sub_provider("content", std::sync::Arc::new(MockContentProvider))
        .await
        .unwrap();
    registry
        .register_sub_provider(
            "object",
            std::sync::Arc::new(crate::library::ObjectProvider::new(
                dir.path().to_path_buf(),
                std::sync::Arc::downgrade(&registry),
            )),
        )
        .await
        .unwrap();

    let _process_fixture = crate::protected_content_runtime::tests::register_runtime_custody_process_providers_for_test_registry(
        dir.path(),
        &registry,
    )
    .await;
    crate::protected_content_runtime::tests::register_runtime_custody_mock_media_provider_for_test_registry(
        dir.path(),
        &registry,
    )
    .await;
    let creator = passkey_authority_with_profile_role_credential(
        dir.path(),
        "creator",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-creator",
    );
    let buyer = passkey_authority_with_profile_role_credential(
        dir.path(),
        "buyer",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-buyer",
    );
    let creator_token = app_token_for_authority(dir.path(), CREATOR_CAPSULE_ID, &creator);
    let _buyer_token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &buyer);
    let _player_token = projection_launch_token_for_authority_context(
        dir.path(),
        ELACITY_PLAYER_CAPSULE_ID_FOR_TEST,
        &buyer,
    );
    let creator_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&creator.principal_id, 1)
        .await;
    let replacement_creator_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&creator.principal_id, 3)
        .await;
    let buyer_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&buyer.principal_id, 2)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &creator.principal_id,
        "eip155:8453",
        &creator_account_id,
        10,
    )
    .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &buyer.principal_id,
        "eip155:8453",
        &buyer_account_id,
        10,
    )
    .await;
    let app = gateway_router(state.clone());

    let creator_root = crate::auth::principal_localhost_root(&creator.principal_id);
    let uri = format!("{creator_root}/Creator/protected-runtime-proof.mp4");

    // The point of this test: a Creator-launched token can reach the upload
    // route that used to be Library-only. Library's own upload coverage
    // already proves the transport mechanics; here we only need it to work.
    let (upload_status, _upload_headers, upload) =
        put_library_upload(app.clone(), &creator_token, &uri, b"media").await;
    assert_eq!(upload_status, StatusCode::OK, "{upload}");
    assert_eq!(upload["status"], "ok", "{upload}");

    let publish_body = json!({
        "uri": uri,
        "protection": {
            "mode": "runtime_custody",
            // Every mint names the channel it publishes into.
            "channel": "0x0000000000000000000000000000000000000022",
            "copies": "0x2",
            // The amount a creator types; the host scales it into the
            // token's base units, which is what the listing then reports.
            "price": MOCK_PROTECTED_CONTENT_LISTING_AMOUNT,
        },
    });
    let (publish_pending_status, publish_pending) =
        post_library(app.clone(), &creator_token, "publish", publish_body.clone()).await;
    assert_eq!(publish_pending_status, StatusCode::OK);
    assert_eq!(publish_pending["status"], "error");
    assert_eq!(
        publish_pending["message"],
        "Runtime custody creator mint is pending exact Wallet or Chain settlement"
    );
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &creator.principal_id,
        "eip155:8453",
        &replacement_creator_account_id,
        20,
    )
    .await;
    let creator_signed_transaction = {
        let _ = wallet_provider
            .provider
            .complete_latest_transaction_approval()
            .await;
        wallet_provider
            .provider
            .latest_transaction_signed_transaction()
            .await
            .expect("completed creator transaction")
    };
    reset_mock_chain_broadcast_count(&creator_signed_transaction);

    let (publish_ok_status, publish_ok) =
        post_library(app.clone(), &creator_token, "publish", publish_body).await;
    assert_eq!(publish_ok_status, StatusCode::OK);
    assert_eq!(publish_ok["status"], "ok", "{publish_ok}");
    let mint_id_hex = publish_ok["data"]["content_security"]["mint_id"]
        .as_str()
        .unwrap()
        .to_string();
    let mint_id = elastos_protected_content_contracts::Digest32::new(
        hex::decode(&mint_id_hex).unwrap().try_into().unwrap(),
    );
    let persisted_mint = crate::protected_content_runtime::runtime_mint_journal(dir.path())
        .load(mint_id)
        .unwrap();
    assert_eq!(
        persisted_mint
            .creator_state()
            .unwrap()
            .desired_terms()
            .wallet_account_id(),
        creator_account_id
    );
}

/// The binding rule, end to end with the real pipeline. An attempt that sent
/// nothing on chain never blocks a new mint of the same file: the new mint
/// proceeds to its own Wallet approval, the earlier attempt is archived (moved
/// aside, never deleted), and the new mint has an identity of its own. An
/// attempt whose transaction was sent or mined keeps its terms: the new mint
/// is refused with the terms that differ, nothing moves, and Resume finishes
/// it. Creator asks for a new mint explicitly; Library gets the same outcome
/// as soon as its terms differ. A fail-closed refusal over an attempt that
/// sent nothing offers Start over, and Start over unblocks it.
#[tokio::test]
async fn test_creator_new_mint_of_the_same_file_proceeds_unless_the_last_one_was_sent() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    reset_mock_content_publish_requests();
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_runtime_listing_publish_failure(false);
    registry
        .register_sub_provider("content", Arc::new(MockContentProvider))
        .await
        .unwrap();
    registry
        .register_sub_provider(
            "object",
            Arc::new(crate::library::ObjectProvider::new(
                dir.path().to_path_buf(),
                Arc::downgrade(&registry),
            )),
        )
        .await
        .unwrap();
    let creator = passkey_authority_with_profile_role_credential(
        dir.path(),
        "creator",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-creator",
    );
    let creator_token = app_token_for_authority(dir.path(), CREATOR_CAPSULE_ID, &creator);
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal_with_index(&creator.principal_id, 1)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &creator.principal_id,
        "eip155:8453",
        &wallet_account_id,
        10,
    )
    .await;
    let app = gateway_router(state.clone());
    let root = crate::auth::principal_localhost_root(&creator.principal_id);
    let source_storage =
        if crate::auth::load_principal_root_protection(dir.path(), &creator.principal_id, &root)
            .unwrap()
            .is_some()
        {
            "protected_principal_root"
        } else {
            "plain_localhost_root"
        };
    let journal = crate::protected_content_runtime::runtime_mint_journal(dir.path());
    let tail =
        |input: crate::protected_content_runtime::RuntimeCustodyLibraryPublishInput,
         facts: &crate::protected_content_runtime::RuntimeCustodyLibraryPublishFacts| {
            let token = creator_token.clone();
            let authority =
                runtime_wallet_authority_for_app_token(dir.path(), CREATOR_CAPSULE_ID, &token);
            let state = state.clone();
            let registry = registry.clone();
            let facts = recovery_facts(facts);
            async move {
                runtime_custody_publish_creator_tail_for_test(
                    &state, &authority, registry, input, facts,
                )
                .await
            }
        };
    let publish = |uri: String, copies: &'static str, new_attempt: bool| {
        let app = app.clone();
        let token = creator_token.clone();
        async move {
            post_library(
                app,
                &token,
                "publish",
                json!({
                    "uri": uri,
                    "protection": {
                        "mode": "runtime_custody",
                        "channel": "0x0000000000000000000000000000000000000022",
                        "copies": copies,
                        "price": MOCK_PROTECTED_CONTENT_LISTING_AMOUNT,
                        "new_attempt": new_attempt,
                    },
                }),
            )
            .await
        }
    };

    // Every stage is seeded first: the seeded records carry a test custody
    // composition, and the real providers registered below replace it with
    // their own for the new mints.
    let mut seeded = Vec::new();
    for (seed, name, stage) in [
        (0xa1, "escrowing.mp4", "escrow_incomplete"),
        (0xa2, "escrowed.mp4", "publish_incomplete"),
        (0xa3, "recorded.mp4", "recorded_only"),
        (0xa4, "pending.mp4", "approval_pending"),
        (0xa8, "drift.mp4", "authority_drift"),
        (0xa9, "v1prepared.mp4", "v1_prepared"),
    ] {
        let uri = format!("{root}/Creator/{name}");
        let (status, _, upload) =
            put_library_upload(app.clone(), &creator_token, &uri, b"media").await;
        assert_eq!(status, StatusCode::OK, "{upload}");
        let mut input = runtime_custody_creator_test_input(
            &creator.principal_id,
            &uri,
            seed,
            &wallet_account_id,
        );
        input.source_storage = source_storage.to_string();
        let old_mint_id = match stage {
            "v1_prepared" => {
                // A preparation the v1 writer settled and nothing consumed: its
                // files sit directly in prepared/, which no v2 mint can use.
                let journal = crate::protected_content_runtime::runtime_mint_journal(dir.path());
                let preparation =
                    elastos_protected_content_runtime::RuntimeMediaPreparationRecord::new(
                        &input.principal_id,
                        &input.object_uri,
                        &input.source_storage,
                        elastos_protected_content_contracts::Digest32::new(
                            <sha2::Sha256 as sha2::Digest>::digest(b"media").into(),
                        ),
                        crate::protected_content_runtime::MEDIA_PROVIDER_ID,
                        input.wallet_account_id.clone(),
                        input.wallet_account_address.clone(),
                        input.creator_mint_source_digest,
                    )
                    .unwrap();
                journal.persist_media_preparation(&preparation).unwrap();
                journal
                    .mark_media_preparation_effect_started(preparation.request_id())
                    .unwrap();
                journal
                    .mark_media_preparation_prepared(
                        preparation.request_id(),
                        elastos_protected_content_contracts::Digest32::new([0xd1; 32]),
                    )
                    .unwrap();
                let operation_root = dir
                    .path()
                    .join("protected-content/media-provider/staging")
                    .join(hex::encode(preparation.operation_id().as_bytes()));
                std::fs::create_dir_all(operation_root.join("prepared/segments")).unwrap();
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mut dir_to_lock = operation_root.clone();
                    while dir_to_lock.starts_with(dir.path().join("protected-content")) {
                        std::fs::set_permissions(
                            &dir_to_lock,
                            std::fs::Permissions::from_mode(0o700),
                        )
                        .unwrap();
                        if !dir_to_lock.pop() {
                            break;
                        }
                    }
                }
                std::fs::write(operation_root.join("prepared/init.mp4"), b"v1 init").unwrap();
                elastos_protected_content_contracts::Digest32::new([0; 32])
            }
            "escrow_incomplete" | "authority_drift" => {
                seed_runtime_custody_mint_draft(dir.path(), &input)
                    .draft
                    .mint_id()
            }
            "publish_incomplete" => seed_provisioned_runtime_custody_mint(dir.path(), &input)
                .draft
                .mint_id(),
            _ => {
                let facts = seed_completed_runtime_custody_mint(dir.path(), &input);
                if stage == "recorded_only" {
                    journal
                        .bind_creator_state(
                            facts.mint_id,
                            elastos_protected_content_runtime::RuntimeMintCreatorState::new(
                                elastos_protected_content_runtime::RuntimeMintCreatorDesiredTerms::new(
                                    wallet_account_id.clone(),
                                    "0x2",
                                    "0xde0b6b3a7640000",
                                    Vec::new(),
                                    elastos_protected_content_runtime::RuntimeMintAccessMethod::BuyOnce,
                                    None,
                                    "0x0000000000000000000000000000000000000022".to_string(),
                                    String::new(),
                                )
                                .unwrap(),
                                "bafystalledcreatorcid",
                                "ipfs://bafystalledcreatorcid/metadata.json",
                            )
                            .unwrap(),
                        )
                        .unwrap();
                } else {
                    assert!(tail(input.clone(), &facts).await.is_err());
                    if stage != "approval_pending" {
                        wallet_provider
                            .provider
                            .complete_latest_transaction_approval()
                            .await;
                    }
                    if matches!(stage, "transaction_mined" | "listing_not_assembled") {
                        if stage == "transaction_mined" {
                            set_mock_protected_content_chain_receipt_error();
                        } else {
                            set_mock_runtime_listing_publish_failure(true);
                        }
                        assert!(tail(input.clone(), &facts).await.is_err());
                        reset_mock_protected_content_chain_mode();
                        set_mock_runtime_listing_publish_failure(false);
                    }
                }
                facts.mint_id
            }
        };
        let archived = journal
            .current_attempt(&creator.principal_id, &uri, source_storage)
            .unwrap();
        assert_eq!(archived.attempt(), 0, "{stage}");
        seeded.push((uri, stage, old_mint_id, archived));
    }
    let _process_fixture = crate::protected_content_runtime::tests::register_runtime_custody_process_providers_for_test_registry(
        dir.path(),
        &registry,
    )
    .await;
    crate::protected_content_runtime::tests::register_runtime_custody_mock_media_provider_for_test_registry(
        dir.path(),
        &registry,
    )
    .await;

    let resume = |uri: String| {
        let app = app.clone();
        let token = creator_token.clone();
        async move {
            post_library(
                app,
                &token,
                "publish",
                json!({ "uri": uri, "protection": { "mode": "runtime_custody_resume" } }),
            )
            .await
        }
    };
    for (uri, stage, old_mint_id, archived) in seeded {
        if stage == "authority_drift" || stage == "v1_prepared" {
            // The file is not the one the attempt prepared: refused, and since
            // that attempt sent nothing, answered by Start over.
            let (_, refused) = publish(uri.clone(), "0x5", false).await;
            assert_eq!(
                refused["attempt_conflict"]["reason"], "authority_changed",
                "{refused}"
            );
            assert_eq!(
                refused["attempt_conflict"]["can_start_over"], true,
                "{refused}"
            );
            let (_, started_over) = post_library(
                app.clone(),
                &creator_token,
                "discard_protection",
                json!({ "uri": uri }),
            )
            .await;
            assert_eq!(started_over["data"]["discarded"], true, "{started_over}");
            let (_, proceeded) = publish(uri.clone(), "0x5", false).await;
            assert_eq!(
                proceeded["message"], RECOVERY_PENDING_MESSAGE,
                "{proceeded}"
            );
            assert!(journal.load(old_mint_id).is_err());
            continue;
        }
        let (status, answer) = publish(uri.clone(), "0x5", true).await;
        assert_eq!(status, StatusCode::OK, "{stage}");
        assert_eq!(
            answer["message"], RECOVERY_PENDING_MESSAGE,
            "{stage}: {answer}"
        );

        let current = journal
            .current_attempt(&creator.principal_id, &uri, source_storage)
            .unwrap();
        assert_eq!(current.attempt(), 1, "{stage}");
        let new_mint = crate::protected_content_runtime::runtime_custody_open_mint_for_source(
            dir.path(),
            &creator.principal_id,
            &uri,
            source_storage,
        )
        .unwrap()
        .expect("the new attempt has its own mint");
        assert_ne!(new_mint.draft().mint_id(), old_mint_id, "{stage}");
        assert_eq!(
            new_mint.creator_state().unwrap().desired_terms().copies(),
            "0x5",
            "{stage}"
        );
        assert!(journal.load(old_mint_id).is_err(), "{stage}: moved aside");
        let (directory, note) = archived_attempt(dir.path(), archived.request_id());
        assert!(
            directory
                .join(hex::encode(old_mint_id.as_bytes()))
                .is_file(),
            "{stage}: the old record is kept, aside"
        );
        assert_eq!(note["stage"], stage);
        assert_eq!(note["reason"], "new_attempt");
        assert_eq!(note["chain"]["transaction"], "none");
        assert_eq!(
            note["chain"]["approval_declined"],
            stage == "approval_pending",
            "{stage}"
        );
    }

    // Sent, mined, and settled without a listing, each from a real first
    // attempt: kept. A new mint at other terms is refused with the terms
    // named, nothing moves, no Start over is offered, and Resume finishes it.
    for (name, stage) in [
        ("sent.mp4", "transaction_sent"),
        ("mined.mp4", "transaction_mined"),
        ("settled.mp4", "listing_not_assembled"),
    ] {
        let uri = format!("{root}/Creator/{name}");
        let (status, _, upload) =
            put_library_upload(app.clone(), &creator_token, &uri, b"media").await;
        assert_eq!(status, StatusCode::OK, "{upload}");
        let (_, first) = publish(uri.clone(), "0x2", true).await;
        assert_eq!(
            first["message"], RECOVERY_PENDING_MESSAGE,
            "{stage}: {first}"
        );
        wallet_provider
            .provider
            .complete_latest_transaction_approval()
            .await;
        if stage != "transaction_sent" {
            if stage == "transaction_mined" {
                set_mock_protected_content_chain_receipt_error();
            } else {
                set_mock_runtime_listing_publish_failure(true);
            }
            let (_, stopped) = publish(uri.clone(), "0x2", false).await;
            assert_eq!(stopped["status"], "error", "{stage}: {stopped}");
            reset_mock_protected_content_chain_mode();
            set_mock_runtime_listing_publish_failure(false);
        }
        let kept = crate::protected_content_runtime::runtime_custody_open_mint_for_source(
            dir.path(),
            &creator.principal_id,
            &uri,
            source_storage,
        )
        .unwrap()
        .unwrap();
        let (_, answer) = publish(uri.clone(), "0x5", true).await;
        assert_eq!(answer["status"], "error", "{stage}: {answer}");
        assert_eq!(
            answer["creator_mint"]["differing_terms"],
            json!(["copies"]),
            "{stage}: {answer}"
        );
        assert_eq!(answer["creator_mint"]["can_start_over"], false, "{stage}");
        assert_eq!(answer["creator_mint"]["can_resume"], true, "{stage}");
        assert!(
            journal.load(kept.draft().mint_id()).is_ok(),
            "{stage}: kept"
        );
        assert_eq!(
            journal
                .current_attempt(&creator.principal_id, &uri, source_storage)
                .unwrap()
                .attempt(),
            0,
            "{stage}"
        );
        let (_, resumed) = resume(uri.clone()).await;
        assert_eq!(resumed["status"], "ok", "{stage}: {resumed}");
    }

    // A caller that does not ask for a new mint (Library) gets one as soon as
    // its terms differ from an unfinished attempt's.
    let uri = format!("{root}/Creator/library.mp4");
    let (status, _, upload) = put_library_upload(app.clone(), &creator_token, &uri, b"media").await;
    assert_eq!(status, StatusCode::OK, "{upload}");
    let (_, first) = publish(uri.clone(), "0x2", false).await;
    assert_eq!(first["message"], RECOVERY_PENDING_MESSAGE, "{first}");
    let first_mint = crate::protected_content_runtime::runtime_custody_open_mint_for_source(
        dir.path(),
        &creator.principal_id,
        &uri,
        source_storage,
    )
    .unwrap()
    .unwrap();
    // The same terms continue the same attempt.
    let (_, again) = publish(uri.clone(), "0x2", false).await;
    assert_eq!(again["message"], RECOVERY_PENDING_MESSAGE, "{again}");
    assert_eq!(
        journal
            .current_attempt(&creator.principal_id, &uri, source_storage)
            .unwrap()
            .attempt(),
        0
    );
    let (_, other) = publish(uri.clone(), "0x5", false).await;
    assert_eq!(other["message"], RECOVERY_PENDING_MESSAGE, "{other}");
    let current = journal
        .current_attempt(&creator.principal_id, &uri, source_storage)
        .unwrap();
    assert_eq!(current.attempt(), 1);
    let second_mint = crate::protected_content_runtime::runtime_custody_open_mint_for_source(
        dir.path(),
        &creator.principal_id,
        &uri,
        source_storage,
    )
    .unwrap()
    .unwrap();
    assert_ne!(second_mint.draft().mint_id(), first_mint.draft().mint_id());
    assert!(journal.load(first_mint.draft().mint_id()).is_err());

    // Once the new attempt has sent its transaction, Library's other terms are
    // refused with the terms named, and nothing is archived.
    wallet_provider
        .provider
        .complete_latest_transaction_approval()
        .await;
    let (_, minted) = publish(uri.clone(), "0x7", false).await;
    assert_eq!(minted["status"], "error", "{minted}");
    assert_eq!(
        minted["creator_mint"]["differing_terms"],
        json!(["copies"]),
        "{minted}"
    );
    assert!(journal.load(second_mint.draft().mint_id()).is_ok());
    assert_eq!(
        journal
            .current_attempt(&creator.principal_id, &uri, source_storage)
            .unwrap()
            .attempt(),
        1
    );
}

/// Starting over is an action the creator takes from the app that offered it,
/// so both surfaces that can protect a file can also set a stalled attempt
/// aside. The rule about WHEN that is allowed is not here — it is enforced
/// beneath this route, and neither app is trusted with it.
#[tokio::test]
async fn test_discard_protection_is_reachable_from_both_protecting_apps() {
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Documents/never-protected.txt");

    for capsule in [LIBRARY_CAPSULE_ID, CREATOR_CAPSULE_ID] {
        let token = app_token_for_authority(dir.path(), capsule, &authority);
        let (status, payload) = post_library(
            app.clone(),
            &token,
            "discard_protection",
            json!({ "uri": uri }),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "capsule={capsule}");
        // Nothing was ever recorded for this object, so there is nothing to
        // drop and the answer says exactly that: a successful answer carrying
        // `discarded: false`, never an error. (This previously asserted the
        // whole payload equalled `null`, which no route response can be, and
        // which contradicted the very next line.)
        assert_eq!(payload["status"], "ok", "capsule={capsule}");
        assert_eq!(payload["error"], json!(null), "capsule={capsule}");
        assert_eq!(payload["data"]["discarded"], false, "capsule={capsule}");
        assert_eq!(
            payload["data"]["schema"], "elastos.library.protection-discarded/v1",
            "capsule={capsule}"
        );
    }
}

#[tokio::test]
async fn test_creator_token_is_refused_library_only_ops() {
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), CREATOR_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Creator/refused.txt");

    for op in ["list", "write", "trash"] {
        let body = json!({ "uri": uri }).to_string();
        let response = app
            .clone()
            .oneshot(
                test_browser_request("localhost:61180", "null")
                    .method("POST")
                    .uri(format!("/api/provider/object/{op}"))
                    .header("x-elastos-home-token", &token)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "op={op}");
    }
}

/// A copy someone owns can always be built again, and one they do not own
/// cannot be built at all.
///
/// The `.ddrm` file is made of public material — the metadata document the
/// token URI resolves to, and the content the listing names — so the only
/// question the door asks is whether the chain grants this account the access
/// token. Buying and minting both write the file as a side effect and neither
/// offers a way to ask again, which left a person who owned something and
/// could not see it with nothing to press.
#[tokio::test]
async fn test_runtime_custody_download_rebuilds_an_owned_copy_and_refuses_one_that_is_not() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, wallet_provider) = wallet_chain_test_state_with_observer(dir.path()).await;
    let registry = state.provider_registry.as_ref().unwrap().clone();
    registry
        .register_sub_provider("content", Arc::new(MockContentProvider))
        .await
        .unwrap();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();
    reset_mock_chain_raw_requests();

    let authority = passkey_authority_with_profile(dir.path(), "owner");
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let wallet_account_id = wallet_provider
        .provider
        .seed_managed_evm_account_for_principal(&authority.principal_id)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_provider.provider,
        &authority.principal_id,
        "eip155:8453",
        &wallet_account_id,
        10,
    )
    .await;
    let uri = format!(
        "{}/Documents/protected-download",
        crate::auth::principal_localhost_root(&authority.principal_id)
    );
    let publish_input =
        runtime_custody_creator_test_input(&authority.principal_id, &uri, 0x94, &wallet_account_id);
    let facts = seed_completed_runtime_custody_mint(dir.path(), &publish_input);
    seed_runtime_custody_creator_listing_for_buy(
        dir.path(),
        &authority.principal_id,
        &facts,
        MOCK_MANAGED_EVM_ADDRESS,
        true,
    );
    // The metadata document the token URI resolves to. The rebuild reads it to
    // learn what the copy protects, exactly as a marketplace indexer would.
    reset_mock_immutable_content_objects();
    seed_mock_immutable_content_object(
        TEST_CIDV0,
        "protected-content-metadata",
        "metadata.json",
        serde_json::to_vec(&json!({
            "name": "protected-download",
            "media": { "contentType": "video/mp4" },
        }))
        .unwrap(),
        None,
        None,
        Vec::new(),
    );
    let app = gateway_router(state);
    let request = json!({ "mint_id": hex::encode(facts.mint_id.as_bytes()) });

    // The chain says this account holds no such grant. Nothing is written.
    set_mock_protected_content_purchase_access_denied();
    let (_, refused) =
        post_library(app.clone(), &token, "download_owned_copy", request.clone()).await;
    assert_eq!(refused["status"], "error");
    assert_eq!(
        refused["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_DOWNLOAD_DENIED_MESSAGE
    );

    // The grant is readable, so the copy is theirs and the file is rebuilt.
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();
    let (status, built) =
        post_library(app.clone(), &token, "download_owned_copy", request.clone()).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(built["status"], "ok", "{built}");
    assert_eq!(
        built["data"]["schema"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_DOWNLOAD_SCHEMA_V1
    );
    let capsule_uri = built["data"]["capsule_uri"]
        .as_str()
        .expect("a rebuilt copy names the file it wrote")
        .to_string();
    assert!(capsule_uri.ends_with(".ddrm"), "{capsule_uri}");

    // Asking twice is the whole point: a person presses this when the file is
    // missing, and pressing it again has to be safe.
    let (_, again) = post_library(app, &token, "download_owned_copy", request).await;
    assert_eq!(again["status"], "ok", "{again}");
    assert_eq!(again["data"]["capsule_uri"], capsule_uri);
}

/// The mint `package` names, as a digest.
fn granted_test_mint_id(
    package: &crate::protected_content_runtime::RuntimePortableListingPackage,
) -> elastos_protected_content_contracts::Digest32 {
    elastos_protected_content_contracts::Digest32::new(
        hex::decode(&package.mint_id).unwrap().try_into().unwrap(),
    )
}

/// A download refused for any reason writes no listing and no owned copy.
fn assert_nothing_granted_was_written(
    buyer: &AdoptionBuyer,
    package: &crate::protected_content_runtime::RuntimePortableListingPackage,
) {
    let mint_id = granted_test_mint_id(package);
    assert!(
        crate::protected_content_runtime::load_runtime_custody_listing(
            buyer.runtime.path(),
            mint_id
        )
        .unwrap()
        .is_none(),
        "a refused download wrote a listing"
    );
    assert!(
        crate::protected_content_runtime::load_runtime_custody_purchase(
            buyer.runtime.path(),
            &buyer.buyer.principal_id,
            mint_id,
        )
        .unwrap()
        .is_none(),
        "a refused download wrote an owned copy"
    );
}

/// Access is the chain's to decide, not how it was come by: an account the
/// chain grants the item -- a channel admin, say -- downloads it with no
/// purchase anywhere, the copy says `granted`, and it opens through the
/// normal open path. Once the grant is gone at the finalized block, the copy
/// no longer opens.
#[tokio::test]
async fn chain_granted_access_downloads_and_opens_without_a_purchase() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let buyer = adoption_buyer(&asset).await;
    // Only what the buyer's Home asks from here on.
    reset_mock_chain_raw_requests();
    let item = adoption_buy_offer_body(&package)["item"].clone();
    let (_, downloaded) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "download_owned_copy",
        json!({ "item": item }),
    )
    .await;
    assert_eq!(downloaded["status"], "ok", "{downloaded}");
    assert_eq!(downloaded["data"]["mint_id"], package.mint_id);
    assert_eq!(downloaded["data"]["acquisition"], "granted");
    // What the copy is, so the page opens it in the viewer its kind needs.
    assert_eq!(downloaded["data"]["content_kind"], "media");
    assert!(downloaded["data"]["capsule_uri"]
        .as_str()
        .is_some_and(|uri| uri.ends_with(".ddrm")));

    // Nothing was bought: no market purchase, and no transaction raised.
    assert!(
        crate::protected_content_market::load_runtime_market_purchase_by_key(
            buyer.runtime.path(),
            &buyer.buyer.principal_id,
            &package.chain_namespace,
            &package.ledger,
            &package.token_id,
        )
        .unwrap()
        .is_none()
    );
    assert_eq!(
        mock_chain_raw_request_count("resolve_protected_content_purchase"),
        0
    );

    // The listing is the asset's, on zero terms nobody could buy on.
    let mint_id = granted_test_mint_id(&package);
    let listing = crate::protected_content_runtime::load_runtime_custody_listing(
        buyer.runtime.path(),
        mint_id,
    )
    .unwrap()
    .expect("the granted copy has a listing");
    assert_eq!(
        listing.origin,
        crate::protected_content_runtime::RuntimeCustodyListingOrigin::Granted {
            asset_uri: format!("elastos://{}", package.metadata_cid),
        }
    );
    assert_eq!(listing.package.seller_address, package.operative);
    assert_eq!(listing.package.price, "0x0");
    assert_eq!(
        listing.package.pay_token,
        "0x0000000000000000000000000000000000000000"
    );
    assert_eq!(listing.package.payment_processor, None);
    assert_eq!(listing.package.quantity, "0x1");
    assert_eq!(listing.package.content_id, package.content_id);
    assert!(package.sealed_rights_policy_base64.is_some());
    assert_eq!(
        listing.package.sealed_rights_policy_base64, package.sealed_rights_policy_base64,
        "the Home that only saw the shared metadata must use the creator's exact seal",
    );

    // The owned copy says how it was come by, and carries the chain's grant
    // instead of a transaction.
    let owned = crate::protected_content_runtime::load_runtime_custody_purchase(
        buyer.runtime.path(),
        &buyer.buyer.principal_id,
        mint_id,
    )
    .unwrap()
    .expect("the granted copy is recorded");
    assert_eq!(
        owned.acquisition,
        crate::protected_content_runtime::RuntimeCustodyAcquisitionV1::Granted
    );
    assert_eq!(owned.listing_sha256, listing.portable_package_digest());
    let crate::protected_content_runtime::RuntimeCustodyPurchaseProgress::Granted {
        access_evidence,
        ..
    } = &owned.progress
    else {
        panic!("a granted copy records the grant: {:?}", owned.progress);
    };
    assert!(access_evidence.has_access);
    assert_eq!(
        access_evidence.content_access_id.as_deref(),
        Some(package.content_access_id.as_str())
    );

    // D4 includes the person's held copy on the shelf. Its absent package
    // link keeps Share unavailable, and the market sees this person's access.
    let (_, shelf) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "list_runtime_custody",
        json!({}),
    )
    .await;
    assert_eq!(shelf["status"], "ok", "{shelf}");
    let rows = shelf["data"]["listings"].as_array().unwrap();
    assert_eq!(rows.len(), 1, "{shelf}");
    assert_eq!(rows[0]["mint_id"], package.mint_id);
    assert_eq!(rows[0]["access_state"], "purchased");
    assert!(rows[0]["listing_uri"].is_null(), "{shelf}");
    let index = crate::protected_content_runtime::runtime_custody_listing_chain_index(
        buyer.runtime.path(),
        &buyer.buyer.principal_id,
    )
    .unwrap();
    assert_eq!(index.len(), 1);
    assert_eq!(index[0].access_state, "purchased");

    // The normal open path.
    reset_mock_chain_raw_requests();
    let player_token = projection_launch_token_for_authority_context(
        buyer.runtime.path(),
        ELACITY_PLAYER_CAPSULE_ID_FOR_TEST,
        &buyer.buyer,
    );
    let (_, opened) = post_library(
        buyer.app.clone(),
        &player_token,
        "open_viewer",
        json!({"mint_id": package.mint_id}),
    )
    .await;
    assert_eq!(opened["status"], "ok", "{opened}");
    assert_eq!(
        mock_chain_raw_request_count("resolve_protected_content_policy"),
        0,
        "Open must use the stored seal for the Wallet and release rather than resolving a provisional policy",
    );
    let viewer_handle = opened["data"]["viewer_session_handle"]
        .as_str()
        .unwrap()
        .to_string();
    let (_, _, clear_init) =
        crate::protected_content_runtime::tests::runtime_custody_gateway_media_parts_for_test()
            .into_iter()
            .next()
            .unwrap();
    let (_, init) = post_library(
        buyer.app.clone(),
        &player_token,
        "read_viewer",
        json!({"mint_id": package.mint_id, "viewer_session_handle": viewer_handle}),
    )
    .await;
    assert_eq!(init["status"], "ok", "{init}");
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(init["data"]["data"].as_str().unwrap())
            .unwrap(),
        clear_init
    );
    let (_, closed) = post_library(
        buyer.app.clone(),
        &player_token,
        "close_viewer",
        json!({"mint_id": package.mint_id, "viewer_session_handle": viewer_handle}),
    )
    .await;
    assert_eq!(closed["status"], "ok", "{closed}");

    // Downloading again is the same copy.
    let (_, again) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "download_owned_copy",
        json!({ "item": item }),
    )
    .await;
    assert_eq!(again["status"], "ok", "{again}");
    assert_eq!(
        again["data"]["capsule_uri"],
        downloaded["data"]["capsule_uri"]
    );
    assert_eq!(again["data"]["acquisition"], "granted");

    // The head still grants it, but the finalized block no longer does: the
    // copy no longer opens, because the open reads the grant at finalized.
    set_mock_protected_content_purchase_access_granted_at_head_only();
    let (_, refused) = post_library(
        buyer.app.clone(),
        &player_token,
        "open_viewer",
        json!({"mint_id": package.mint_id}),
    )
    .await;
    assert_eq!(refused["status"], "error", "{refused}");
    assert_eq!(
        refused["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_OPEN_DENIED_MESSAGE
    );
    crate::protected_content_runtime::tests::assert_no_unresolved_runtime_custody_release_for_test(
        buyer.runtime.path(),
    );
}

/// The receiving Home has a local Content service, but every file fetch in
/// this fixture crosses the real Carrier transport and inbound dispatcher.
/// Its receipt/ensure fixture remains local; those calls supply no bytes.
struct CarrierFetchedAdoptionContent {
    registry: std::sync::Weak<ProviderRegistry>,
    holder_did: String,
    holder_ticket: String,
    delegate: PublisherBindingContentProvider,
    fetched: std::sync::Arc<std::sync::Mutex<Vec<(String, String)>>>,
}

struct OwnedRetentionRouteProbe {
    service: &'static str,
    requests: std::sync::Arc<std::sync::Mutex<Vec<(&'static str, Value)>>>,
    content_cid: String,
}

#[async_trait::async_trait]
impl Provider for OwnedRetentionRouteProbe {
    async fn handle(&self, _request: ResourceRequest) -> Result<ResourceResponse, ProviderError> {
        Err(ProviderError::Provider("raw requests only".into()))
    }
    fn schemes(&self) -> Vec<&'static str> {
        vec![self.service]
    }
    fn name(&self) -> &'static str {
        self.service
    }
    async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
        self.requests
            .lock()
            .unwrap()
            .push((self.service, request.clone()));
        if self.service == "content" {
            panic!("local retention must use Content's internal local pin API, not ensure");
        }
        Ok(if request["cid"] == self.content_cid {
            json!({"status":"error", "code":"pin_failed"})
        } else {
            json!({"data":{}})
        })
    }
}

#[tokio::test]
async fn owned_materialization_routes_best_effort_through_content_local_pin() {
    let registry = ProviderRegistry::new();
    let mut package =
        crate::protected_content_runtime::tests::runtime_custody_listing_record_for_test(
            elastos_protected_content_contracts::Digest32::new([0x39; 32]),
            "person:local:retention-route",
            "fixture",
            crate::auth::now_ts(),
        )
        .package;
    package.content_cid = crate::carrier::tests::raw_bytes_cid(b"owned ciphertext fixture");
    package.metadata_cid = crate::carrier::tests::raw_bytes_cid(b"owned metadata fixture");
    let requests = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    for service in ["content", "ipfs"] {
        registry
            .register_sub_provider(
                service,
                std::sync::Arc::new(OwnedRetentionRouteProbe {
                    service,
                    requests: requests.clone(),
                    content_cid: package.content_cid.clone(),
                }),
            )
            .await
            .unwrap();
    }
    crate::api::gateway::gateway_provider_proxy::test_seams::materialize_owned_artifacts(
        &registry, &package,
    )
    .await;
    let requests = requests.lock().unwrap().clone();
    assert_eq!(
        requests.len(),
        2,
        "both artifacts are attempted, including after failed retention"
    );
    for ((service, request), cid) in requests
        .iter()
        .zip([&package.content_cid, &package.metadata_cid])
    {
        assert_eq!(*service, "ipfs");
        assert_eq!(request["op"], "pin");
        assert_eq!(request["cid"].as_str(), Some(cid.as_str()));
        assert_eq!(request["_runtime_invocation"]["source"], "content-provider");
        assert_eq!(request["_runtime_invocation"]["target"], "ipfs");
        assert_eq!(request["_runtime_invocation"]["op"], "pin");
        assert_eq!(
            request["_runtime_invocation"]["transport"],
            "runtime-local-provider-plane"
        );
        assert!(request["_runtime_invocation"]["carrier"].is_null());
    }
    assert!(
        crate::content::retain_local_via_provider(&registry, &package.content_cid)
            .await
            .is_err(),
        "a backend error cannot confirm retention"
    );
    assert!(
        crate::content::retain_local_via_provider(&registry, &package.metadata_cid)
            .await
            .is_err(),
        "a malformed backend answer cannot confirm retention"
    );
}

#[async_trait::async_trait]
impl Provider for CarrierFetchedAdoptionContent {
    async fn handle(&self, _request: ResourceRequest) -> Result<ResourceResponse, ProviderError> {
        Err(ProviderError::Provider("raw requests only".into()))
    }
    fn schemes(&self) -> Vec<&'static str> {
        vec!["content"]
    }
    fn name(&self) -> &'static str {
        "carrier-fetched-adoption-content"
    }
    async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
        if request["op"] != "fetch" {
            return self.delegate.send_raw(request).await;
        }
        let registry = self
            .registry
            .upgrade()
            .ok_or_else(|| ProviderError::Provider("test registry ended".into()))?;
        let cid = required_test_str(request, "cid")?;
        let path = request["path"].as_str().unwrap_or_default();
        let bytes = crate::carrier::tests::fetch_over_real_carrier_for_test(
            &registry,
            &self.holder_did,
            &self.holder_ticket,
            cid,
            path,
        )
        .await
        .map_err(|error| ProviderError::Provider(format!("real Carrier fetch: {error:#}")))?;
        self.fetched
            .lock()
            .unwrap()
            .push((cid.to_string(), path.to_string()));
        Ok(json!({"status":"ok", "data": {"cid":cid, "path":path,
            "data":base64::engine::general_purpose::STANDARD.encode(bytes)}}))
    }
}

/// Frozen b65178b82 listing/v1 decoder. In particular its closed Asset
/// variant has only asset_uri; sharing current origin types would miss an
/// N-1 reader rejection. Package and availability types are unchanged.
#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum B651ListingOrigin {
    LocalCreator {
        principal_id: String,
        listing_uri: String,
        package_sha256: String,
    },
    Imported {
        listing_uri: String,
        package_sha256: String,
    },
    Asset {
        asset_uri: String,
    },
    Granted {
        asset_uri: String,
    },
}

#[derive(Debug, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct B651ListingRecord {
    schema: String,
    origin: B651ListingOrigin,
    package: crate::protected_content_runtime::RuntimePortableListingPackage,
    availability: crate::protected_content_runtime::RuntimeCustodyListingAvailabilitySummary,
}

async fn assert_paid_add_legacy_readers_and_access(
    buyer: &AdoptionBuyer,
    mint_id: elastos_protected_content_contracts::Digest32,
    package: &crate::protected_content_runtime::RuntimePortableListingPackage,
    purchase_bytes: &[u8],
) -> crate::protected_content_runtime::RuntimeCustodyListingRecord {
    let record = crate::protected_content_runtime::load_runtime_custody_listing(
        buyer.runtime.path(),
        mint_id,
    )
    .unwrap()
    .unwrap();
    assert_eq!(&record.package, package);
    let purchase = crate::protected_content_runtime::load_runtime_custody_purchase(
        buyer.runtime.path(),
        &buyer.buyer.principal_id,
        mint_id,
    )
    .unwrap()
    .unwrap();
    assert_eq!(serde_json::to_vec(&purchase).unwrap(), purchase_bytes);
    crate::protected_content_runtime::verify_fresh_runtime_custody_availability(
        buyer.runtime.path(),
        &buyer.registry,
        &record,
        mint_id,
        crate::auth::now_ts(),
    )
    .await
    .unwrap();
    let index = crate::protected_content_runtime::runtime_custody_listing_chain_index(
        buyer.runtime.path(),
        &buyer.buyer.principal_id,
    )
    .unwrap();
    assert!(index.iter().any(|row| row.access_state == "purchased"));
    let (_, shelf) = post_library(
        buyer.app.clone(),
        &buyer.market_token,
        "list_runtime_custody",
        json!({}),
    )
    .await;
    assert_eq!(shelf["status"], "ok", "{shelf}");
    assert!(shelf["data"]["listings"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["mint_id"] == package.mint_id));
    let cids =
        crate::protected_content_runtime::runtime_listing_cids(buyer.runtime.path()).unwrap();
    assert!(cids.contains(&package.content_cid) && cids.contains(&package.metadata_cid));
    // Model the older Runtime's non-recursive listing directory scan too:
    // every JSON entry must remain a legacy listing, not extension metadata.
    let mut legacy_count = 0;
    for entry in std::fs::read_dir(
        buyer
            .runtime
            .path()
            .join("protected-content/runtime-listings"),
    )
    .unwrap()
    {
        let path = entry.unwrap().path();
        if path.extension().and_then(|value| value.to_str()) == Some("json") {
            let legacy: B651ListingRecord =
                serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
            assert_eq!(legacy.package, *package);
            legacy_count += 1;
        }
    }
    assert_eq!(legacy_count, 1);
    record
}

/// Add listing imports the creator's original package on a Home that has no
/// owner composition. Its verified known pool is the item's exact committee;
/// public metadata/chain proofs and ciphertext identity must remain intact.
#[cfg(unix)]
#[tokio::test]
async fn add_listing_imports_a_composition_mint_on_an_independent_known_pool_home() {
    use elastos_protected_content_contracts::KeyEnvelopeIdentityV1;
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();
    let asset = publish_two_runtime_market_asset().await;
    let original_package = serde_json::to_vec(&asset.package).unwrap();
    let owner_id = elastos_protected_content_contracts::Digest32::new(
        hex::decode(&asset.package.mint_id)
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let record = crate::protected_content_runtime::load_runtime_custody_listing(
        asset._runtime_a.path(),
        owner_id,
    )
    .unwrap()
    .unwrap();
    let crate::protected_content_runtime::RuntimeCustodyListingOrigin::LocalCreator {
        listing_uri,
        ..
    } = record.origin
    else {
        panic!("the fixture must be minted and published through real Library");
    };
    let buyer = adoption_buyer_on(&asset, BuyerPool::None).await;
    assert!(
        crate::protected_content_runtime::load_runtime_custody_composition(
            buyer.runtime.path(),
            buyer.registry.clone()
        )
        .unwrap()
        .is_none()
    );
    let now = crate::auth::now_ts();
    let (descriptor, pool_address) = keep_market_asset_pool(&asset, &buyer, now).await;
    let envelope = KeyEnvelopeIdentityV1::from_canonical_bytes(
        &base64::engine::general_purpose::STANDARD
            .decode(&asset.package.key_envelope_identity_base64)
            .unwrap(),
    )
    .unwrap();
    assert!(
        !crate::protected_content_runtime::runtime_custody_composition_holds_key_envelope(
            buyer.runtime.path(),
            &buyer.registry,
            &envelope
        )
        .unwrap()
    );
    let resolved = crate::protected_content_runtime::runtime_custody_pool_for_key_envelope(
        buyer.runtime.path(),
        buyer.registry.clone(),
        &envelope,
        now,
    )
    .await
    .unwrap();
    assert_eq!(resolved.source, "known");
    let identity =
        elastos_protected_content_runtime::RuntimeContentIdentityV1::from_canonical_bytes(
            &base64::engine::general_purpose::STANDARD
                .decode(asset.package.content_identity_base64.as_ref().unwrap())
                .unwrap(),
        )
        .unwrap();
    crate::protected_content_runtime::verify_non_holder_content(
        &buyer.registry,
        &asset.package.content_cid,
        &asset.package.content_id,
        &identity,
        None,
        crate::protected_content_runtime::NonHolderCheck::ManifestOnly,
        now,
    )
    .await
    .unwrap();
    assert!(
        crate::protected_content_runtime::load_runtime_custody_listing(
            buyer.runtime.path(),
            owner_id
        )
        .unwrap()
        .is_none()
    );
    let output = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let writer = super::listing_object::AddListingTraceWriter(output.clone());
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .without_time()
        .with_max_level(tracing::Level::INFO)
        .with_writer(move || writer.clone())
        .finish();
    let _subscriber = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();
    let response = buyer
        .app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/marketplace/listing")
                .header("x-elastos-home-token", &buyer.market_token)
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({"start":{"token_uri":listing_uri}})).unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let lookup_status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    assert_eq!(
        lookup_status,
        StatusCode::OK,
        "lookup body: {}; trace: {}",
        String::from_utf8_lossy(&bytes)
            .chars()
            .take(512)
            .collect::<String>(),
        String::from_utf8_lossy(&output.lock().unwrap())
            .chars()
            .take(4096)
            .collect::<String>()
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&bytes).unwrap(),
        json!({"legacy_listing":true})
    );
    let (status, imported) = post_library(
        buyer.app.clone(),
        &buyer.market_token,
        "import_runtime_custody",
        json!({"listing_uri":listing_uri}),
    )
    .await;
    let logged = String::from_utf8(output.lock().unwrap().clone()).unwrap();
    for stage in [
        "listing_fetch",
        "package_validation",
        "metadata_verification",
        "chain_verification",
    ] {
        assert!(
            logged
                .lines()
                .any(|line| line.contains(&format!("stage=\"{stage}\""))
                    && line.contains("outcome=\"ok\"")),
            "the real import must pass {stage} before reaching the regression: {logged}"
        );
    }
    assert_eq!(
        serde_json::to_vec(&asset.package).unwrap(),
        original_package
    );
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        imported["status"], "ok",
        "an independent Home must import the verified original listing: {imported}"
    );
    assert_eq!(imported["data"]["status"], "verified");
    let local_hex = imported["data"]["mint_id"].as_str().unwrap();
    let local_id = elastos_protected_content_contracts::Digest32::new(
        hex::decode(local_hex).unwrap().try_into().unwrap(),
    );
    assert_ne!(
        local_id, owner_id,
        "the independent Home uses pool-bound owner roots"
    );
    let local = crate::protected_content_runtime::load_runtime_custody_listing(
        buyer.runtime.path(),
        local_id,
    )
    .unwrap()
    .unwrap();
    local.validate().unwrap();
    let source_hash = hex::encode(sha2::Sha256::digest(&original_package));
    assert_eq!(local.origin.listing_uri(), Some(listing_uri.as_str()));
    let crate::protected_content_runtime::RuntimeCustodyListingOrigin::Asset {
        source_listing: Some(source),
        ..
    } = &local.origin
    else {
        panic!("non-holder import must retain verified source provenance");
    };
    assert_eq!(source.package_sha256, source_hash);
    assert_eq!(local.package.price, asset.package.price);
    assert_eq!(local.package.quantity, asset.package.quantity);
    assert_eq!(
        local.package.publisher_profile_did,
        format!(
            "did:pkh:eip155:8453:{}",
            asset.package.seller_address.to_ascii_lowercase()
        )
    );
    assert_ne!(
        local.portable_package_digest(),
        format!("sha256:{source_hash}")
    );
    let cids =
        crate::protected_content_runtime::runtime_listing_cids(buyer.runtime.path()).unwrap();
    for cid in [
        listing_uri.strip_prefix("elastos://").unwrap(),
        asset.package.metadata_cid.as_str(),
        asset.package.content_cid.as_str(),
    ] {
        assert!(cids.contains(cid));
    }
    let (fresh_draft, _) =
        crate::protected_content_runtime::verify_fresh_runtime_custody_availability(
            buyer.runtime.path(),
            &buyer.registry,
            &local,
            local_id,
            crate::auth::now_ts(),
        )
        .await
        .unwrap();
    assert_eq!(
        fresh_draft.mint_id(),
        local_id,
        "Open's strict local identity check must pass"
    );
    let (_, repeat) = post_library(
        buyer.app.clone(),
        &buyer.market_token,
        "import_runtime_custody",
        json!({"listing_uri":listing_uri}),
    )
    .await;
    assert_eq!(repeat["status"], "ok", "{repeat}");
    assert_eq!(repeat["data"]["mint_id"], local_hex);
    let (_, shelf) = post_library(
        buyer.app.clone(),
        &buyer.market_token,
        "list_runtime_custody",
        json!({}),
    )
    .await;
    crate::protected_content_runtime::tests::marketplace_listing_consumer_for_test(&shelf["data"]);
    let row = &shelf["data"]["listings"][0];
    assert_eq!(
        row["published_at"],
        Value::Null,
        "local adoption does not invent a publication date"
    );
    assert_eq!(row["availability"]["status"], "last_verified_fetch");
    assert_eq!(row["availability"]["observed_replicas"], 0);
    assert_eq!(row["availability"]["receipt_digest"], "");
    assert!(
        shelf["data"]["listings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["mint_id"] == local_hex),
        "an imported offer must remain visible before purchase: {shelf}"
    );
    let player_token = app_token_for_authority(
        buyer.runtime.path(),
        crate::protected_content_runtime::ELACITY_PLAYER_CAPSULE_ID,
        &buyer.buyer,
    );
    let (_, denied) = post_library(
        buyer.app.clone(),
        &player_token,
        "open_viewer",
        json!({"mint_id":local_hex}),
    )
    .await;
    assert_eq!(
        denied["status"], "error",
        "Add alone must not grant access: {denied}"
    );
    // The immutable listing's own verified file hash is still enforced.
    let source_cid = listing_uri.strip_prefix("elastos://").unwrap();
    let source_bytes = asset
        .shared_content
        .lock()
        .unwrap()
        .get_mut(source_cid)
        .unwrap()
        .insert(
            "listing.json".to_string(),
            b"tampered source package".to_vec(),
        )
        .unwrap();
    let (_, tampered) = post_library(
        buyer.app.clone(),
        &buyer.market_token,
        "import_runtime_custody",
        json!({"listing_uri":listing_uri}),
    )
    .await;
    asset
        .shared_content
        .lock()
        .unwrap()
        .get_mut(source_cid)
        .unwrap()
        .insert("listing.json".to_string(), source_bytes);
    assert_eq!(tampered["status"], "error", "{tampered}");
    let after = crate::protected_content_runtime::load_runtime_custody_listing(
        buyer.runtime.path(),
        local_id,
    )
    .unwrap()
    .unwrap();
    assert_eq!(after.package, local.package);
    assert_eq!(after.origin, local.origin);
    let mut conflicting = after.clone();
    let crate::protected_content_runtime::RuntimeCustodyListingOrigin::Asset {
        source_listing: Some(source),
        ..
    } = &mut conflicting.origin
    else {
        unreachable!()
    };
    source.package_sha256 = "cd".repeat(32);
    crate::protected_content_runtime::persist_runtime_custody_listing(
        buyer.runtime.path(),
        &conflicting,
    )
    .unwrap();
    let (_, refused) = post_library(
        buyer.app.clone(),
        &buyer.market_token,
        "import_runtime_custody",
        json!({"listing_uri":listing_uri}),
    )
    .await;
    assert_eq!(
        refused["status"], "error",
        "conflicting source provenance must not be overwritten: {refused}"
    );
    let unchanged = crate::protected_content_runtime::load_runtime_custody_listing(
        buyer.runtime.path(),
        local_id,
    )
    .unwrap()
    .unwrap();
    assert_eq!(unchanged.origin, conflicting.origin);
    crate::protected_content_runtime::persist_runtime_custody_listing(buyer.runtime.path(), &after)
        .unwrap();
    // Existing acquisition records remain authoritative. Exercise the real
    // grant/market adoption paths, then Add, without rewriting either purchase.
    // Fresh availability and the purchase access index are the checks consumed
    // by Open; this fixture does not emulate a remote pool release service.
    for granted in [true, false] {
        let existing_buyer = adoption_buyer_on(&asset, BuyerPool::None).await;
        let write = crate::custody_consent::lock_custody_writes().await;
        crate::custody_pool_resolver::keep_known_pool_for_test(
            &write,
            existing_buyer.runtime.path(),
            &pool_address,
            &descriptor,
            crate::auth::now_ts(),
        )
        .unwrap();
        drop(write);
        if granted {
            download_granted_test_copy(&existing_buyer, &asset.package).await;
        } else {
            complete_adoption_market_purchase(&existing_buyer, &asset.package).await;
        }
        let before = crate::protected_content_runtime::load_runtime_custody_listing(
            existing_buyer.runtime.path(),
            local_id,
        )
        .unwrap()
        .unwrap();
        let (_, before_shelf) = post_library(
            existing_buyer.app.clone(),
            &existing_buyer.market_token,
            "list_runtime_custody",
            json!({}),
        )
        .await;
        crate::protected_content_runtime::tests::marketplace_listing_consumer_for_test(
            &before_shelf["data"],
        );
        let purchase_before = serde_json::to_vec(
            &crate::protected_content_runtime::load_runtime_custody_purchase(
                existing_buyer.runtime.path(),
                &existing_buyer.buyer.principal_id,
                local_id,
            )
            .unwrap()
            .unwrap(),
        )
        .unwrap();
        let persisted_path = existing_buyer
            .runtime
            .path()
            .join("protected-content/runtime-listings")
            .join(format!("{local_hex}.json"));
        if !granted {
            let old: B651ListingRecord =
                serde_json::from_slice(&std::fs::read(&persisted_path).unwrap())
                    .expect("the actual paid Asset must be readable by b651 before Add");
            assert_eq!(old.package, before.package);
            assert!(matches!(old.origin, B651ListingOrigin::Asset { .. }));
            // Force the optional second write to fail after the atomic base
            // write. The existing paid package must stay usable and a real
            // verified Add retry must repair the missing extension.
            let extension_root = existing_buyer
                .runtime
                .path()
                .join("protected-content/runtime-listing-sources");
            std::fs::write(&extension_root, b"fixture blocks the extension directory").unwrap();
            let (_, failed) = post_library(
                existing_buyer.app.clone(),
                &existing_buyer.market_token,
                "import_runtime_custody",
                json!({"listing_uri":listing_uri}),
            )
            .await;
            assert_eq!(failed["status"], "error", "{failed}");
            let usable = assert_paid_add_legacy_readers_and_access(
                &existing_buyer,
                local_id,
                &before.package,
                &purchase_before,
            )
            .await;
            assert!(matches!(
                usable.origin,
                crate::protected_content_runtime::RuntimeCustodyListingOrigin::Asset {
                    source_listing: None,
                    ..
                }
            ));
            std::fs::remove_file(extension_root).unwrap();
        }
        let (_, added) = post_library(
            existing_buyer.app.clone(),
            &existing_buyer.market_token,
            "import_runtime_custody",
            json!({"listing_uri":listing_uri}),
        )
        .await;
        assert_eq!(added["status"], "ok", "existing granted={granted}: {added}");
        let after = crate::protected_content_runtime::load_runtime_custody_listing(
            existing_buyer.runtime.path(),
            local_id,
        )
        .unwrap()
        .unwrap();
        if !granted {
            assert_eq!(
                serde_json::to_vec(&after.package).unwrap(),
                serde_json::to_vec(&before.package).unwrap()
            );
            assert_eq!(
                after.portable_package_digest(),
                before.portable_package_digest()
            );
        }
        let purchase_after = serde_json::to_vec(
            &crate::protected_content_runtime::load_runtime_custody_purchase(
                existing_buyer.runtime.path(),
                &existing_buyer.buyer.principal_id,
                local_id,
            )
            .unwrap()
            .unwrap(),
        )
        .unwrap();
        assert_eq!(
            purchase_after, purchase_before,
            "Add must not rewrite acquisition/account bindings"
        );
        crate::protected_content_runtime::verify_fresh_runtime_custody_availability(
            existing_buyer.runtime.path(),
            &existing_buyer.registry,
            &after,
            local_id,
            crate::auth::now_ts(),
        )
        .await
        .unwrap();
        let index = crate::protected_content_runtime::runtime_custody_listing_chain_index(
            existing_buyer.runtime.path(),
            &existing_buyer.buyer.principal_id,
        )
        .unwrap();
        assert!(
            index.iter().any(|row| row.access_state == "purchased"),
            "the existing acquisition must still authorize its holder"
        );
        assert!(
            crate::protected_content_runtime::load_runtime_custody_purchase(
                existing_buyer.runtime.path(),
                "person:local:unrelated-reader",
                local_id
            )
            .unwrap()
            .is_none()
        );
        assert_eq!(after.origin.listing_uri(), Some(listing_uri.as_str()));
        if !granted {
            // First require successful Add, unchanged package/purchase,
            // positive freshness and purchased access above. Only then ask
            // the frozen older Runtime's decoder to read the upgraded file.
            let old: B651ListingRecord =
                serde_json::from_slice(&std::fs::read(&persisted_path).unwrap())
                    .expect("Add must keep an existing paid listing readable by the N-1 Runtime");
            assert_eq!(old.schema, after.schema);
            assert_eq!(old.package, after.package);
            assert_eq!(old.availability, after.availability);
            assert_eq!(
                serde_json::to_value(old.origin).unwrap(),
                json!({
                    "kind":"asset","asset_uri":format!("elastos://{}",asset.package.metadata_cid)
                })
            );
            let extension_path = existing_buyer
                .runtime
                .path()
                .join("protected-content/runtime-listing-sources")
                .join(format!("{local_hex}.json"));
            let valid_bytes = std::fs::read(&extension_path).unwrap();
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(
                std::fs::metadata(&extension_path)
                    .unwrap()
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
            let valid: Value = serde_json::from_slice(&valid_bytes).unwrap();
            std::fs::set_permissions(&extension_path, std::fs::Permissions::from_mode(0o644))
                .unwrap();
            let unsafe_mode = crate::protected_content_runtime::load_runtime_custody_listing(
                existing_buyer.runtime.path(),
                local_id,
            )
            .unwrap()
            .unwrap();
            crate::protected_content_runtime::write_owner_only_bytes(&extension_path, &valid_bytes)
                .unwrap();
            assert!(
                matches!(
                    unsafe_mode.origin,
                    crate::protected_content_runtime::RuntimeCustodyListingOrigin::Asset {
                        source_listing: None,
                        ..
                    }
                ),
                "non-owner-only provenance must be ignored without rejecting the paid base"
            );
            // A corrupt FIFO must not block a Tokio worker or the paid
            // listing. The watchdog releases the old blocking-open behavior
            // so a regression fails within seconds and leaves no reader task.
            std::fs::remove_file(&extension_path).unwrap();
            use std::os::unix::ffi::OsStrExt as _;
            use std::os::unix::fs::OpenOptionsExt as _;
            let fifo_name = std::ffi::CString::new(extension_path.as_os_str().as_bytes()).unwrap();
            assert_eq!(unsafe { libc::mkfifo(fifo_name.as_ptr(), 0o600) }, 0);
            let (done, done_rx) = std::sync::mpsc::channel();
            let (reader_started, reader_started_rx) = std::sync::mpsc::channel();
            let fifo_path = extension_path.clone();
            let watchdog = std::thread::spawn(move || {
                reader_started_rx.recv().unwrap();
                if done_rx
                    .recv_timeout(std::time::Duration::from_secs(2))
                    .is_ok()
                {
                    return false;
                }
                let _release = std::fs::OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW)
                    .open(fifo_path)
                    .unwrap();
                done_rx
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .unwrap();
                true
            });
            let home = existing_buyer.runtime.path().to_path_buf();
            let (fifo_record, elapsed) = tokio::task::spawn_blocking(move || {
                let _ = reader_started.send(());
                let started = std::time::Instant::now();
                let record =
                    crate::protected_content_runtime::load_runtime_custody_listing(&home, local_id);
                let _ = done.send(());
                (record, started.elapsed())
            })
            .await
            .unwrap();
            let released = watchdog.join().unwrap();
            crate::protected_content_runtime::write_owner_only_bytes(&extension_path, &valid_bytes)
                .unwrap();
            assert!(
                !released && elapsed < std::time::Duration::from_secs(1),
                "FIFO provenance blocked a paid listing for {elapsed:?}"
            );
            assert!(matches!(
                fifo_record.unwrap().unwrap().origin,
                crate::protected_content_runtime::RuntimeCustodyListingOrigin::Asset {
                    source_listing: None,
                    ..
                }
            ));
            let mut invalid = vec![
                None,
                Some(b"invalid extension JSON".to_vec()),
                Some(vec![b' '; 4097]),
            ];
            for (field, value) in [
                ("schema", json!("unknown-extension")),
                ("mint_id", json!("aa".repeat(32))),
                ("local_package_sha256", json!("bb".repeat(32))),
                ("asset_cid", json!(asset.package.content_cid)),
            ] {
                let mut wrong = valid.clone();
                wrong[field] = value;
                invalid.push(Some(serde_json::to_vec(&wrong).unwrap()));
            }
            for bytes in invalid {
                let missing = bytes.is_none();
                match bytes {
                    Some(bytes) => crate::protected_content_runtime::write_owner_only_bytes(
                        &extension_path,
                        &bytes,
                    )
                    .unwrap(),
                    None => std::fs::remove_file(&extension_path).unwrap(),
                }
                let log_start = output.lock().unwrap().len();
                let usable = assert_paid_add_legacy_readers_and_access(
                    &existing_buyer,
                    local_id,
                    &before.package,
                    &purchase_before,
                )
                .await;
                if missing {
                    let logs =
                        String::from_utf8(output.lock().unwrap()[log_start..].to_vec()).unwrap();
                    assert!(
                        !logs.lines().any(|line| line.contains("WARN")
                            && line.contains("runtime-listing-sources")),
                        "missing optional provenance must be quiet"
                    );
                }
                assert!(matches!(
                    usable.origin,
                    crate::protected_content_runtime::RuntimeCustodyListingOrigin::Asset {
                        source_listing: None,
                        ..
                    }
                ));
                let (_, retry) = post_library(
                    existing_buyer.app.clone(),
                    &existing_buyer.market_token,
                    "import_runtime_custody",
                    json!({"listing_uri":listing_uri}),
                )
                .await;
                assert_eq!(
                    retry["status"], "ok",
                    "a fully verified Add must repair local provenance: {retry}"
                );
                let repaired = assert_paid_add_legacy_readers_and_access(
                    &existing_buyer,
                    local_id,
                    &before.package,
                    &purchase_before,
                )
                .await;
                assert_eq!(repaired.origin.listing_uri(), Some(listing_uri.as_str()));
                assert_eq!(std::fs::read(&extension_path).unwrap(), valid_bytes);
            }
        }
    }
}

/// Real Library mint/publication records, independent Runtime identities,
/// and real inbound Carrier dispatch. No contact grant or publication
/// seeding helper admits any of these reads.
#[tokio::test]
async fn live_stab_real_library_publication_delivers_over_carrier_to_an_entitled_home() {
    use elastos_protected_content_runtime::RuntimeContentIdentityV1;
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();
    let asset = publish_two_runtime_market_asset().await;
    let identity_bytes = base64::engine::general_purpose::STANDARD
        .decode(
            asset
                .package
                .content_identity_base64
                .as_deref()
                .expect("the current mint must carry its DASH v2 identity"),
        )
        .unwrap();
    let RuntimeContentIdentityV1::MediaDash(head) =
        RuntimeContentIdentityV1::from_canonical_bytes(&identity_bytes).unwrap()
    else {
        panic!("the real Library publication must use DASH v2, not legacy media");
    };
    assert_eq!(
        head.renditions().len(),
        2,
        "the v2 fixture publishes both video and audio"
    );
    assert!(
        asset.package.media_identity_base64.is_none(),
        "legacy media identity is absent"
    );
    let buyer = adoption_buyer(&asset).await;
    let (owner_key, owner_did) = elastos_identity::derive_did(&[0x5a; 32]);
    let (reader_key, reader_did) = elastos_identity::derive_did(&[0x5b; 32]);
    assert_ne!(owner_did, reader_did);
    assert!(
        crate::operator_control::granted_peer_actions(asset._runtime_a.path(), &reader_did)
            .unwrap_or_default()
            .is_empty()
    );
    crate::carrier::tests::register_pinned_ipfs(&asset.registry_a).await;
    let owner_node = crate::carrier::start_isolated_carrier_node_with_registry(
        &owner_key,
        &owner_did,
        asset._runtime_a.path().to_path_buf(),
        Some(std::sync::Arc::downgrade(&asset.registry_a)),
    )
    .await
    .unwrap();
    let ticket = crate::carrier::tests::encode_ticket_for(
        crate::carrier::tests::wait_for_direct_endpoint_addr(&owner_node.endpoint).await,
    );
    // Preserve the existing synthetic custody-node transport used by this
    // legacy key-release fixture. Only Content byte reads use this real
    // Carrier registry; the companion v3 test covers its real wrapper.
    let fetch_registry = std::sync::Arc::new(ProviderRegistry::new());
    let reader_node = crate::carrier::start_isolated_carrier_node_with_registry(
        &reader_key,
        &reader_did,
        buyer.runtime.path().to_path_buf(),
        Some(std::sync::Arc::downgrade(&fetch_registry)),
    )
    .await
    .unwrap();
    fetch_registry
        .set_carrier_invoker(std::sync::Arc::new(
            crate::carrier::CarrierProviderInvoker::with_carrier_endpoint_and_registry(
                reader_node.endpoint.clone(),
                std::sync::Arc::downgrade(&fetch_registry),
            ),
        ))
        .await;
    let fetched = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    buyer
        .registry
        .unregister_sub_provider("content")
        .await
        .unwrap();
    buyer
        .registry
        .register_sub_provider(
            "content",
            std::sync::Arc::new(CarrierFetchedAdoptionContent {
                registry: std::sync::Arc::downgrade(&fetch_registry),
                holder_did: owner_did.clone(),
                holder_ticket: ticket.clone(),
                delegate: PublisherBindingContentProvider {
                    inner: buyer.content.clone(),
                    typed_missing_paths: false,
                    ensured: std::sync::Mutex::new(BTreeMap::new()),
                },
                fetched: fetched.clone(),
            }),
        )
        .await
        .unwrap();

    // All published bytes, including the exact encrypted payload, must
    // survive the serialized request and the destination's peer authority.
    let published = asset.shared_content.lock().unwrap().clone();
    for (cid, files) in &published {
        assert!(
            crate::library::published_cid_audience(asset._runtime_a.path(), cid)
                .is_some_and(|audience| audience.any_peer),
            "actual publication omitted {cid}"
        );
        for (path, expected) in files {
            let received = crate::carrier::tests::fetch_over_real_carrier_for_test(
                &fetch_registry,
                &owner_did,
                &ticket,
                cid,
                path,
            )
            .await
            .unwrap_or_else(|error| panic!("published {cid}/{path}: {error:#}"));
            assert_eq!(&received, expected, "Carrier changed {cid}/{path}");
        }
    }
    // Local blocks/pins alone give an unrelated private file no authority.
    let private_cid = crate::carrier::tests::raw_bytes_cid(b"unrelated private fixture");
    asset.shared_content.lock().unwrap().insert(
        private_cid.clone(),
        BTreeMap::from([(
            "private.bin".to_string(),
            b"unrelated private fixture".to_vec(),
        )]),
    );
    assert_eq!(
        asset
            .registry_a
            .send_raw("ipfs", &json!({"op":"pin_status", "cid":private_cid}))
            .await
            .unwrap()["data"]["pinned"],
        true
    );
    let refused = crate::carrier::tests::fetch_over_real_carrier_for_test(
        &fetch_registry,
        &owner_did,
        &ticket,
        &private_cid,
        "private.bin",
    )
    .await
    .unwrap_err();
    assert!(format!("{refused:#}").contains(crate::carrier::CARRIER_PEER_REFUSED));

    reset_mock_chain_raw_requests();
    let item = adoption_buy_offer_body(&asset.package)["item"].clone();
    let (_, downloaded) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "download_owned_copy",
        json!({"item":item}),
    )
    .await;
    assert_eq!(downloaded["status"], "ok", "{downloaded}");
    assert_eq!(downloaded["data"]["acquisition"], "granted");
    for cid in [&asset.package.metadata_cid, &asset.package.content_cid] {
        assert!(
            fetched.lock().unwrap().iter().any(|(read, _)| read == cid),
            "download bypassed real Carrier for {cid}"
        );
    }
    assert_eq!(
        mock_chain_raw_request_count("resolve_protected_content_purchase"),
        0
    );
    let player_token = projection_launch_token_for_authority_context(
        buyer.runtime.path(),
        ELACITY_PLAYER_CAPSULE_ID_FOR_TEST,
        &buyer.buyer,
    );
    let mint_id = downloaded["data"]["mint_id"].as_str().unwrap();
    let (_, opened) = post_library(
        buyer.app.clone(),
        &player_token,
        "open_viewer",
        json!({"mint_id":mint_id}),
    )
    .await;
    assert_eq!(opened["status"], "ok", "{opened}");
    assert_eq!(
        opened["data"]["schema"], "elastos.library.runtime-custody-viewer/v2",
        "{opened}"
    );
    let handle = opened["data"]["viewer_session_handle"].as_str().unwrap();
    let (_, read) = post_library(
        buyer.app.clone(),
        &player_token,
        "read_viewer",
        json!({"mint_id":mint_id,"viewer_session_handle":handle}),
    )
    .await;
    assert_eq!(read["status"], "ok", "{read}");
    let (_, _, expected_init) =
        crate::protected_content_runtime::tests::runtime_custody_gateway_media_parts_for_test()
            .into_iter()
            .next()
            .unwrap();
    assert_eq!(
        base64::engine::general_purpose::STANDARD
            .decode(read["data"]["data"].as_str().unwrap())
            .unwrap(),
        expected_init
    );
    let _ = post_library(
        buyer.app.clone(),
        &player_token,
        "close_viewer",
        json!({"mint_id":mint_id,"viewer_session_handle":handle}),
    )
    .await;
    set_mock_protected_content_purchase_access_granted_at_head_only();
    let (_, denied) = post_library(
        buyer.app.clone(),
        &player_token,
        "open_viewer",
        json!({"mint_id":mint_id}),
    )
    .await;
    assert_eq!(denied["status"], "error", "{denied}");
    assert_eq!(
        denied["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_OPEN_DENIED_MESSAGE
    );
    crate::protected_content_runtime::tests::assert_no_unresolved_runtime_custody_release_for_test(
        buyer.runtime.path(),
    );
    crate::carrier::tests::shutdown_test_carrier_node(reader_node).await;
    crate::carrier::tests::shutdown_test_carrier_node(owner_node).await;
}

/// A cold reader learns a successor descriptor before asking Library for its
/// first copy. The actual mint remains bound to its original verified epoch.
#[cfg(unix)]
#[tokio::test]
async fn original_epoch_mint_downloads_after_learning_a_signed_successor() {
    use elastos_protected_content_contracts::{Digest32, KeyEnvelopeIdentityV1};
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let asset = publish_two_runtime_market_asset().await;
    let buyer = adoption_buyer_on(&asset, BuyerPool::None).await;
    let now = crate::auth::now_ts();
    let original =
        crate::protected_content_runtime::tests::process_fixture_pool_descriptor_for_test(
            &asset.process_fixture,
            elastos_protected_content_contracts::test_fixtures::runtime_issuer(0x5a),
            now,
        );
    let signed_successor =
        crate::custody_pool_resolver::tests::learn_successor_retain_original_for_test(
            buyer.runtime.path(),
            original,
            now,
        )
        .await;
    let package = &asset.package;
    let envelope = KeyEnvelopeIdentityV1::from_canonical_bytes(
        &base64::engine::general_purpose::STANDARD
            .decode(&package.key_envelope_identity_base64)
            .unwrap(),
    )
    .unwrap();
    assert!(
        !crate::protected_content_runtime::runtime_custody_composition_holds_key_envelope(
            buyer.runtime.path(),
            &buyer.registry,
            &envelope,
        )
        .unwrap(),
        "an installed local composition could bypass the known-pool resolver"
    );
    assert_eq!(signed_successor.epochs().len(), 2);
    assert!(signed_successor
        .verify(now)
        .unwrap()
        .epoch_for(&envelope)
        .is_some());
    reset_mock_chain_raw_requests();
    let item = adoption_buy_offer_body(package)["item"].clone();
    let (_, response) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "download_owned_copy",
        json!({"item": item}),
    )
    .await;
    assert_eq!(response["status"], "ok", "{response}");
    assert_eq!(response["data"]["acquisition"], "granted");
    let id = response["data"]["mint_id"].as_str().unwrap();
    let local_mint = Digest32::new(hex::decode(id).unwrap().try_into().unwrap());
    let copy = crate::protected_content_runtime::load_runtime_custody_listing(
        buyer.runtime.path(),
        local_mint,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        copy.package.key_envelope_identity_base64,
        package.key_envelope_identity_base64
    );
    assert_eq!(copy.package.content_cid, package.content_cid);
    assert_eq!(copy.package.content_access_id, package.content_access_id);
    assert_eq!(
        mock_chain_raw_request_count("resolve_protected_content_purchase"),
        0
    );

    set_mock_protected_content_purchase_access_denied();
    let (_, refused) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "download_owned_copy",
        json!({"mint_id": id}),
    )
    .await;
    assert_eq!(refused["status"], "error", "{refused}");
    assert_eq!(refused["code"], "no_access", "{refused}");
}

/// No grant, no copy: the refusal says the account has no access, as data,
/// and nothing is written.
#[tokio::test]
async fn chain_granted_download_refuses_an_account_without_access() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let buyer = adoption_buyer(&asset).await;
    set_mock_protected_content_purchase_access_denied();
    let (_, refused) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "download_owned_copy",
        json!({ "item": adoption_buy_offer_body(&package)["item"] }),
    )
    .await;
    assert_eq!(refused["status"], "error", "{refused}");
    assert_eq!(refused["code"], "no_access", "{refused}");
    assert_eq!(
        refused["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_DOWNLOAD_DENIED_MESSAGE
    );
    assert_nothing_granted_was_written(&buyer, &package);
}

/// A chain that cannot answer is not a "no": the download is unavailable,
/// says nothing about access, and writes nothing.
#[tokio::test]
async fn chain_granted_download_is_unavailable_when_the_chain_cannot_answer() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let buyer = adoption_buyer(&asset).await;
    set_mock_protected_content_purchase_access_error();
    let (_, refused) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "download_owned_copy",
        json!({ "item": adoption_buy_offer_body(&package)["item"] }),
    )
    .await;
    assert_eq!(refused["status"], "error", "{refused}");
    assert_ne!(refused["code"], "no_access", "{refused}");
    assert_eq!(
        refused["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_DOWNLOAD_UNAVAILABLE_MESSAGE
    );
    assert_nothing_granted_was_written(&buyer, &package);
}

/// Every identifier in the request is re-derived from the chain and the
/// asset folder: a KID or a chain the item does not have is refused before
/// access is even asked, and nothing is written.
#[tokio::test]
async fn chain_granted_download_refuses_identifiers_the_chain_does_not_bind() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let buyer = adoption_buyer(&asset).await;
    // Only what the buyer's Home asks from here on.
    reset_mock_chain_raw_requests();
    let item = adoption_buy_offer_body(&package)["item"].clone();
    let mut forged_kid = item.clone();
    forged_kid["kid"] = json!(format!("0x{}", "11".repeat(16)));
    let mut forged_chain = item.clone();
    forged_chain["chain_namespace"] = json!("eip155:1");
    let mut forged_network = item;
    forged_network["network"] = json!("another-network");
    for forged in [forged_kid, forged_chain, forged_network] {
        let (_, refused) = post_library(
            buyer.app.clone(),
            &buyer.library_token,
            "download_owned_copy",
            json!({ "item": forged }),
        )
        .await;
        assert_eq!(refused["status"], "error", "{refused}");
        assert_ne!(refused["code"], "no_access", "{refused}");
        assert_eq!(
            refused["message"],
            crate::protected_content_runtime::RUNTIME_CUSTODY_DOWNLOAD_DENIED_MESSAGE,
            "{refused}"
        );
        assert_nothing_granted_was_written(&buyer, &package);
    }
    assert_eq!(
        mock_chain_raw_request_count("resolve_protected_content_purchase_access"),
        0,
        "no access is asked about an item the request misnames"
    );
}

/// A granted listing carries zero terms nobody agreed to sell on. It is never
/// a purchase target, never on the shelf of listings to share, and never in
/// another person's view of what this Home holds.
#[tokio::test]
async fn chain_granted_listing_is_never_bought_or_shared() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let buyer = adoption_buyer(&asset).await;
    let (_, downloaded) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "download_owned_copy",
        json!({ "item": adoption_buy_offer_body(&package)["item"] }),
    )
    .await;
    assert_eq!(downloaded["status"], "ok", "{downloaded}");

    let other = passkey_authority_with_profile_role_credential(
        buyer.runtime.path(),
        "market-asset-other",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-market-asset-other",
    );
    let other_account = buyer
        .wallet
        .provider
        .seed_managed_evm_account_for_principal_with_index(&other.principal_id, 3)
        .await;
    set_mock_wallet_transaction_default(
        &buyer.wallet.provider,
        &other.principal_id,
        "eip155:8453",
        &other_account,
        10,
    )
    .await;
    let other_market_token =
        app_token_for_authority(buyer.runtime.path(), MARKETPLACE_CAPSULE_ID, &other);
    buyer.wallet.clear_requests().await;
    reset_mock_chain_raw_requests();
    for (token, who) in [
        (&other_market_token, "another person"),
        (&buyer.market_token, "the grantee"),
    ] {
        let (_, refused) = post_library(
            buyer.app.clone(),
            token,
            "buy",
            json!({"mint_id": package.mint_id}),
        )
        .await;
        assert_eq!(refused["status"], "error", "{who}: {refused}");
        assert_eq!(
            refused["message"],
            crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_DENIED_MESSAGE,
            "{who}: {refused}"
        );
    }
    assert!(
        buyer.wallet.requests.lock().await.is_empty(),
        "a granted listing raised a Wallet request"
    );
    assert_eq!(
        mock_chain_raw_request_count("resolve_protected_content_purchase"),
        0
    );

    let (_, shelf) = post_library(
        buyer.app.clone(),
        &other_market_token,
        "list_runtime_custody",
        json!({}),
    )
    .await;
    assert_eq!(shelf["status"], "ok", "{shelf}");
    assert_eq!(shelf["data"]["listings"], json!([]), "{shelf}");
    assert!(
        crate::protected_content_runtime::runtime_custody_listing_chain_index(
            buyer.runtime.path(),
            &other.principal_id,
        )
        .unwrap()
        .is_empty(),
        "another person's view of this Home holds the granted listing"
    );
}

/// A grant the head has and the finalized block does not yet is not a grant
/// to build a copy on: custody would refuse it. Nothing is written, and the
/// answer says the access is still being confirmed rather than missing.
#[tokio::test]
async fn chain_granted_download_waits_while_the_grant_is_only_at_the_head() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let buyer = adoption_buyer(&asset).await;
    set_mock_protected_content_purchase_access_granted_at_head_only();
    let (_, refused) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "download_owned_copy",
        json!({ "item": adoption_buy_offer_body(&package)["item"] }),
    )
    .await;
    assert_eq!(refused["status"], "error", "{refused}");
    assert_eq!(refused["code"], "access_confirming", "{refused}");
    assert_nothing_granted_was_written(&buyer, &package);
}

/// A KID binding the chain cannot state is the chain being unreachable, not
/// the item being misnamed: the download is unavailable, and nothing is
/// written.
#[tokio::test]
async fn chain_granted_download_is_unavailable_when_the_kid_binding_cannot_be_read() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let buyer = adoption_buyer(&asset).await;
    buyer
        .kid_binding_unavailable
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let (_, refused) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "download_owned_copy",
        json!({ "item": adoption_buy_offer_body(&package)["item"] }),
    )
    .await;
    assert_eq!(refused["status"], "error", "{refused}");
    assert_eq!(
        refused["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_DOWNLOAD_UNAVAILABLE_MESSAGE,
        "{refused}"
    );
    assert_nothing_granted_was_written(&buyer, &package);
}

/// A market purchase still under way is neither a purchase nor a grant to
/// download on: the download is refused, and nothing is adopted for it.
#[tokio::test]
async fn chain_granted_download_refuses_while_a_market_purchase_is_pending() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let buyer = adoption_buyer(&asset).await;
    set_mock_protected_content_purchase_access_denied();
    let (_, pending) = post_library(
        buyer.app.clone(),
        &buyer.market_token,
        "buy_offer",
        adoption_buy_offer_body(&package),
    )
    .await;
    assert_eq!(
        pending["buy_progress"]["stage"], "purchase_approval",
        "{pending}"
    );
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();
    let (_, refused) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "download_owned_copy",
        json!({ "item": adoption_buy_offer_body(&package)["item"] }),
    )
    .await;
    assert_eq!(refused["status"], "error", "{refused}");
    assert_eq!(
        refused["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_DOWNLOAD_DENIED_MESSAGE,
        "{refused}"
    );
    assert_nothing_granted_was_written(&buyer, &package);
}

/// Open, read the first part and close `mint_id` as the person
/// `player_token` names, asserting each step answers ok.
async fn assert_granted_test_copy_opens(
    buyer: &AdoptionBuyer,
    player_token: &str,
    mint_id: &str,
    who: &str,
) {
    let (_, opened) = post_library(
        buyer.app.clone(),
        player_token,
        "open_viewer",
        json!({"mint_id": mint_id}),
    )
    .await;
    assert_eq!(opened["status"], "ok", "{who}: {opened}");
    let viewer_handle = opened["data"]["viewer_session_handle"].clone();
    let (_, init) = post_library(
        buyer.app.clone(),
        player_token,
        "read_viewer",
        json!({"mint_id": mint_id, "viewer_session_handle": viewer_handle}),
    )
    .await;
    assert_eq!(init["status"], "ok", "{who}: {init}");
    let (_, closed) = post_library(
        buyer.app.clone(),
        player_token,
        "close_viewer",
        json!({"mint_id": mint_id, "viewer_session_handle": viewer_handle}),
    )
    .await;
    assert_eq!(closed["status"], "ok", "{who}: {closed}");
}

/// The grantee downloads the copy here, so this Home holds a granted listing
/// on zero terms.
async fn download_granted_test_copy(
    buyer: &AdoptionBuyer,
    package: &crate::protected_content_runtime::RuntimePortableListingPackage,
) {
    let (_, downloaded) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "download_owned_copy",
        json!({ "item": adoption_buy_offer_body(package)["item"] }),
    )
    .await;
    assert_eq!(downloaded["status"], "ok", "{downloaded}");
    assert_eq!(downloaded["data"]["acquisition"], "granted");
}

/// A granted listing never stands in a buyer's way: another person on the
/// same Home who buys the item on the market adopts it on the terms they
/// paid, the real listing replaces the granted one, and both copies open.
#[tokio::test]
async fn chain_granted_listing_gives_way_to_another_persons_market_purchase() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let buyer = adoption_buyer(&asset).await;
    download_granted_test_copy(&buyer, &package).await;

    let other = passkey_authority_with_profile_role_credential(
        buyer.runtime.path(),
        "market-asset-other",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-market-asset-other",
    );
    let other_account = buyer
        .wallet
        .provider
        .seed_managed_evm_account_for_principal_with_index(&other.principal_id, 3)
        .await;
    set_mock_wallet_transaction_default(
        &buyer.wallet.provider,
        &other.principal_id,
        "eip155:8453",
        &other_account,
        10,
    )
    .await;
    let other_market_token =
        app_token_for_authority(buyer.runtime.path(), MARKETPLACE_CAPSULE_ID, &other);
    let complete =
        complete_adoption_market_purchase_as(&buyer, &other_market_token, &package).await;
    assert_eq!(complete["adoption"], "adopted", "{complete}");

    let mint_id = granted_test_mint_id(&package);
    let listing = crate::protected_content_runtime::load_runtime_custody_listing(
        buyer.runtime.path(),
        mint_id,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        listing.origin,
        crate::protected_content_runtime::RuntimeCustodyListingOrigin::Asset {
            asset_uri: format!("elastos://{}", package.metadata_cid),
            source_listing: None,
        },
        "the market purchase's listing replaces the granted one"
    );
    assert_eq!(listing.package.price, package.price);
    let bought = crate::protected_content_runtime::load_runtime_custody_purchase(
        buyer.runtime.path(),
        &other.principal_id,
        mint_id,
    )
    .unwrap()
    .expect("the buyer's copy is recorded");
    assert_eq!(bought.listing_sha256, listing.portable_package_digest());
    assert_eq!(bought.price, package.price);

    let other_player = projection_launch_token_for_authority_context(
        buyer.runtime.path(),
        ELACITY_PLAYER_CAPSULE_ID_FOR_TEST,
        &other,
    );
    assert_granted_test_copy_opens(&buyer, &other_player, &package.mint_id, "buyer").await;
    let grantee_player = projection_launch_token_for_authority_context(
        buyer.runtime.path(),
        ELACITY_PLAYER_CAPSULE_ID_FOR_TEST,
        &buyer.buyer,
    );
    assert_granted_test_copy_opens(&buyer, &grantee_player, &package.mint_id, "grantee").await;
    let index = crate::protected_content_runtime::runtime_custody_listing_chain_index(
        buyer.runtime.path(),
        &buyer.buyer.principal_id,
    )
    .unwrap();
    assert_eq!(
        index[0].access_state, "purchased",
        "the grantee still holds it"
    );
}

/// The creator's published package replaces a granted listing on import,
/// and the grantee's copy keeps opening through it.
#[tokio::test]
async fn chain_granted_listing_gives_way_to_the_creators_imported_package() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let mint_id = granted_test_mint_id(&package);
    let creator_record = crate::protected_content_runtime::load_runtime_custody_listing(
        asset._runtime_a.path(),
        mint_id,
    )
    .unwrap()
    .unwrap();
    let listing_uri = creator_record.origin.listing_uri().unwrap().to_string();
    let buyer = adoption_buyer(&asset).await;
    download_granted_test_copy(&buyer, &package).await;

    let (_, imported) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "import_runtime_custody",
        json!({"listing_uri": listing_uri}),
    )
    .await;
    assert_eq!(imported["status"], "ok", "{imported}");
    let listing = crate::protected_content_runtime::load_runtime_custody_listing(
        buyer.runtime.path(),
        mint_id,
    )
    .unwrap()
    .unwrap();
    assert!(
        matches!(
            listing.origin,
            crate::protected_content_runtime::RuntimeCustodyListingOrigin::Imported { .. }
        ),
        "the imported package replaces the granted listing: {:?}",
        listing.origin
    );
    assert_eq!(listing.package, creator_record.package);

    let grantee_player = projection_launch_token_for_authority_context(
        buyer.runtime.path(),
        ELACITY_PLAYER_CAPSULE_ID_FOR_TEST,
        &buyer.buyer,
    );
    assert_granted_test_copy_opens(&buyer, &grantee_player, &package.mint_id, "grantee").await;
}

/// A grant binds to a real listing this Home already holds for the mint --
/// here the creator's imported package -- and never writes a granted one
/// beside it. The copy opens through that listing.
#[tokio::test]
async fn chain_granted_copy_binds_to_an_imported_listing_and_opens() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let mint_id = granted_test_mint_id(&package);
    let creator_record = crate::protected_content_runtime::load_runtime_custody_listing(
        asset._runtime_a.path(),
        mint_id,
    )
    .unwrap()
    .unwrap();
    let listing_uri = creator_record.origin.listing_uri().unwrap().to_string();
    let buyer = adoption_buyer(&asset).await;
    let (_, imported) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "import_runtime_custody",
        json!({"listing_uri": listing_uri}),
    )
    .await;
    assert_eq!(imported["status"], "ok", "{imported}");
    let held = crate::protected_content_runtime::load_runtime_custody_listing(
        buyer.runtime.path(),
        mint_id,
    )
    .unwrap()
    .unwrap();

    download_granted_test_copy(&buyer, &package).await;
    let listing = crate::protected_content_runtime::load_runtime_custody_listing(
        buyer.runtime.path(),
        mint_id,
    )
    .unwrap()
    .unwrap();
    assert_eq!(listing, held, "the held listing is kept as it was");
    let owned = crate::protected_content_runtime::load_runtime_custody_purchase(
        buyer.runtime.path(),
        &buyer.buyer.principal_id,
        mint_id,
    )
    .unwrap()
    .unwrap();
    assert_eq!(
        owned.acquisition,
        crate::protected_content_runtime::RuntimeCustodyAcquisitionV1::Granted
    );
    assert_eq!(owned.listing_sha256, held.portable_package_digest());
    let grantee_player = projection_launch_token_for_authority_context(
        buyer.runtime.path(),
        ELACITY_PLAYER_CAPSULE_ID_FOR_TEST,
        &buyer.buyer,
    );
    assert_granted_test_copy_opens(&buyer, &grantee_player, &package.mint_id, "grantee").await;
}

/// `POST /api/apps/marketplace/listing` as the Marketplace page sends it.
async fn post_market_listing(buyer: &AdoptionBuyer, body: Value) -> (StatusCode, Value) {
    let response = buyer
        .app
        .clone()
        .oneshot(
            test_browser_request("localhost:61180", "null")
                .method("POST")
                .uri("/api/apps/marketplace/listing")
                .header("x-elastos-home-token", &buyer.market_token)
                .header(CONTENT_TYPE, "application/json")
                .body(provider_body(body))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
        .await
        .unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// How many times the buyer's Home asked the content plane to hold `cid`.
fn foreign_pool_ensures(buyer: &AdoptionBuyer, cid: &str) -> usize {
    buyer
        .content
        .requests()
        .into_iter()
        .filter(|request| request["op"] == "ensure" && request["cid"] == cid)
        .count()
}

/// An item minted under another Home's custody pool cannot be built or opened
/// here: its key envelope names a pool this Home's composition is not. The
/// granted download says so as data -- `custody_elsewhere` -- before
/// anything is pinned or written, instead of failing deep in the rebuild.
#[tokio::test]
async fn foreign_pool_granted_download_answers_custody_elsewhere() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let buyer = adoption_buyer_with_own_pool(&asset).await;
    let (_, refused) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "download_owned_copy",
        json!({ "item": adoption_buy_offer_body(&package)["item"] }),
    )
    .await;
    assert_eq!(refused["status"], "error", "{refused}");
    assert_eq!(refused["code"], "custody_elsewhere", "{refused}");
    assert_nothing_granted_was_written(&buyer, &package);
    assert_eq!(
        foreign_pool_ensures(&buyer, &package.content_cid),
        0,
        "nothing is pinned for an item this Home cannot hold"
    );
}

/// The market tells the buyer before they pay: the listing object states
/// `custody_route: "unresolved"` (Plan B T4.7: no pool this Home knows keeps
/// the item), and `buy_offer` refuses it as `custody_elsewhere` before any
/// Wallet request is raised.
#[tokio::test]
async fn foreign_pool_market_buy_is_refused_before_payment() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();
    set_mock_protected_content_purchase_access_denied();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let buyer = adoption_buyer_with_own_pool(&asset).await;
    enable_protected_content(buyer.runtime.path());
    let (status, listing) = post_market_listing(
        &buyer,
        json!({"start": {"item": {"ledger": package.ledger, "token_id": package.token_id}}}),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{listing}");
    assert_eq!(listing["custody_route"], "unresolved", "{listing}");
    assert!(listing.get("custody_elsewhere").is_none(), "{listing}");

    buyer.wallet.clear_requests().await;
    let (_, refused) = post_library(
        buyer.app.clone(),
        &buyer.market_token,
        "buy_offer",
        adoption_buy_offer_body(&package),
    )
    .await;
    assert_eq!(refused["status"], "error", "{refused}");
    assert_eq!(refused["code"], "custody_elsewhere", "{refused}");
    // Reading which account would pay is not a request; asking for an
    // approval is, and none was raised.
    let raised = buyer.wallet.recorded_v2_operation_kinds().await;
    assert!(
        !raised.contains(&WalletOperationKind::RequestApproval),
        "a refused buy raised a Wallet request: {raised:?}"
    );
    assert!(
        crate::protected_content_market::load_runtime_market_purchase_by_key(
            buyer.runtime.path(),
            &buyer.buyer.principal_id,
            &package.chain_namespace,
            &package.ledger,
            &package.token_id,
        )
        .unwrap()
        .is_none()
    );
}

/// A purchase of a foreign-pool item that completed on chain -- started while
/// this Home's pool still held the item's keys, and paid after it changed --
/// answers `custody_elsewhere`, never `pending` forever.
#[tokio::test]
async fn foreign_pool_completed_purchase_adopts_as_custody_elsewhere() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let buyer = adoption_buyer_with_own_pool(&asset).await;
    crate::protected_content_runtime::tests::install_runtime_custody_composition_for_test(
        &asset.process_fixture,
        buyer.runtime.path(),
    );
    set_mock_protected_content_purchase_access_denied();
    let (_, pending) = post_library(
        buyer.app.clone(),
        &buyer.market_token,
        "buy_offer",
        adoption_buy_offer_body(&package),
    )
    .await;
    assert_eq!(
        pending["buy_progress"]["stage"], "purchase_approval",
        "{pending}"
    );
    // The pool changes while the Wallet holds the approval. The approval is
    // the person's to give now: the purchase is driven to the end.
    crate::protected_content_runtime::tests::install_runtime_custody_composition_for_test(
        buyer._own_pool.as_ref().unwrap(),
        buyer.runtime.path(),
    );
    let _ = buyer
        .wallet
        .provider
        .complete_latest_transaction_approval()
        .await;
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();
    let (_, complete) = post_library(
        buyer.app.clone(),
        &buyer.market_token,
        "buy_offer",
        adoption_buy_offer_body(&package),
    )
    .await;
    assert_eq!(complete["status"], "ok", "{complete}");
    assert_eq!(
        complete["data"]["adoption"], "custody_elsewhere",
        "{complete}"
    );

    let (_, again) = post_library(
        buyer.app.clone(),
        &buyer.market_token,
        "buy_offer",
        adoption_buy_offer_body(&package),
    )
    .await;
    assert_eq!(again["status"], "ok", "{again}");
    assert_eq!(again["data"]["adoption"], "custody_elsewhere", "{again}");
    let (_, download) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "download_owned_copy",
        json!({ "item": adoption_buy_offer_body(&package)["item"] }),
    )
    .await;
    assert_eq!(download["code"], "custody_elsewhere", "{download}");
    assert!(
        crate::protected_content_runtime::load_runtime_custody_listing(
            buyer.runtime.path(),
            granted_test_mint_id(&package),
        )
        .unwrap()
        .is_none()
    );
}

/// The creator's published package is refused on a Home whose pool does not
/// hold the item's keys, with the same answer, and nothing is pinned.
#[tokio::test]
async fn foreign_pool_import_answers_custody_elsewhere() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let mint_id = granted_test_mint_id(&package);
    let listing_uri = crate::protected_content_runtime::load_runtime_custody_listing(
        asset._runtime_a.path(),
        mint_id,
    )
    .unwrap()
    .unwrap()
    .origin
    .listing_uri()
    .unwrap()
    .to_string();
    let buyer = adoption_buyer_with_own_pool(&asset).await;
    let (_, refused) = post_library(
        buyer.app.clone(),
        &buyer.library_token,
        "import_runtime_custody",
        json!({"listing_uri": listing_uri}),
    )
    .await;
    assert_eq!(refused["status"], "error", "{refused}");
    assert_eq!(refused["code"], "custody_elsewhere", "{refused}");
    assert!(
        crate::protected_content_runtime::load_runtime_custody_listing(
            buyer.runtime.path(),
            mint_id
        )
        .unwrap()
        .is_none()
    );
    assert_eq!(foreign_pool_ensures(&buyer, &package.content_cid), 0);
}

/// The buy guard fails closed: when the item's own document cannot be read,
/// nothing says the keys are held here, so the buy is refused as
/// unavailable -- before any Wallet request -- and the same Buy tries again.
#[tokio::test]
async fn market_buy_is_unavailable_while_custody_cannot_be_compared() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();
    set_mock_protected_content_purchase_access_denied();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let buyer = adoption_buyer(&asset).await;
    let metadata = asset
        .shared_content
        .lock()
        .unwrap()
        .get_mut(&package.metadata_cid)
        .unwrap()
        .remove("metadata.json")
        .expect("the creator published its metadata document");
    buyer.wallet.clear_requests().await;
    let (_, refused) = post_library(
        buyer.app.clone(),
        &buyer.market_token,
        "buy_offer",
        adoption_buy_offer_body(&package),
    )
    .await;
    assert_eq!(refused["status"], "error", "{refused}");
    assert_eq!(
        refused["message"],
        crate::protected_content_runtime::RUNTIME_CUSTODY_PURCHASE_UNAVAILABLE_MESSAGE,
        "{refused}"
    );
    let raised = buyer.wallet.recorded_v2_operation_kinds().await;
    assert!(
        !raised.contains(&WalletOperationKind::RequestApproval),
        "an unreadable document raised a Wallet request: {raised:?}"
    );

    // The document is back: the same Buy goes ahead.
    asset
        .shared_content
        .lock()
        .unwrap()
        .get_mut(&package.metadata_cid)
        .unwrap()
        .insert("metadata.json".to_string(), metadata);
    let (_, started) = post_library(
        buyer.app.clone(),
        &buyer.market_token,
        "buy_offer",
        adoption_buy_offer_body(&package),
    )
    .await;
    assert_eq!(
        started["buy_progress"]["stage"], "purchase_approval",
        "{started}"
    );
}

/// An earlier attempt whose first Wallet request was never raised is not yet
/// a payment, so resuming it is guarded like a new one: an item another
/// pool now holds is refused before the request is raised.
#[tokio::test]
async fn foreign_pool_resumed_unraised_attempt_is_refused_before_payment() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();
    set_mock_protected_content_purchase_access_denied();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let buyer = adoption_buyer_with_own_pool(&asset).await;
    crate::protected_content_runtime::tests::install_runtime_custody_composition_for_test(
        &asset.process_fixture,
        buyer.runtime.path(),
    );
    let (_, pending) = post_library(
        buyer.app.clone(),
        &buyer.market_token,
        "buy_offer",
        adoption_buy_offer_body(&package),
    )
    .await;
    assert_eq!(
        pending["buy_progress"]["stage"], "purchase_approval",
        "{pending}"
    );
    // The attempt as a Home holds it when its record was written and the
    // Wallet request never raised: the stage names a request the Wallet has
    // no record of.
    let item = crate::protected_content_market::load_runtime_market_purchase_by_key(
        buyer.runtime.path(),
        &buyer.buyer.principal_id,
        &package.chain_namespace,
        &package.ledger,
        &package.token_id,
    )
    .unwrap()
    .unwrap()
    .item;
    let mut attempt = crate::protected_content_market::load_runtime_market_purchase(
        buyer.runtime.path(),
        &buyer.buyer.principal_id,
        &item,
    )
    .unwrap()
    .unwrap();
    attempt.acquisition_stage.approval_request_id =
        "wallet-request:0123456789abcdef0123456789abcdef".to_string();
    assert!(
        crate::protected_content_market::update_runtime_market_purchase(
            buyer.runtime.path(),
            &attempt,
        )
        .unwrap()
    );
    crate::protected_content_runtime::tests::install_runtime_custody_composition_for_test(
        buyer._own_pool.as_ref().unwrap(),
        buyer.runtime.path(),
    );
    buyer.wallet.clear_requests().await;
    let (_, refused) = post_library(
        buyer.app.clone(),
        &buyer.market_token,
        "buy_offer",
        adoption_buy_offer_body(&package),
    )
    .await;
    assert_eq!(refused["status"], "error", "{refused}");
    assert_eq!(refused["code"], "custody_elsewhere", "{refused}");
    let raised = buyer.wallet.recorded_v2_operation_kinds().await;
    assert!(
        !raised.contains(&WalletOperationKind::RequestApproval),
        "a refused resume raised a Wallet request: {raised:?}"
    );
}

/// The listing-package `buy` of an item another pool holds is refused the
/// same way, before any Wallet request.
#[tokio::test]
async fn foreign_pool_listing_package_buy_answers_custody_elsewhere() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let asset = publish_two_runtime_market_asset().await;
    let package = asset.package.clone();
    let mint_id = granted_test_mint_id(&package);
    let creator_record = crate::protected_content_runtime::load_runtime_custody_listing(
        asset._runtime_a.path(),
        mint_id,
    )
    .unwrap()
    .unwrap();
    let crate::protected_content_runtime::RuntimeCustodyListingOrigin::LocalCreator {
        listing_uri,
        package_sha256,
        ..
    } = creator_record.origin.clone()
    else {
        panic!("the creator's own listing is LocalCreator");
    };
    let imported = crate::protected_content_runtime::RuntimeCustodyListingRecord {
        origin: crate::protected_content_runtime::RuntimeCustodyListingOrigin::Imported {
            listing_uri,
            package_sha256,
        },
        ..creator_record
    };
    let buyer = adoption_buyer_with_own_pool(&asset).await;
    crate::protected_content_runtime::persist_runtime_custody_listing(
        buyer.runtime.path(),
        &imported,
    )
    .unwrap();
    buyer.wallet.clear_requests().await;
    let (_, refused) = post_library(
        buyer.app.clone(),
        &buyer.market_token,
        "buy",
        json!({"mint_id": package.mint_id}),
    )
    .await;
    assert_eq!(refused["status"], "error", "{refused}");
    assert_eq!(refused["code"], "custody_elsewhere", "{refused}");
    let raised = buyer.wallet.recorded_v2_operation_kinds().await;
    assert!(
        !raised.contains(&WalletOperationKind::RequestApproval),
        "{raised:?}"
    );
}

/// DASH v2 (T8b): a listing whose identity is a head lists with the media
/// kind and the head's own pinned mime type and codecs.
#[cfg(unix)]
#[tokio::test]
async fn test_runtime_custody_lists_a_dash_v2_listing_with_its_pinned_declarations() {
    use elastos_protected_content_provider_contracts::CencDashRenditionKindV2 as Kind;
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, _wallet) = wallet_chain_test_state_with_observer(dir.path()).await;
    let buyer = passkey_authority_with_profile_role_credential(
        dir.path(),
        "dash-lister",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-dash-lister",
    );
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &buyer);
    let app = gateway_router(state.clone());
    for (kinds, counts, mime_type, codecs) in [
        (
            vec![Kind::Video, Kind::Audio],
            vec![2usize, 2],
            "video/mp4",
            "avc1.640028,mp4a.40.2",
        ),
        (vec![Kind::Audio], vec![2], "audio/mp4", "mp4a.40.2"),
    ] {
        let listing = crate::protected_content_runtime::tests::seeded_media_dash_listing_for_test(
            &kinds, &counts,
        );
        listing.validate().unwrap();
        crate::protected_content_runtime::persist_runtime_custody_listing(dir.path(), &listing)
            .unwrap();
        let (_, listed) =
            post_library(app.clone(), &token, "list_runtime_custody", json!({})).await;
        assert_eq!(listed["status"], "ok", "{listed}");
        let summary = listed["data"]["listings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|entry| entry["mint_id"] == listing.package.mint_id.as_str())
            .expect("the v2 listing must be listed");
        assert_eq!(summary["content_kind"], "media", "{summary}");
        assert_eq!(summary["mime_type"], mime_type, "{summary}");
        assert_eq!(summary["codecs"], codecs, "{summary}");
        assert_eq!(summary["access_state"], "available", "{summary}");
    }
}

/// DASH v2 (T8b): a v2 mint is media, so the reader capsule is refused it
/// before any viewer record or provider effect.
#[cfg(unix)]
#[tokio::test]
async fn test_runtime_custody_open_denies_a_reader_launch_on_a_dash_v2_mint() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    crate::protected_content_runtime::tests::write_device_key(dir.path(), 0x5a);
    let (state, _wallet) = wallet_chain_test_state_with_observer(dir.path()).await;
    let buyer = passkey_authority_with_profile_role_credential(
        dir.path(),
        "dash-reader",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-dash-reader",
    );
    let mint_id_hex =
        crate::protected_content_runtime::tests::seed_media_dash_purchase_for_gateway_test(
            dir.path(),
            &buyer.principal_id,
        );
    let mint_id = elastos_protected_content_contracts::Digest32::new(
        hex::decode(&mint_id_hex).unwrap().try_into().unwrap(),
    );
    let app = gateway_router(state.clone());
    let reader_token = projection_launch_token_for_authority_context(
        dir.path(),
        ELACITY_READER_CAPSULE_ID_FOR_TEST,
        &buyer,
    );
    let (_, denied) = post_library(
        app,
        &reader_token,
        "open_viewer",
        json!({"mint_id": mint_id_hex}),
    )
    .await;
    assert_eq!(denied["status"], "error", "{denied}");
    assert!(
        denied["message"]
            .as_str()
            .unwrap()
            .contains(crate::protected_content_runtime::RUNTIME_CUSTODY_OPEN_DENIED_MESSAGE),
        "{denied}"
    );
    assert!(
        !runtime_custody_viewer_record_path_for_test(dir.path(), &buyer.principal_id, mint_id)
            .exists()
    );
}

#[tokio::test]
async fn unpublishing_one_persons_publication_keeps_another_persons_identical_bytes_shared() {
    // Publishes here count in the shared mock Content the protected tests check.
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let alma = passkey_authority_with_name(dir.path(), Some("alma"));
    let bruno = passkey_authority_with_name_role(
        dir.path(),
        Some("bruno"),
        crate::auth::RuntimePrincipalRole::Guest,
    );
    assert_ne!(alma.principal_id, bruno.principal_id);
    let mut people = Vec::new();
    for authority in [&alma, &bruno] {
        let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, authority);
        let root = crate::auth::principal_localhost_root(&authority.principal_id);
        let uri = format!("{root}/Documents/same.txt");
        let (_, write) = post_library(
            app.clone(),
            &token,
            "write",
            json!({
                "uri": uri,
                "data": base64::engine::general_purpose::STANDARD.encode(b"same bytes"),
            }),
        )
        .await;
        assert_eq!(write["status"], "ok", "{write}");
        let (_, publish) =
            post_library(app.clone(), &token, "publish", json!({ "uri": uri })).await;
        assert_eq!(publish["data"]["cid"], TEST_CIDV1, "{publish}");
        people.push((token, uri));
    }

    // Alma withdraws: Bruno's publication of the same CID stays served.
    let (token, uri) = &people[0];
    let (_, unpublish) = post_library(app.clone(), token, "unpublish", json!({ "uri": uri })).await;
    assert_eq!(unpublish["status"], "ok", "{unpublish}");
    assert_eq!(unpublish["data"]["availability"]["status"], "withdrawn");
    assert!(crate::library::cid_is_published_here(
        dir.path(),
        TEST_CIDV1
    ));
    let (token, uri) = &people[1];
    let (_, status) = post_library(app.clone(), token, "status", json!({ "uri": uri })).await;
    assert_eq!(status["data"]["object"]["published"], true, "{status}");

    // Bruno withdraws last: nothing on this Home shares the CID any more.
    let (_, unpublish) = post_library(app.clone(), token, "unpublish", json!({ "uri": uri })).await;
    assert_eq!(unpublish["status"], "ok", "{unpublish}");
    assert!(!crate::library::cid_is_published_here(
        dir.path(),
        TEST_CIDV1
    ));
}

#[tokio::test]
async fn a_publication_withdrawn_by_an_older_release_is_not_served_after_the_update() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    let dir = tempfile::tempdir().unwrap();
    let app = gateway_router(library_test_state(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("alma"));
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let uri = format!("{root}/Documents/undo.txt");
    let (_, write) = post_library(
        app.clone(),
        &token,
        "write",
        json!({
            "uri": uri,
            "data": base64::engine::general_purpose::STANDARD.encode(b"undo bytes"),
        }),
    )
    .await;
    assert_eq!(write["status"], "ok", "{write}");
    let (_, publish) = post_library(app.clone(), &token, "publish", json!({ "uri": uri })).await;
    let cid = publish["data"]["cid"].as_str().unwrap().to_string();
    assert!(crate::library::cid_is_published_here(dir.path(), &cid));

    // Undo to alpha.25, which stops sharing and rewrites the record without
    // the publication id; the index it never knew keeps the old entry.
    crate::library::withdraw_as_alpha25_for_test(dir.path(), &authority.principal_id, &uri);
    assert!(crate::library::cid_is_published_here(dir.path(), &cid));

    // Update back: the start rebuild serves only what an active record backs.
    crate::library::reconcile_published_cids(dir.path());
    assert!(!crate::library::cid_is_published_here(dir.path(), &cid));
    let (_, status) = post_library(app, &token, "status", json!({ "uri": uri })).await;
    assert_eq!(status["data"]["object"]["published"], false, "{status}");
}

/// What the `ped_` rows share: a signed-in person with a protected root, one
/// file in Documents, and a `list` of Documents that answers ok. The rows
/// check the error answers a caller receives, with literal values.
struct PedHome {
    dir: tempfile::TempDir,
    state: GatewayState,
    token: String,
    principal_id: String,
    documents_uri: String,
}

const PED_MARKER: &str = "MARKER-9f3a";
/// The one sentence a Library answer carries for a file system or parse
/// fault (library.rs, `LIBRARY_INTERNAL_ERROR_MESSAGE`).
const PED_FIXED_MESSAGE: &str =
    "Library request failed on this Runtime; the Runtime log has the cause";

/// The whole Library answer for a file system or parse fault.
fn ped_fixed_answer() -> Value {
    json!({
        "status": "error",
        "code": "library_error",
        "message": PED_FIXED_MESSAGE,
    })
}
const PED_AUTH_STATE_FILE: &str = "ElastOS/System/Auth/auth-state.json";

async fn ped_home() -> PedHome {
    let dir = tempfile::tempdir().unwrap();
    assert!(dir.path().is_absolute());
    let state = library_test_state(dir.path()).await;
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    crate::auth::store_test_principal_root_protection(dir.path(), &authority.principal_id);
    let token = app_token_for_authority(dir.path(), LIBRARY_CAPSULE_ID, &authority);
    let root = crate::auth::principal_localhost_root(&authority.principal_id);
    let documents_uri = format!("{root}/Documents");
    write_library_bytes(
        &gateway_router(state.clone()),
        &token,
        &format!("{documents_uri}/note.txt"),
        b"note",
    )
    .await;
    PedHome {
        dir,
        state,
        token,
        principal_id: authority.principal_id,
        documents_uri,
    }
}

impl PedHome {
    /// The data folder as it is spelled inside an answer.
    fn data_folder(&self) -> String {
        self.dir.path().display().to_string()
    }

    fn auth_state_path(&self) -> std::path::PathBuf {
        let path = self.dir.path().join(PED_AUTH_STATE_FILE);
        assert!(path.is_file(), "{path:?}");
        path
    }

    fn list_request(&self) -> Value {
        json!({
            "op": "list",
            "principal_id": self.principal_id,
            "uri": self.documents_uri,
        })
    }

    /// The object provider's own answer, asked the way the gateway asks it.
    async fn provider_list(&self) -> Value {
        self.state
            .provider_registry
            .as_ref()
            .unwrap()
            .send_raw("object", &self.list_request())
            .await
            .unwrap()
    }

    /// The HTTP status and body a capsule holding `token` receives from
    /// `POST /api/provider/object/list`.
    async fn gateway_list(&self, token: &str, body: Value) -> (StatusCode, String) {
        let response = gateway_router(self.state.clone())
            .oneshot(
                test_browser_request("localhost:61180", "null")
                    .method("POST")
                    .uri("/api/provider/object/list")
                    .header("x-elastos-home-token", token)
                    .header(CONTENT_TYPE, "application/json")
                    .body(provider_body(body))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    }

    /// The fixture's own auth state file with the one value at `position`
    /// replaced by the marker string, as text, and the line and column at
    /// which the marker's closing quote stands.
    fn auth_state_with_marker_at(healthy: &[u8], position: &str) -> (String, usize, usize) {
        let mut value: Value = serde_json::from_slice(healthy).unwrap();
        *value.pointer_mut(position).unwrap() = json!(PED_MARKER);
        let text = serde_json::to_string_pretty(&value).unwrap();
        let end = text.find(&format!("\"{PED_MARKER}\"")).unwrap() + PED_MARKER.len() + 2;
        let line = text[..end].matches('\n').count() + 1;
        let column = end - text[..end].rfind('\n').map_or(0, |at| at + 1);
        (text, line, column)
    }
}

/// Runs a Library `list` at the object provider after the auth state file is
/// overwritten with bytes that are not JSON. The answer is one fixed sentence:
/// no file path, no `detail` and no parse error text. The in-process provider
/// and the standalone provider entry answer the same.
#[tokio::test]
async fn ped_library_list_with_unparsable_auth_state_answers_without_the_file_path() {
    let home = ped_home().await;
    let healthy = home.provider_list().await;
    assert_eq!(healthy["status"], "ok", "{healthy}");

    std::fs::write(home.auth_state_path(), b"not json").unwrap();
    let answer = home.provider_list().await;
    println!("PED-ANSWER unparsable, object provider: {answer}");
    assert_eq!(answer, ped_fixed_answer(), "{answer}");
    assert!(
        !answer.to_string().contains(&home.data_folder()),
        "{answer}"
    );

    let standalone =
        crate::library::handle_object_provider_raw_request(home.dir.path(), &home.list_request());
    println!("PED-ANSWER unparsable, standalone provider entry: {standalone}");
    assert_eq!(standalone, ped_fixed_answer(), "{standalone}");
}

/// Runs the same `list` after ONE value of the fixture's valid auth state
/// file is replaced by the string `MARKER-9f3a`. Where the code expects a
/// record, a number, an object or one of a fixed set of names, the answer is
/// the fixed sentence: the marker, the file path and the parse text are in no
/// answer. Where the code expects any string, the file still parses and the
/// list answers as before.
#[tokio::test]
async fn ped_library_list_with_a_wrongly_typed_auth_state_value_does_not_quote_that_value() {
    let home = ped_home().await;
    let path = home.auth_state_path();
    let healthy_bytes = std::fs::read(&path).unwrap();
    let healthy = home.provider_list().await;
    assert_eq!(healthy["status"], "ok", "{healthy}");

    for position in [
        "/principals/0",
        "/principals/0/created_at",
        "/principals/0/proof_binding",
        "/principal_root_protections/0/protectors/0/envelope",
        "/principals/0/role",
    ] {
        let (text, _, _) = PedHome::auth_state_with_marker_at(&healthy_bytes, position);
        std::fs::write(&path, text).unwrap();
        let answer = home.provider_list().await;
        println!("PED-ANSWER marker at {position}, object provider: {answer}");
        assert_eq!(answer, ped_fixed_answer(), "{position}: {answer}");
        assert!(!answer.to_string().contains(PED_MARKER), "{answer}");
    }

    // A string where any string is accepted: the file parses, the list
    // answers as before, and the marker is not in the answer.
    for position in ["/principals/0/display_name", "/principals/0/principal_id"] {
        let (text, _, _) = PedHome::auth_state_with_marker_at(&healthy_bytes, position);
        std::fs::write(&path, text).unwrap();
        let answer = home.provider_list().await;
        println!("PED-ANSWER marker at {position}, object provider: {answer}");
        assert_eq!(answer, healthy, "{position}: {answer}");
        assert!(!answer.to_string().contains(PED_MARKER), "{answer}");
    }

    // A string that parses and then fails its own format rule: a fixed
    // sentence, no `detail`, no path and no marker.
    let position = "/principal_root_protections/0/data_key_id";
    let (text, _, _) = PedHome::auth_state_with_marker_at(&healthy_bytes, position);
    std::fs::write(&path, text).unwrap();
    let answer = home.provider_list().await;
    println!("PED-ANSWER marker at {position}, object provider: {answer}");
    assert_eq!(
        answer,
        json!({
            "status": "error",
            "code": "library_error",
            "message": "data_key_id must start with pdek:",
        }),
        "{answer}"
    );

    std::fs::write(&path, &healthy_bytes).unwrap();
    assert_eq!(home.provider_list().await, healthy);
}

/// Control: the same `list` with the fixture's healthy auth state file, at
/// the object provider and through the gateway. Status ok, no `message`, no
/// `detail`, and the data folder's path is nowhere in the answer.
#[tokio::test]
async fn ped_library_list_with_healthy_auth_state_has_no_path_in_its_answer() {
    let home = ped_home().await;
    let answer = home.provider_list().await;
    println!("PED-ANSWER healthy, object provider: {answer}");
    assert_eq!(answer["status"], "ok", "{answer}");
    assert_eq!(
        answer["data"]["objects"][0]["uri"],
        format!("{}/note.txt", home.documents_uri),
        "{answer}"
    );
    assert!(answer.get("message").is_none(), "{answer}");
    assert!(answer.get("detail").is_none(), "{answer}");
    assert!(
        !answer.to_string().contains(&home.data_folder()),
        "{answer}"
    );

    let (status, body) = home
        .gateway_list(&home.token, json!({ "uri": home.documents_uri }))
        .await;
    println!("PED-ANSWER healthy, capsule HTTP body: {status} {body}");
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        answer,
        "{body}"
    );
    assert!(!body.contains(&home.data_folder()), "{body}");
}

/// Runs the unparsable-file case through `POST /api/provider/object/list`
/// with the Library launch token of a signed-in person. The gateway
/// answers 403 with one fixed sentence before the provider is asked; the
/// file's path is not in the body.
#[tokio::test]
async fn ped_gateway_list_with_unparsable_auth_state_and_a_passkey_session_answers_a_fixed_sentence(
) {
    let home = ped_home().await;
    std::fs::write(home.auth_state_path(), b"not json").unwrap();
    let (status, body) = home
        .gateway_list(&home.token, json!({ "uri": home.documents_uri }))
        .await;
    println!("PED-ANSWER unparsable, passkey session, capsule HTTP body: {status} {body}");
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body, "Gateway request requires an admitted host and caller");
    assert!(!body.contains(&home.data_folder()), "{body}");
}

/// Runs the same route with a Library launch token of the Runtime's own
/// device authority, which is checked without reading the auth state file.
/// The gateway's audit step fails before the provider is asked; the body is
/// one fixed sentence, without the file's path. With a wrongly typed value in
/// the file the body is the same and the marker is not in it.
#[tokio::test]
async fn ped_gateway_list_with_unparsable_auth_state_and_the_device_token_answers_without_the_file_path(
) {
    let home = ped_home().await;
    let path = home.auth_state_path();
    let device_token = issue_home_launch_token(home.dir.path(), LIBRARY_CAPSULE_ID).unwrap();
    let (status, body) = home.gateway_list(&device_token, json!({})).await;
    println!("PED-ANSWER healthy, device token, capsule HTTP body: {status} {body}");
    assert_eq!(status, StatusCode::OK, "{body}");
    let listed: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(listed["status"], "ok", "{body}");
    assert_eq!(listed["data"]["objects"], json!([]), "{body}");
    let healthy_bytes = std::fs::read(&path).unwrap();
    let expected = "object request failed on this Runtime; the Runtime log has the cause";

    std::fs::write(&path, b"not json").unwrap();
    let (status, body) = home.gateway_list(&device_token, json!({})).await;
    println!("PED-ANSWER unparsable, device token, capsule HTTP body: {status} {body}");
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body, expected);
    assert!(!body.contains(&home.data_folder()), "{body}");

    let (text, _, _) = PedHome::auth_state_with_marker_at(&healthy_bytes, "/principals/0");
    std::fs::write(&path, text).unwrap();
    let (status, body) = home.gateway_list(&device_token, json!({})).await;
    println!(
        "PED-ANSWER marker at /principals/0, device token, capsule HTTP body: {status} {body}"
    );
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
    assert_eq!(body, expected);
    assert!(!body.contains(PED_MARKER), "{body}");
}

/// Gives the Home, Inbox and system error mappers an error whose text names
/// a file under a data folder, as a failed sign-in state read does. Each
/// keeps its status and answers without the path.
#[tokio::test]
async fn ped_home_inbox_and_system_mappers_answer_without_a_local_path() {
    let named = "failed to parse auth state \"/data/ElastOS/System/Auth/auth-state.json\"";
    for (mapper, response) in [
        (
            "home",
            super::super::home_error_response(anyhow::anyhow!(named)),
        ),
        (
            "inbox",
            super::super::inbox_error_response(anyhow::anyhow!(named)),
        ),
        (
            "system",
            super::super::system_error_response(anyhow::anyhow!(named)),
        ),
    ] {
        let status = response.status();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        let body = String::from_utf8(body.to_vec()).unwrap();
        println!("PED-ANSWER {mapper} mapper: {status} {body}");
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "{mapper}: {body}"
        );
        assert!(!body.contains("/data/"), "{mapper}: {body}");
        assert!(!body.contains("auth-state.json"), "{mapper}: {body}");
    }
}

#[test]
fn gateway_path_spellings_keep_status_and_use_fixed_response() {
    let mut shown = Vec::new();
    for text in [
        "prefix{/data/private}",
        "prefix</data/private>",
        "prefix|/data/private",
        "prefix@/data/private",
        "file://localhost/data/private",
    ] {
        for (prefix, expected_status) in [
            ("failed", StatusCode::INTERNAL_SERVER_ERROR),
            ("home launch token required", StatusCode::FORBIDDEN),
            (
                "library provider unavailable",
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            ("not found", StatusCode::NOT_FOUND),
            ("invalid", StatusCode::BAD_REQUEST),
        ] {
            let (status, message) = super::super::gateway_provider_error_tuple(
                "library",
                anyhow::anyhow!("{prefix}: {text}"),
            );
            assert_eq!(status, expected_status, "{text}");
            if message != "library request failed on this Runtime; the Runtime log has the cause" {
                shown.push((prefix, text));
            }
        }
    }
    assert!(shown.is_empty(), "paths shown: {shown:?}");
    for kept in [
        "resource localhost://Users/person/Documents/a.txt",
        "Documents/a.txt needs recovery",
    ] {
        let (_, message) =
            super::super::gateway_provider_error_tuple("library", anyhow::anyhow!(kept));
        assert_eq!(message, kept);
    }
}

#[tokio::test]
async fn ped_shared_mappers_keep_typed_refusals() {
    type Mapper = fn(anyhow::Error) -> axum::response::Response;
    let mappers: [(&str, Mapper); 2] = [
        ("inbox", super::super::inbox_error_response),
        ("system", super::super::system_error_response),
    ];
    for (name, mapper) in mappers {
        let conflict = anyhow::Error::new(super::super::gateway_walletconnect::ConsentConflict)
            .context("save context /data/private");
        let response = mapper(conflict);
        assert_eq!(response.status(), StatusCode::CONFLICT, "{name}");
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap(),
            json!({
                "schema": "elastos.home.wallet-connector.effect.error/v1",
                "code": "conflict",
            }),
            "{name}",
        );

        let elsewhere = anyhow::Error::new(crate::auth::ProtectedRecordKeptElsewhere)
            .context("save context /data/private");
        let response = mapper(elsewhere);
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{name}");
        let bytes = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert_eq!(
            String::from_utf8(bytes.to_vec()).unwrap(),
            crate::auth::ProtectedRecordKeptElsewhere.to_string(),
            "{name}",
        );
    }
}

/// Runs a `list` of a folder the Runtime cannot read, with a healthy auth
/// state file, at the object provider and through the gateway. The provider
/// answers the fixed sentence, without the folder's path or the OS error, and
/// the capsule's HTTP body is that same JSON.
#[cfg(unix)]
#[tokio::test]
async fn ped_gateway_list_of_an_unreadable_folder_answers_without_the_folder_path() {
    use std::os::unix::fs::PermissionsExt;
    let home = ped_home().await;
    let folder = library_object_path(home.dir.path(), &home.documents_uri);
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o000)).unwrap();
    let answer = home.provider_list().await;
    let (status, body) = home
        .gateway_list(&home.token, json!({ "uri": home.documents_uri }))
        .await;
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).unwrap();
    println!("PED-ANSWER unreadable folder, object provider: {answer}");
    println!("PED-ANSWER unreadable folder, capsule HTTP body: {status} {body}");

    assert_eq!(answer, ped_fixed_answer(), "{answer}");
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).unwrap(),
        ped_fixed_answer(),
        "{body}"
    );
    assert!(!body.contains(&home.data_folder()), "{body}");
    assert!(!body.contains("os error"), "{body}");
}

/// Runs the Player's `open_viewer` for an item that was never bought, through
/// the gateway with a Player launch token. The answer is one fixed
/// sentence with no `detail`. This fixture reaches no error with a cause
/// chain.
#[tokio::test]
async fn ped_player_open_viewer_denied_before_purchase_has_no_detail() {
    let dir = tempfile::tempdir().unwrap();
    enable_protected_content(dir.path());
    let app = gateway_router(library_test_state_without_content(dir.path()).await);
    let authority = passkey_authority_with_name(dir.path(), Some("admin"));
    let token = app_token_for_authority(dir.path(), ELACITY_PLAYER_CAPSULE_ID_FOR_TEST, &authority);
    let (status, payload) = post_library(
        app,
        &token,
        "open_viewer",
        json!({ "mint_id": "00".repeat(32) }),
    )
    .await;
    println!("PED-ANSWER open_viewer before purchase, capsule HTTP body: {status} {payload}");
    assert_eq!(status, StatusCode::OK, "{payload}");
    assert_eq!(
        payload,
        json!({
            "status": "error",
            "code": "library_error",
            "message": "Runtime custody open is denied before purchase",
            "detail": "This item belongs to a different account",
            "open_progress": {
                "schema": "elastos.protected-content.open-progress/v1",
                "stage": "denied",
                "resumable": false,
                "awaits_person": false,
            },
        }),
        "{payload}"
    );
}
/// Records, each time the pool's members are asked to keep a copy of the
/// creator's listing (a content request naming placement targets, whose
/// Carrier `ensure` makes each member read the folder's manifest back from
/// this Home at once), whether this Home would already serve that folder to
/// another Home.
struct ListingPublishProbe {
    inner: std::sync::Arc<TwoRuntimeContentProvider>,
    data_dir: std::path::PathBuf,
    served_at_listing_publish: std::sync::Mutex<Vec<bool>>,
}

#[async_trait::async_trait]
impl Provider for ListingPublishProbe {
    async fn handle(&self, request: ResourceRequest) -> Result<ResourceResponse, ProviderError> {
        self.inner.handle(request).await
    }

    fn schemes(&self) -> Vec<&'static str> {
        self.inner.schemes()
    }

    fn name(&self) -> &'static str {
        "listing-publish-probe"
    }

    async fn send_raw(&self, request: &Value) -> Result<Value, ProviderError> {
        let asks_for_copies = request["availability_requirements"]
            .get("placement_targets")
            .is_some();
        let listing = request["object_kind"] == "protected-content-listing"
            || request["cid"] == TWO_RUNTIME_LISTING_CID;
        if asks_for_copies && listing {
            // The only admission an owner has for a peer's read of its own
            // publication (`carrier.rs` `admit_carrier_peer_content_fetch`).
            self.served_at_listing_publish.lock().unwrap().push(
                crate::library::published_cid_audience(&self.data_dir, TWO_RUNTIME_LISTING_CID)
                    .is_some(),
            );
        }
        if request["op"] == "ensure" {
            // The member side is another Home; here the ask is what counts.
            return Ok(json!({ "status": "ok", "data": {} }));
        }
        self.inner.send_raw(request).await
    }
}

/// DEMO-ISSUES D / MC-F1: a pool member asked to keep a copy of a new listing
/// reads its manifest back from the creator's Home while the listing publish
/// is still running. Nothing on the creator's Home lists the folder as
/// published until after that publish returns (the runtime listing is
/// persisted after it, and the Library publication after the creator tail),
/// so the member is refused `unauthorized_provider_peer` and keeps no copy.
/// Live (old build ce0339465): Homes 5 and 6 logged "a pool owner did not
/// serve a copy's manifest" for mint 44fe1c5a at 16:49:50-16:50:14Z; Home-4
/// persisted that listing at 16:50:14Z.
#[tokio::test]
async fn creator_listing_is_served_to_peers_when_its_members_are_asked_to_copy_it() {
    let _guard = protected_content_gateway_mock_test_guard().lock().await;
    reset_mock_chain_raw_requests();
    reset_mock_protected_content_chain_mode();
    reset_mock_protected_content_purchase_fixture();
    set_mock_protected_content_purchase_native();

    let runtime_a = tempfile::tempdir().unwrap();
    enable_protected_content(runtime_a.path());
    crate::protected_content_runtime::tests::write_device_key(runtime_a.path(), 0x5a);
    let probe = std::sync::Arc::new(ListingPublishProbe {
        inner: TwoRuntimeContentProvider::new(
            0x5a,
            std::sync::Arc::new(std::sync::Mutex::new(BTreeMap::new())),
        ),
        data_dir: runtime_a.path().to_path_buf(),
        served_at_listing_publish: std::sync::Mutex::new(Vec::new()),
    });
    // The listing's pool has one other member.
    crate::api::gateway::gateway_provider_proxy::test_seams::set_listing_copy_holders(
        runtime_a.path(),
        vec!["did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".to_string()],
    );
    let (state_a, wallet_a) = wallet_chain_test_state_with_observer(runtime_a.path()).await;
    let registry_a = state_a.provider_registry.as_ref().unwrap().clone();
    registry_a
        .register_sub_provider("content", probe.clone())
        .await
        .unwrap();
    registry_a
        .register_sub_provider(
            "object",
            std::sync::Arc::new(crate::library::ObjectProvider::new(
                runtime_a.path().to_path_buf(),
                std::sync::Arc::downgrade(&registry_a),
            )),
        )
        .await
        .unwrap();
    let _process_fixture = crate::protected_content_runtime::tests::register_runtime_custody_process_providers_for_test_registry(
        runtime_a.path(),
        &registry_a,
    )
    .await;
    crate::protected_content_runtime::tests::register_runtime_custody_mock_media_provider_for_test_registry(
        runtime_a.path(),
        &registry_a,
    )
    .await;
    let creator = passkey_authority_with_profile_role_credential(
        runtime_a.path(),
        "member-copy-creator",
        crate::auth::RuntimePrincipalRole::Admin,
        "gateway-test-passkey-member-copy-creator",
    );
    let creator_token = app_token_for_authority(runtime_a.path(), LIBRARY_CAPSULE_ID, &creator);
    let creator_account = wallet_a
        .provider
        .seed_managed_evm_account_for_principal_with_index(&creator.principal_id, 1)
        .await;
    set_mock_wallet_transaction_default(
        &wallet_a.provider,
        &creator.principal_id,
        "eip155:8453",
        &creator_account,
        10,
    )
    .await;
    let app_a = gateway_router(state_a);
    let creator_uri = format!(
        "{}/Documents/member-copy-proof.mp4",
        crate::auth::principal_localhost_root(&creator.principal_id)
    );
    write_library_bytes(&app_a, &creator_token, &creator_uri, b"media").await;
    let publish_body = json!({
        "uri": creator_uri,
        "protection": {
            "mode": "runtime_custody",
            "channel": "0x0000000000000000000000000000000000000022",
            "copies": "0x1",
            "price": MOCK_PROTECTED_CONTENT_LISTING_AMOUNT,
        },
    });
    let _ = post_library(
        app_a.clone(),
        &creator_token,
        "publish",
        publish_body.clone(),
    )
    .await;
    let _ = wallet_a
        .provider
        .complete_latest_transaction_approval()
        .await;
    let (_, published) = post_library(app_a.clone(), &creator_token, "publish", publish_body).await;
    assert_eq!(published["status"], "ok", "{published}");
    assert_eq!(
        published["data"]["listing_uri"],
        format!("elastos://{TWO_RUNTIME_LISTING_CID}")
    );
    // Once the publish has returned, the folder is served: the gap is only
    // the order of the steps.
    assert!(
        crate::library::published_cid_audience(runtime_a.path(), TWO_RUNTIME_LISTING_CID).is_some(),
        "the published listing folder is never served"
    );
    // STAB-18: the placement runs after the publish answered.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        while probe.served_at_listing_publish.lock().unwrap().is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await;
    assert_eq!(
        *probe.served_at_listing_publish.lock().unwrap(),
        vec![true],
        "when the pool's members are asked to copy the listing, this Home \
         serves the folder they read back, and they are asked once"
    );
}

#[cfg(unix)]
mod public_metadata;

// AUDIT-REPRO J2 (red tests, no fix).
#[cfg(unix)]
mod audit_j2_granted;

// AUDIT-REPRO J1 (red tests, no fix).
#[cfg(unix)]
mod audit_j1_mint;
